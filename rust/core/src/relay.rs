//! 双向中继。

use std::sync::Arc;

use anyhow::Result;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::metrics::KernelMetrics;

/// 在两个双向流之间做全双工转发；单方向 EOF 只关闭对端写半部（半关闭语义），
/// 两个方向都结束或宿主关闭才收尾。
///
/// 字节数**逐块实时累加**（非连接结束时一次性），使宿主速率/累计在长连接
/// 期间也能实时刷新。`select!` 取消另一方向时尾部未读字节不计；契约中
/// `bytes_up` / `bytes_down` 明确是「观测值」，不用于流量计费。
///
/// `close` 是宿主主动关闭信号（connection.close/closeAll）：命中后两个
/// 方向的 future 被丢弃，流随任务结束关闭。
pub async fn bidirectional<A, B>(
    a: A,
    b: B,
    metrics: &Arc<KernelMetrics>,
    close: &tokio::sync::Notify,
) -> Result<()>
where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    let (mut a_reader, mut a_writer) = tokio::io::split(a);
    let (mut b_reader, mut b_writer) = tokio::io::split(b);
    let up_metrics = Arc::clone(metrics);
    let down_metrics = Arc::clone(metrics);
    // 半关闭语义：某一方向读到 EOF 后只关闭对端写半部，另一方向继续转发
    // 直到也结束（典型：客户端 shutdown(WR) 后仍需读取响应尾部）。
    let a_to_b = async move {
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            let n = a_reader.read(&mut buf).await?;
            if n == 0 {
                break;
            }
            b_writer.write_all(&buf[..n]).await?;
            up_metrics.add_bytes(n as u64, 0);
        }
        b_writer.shutdown().await?;
        Ok::<(), std::io::Error>(())
    };
    let b_to_a = async move {
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            let n = b_reader.read(&mut buf).await?;
            if n == 0 {
                break;
            }
            a_writer.write_all(&buf[..n]).await?;
            down_metrics.add_bytes(0, n as u64);
        }
        a_writer.shutdown().await?;
        Ok::<(), std::io::Error>(())
    };
    tokio::select! {
        result = async { futures::try_join!(a_to_b, b_to_a) } => { result?; }
        () = close.notified() => {}
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn counts_bytes_on_completed_direction() {
        let metrics = Arc::new(KernelMetrics::default());
        let (a, mut a_peer) = tokio::io::duplex(64 * 1024);
        let (b, mut b_peer) = tokio::io::duplex(64 * 1024);
        let counter = Arc::clone(&metrics);
        let close = tokio::sync::Notify::new();
        let relay = tokio::spawn(async move { bidirectional(a, b, &counter, &close).await });

        a_peer.write_all(b"hello").await.expect("write");
        let mut buf = [0u8; 5];
        b_peer.read_exact(&mut buf).await.expect("read");
        assert_eq!(&buf, b"hello");

        a_peer.shutdown().await.expect("shutdown");
        b_peer.shutdown().await.expect("shutdown b");
        relay.await.expect("join").expect("relay");
        let (_, _, up, down) = metrics.snapshot();
        assert_eq!(up, 5);
        assert_eq!(down, 0);
    }

    /// 宿主关闭信号命中后中继立即收尾，两端流被丢弃（对端读到 EOF）。
    #[tokio::test]
    async fn host_close_signal_ends_relay() {
        let metrics = Arc::new(KernelMetrics::default());
        let (a, mut a_peer) = tokio::io::duplex(64 * 1024);
        let (b, mut b_peer) = tokio::io::duplex(64 * 1024);
        let close = Arc::new(tokio::sync::Notify::new());
        let signal = Arc::clone(&close);
        let relay = tokio::spawn(async move { bidirectional(a, b, &metrics, &signal).await });
        // 让中继先跑起来再发信号（Notify 不记忆历史通知）。
        tokio::task::yield_now().await;
        close.notify_waiters();
        relay.await.expect("join").expect("relay");
        let mut buf = [0u8; 1];
        assert_eq!(a_peer.read(&mut buf).await.expect("read a"), 0);
        assert_eq!(b_peer.read(&mut buf).await.expect("read b"), 0);
    }
}
