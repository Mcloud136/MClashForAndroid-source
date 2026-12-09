//! 活跃连接跟踪（阶段 F：译自 FlClash 请求页 TrackerInfo）。
//!
//! 每个 SOCKS5 连接在路由决策后登记（host/链路/规则/时间），双向字节经
//! 计数流实时累加，连接结束（guard Drop）移除。IPC `connections` 读取快照。
//! 仅暴露 host/链路/规则/字节/时间，不含节点地址与凭据（脱敏边界同契约）。

use std::collections::HashMap;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::{Value, json};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// 构造 FlClash TrackerInfo JSON（request 事件 / connection.list 共用）。
///
/// `host` 形如 `host:port`；`rule` 形如 `DOMAIN-SUFFIX,x` 或 `MATCH`。
/// `start` 为 Unix 秒，转 ISO8601（Dart `DateTime.parse`）。
#[must_use]
pub fn tracker_request_json(
    id: u64,
    host: &str,
    chain: &str,
    rule: &str,
    up: u64,
    down: u64,
) -> Value {
    let (hostname, port) = match host.rsplit_once(':') {
        Some((h, p)) => (h.to_owned(), p.to_owned()),
        None => (host.to_owned(), String::new()),
    };
    let (rule_kind, rule_payload) = match rule.split_once(',') {
        Some((k, rest)) => (k.to_owned(), rest.to_owned()),
        None => (rule.to_owned(), String::new()),
    };
    let start = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    json!({
        "id": id.to_string(),
        "upload": up,
        "download": down,
        "start": unix_to_iso8601(start),
        "metadata": {
            "network": "tcp",
            "sourceIP": "127.0.0.1",
            "sourcePort": "0",
            "destinationIP": "",
            "destinationPort": port,
            "host": hostname,
            "process": "",
            "processPath": "",
            "remoteDestination": "",
            "sourceGeoIP": [],
            "destinationGeoIP": [],
            "destinationIPASN": "",
            "sourceIPASN": "",
            "specialRules": "",
            "specialProxy": "",
        },
        "chains": [chain],
        "rule": rule_kind,
        "rulePayload": rule_payload,
    })
}

/// Unix 秒 → ISO8601 UTC（Dart `DateTime.parse` 可解析）。
#[must_use]
pub fn unix_to_iso8601(secs: u64) -> String {
    let days = secs / 86400;
    let rem = secs % 86400;
    let (h, m, s) = (rem / 3600, (rem % 3600) / 60, rem % 60);
    let (y, mo, d) = civil_from_days(days as i64);
    format!("{y:04}-{mo:02}-{d:02}T{h:02}:{m:02}:{s:02}Z")
}

/// 自 1970-01-01 的天数 → 年月日（Howard Hinnant civil_from_days）。
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = (z - era * 146097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// 单条活跃连接的可观测状态。
pub struct ConnEntry {
    pub id: u64,
    pub host: String,
    pub chain: String,
    pub rule: String,
    pub up: Arc<AtomicU64>,
    pub down: Arc<AtomicU64>,
    pub start: u64,
    /// 宿主主动关闭（connection.close/closeAll）的信号；中继 select 它收尾。
    pub close: Arc<tokio::sync::Notify>,
}

/// 活跃连接注册表。
#[derive(Default)]
pub struct ConnTracker {
    next_id: AtomicU64,
    entries: Mutex<HashMap<u64, ConnEntry>>,
}

/// 连接视图（IPC 下发，脱敏）。
#[derive(Clone)]
pub struct ConnView {
    pub id: u64,
    pub host: String,
    pub chain: String,
    pub rule: String,
    pub up: u64,
    pub down: u64,
    pub start: u64,
}

impl ConnTracker {
    /// 登记一条连接，返回 (id, up, down, close) 句柄。
    pub fn register(
        &self,
        host: String,
        chain: String,
        rule: String,
    ) -> (
        u64,
        Arc<AtomicU64>,
        Arc<AtomicU64>,
        Arc<tokio::sync::Notify>,
    ) {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let up = Arc::new(AtomicU64::new(0));
        let down = Arc::new(AtomicU64::new(0));
        let close = Arc::new(tokio::sync::Notify::new());
        let start = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        if let Ok(mut map) = self.entries.lock() {
            map.insert(
                id,
                ConnEntry {
                    id,
                    host,
                    chain,
                    rule,
                    up: Arc::clone(&up),
                    down: Arc::clone(&down),
                    start,
                    close: Arc::clone(&close),
                },
            );
        }
        (id, up, down, close)
    }

    /// 宿主关闭一条连接：唤醒中继收尾（流随任务结束关闭，guard 移除登记）。
    /// 已消失的连接视为已关闭（同 Go handleCloseConnection）。
    pub fn close(&self, id: u64) {
        if let Ok(map) = self.entries.lock()
            && let Some(entry) = map.get(&id)
        {
            entry.close.notify_waiters();
        }
    }

    /// 宿主关闭全部连接：逐条唤醒中继收尾。
    pub fn close_all(&self) {
        if let Ok(map) = self.entries.lock() {
            for entry in map.values() {
                entry.close.notify_waiters();
            }
        }
    }

    /// 移除连接（guard Drop 调用）。
    pub fn unregister(&self, id: u64) {
        if let Ok(mut map) = self.entries.lock() {
            map.remove(&id);
        }
    }

    /// 活跃连接快照（按开始时间倒序）。
    pub fn snapshot(&self) -> Vec<ConnView> {
        let Ok(map) = self.entries.lock() else {
            return Vec::new();
        };
        let mut views: Vec<ConnView> = map
            .values()
            .map(|e| ConnView {
                id: e.id,
                host: e.host.clone(),
                chain: e.chain.clone(),
                rule: e.rule.clone(),
                up: e.up.load(Ordering::Relaxed),
                down: e.down.load(Ordering::Relaxed),
                start: e.start,
            })
            .collect();
        views.sort_by_key(|v| std::cmp::Reverse(v.start));
        views
    }
}

/// 连接结束自动移除的 RAII guard。
pub struct ConnGuard {
    tracker: Arc<ConnTracker>,
    id: u64,
}

impl ConnGuard {
    pub fn new(tracker: Arc<ConnTracker>, id: u64) -> Self {
        Self { tracker, id }
    }
}

impl Drop for ConnGuard {
    fn drop(&mut self) {
        self.tracker.unregister(self.id);
    }
}

/// 计数流包装：读/写字节实时累加到连接计数。
///
/// **方向约定（同 mihomo/FlClash）**：本包装包的是**客户端流**（代理的入站侧）。
/// 从客户端 `read` 到的是用户发往目标的请求＝**上传(up)**；
/// 向客户端 `write` 的是目标返回的数据＝**下载(down)**。
/// （mihomo 的 tcpTracker 包的是出站连接，方向相反：Read=download、Write=upload；
/// 两者换算到「用户视角」一致。）
pub struct CountedStream<S> {
    inner: S,
    up: Arc<AtomicU64>,
    down: Arc<AtomicU64>,
}

impl<S> CountedStream<S> {
    pub fn new(inner: S, up: Arc<AtomicU64>, down: Arc<AtomicU64>) -> Self {
        Self { inner, up, down }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for CountedStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let before = buf.filled().len();
        let result = Pin::new(&mut self.inner).poll_read(cx, buf);
        if let Poll::Ready(Ok(())) = &result {
            let n = buf.filled().len() - before;
            if n > 0 {
                // 从客户端读到请求字节 → 上传。
                self.up.fetch_add(n as u64, Ordering::Relaxed);
            }
        }
        result
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for CountedStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let result = Pin::new(&mut self.inner).poll_write(cx, buf);
        if let Poll::Ready(Ok(n)) = &result
            && *n > 0
        {
            // 向客户端写入响应字节 → 下载。
            self.down.fetch_add(*n as u64, Ordering::Relaxed);
        }
        result
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[test]
    fn register_snapshot_unregister() {
        let t = ConnTracker::default();
        let (id, up, down, _close) = t.register("a.com:443".into(), "PROXY".into(), "MATCH".into());
        up.fetch_add(10, Ordering::Relaxed);
        down.fetch_add(20, Ordering::Relaxed);
        let snap = t.snapshot();
        assert_eq!(snap.len(), 1);
        assert_eq!(snap[0].host, "a.com:443");
        assert_eq!(snap[0].up, 10);
        assert_eq!(snap[0].down, 20);
        t.unregister(id);
        assert!(t.snapshot().is_empty());
    }

    /// close/close_all 唤醒对应连接的中继；登记由 guard 在流结束后移除。
    #[tokio::test]
    async fn close_signals_relay_without_dropping_entry() {
        let t = ConnTracker::default();
        let (id1, _u1, _d1, close1) = t.register("a.com:443".into(), "P".into(), "MATCH".into());
        let (_id2, _u2, _d2, close2) = t.register("b.com:443".into(), "P".into(), "MATCH".into());
        let waiter1 = tokio::spawn(async move {
            close1.notified().await;
        });
        let waiter2 = tokio::spawn(async move {
            close2.notified().await;
        });
        tokio::task::yield_now().await;
        t.close(id1);
        waiter1.await.expect("close1 wakes");
        assert!(!waiter2.is_finished());
        // 登记仍在（由 guard 移除），快照不受 close 影响。
        assert_eq!(t.snapshot().len(), 2);
        t.close_all();
        waiter2.await.expect("close_all wakes");
        // 已消失的连接 close 不报错。
        t.unregister(id1);
        t.close(id1);
    }

    #[tokio::test]
    async fn counted_stream_accumulates() {
        let up = Arc::new(AtomicU64::new(0));
        let down = Arc::new(AtomicU64::new(0));
        let (client, server) = tokio::io::duplex(64);
        let mut counted = CountedStream::new(client, Arc::clone(&up), Arc::clone(&down));
        let mut peer = server;
        // 向客户端写响应 → 下载。
        counted.write_all(b"hello").await.expect("write");
        let mut buf = [0u8; 5];
        peer.read_exact(&mut buf).await.expect("read");
        assert_eq!(down.load(Ordering::Relaxed), 5);
        // 从客户端读请求 → 上传。
        peer.write_all(b"world!").await.expect("write2");
        let mut buf2 = [0u8; 6];
        counted.read_exact(&mut buf2).await.expect("read2");
        assert_eq!(up.load(Ordering::Relaxed), 6);
    }
}
