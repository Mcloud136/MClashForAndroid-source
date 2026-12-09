//! memory-BIO 驱动的异步 TLS 流。

use std::{
    ffi::c_int,
    io,
    pin::Pin,
    task::{Context, Poll, Waker},
};

use tls_boring_sys as sys;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::{ConnectError, IO_CHUNK, MAX_BUFFERED_OUT, MAX_WRITE_CHUNK};

/// 已握手的 TLS 流；实现 tokio `AsyncRead`/`AsyncWrite`，不额外占用线程。
///
/// `tokio::io::split` 仅为 **best-effort**：底层 socket 每方向只有一个 readiness
/// waker，读写半部并发等待同一方向且读半部被取消时仍可能丢失唤醒（`flush_waker`
/// 只覆盖读侧等待 out_buf 冲刷的常见场景）。生产 XHTTP/h2 由单任务持有整条流，
/// 不使用 split；不要依赖 split 的并发取消语义。
pub struct TlsStream<S> {
    ssl: sys::Ssl,
    io: S,
    scratch: Box<[u8; IO_CHUNK]>,
    /// 已从 out BIO 取出但尚未写入 socket 的密文。
    out_buf: Vec<u8>,
    out_pos: usize,
    read_closed: bool,
    shutdown_sent: bool,
    /// 对端任务在读写方向上的 waker。
    ///
    /// `tokio::io::split` 的两个半部通过互斥锁串行访问同一个底层 socket，
    /// 但 socket 每方向只有一个就绪 waker：读半部冲刷密文时会覆盖写半部
    /// 注册的写就绪 waker，写任务可能永久沉睡。这里在流内部保存两侧 waker，
    /// 任一方向取得进展时显式唤醒另一侧；互斥锁保证存取无竞态。
    read_waker: Option<Waker>,
    write_waker: Option<Waker>,
    /// 读半部等待“冲刷 out_buf”的就绪 waker（与写半部等待写空间的槽分开，
    /// 避免读任务覆盖写任务注册的 socket 写就绪 waker）。
    flush_waker: Option<Waker>,
    alpn: Option<Vec<u8>>,
    ech_accepted: bool,
}

impl<S> TlsStream<S> {
    pub(crate) fn new(ssl: sys::Ssl, io: S) -> Self {
        Self {
            ssl,
            io,
            scratch: Box::new([0u8; IO_CHUNK]),
            out_buf: Vec::new(),
            out_pos: 0,
            read_closed: false,
            shutdown_sent: false,
            read_waker: None,
            write_waker: None,
            flush_waker: None,
            alpn: None,
            ech_accepted: false,
        }
    }

    /// 握手后缓存的协商元数据。
    pub(crate) fn capture_metadata(&mut self) {
        self.alpn = self.ssl.alpn_selected();
        self.ech_accepted = self.ssl.ech_accepted();
    }

    #[must_use]
    pub fn alpn_protocol(&self) -> Option<&[u8]> {
        self.alpn.as_deref()
    }

    #[must_use]
    pub fn ech_accepted(&self) -> bool {
        self.ech_accepted
    }

    pub(crate) fn peer_certificates(&self) -> Vec<Vec<u8>> {
        self.ssl.peer_certificates()
    }

    pub(crate) fn ocsp_response(&self) -> Vec<u8> {
        self.ssl.ocsp_response()
    }

    pub(crate) fn sct_list(&self) -> Vec<u8> {
        self.ssl.signed_cert_timestamp_list()
    }

    /// 驱动握手直到完成；期间只做 socket 读写与 SSL 状态推进。
    pub(crate) async fn drive_handshake(&mut self) -> Result<(), ConnectError>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        loop {
            self.flush_out_async().await?;
            let ret = self.ssl.do_handshake();
            if ret == 1 {
                // TLS 1.3 的客户端 Finished 在本步生成，必须先冲刷出去再返回，
                // 否则对端握手永远无法完成（后续若无写操作，双方互相等待）。
                self.flush_out_async().await?;
                return Ok(());
            }
            let err = self.ssl.get_error(ret);
            match err {
                sys::SSL_ERROR_WANT_READ => {
                    // 先把本步刚生成的握手报文冲刷出去，再等待对端数据，
                    // 否则会与对端互相等待（首个 ClientHello 场景）。
                    self.flush_out_async().await?;
                    let read =
                        tokio::io::AsyncReadExt::read(&mut self.io, &mut self.scratch[..]).await?;
                    if read == 0 {
                        // 握手期对端干净关闭（FIN）属于传输层 EOF，不是 TLS 协议错误；
                        // 按 Io/UnexpectedEof 上报，使 ECH auto 与 rustls 路径一样走
                        // Unavailable → 明文回退（strict 仍由策略层报错）。
                        return Err(ConnectError::Io(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "TLS peer closed during handshake",
                        )));
                    }
                    self.ssl.write_in_bio(&self.scratch[..read])?;
                }
                sys::SSL_ERROR_WANT_WRITE => {}
                _ => return Err(self.handshake_failure(err)),
            }
        }
    }

    /// 按 BoringSSL 错误队列的 reason code 分类握手失败。
    fn handshake_failure(&mut self, error: c_int) -> ConnectError {
        let entries = sys::drain_error_queue();
        let detail = if entries.is_empty() {
            format!("SSL error code {error}")
        } else {
            entries
                .iter()
                .map(|entry| entry.text())
                .collect::<Vec<_>>()
                .join("; ")
        };
        if entries
            .iter()
            .any(|entry| entry.reason() == sys::SSL_R_ECH_REJECTED)
        {
            // ssl.h 仅允许在 SSL_R_ECH_REJECTED 后读取 retry configs；
            // 此时 SSL 仍存活，列表所有权拷贝后立即返回。
            return ConnectError::EchRejected {
                retry_configs: self.ssl.ech_retry_configs(),
                detail,
            };
        }
        if entries
            .iter()
            .any(|entry| entry.reason() == sys::SSL_R_UNUSABLE_ECH_CONFIG_LIST)
        {
            return ConnectError::EchConfigUnusable { detail };
        }
        ConnectError::Tls(detail)
    }

    async fn flush_out_async(&mut self) -> io::Result<()>
    where
        S: AsyncWrite + Unpin,
    {
        loop {
            self.drain_out_bio();
            if self.out_pos == self.out_buf.len() {
                self.out_buf.clear();
                self.out_pos = 0;
                return Ok(());
            }
            let written =
                tokio::io::AsyncWriteExt::write(&mut self.io, &self.out_buf[self.out_pos..])
                    .await?;
            if written == 0 {
                return Err(write_zero());
            }
            self.out_pos += written;
        }
    }

    /// 把 out BIO 中所有可用密文搬进 `out_buf`（含先前残留的压缩）。
    fn drain_out_bio(&mut self) {
        if self.out_pos > 0 {
            self.out_buf.drain(..self.out_pos);
            self.out_pos = 0;
        }
        loop {
            let pending = self.ssl.pending_out_bio();
            if pending == 0 {
                break;
            }
            let want = pending.min(IO_CHUNK);
            let start = self.out_buf.len();
            self.out_buf.resize(start + want, 0);
            match self.ssl.read_out_bio(&mut self.out_buf[start..]) {
                Ok(read) if read > 0 => self.out_buf.truncate(start + read),
                _ => {
                    self.out_buf.truncate(start);
                    break;
                }
            }
        }
    }

    fn poll_flush_out(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>>
    where
        S: AsyncWrite + Unpin,
    {
        loop {
            self.drain_out_bio();
            if self.out_pos == self.out_buf.len() {
                self.out_buf.clear();
                self.out_pos = 0;
                return Poll::Ready(Ok(()));
            }
            match Pin::new(&mut self.io).poll_write(cx, &self.out_buf[self.out_pos..]) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Ready(Ok(0)) => return Poll::Ready(Err(write_zero())),
                Poll::Ready(Ok(written)) => self.out_pos += written,
            }
        }
    }

    /// 从 socket 读一块密文写入 in BIO；`Ok(false)` 表示对端 EOF。
    fn poll_fill_in_bio(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<bool>>
    where
        S: AsyncRead + Unpin,
    {
        let mut tmp = ReadBuf::new(&mut self.scratch[..]);
        match Pin::new(&mut self.io).poll_read(cx, &mut tmp) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
            Poll::Ready(Ok(())) => {
                let filled = tmp.filled().len();
                if filled == 0 {
                    return Poll::Ready(Ok(false));
                }
                match self.ssl.write_in_bio(tmp.filled()) {
                    Ok(_) => Poll::Ready(Ok(true)),
                    Err(error) => Poll::Ready(Err(error)),
                }
            }
        }
    }

    fn error_text(&self, error: c_int) -> String {
        sys::last_error_string().unwrap_or_else(|| format!("SSL error code {error}"))
    }

    fn wake_writer(&mut self) {
        if let Some(waker) = self.write_waker.take() {
            waker.wake();
        }
    }

    fn wake_reader(&mut self) {
        if let Some(waker) = self.read_waker.take() {
            waker.wake();
        }
    }

    fn wake_flush_waiter(&mut self) {
        if let Some(waker) = self.flush_waker.take() {
            waker.wake();
        }
    }
}

fn write_zero() -> io::Error {
    // 传输层写入 0 字节表示对端/底层已关闭（EOF 类）。保持 WriteZero 供诊断；
    // client-core 的 ECH 分类将其与 UnexpectedEof 一并视为 Unavailable 并允许
    // auto 明文回退（TCP 下非空写不会返回 0，属自定义 AsyncWrite 的边界）。
    io::Error::new(
        io::ErrorKind::WriteZero,
        "TLS transport write returned zero",
    )
}

impl<S> AsyncRead for TlsStream<S>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if buf.remaining() == 0 || this.read_closed {
            return Poll::Ready(Ok(()));
        }
        loop {
            // 尽力冲刷待发密文，但即使 socket 暂时不可写也继续读：
            // 否则双向大流量时与对端的写会互相等待（读被写阻塞）。
            if this.out_buf.len() > this.out_pos {
                match this.poll_flush_out(cx) {
                    Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                    // 冲刷有进展或已排空：唤醒等待写空间的写半部。
                    Poll::Ready(Ok(())) => this.wake_writer(),
                    Poll::Pending => {}
                }
            }
            let want = buf.remaining().min(this.scratch.len());
            let ret = this.ssl.read(&mut this.scratch[..want]);
            if ret > 0 {
                buf.put_slice(&this.scratch[..ret as usize]);
                return Poll::Ready(Ok(()));
            }
            let error = this.ssl.get_error(ret);
            match error {
                sys::SSL_ERROR_WANT_READ => match this.poll_fill_in_bio(cx) {
                    Poll::Pending => {
                        this.read_waker = Some(cx.waker().clone());
                        return Poll::Pending;
                    }
                    Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                    Poll::Ready(Ok(true)) => {
                        // 新密文可能正是写半部等待的握手/重协商数据。
                        this.wake_writer();
                    }
                    Poll::Ready(Ok(false)) => {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "TLS peer closed without close_notify",
                        )));
                    }
                },
                sys::SSL_ERROR_ZERO_RETURN => {
                    this.read_closed = true;
                    return Poll::Ready(Ok(()));
                }
                sys::SSL_ERROR_WANT_WRITE => match this.poll_flush_out(cx) {
                    Poll::Pending => {
                        // 读半部在等 out_buf 冲刷：使用独立槽位，避免覆盖写半部
                        // 的 socket 写就绪 waker；同时唤醒写半部协助冲刷。
                        this.flush_waker = Some(cx.waker().clone());
                        this.wake_writer();
                        return Poll::Pending;
                    }
                    Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                    Poll::Ready(Ok(())) => {}
                },
                _ => return Poll::Ready(Err(io::Error::other(this.error_text(error)))),
            }
        }
    }
}

impl<S> AsyncWrite for TlsStream<S>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.shutdown_sent {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "TLS stream already shut down",
            )));
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        loop {
            if this.out_buf.len() - this.out_pos > MAX_BUFFERED_OUT {
                match this.poll_flush_out(cx) {
                    Poll::Pending => {
                        this.write_waker = Some(cx.waker().clone());
                        return Poll::Pending;
                    }
                    Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                    Poll::Ready(Ok(())) => this.wake_flush_waiter(),
                }
            }
            let chunk = buf.len().min(MAX_WRITE_CHUNK);
            let ret = this.ssl.write(&buf[..chunk]);
            if ret > 0 {
                this.drain_out_bio();
                // 尽力冲刷；未写完的密文留在 out_buf，由后续 flush/write 推进。
                // 冲刷错误不能吞掉（否则调用方会误以为连接仍可用）。
                match this.poll_flush_out(cx) {
                    Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                    Poll::Ready(Ok(())) => this.wake_flush_waiter(),
                    Poll::Pending => {}
                }
                return Poll::Ready(Ok(ret as usize));
            }
            let error = this.ssl.get_error(ret);
            match error {
                sys::SSL_ERROR_WANT_WRITE => match this.poll_flush_out(cx) {
                    Poll::Pending => {
                        this.write_waker = Some(cx.waker().clone());
                        return Poll::Pending;
                    }
                    Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                    Poll::Ready(Ok(())) => this.wake_flush_waiter(),
                },
                sys::SSL_ERROR_WANT_READ => match this.poll_fill_in_bio(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                    Poll::Ready(Ok(true)) => this.wake_reader(),
                    Poll::Ready(Ok(false)) => {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "TLS peer closed during write",
                        )));
                    }
                },
                _ => return Poll::Ready(Err(io::Error::other(this.error_text(error)))),
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match this.poll_flush_out(cx) {
            Poll::Pending => {
                this.write_waker = Some(cx.waker().clone());
                Poll::Pending
            }
            Poll::Ready(Ok(())) => {
                this.wake_flush_waiter();
                Poll::Ready(Ok(()))
            }
            error => error,
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if !this.shutdown_sent {
            this.shutdown_sent = true;
            // 发送 close_notify（返回值 0/1 只表示对端确认与否，均继续冲刷）。
            let _ = this.ssl.shutdown();
            this.drain_out_bio();
        }
        match this.poll_flush_out(cx) {
            Poll::Pending => {
                this.write_waker = Some(cx.waker().clone());
                Poll::Pending
            }
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
            Poll::Ready(Ok(())) => {
                this.wake_flush_waiter();
                Pin::new(&mut this.io).poll_shutdown(cx)
            }
        }
    }
}
