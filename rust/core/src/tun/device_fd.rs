//! Android VpnService TUN fd ↔ smoltcp 设备桥。
//!
//! `VpnService.establish().detachFd()` 的所有权移交本模块（`OwnedFd`）：
//! 收包线程用 `poll(2)` 等待 fd 可读（停止时由 eventfd 唤醒），成包后经
//! 信号通道交给栈线程；发包由栈线程直接 `write(2)`。统计口径与 Windows
//! wintun 路径保持同形，便于共用 `[tun] stats` 诊断日志。

#![allow(unsafe_code)]

use std::cell::RefCell;
use std::collections::VecDeque;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc as std_mpsc;

use smoltcp::phy::{Checksum, Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::time::Instant;

use super::stack::Incoming;

/// 一次 poll 唤醒后最多连续读的包数，避免持续高流量下停止信号被饥饿。
const RX_BATCH_LIMIT: usize = 128;
/// TX 环满时单包最多等待 5ms，超过即丢弃并计数（TCP 有重传兜底）。
const TX_RETRY_BUDGET: std::time::Duration = std::time::Duration::from_millis(5);
const TX_RETRY_STEP: std::time::Duration = std::time::Duration::from_micros(50);
const RX_QUEUE_LIMIT: usize = 1024;

thread_local! {
    /// 栈线程单线程发包；复用缓冲避免每个出站包一次堆分配。
    static TX_BUFFER: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
}

/// 收包线程的唤醒句柄：eventfd 让阻塞中的 `poll(2)` 在停止时立即返回。
#[derive(Clone)]
pub struct RxWake {
    fd: Arc<OwnedFd>,
}

impl RxWake {
    fn new() -> io::Result<Self> {
        let fd = unsafe { libc::eventfd(0, libc::EFD_NONBLOCK | libc::EFD_CLOEXEC) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self {
            fd: Arc::new(unsafe { OwnedFd::from_raw_fd(fd) }),
        })
    }

    /// 线程安全：写入 1 个计数唤醒 poll；重复调用只累加计数，不阻塞。
    pub fn signal(&self) {
        let one: u64 = 1;
        // SAFETY: fd 由 eventfd 创建且随 self 保活；写入的是 8 字节有效地址。
        unsafe {
            let _ = libc::write(self.fd.as_raw_fd(), (&one as *const u64).cast(), 8);
        }
    }
}

/// TUN fd 的写端与统计；fd 关闭随最后一个 `Arc` 释放。
pub struct FdWriter {
    fd: OwnedFd,
    tx_sent: AtomicU64,
    tx_drops: AtomicU64,
    tx_bytes: AtomicU64,
}

impl FdWriter {
    fn new(raw: RawFd) -> io::Result<Self> {
        let flags = unsafe { libc::fcntl(raw, libc::F_GETFL) };
        if flags < 0 {
            return Err(io::Error::last_os_error());
        }
        if unsafe { libc::fcntl(raw, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self {
            fd: unsafe { OwnedFd::from_raw_fd(raw) },
            tx_sent: AtomicU64::new(0),
            tx_drops: AtomicU64::new(0),
            tx_bytes: AtomicU64::new(0),
        })
    }

    fn read_packet(&self, buf: &mut [u8]) -> io::Result<usize> {
        let rc = unsafe { libc::read(self.fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len()) };
        if rc < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(rc as usize)
        }
    }

    pub(crate) fn write_packet(&self, pkt: &[u8]) {
        let started = std::time::Instant::now();
        let mut off = 0;
        while off < pkt.len() {
            let rc = unsafe {
                libc::write(
                    self.fd.as_raw_fd(),
                    pkt[off..].as_ptr().cast(),
                    pkt.len() - off,
                )
            };
            if rc > 0 {
                off += rc as usize;
                continue;
            }
            if rc < 0 {
                let error = io::Error::last_os_error();
                if error.kind() == io::ErrorKind::WouldBlock {
                    if started.elapsed() >= TX_RETRY_BUDGET {
                        self.tx_drops.fetch_add(1, Ordering::Relaxed);
                        return;
                    }
                    std::thread::sleep(TX_RETRY_STEP);
                    continue;
                }
                if error.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
            }
            self.tx_drops.fetch_add(1, Ordering::Relaxed);
            return;
        }
        self.tx_sent.fetch_add(1, Ordering::Relaxed);
        self.tx_bytes.fetch_add(pkt.len() as u64, Ordering::Relaxed);
    }
}

/// 收包线程：`poll(2)` 等待 TUN 可读，成包后经信号通道交给栈线程。
///
/// 停止必须用 [`RxWake::signal`] 唤醒 poll：读线程自持 `Arc<FdWriter>`，
/// 仅靠关 fd 无法结束阻塞等待。eventfd 把空闲唤醒从每秒 1000 次降到 0，
/// 同时保持停止延迟在微秒级。
pub fn spawn_rx(
    writer: Arc<FdWriter>,
    tx: std_mpsc::Sender<Incoming>,
    mtu: usize,
    stop: Arc<AtomicBool>,
) -> io::Result<(std::thread::JoinHandle<()>, RxWake)> {
    let wake = RxWake::new()?;
    let thread_wake = wake.clone();
    let join = std::thread::Builder::new()
        .name("mclash-tun-rx".to_owned())
        .spawn(move || {
            let mut buf = vec![0u8; mtu.clamp(1280, 1500) + 128];
            let mut pollfds = [
                libc::pollfd {
                    fd: writer.fd.as_raw_fd(),
                    events: libc::POLLIN,
                    revents: 0,
                },
                libc::pollfd {
                    fd: thread_wake.fd.as_raw_fd(),
                    events: libc::POLLIN,
                    revents: 0,
                },
            ];
            'poll: loop {
                if stop.load(Ordering::Acquire) {
                    break;
                }
                // SAFETY: pollfds 为 2 个有效 pollfd；poll 只读写该数组与内核状态。
                let ready = unsafe { libc::poll(pollfds.as_mut_ptr(), 2, -1) };
                if ready < 0 {
                    if io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                        continue;
                    }
                    break;
                }
                if pollfds[1].revents != 0 {
                    break;
                }
                let events = pollfds[0].revents;
                if events & libc::POLLIN == 0 {
                    if events & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL) != 0 {
                        break;
                    }
                    continue;
                }
                for _ in 0..RX_BATCH_LIMIT {
                    if stop.load(Ordering::Acquire) {
                        break 'poll;
                    }
                    match writer.read_packet(&mut buf) {
                        // TUN 读到 0 字节视为对端已关闭；继续 poll 会变成忙循环。
                        Ok(0) => break 'poll,
                        Ok(n) => {
                            let mut pkt = Vec::with_capacity(n);
                            pkt.extend_from_slice(&buf[..n]);
                            if tx.send(Incoming::Packet(pkt)).is_err() {
                                break 'poll;
                            }
                        }
                        Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                        Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                        Err(_) => break 'poll,
                    }
                }
            }
        })?;
    Ok((join, wake))
}

pub struct TunDevice {
    writer: Arc<FdWriter>,
    rx: VecDeque<Vec<u8>>,
    rx_drops: u64,
}

impl TunDevice {
    pub fn new(raw: RawFd) -> io::Result<Self> {
        Ok(Self {
            writer: Arc::new(FdWriter::new(raw)?),
            rx: VecDeque::with_capacity(64),
            rx_drops: 0,
        })
    }

    #[must_use]
    pub fn writer(&self) -> Arc<FdWriter> {
        Arc::clone(&self.writer)
    }

    pub fn push_rx(&mut self, packet: Vec<u8>) {
        if self.rx.len() >= RX_QUEUE_LIMIT {
            self.rx.pop_front();
            self.rx_drops += 1;
        }
        self.rx.push_back(packet);
    }

    /// 直接注入一个完整 IPv4 包（ICMP 回显等旁路流量）。
    pub fn send_raw(&self, packet: Vec<u8>) {
        self.writer.write_packet(&packet);
    }

    #[must_use]
    pub fn rx_drops(&self) -> u64 {
        self.rx_drops
    }

    /// 与 Windows 同形的五元组：sent/drops/direct/fallback/tx_ns。
    /// Android 路径没有环满回退线程，direct 即 sent，tx_ns 恒为 0。
    #[must_use]
    pub fn tx_stats(&self) -> (u64, u64, u64, u64, u64) {
        let sent = self.writer.tx_sent.load(Ordering::Relaxed);
        let drops = self.writer.tx_drops.load(Ordering::Relaxed);
        (sent, drops, sent, 0, 0)
    }
}

pub struct TunRx(Vec<u8>);

impl RxToken for TunRx {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        f(&self.0)
    }
}

pub struct TunTx(Arc<FdWriter>);

impl TxToken for TunTx {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        TX_BUFFER.with(|cell| {
            let mut buf = cell.borrow_mut();
            let len = len.max(1);
            buf.clear();
            buf.resize(len, 0);
            let result = f(&mut buf);
            self.0.write_packet(&buf);
            result
        })
    }
}

impl Device for TunDevice {
    type RxToken<'a> = TunRx;
    type TxToken<'a> = TunTx;

    fn receive(&mut self, _ts: Instant) -> Option<(TunRx, TunTx)> {
        let pkt = self.rx.pop_front()?;
        Some((TunRx(pkt), TunTx(Arc::clone(&self.writer))))
    }

    fn transmit(&mut self, _ts: Instant) -> Option<TunTx> {
        Some(TunTx(Arc::clone(&self.writer)))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = super::netcfg::mtu();
        caps.checksum = smoltcp::phy::ChecksumCapabilities::default();
        caps.checksum.ipv4 = Checksum::Tx;
        caps.checksum.tcp = Checksum::Tx;
        caps.checksum.udp = Checksum::Tx;
        caps.checksum.icmpv4 = Checksum::Tx;
        caps
    }
}
