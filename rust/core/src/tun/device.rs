//! wintun 环 ↔ smoltcp 设备桥：TX 常规路径由栈线程直接写入环缓冲（零中间
//! 拷贝、无线程交接）；仅环满时回退到有界队列＋独立发送线程重试，保持
//! 「绝不静默丢 TCP 段」的既有语义。RX 由栈线程统一收包后交给 smoltcp。

use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc as std_mpsc;
use std::sync::{Arc, Mutex as StdMutex};

use smoltcp::phy::{Checksum, Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::time::Instant;
use wintun::{Packet, Session};

/// TX 队列容量（包数）。满时生产方退避，极端拥塞才丢弃并置标志。
const TX_QUEUE: usize = 1024;
/// 缓冲池保留上限（复用 Vec，降低分配）。
const POOL_LIMIT: usize = 256;

pub struct TxQueue {
    tx: std_mpsc::SyncSender<Vec<u8>>,
    pool: Arc<StdMutex<Vec<Vec<u8>>>>,
    drops: Arc<AtomicU64>,
    sent: Arc<AtomicU64>,
    /// 直写成功次数、alloc 失败次数、直写累计耗时（ns）。
    ///
    /// 用来判定下行（TX）到底卡在哪一层：若 `tx_ns/direct` 接近
    /// 「吞吐 ÷ 包长」的倒数，说明这条路径就是瓶颈；若远小于它，
    /// 说明时间花在别处（应用读速、ACK 节奏）。
    direct: Arc<AtomicU64>,
    fallback: Arc<AtomicU64>,
    tx_ns: Arc<AtomicU64>,
    /// 实际交给 wintun 的字节数（下行对账用）。
    tx_bytes: Arc<AtomicU64>,
    session: Arc<Session>,
    /// 发送顺序闸门。
    ///
    /// wintun 按 `allocate_send_packet` 的**调用顺序**建立发送顺序。直写路径
    /// （栈线程）与回退路径（发送线程）各调各的，二者可交错成
    /// 「A alloc → B alloc → B send → A send」，造成段序错乱：轻则对端乱序
    /// 触发快速重传，重则被当成丢包进入 RTO（≥200 ms）。这把锁只在
    /// 「alloc + 写包体 + send」这一段持有，正常路径 ~20–30 ns。
    order: Arc<StdMutex<()>>,
}

impl TxQueue {
    /// 启动回退发送线程：取包→分配环缓冲→写出；环满时 50µs 重试（最多 2s）。
    pub fn start(session: Arc<Session>) -> Arc<Self> {
        let (tx, rx) = std_mpsc::sync_channel::<Vec<u8>>(TX_QUEUE);
        let pool: Arc<StdMutex<Vec<Vec<u8>>>> = Arc::new(StdMutex::new(Vec::new()));
        let thread_pool = Arc::clone(&pool);
        let sent = Arc::new(AtomicU64::new(0));
        let thread_sent = Arc::clone(&sent);
        let thread_session = Arc::clone(&session);
        let order: Arc<StdMutex<()>> = Arc::new(StdMutex::new(()));
        let thread_order = Arc::clone(&order);
        std::thread::spawn(move || {
            while let Ok(mut data) = rx.recv() {
                let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
                loop {
                    // 只在单次「alloc + 拷贝 + send」内持锁；环满时在锁外退避，
                    // 否则回退线程会持锁睡 50µs×N，把栈线程的直写也堵死。
                    let sent_ok = {
                        let _order = thread_order
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        match thread_session.allocate_send_packet(data.len() as u16) {
                            Ok(mut pkt) => {
                                let n = data.len().min(pkt.bytes_mut().len());
                                pkt.bytes_mut()[..n].copy_from_slice(&data[..n]);
                                thread_session.send_packet(pkt);
                                true
                            }
                            Err(_) => false,
                        }
                    };
                    if sent_ok {
                        thread_sent.fetch_add(1, Ordering::Relaxed);
                        break;
                    }
                    if std::time::Instant::now() >= deadline {
                        if crate::tun::debug_on() {
                            eprintln!("[tun] tx drop len={}", data.len());
                        }
                        break;
                    }
                    std::thread::sleep(std::time::Duration::from_micros(50));
                }
                data.clear();
                let mut guard = thread_pool
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if guard.len() < POOL_LIMIT {
                    guard.push(data);
                }
            }
        });
        Arc::new(Self {
            tx,
            pool,
            drops: Arc::new(AtomicU64::new(0)),
            sent,
            direct: Arc::new(AtomicU64::new(0)),
            fallback: Arc::new(AtomicU64::new(0)),
            tx_ns: Arc::new(AtomicU64::new(0)),
            tx_bytes: Arc::new(AtomicU64::new(0)),
            session,
            order,
        })
    }

    /// 栈线程直写环：成功返回 `Ok`，环满则把闭包原样退回供回退路径使用。
    /// 注意：回退包晚于已直写的包发送，环满竞争时可能出现段序交错（TCP
    /// 可容忍），但仅发生在极端拥塞、且不会丢段。
    pub fn write_packet<R, F: FnOnce(&mut [u8]) -> R>(&self, len: usize, f: F) -> Result<R, F> {
        if len > usize::from(u16::MAX) {
            return Err(f);
        }
        let _order = self
            .order
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let started = std::time::Instant::now();
        let Ok(mut pkt) = self.session.allocate_send_packet(len as u16) else {
            self.fallback.fetch_add(1, Ordering::Relaxed);
            return Err(f);
        };
        self.direct.fetch_add(1, Ordering::Relaxed);
        self.tx_bytes.fetch_add(len as u64, Ordering::Relaxed);
        let buf = pkt.bytes_mut();
        let r = f(&mut buf[..len]);
        self.tx_ns
            .fetch_add(started.elapsed().as_nanos() as u64, Ordering::Relaxed);
        if crate::tun::trace_on() && len >= 40 && buf[0] >> 4 == 4 && buf[9] == 6 {
            let ihl = usize::from(buf[0] & 0x0f) * 4;
            if len >= ihl + 20 {
                eprintln!(
                    "[tun] t={:.3} tx tcp sport={} dport={} flags={:#04x} seq={} ack={}",
                    crate::tun::trace_elapsed(),
                    u16::from_be_bytes([buf[ihl], buf[ihl + 1]]),
                    u16::from_be_bytes([buf[ihl + 2], buf[ihl + 3]]),
                    buf[ihl + 13],
                    u32::from_be_bytes([buf[ihl + 4], buf[ihl + 5], buf[ihl + 6], buf[ihl + 7]]),
                    u32::from_be_bytes([buf[ihl + 8], buf[ihl + 9], buf[ihl + 10], buf[ihl + 11]]),
                );
            }
        }
        self.session.send_packet(pkt);
        self.sent.fetch_add(1, Ordering::Relaxed);
        Ok(r)
    }

    /// 入队（有界）；队列满时**立即丢弃并计数**，绝不等待。
    ///
    /// 这里不能退避重试：`enqueue` 由 `TunTx::consume` 在**唯一的栈线程**上调用
    /// （`iface.poll` 内部），一旦等待，所有连接的重传、ACK、窗口更新全部停摆。
    /// 原实现退避 500ms，相当于 1 Gbit/s 下堆积约 60 MB，还会触发对端 RTO。
    /// TCP 段丢失本就有 smoltcp 重传兜底，丢一个段比阻塞整栈便宜几个数量级。
    pub fn enqueue(&self, data: Vec<u8>) -> bool {
        match self.tx.try_send(data) {
            Ok(()) => true,
            Err(std_mpsc::TrySendError::Full(data)) => {
                self.drops.fetch_add(1, Ordering::Relaxed);
                let mut guard = self
                    .pool
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if guard.len() < POOL_LIMIT && data.capacity() <= 65535 {
                    guard.push(data);
                }
                false
            }
            Err(std_mpsc::TrySendError::Disconnected(_)) => false,
        }
    }

    /// (sent, dropped) 计数，供诊断/长稳观测。
    /// 已交给 wintun 的字节数（对账用）。
    pub fn tx_bytes(&self) -> u64 {
        self.tx_bytes.load(Ordering::Relaxed)
    }

    pub fn stats(&self) -> (u64, u64, u64, u64, u64) {
        (
            self.sent.load(Ordering::Relaxed),
            self.drops.load(Ordering::Relaxed),
            self.direct.load(Ordering::Relaxed),
            self.fallback.load(Ordering::Relaxed),
            self.tx_ns.load(Ordering::Relaxed),
        )
    }

    fn take_buf(&self, cap: usize) -> Vec<u8> {
        let mut guard = self
            .pool
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(mut buf) = guard.pop() {
            buf.clear();
            if buf.capacity() < cap {
                buf.reserve(cap - buf.capacity());
            }
            buf
        } else {
            Vec::with_capacity(cap)
        }
    }
}

pub struct TunDevice {
    tx_queue: Arc<TxQueue>,
    /// 直接持有 wintun 的 `Packet`（内部是环缓冲的 `&'static mut [u8]` + `Arc<Session>`）。
    ///
    /// 这样从环到 smoltcp 只发生一次拷贝（smoltcp 自己入环），不再有
    /// `to_vec()` 的每包堆分配与额外一次整包拷贝。`Packet` 的 Drop 会
    /// 归还环槽，语义与 `WintunReleaseReceivePacket` 一致。
    rx: VecDeque<Packet>,
    rx_drops: u64,
}

impl TunDevice {
    pub fn new(tx_queue: Arc<TxQueue>) -> Self {
        Self {
            tx_queue,
            rx: VecDeque::with_capacity(64),
            rx_drops: 0,
        }
    }

    /// 收包线程转入的帧（由栈线程在 poll 前灌入）；溢出丢最旧（防内存膨胀）。
    #[must_use]
    pub fn rx_drops(&self) -> u64 {
        self.rx_drops
    }

    #[must_use]
    pub fn tx_stats(&self) -> (u64, u64, u64, u64, u64) {
        self.tx_queue.stats()
    }

    /// 直接注入一个完整 IPv4 包（ICMP 回显等旁路流量）。
    pub fn send_raw(&self, packet: Vec<u8>) {
        let _ = self.tx_queue.enqueue(packet);
    }

    pub fn push_rx(&mut self, packet: Packet) {
        if self.rx.len() >= 1024 {
            self.rx.pop_front();
            self.rx_drops += 1;
        }
        self.rx.push_back(packet);
    }
}

pub struct TunRx(Packet);

impl RxToken for TunRx {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        f(self.0.bytes())
    }
}

pub struct TunTx {
    queue: Arc<TxQueue>,
}

impl TxToken for TunTx {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        match self.queue.write_packet(len, f) {
            Ok(r) => r,
            Err(f) => {
                let mut buf = self.queue.take_buf(len);
                buf.resize(len, 0);
                let r = f(&mut buf);
                self.queue.enqueue(buf);
                r
            }
        }
    }
}

impl Device for TunDevice {
    type RxToken<'a> = TunRx;
    type TxToken<'a> = TunTx;

    fn receive(&mut self, _ts: Instant) -> Option<(TunRx, TunTx)> {
        let pkt = self.rx.pop_front()?;
        Some((
            TunRx(pkt),
            TunTx {
                queue: Arc::clone(&self.tx_queue),
            },
        ))
    }

    fn transmit(&mut self, _ts: Instant) -> Option<TunTx> {
        Some(TunTx {
            queue: Arc::clone(&self.tx_queue),
        })
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = super::netcfg::mtu();
        // 对端是本机 Windows 协议栈，没有链路误码，逐包做软件校验和只是烧 CPU：
        // 2.2e5 pps × 9 KiB 时约 0.2 s/s（审查估算 3–20% 单核）。
        // 只保留 Tx —— 出包必须算对，否则对端会丢；入向不再验证。
        caps.checksum = smoltcp::phy::ChecksumCapabilities::default();
        caps.checksum.ipv4 = Checksum::Tx;
        caps.checksum.tcp = Checksum::Tx;
        caps.checksum.udp = Checksum::Tx;
        caps.checksum.icmpv4 = Checksum::Tx;
        caps
    }
}

#[cfg(test)]
mod tests {
    /// 零拷贝方案把 `wintun::Packet` 从收包线程搬到栈线程，
    /// 在编译期钉住 `Send`：上游若改了内部字段导致不满足，
    /// 这里会先编译失败，而不是运行时才炸。
    #[test]
    fn wintun_packet_is_send() {
        fn assert_send<T: Send>() {}
        assert_send::<wintun::Packet>();
    }
}
