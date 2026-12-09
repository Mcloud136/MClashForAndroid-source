//! 用户态端点栈（smoltcp 底座）：事件驱动单线程 poll＋共享缓冲桥接 tokio。
//!
//! - TCP：any_ip＋按目标端口动态 listener 池（透明接受）；连接数据走共享缓冲，
//!   无逐操作 channel 往返，仅状态变化发唤醒信号。
//! - UDP：不进 smoltcp，栈线程解析后交 tokio，回包由 [`Injector`] 构造 IP/UDP 注入环。
//! - 等待机制：固定 500ms 上限的阻塞收包/唤醒，无忙轮询；poll_delay 由接口自理。

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Mutex as StdMutex;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, mpsc as std_mpsc};
use std::task::{Context as TaskContext, Poll, Waker};
use std::time::Duration as StdDuration;

use smoltcp::iface::{Config as IfaceConfig, Interface, SocketHandle, SocketSet};
use smoltcp::socket::tcp;
use smoltcp::storage::RingBuffer;
use smoltcp::time::Instant;
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, Ipv4Address};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{Mutex as TokioMutex, mpsc as tokio_mpsc};
#[cfg(windows)]
use wintun::Session;

use super::device::TunDevice;

/// 栈内 RX 包类型：Windows 零拷贝持有 wintun 环包；Android 为 TUN 读出的
/// 独立字节缓冲（读 fd 本身即一次拷贝，无法再借环）。
#[cfg(windows)]
pub type RxPacket = wintun::Packet;
#[cfg(target_os = "android")]
pub type RxPacket = Vec<u8>;

#[cfg(target_os = "android")]
trait PacketBytes {
    fn bytes(&self) -> &[u8];
}

#[cfg(target_os = "android")]
impl PacketBytes for Vec<u8> {
    fn bytes(&self) -> &[u8] {
        self.as_slice()
    }
}

/// 平台回注句柄：Windows 直接分配 wintun 环包，Android 写 TUN fd。
#[cfg(windows)]
pub type TunSink = Arc<Session>;
#[cfg(target_os = "android")]
pub type TunSink = Arc<super::device::FdWriter>;

/// 单 socket TCP 环缓冲上限（默认 512KB；MCLASH_TUN_TCP_BUF 可调参）。
/// 256KB 在 Windows 接收端自动调大发送窗后会出现「窗口=环容量」边界丢段，
/// 每轮突发末段等 ~300ms RTO（实名单流上行塌到 15–20 Mbit/s）；512KB 留出
/// 1.5× 余量后实测恢复 1–15 Gbit/s。
///
/// 这个值只作「单 socket 天花板」：实际宽度由全局预算摊分（见 [`sock_buf_for`]）。
/// 按连接数分两档（R14）挡不住尾部无界增长——并发翻倍内存也翻倍，实测 347
/// 连接即 600–700MB。
fn tcp_buf() -> usize {
    static BUF: std::sync::LazyLock<usize> = std::sync::LazyLock::new(|| {
        std::env::var("MCLASH_TUN_TCP_BUF")
            .ok()
            .and_then(|v| v.parse::<usize>().ok())
            .map_or(512 * 1024, |v| v.clamp(32 * 1024, 1024 * 1024))
    });
    *BUF
}

/// 单 socket 缓冲下限：≥4×MSS，保证高并发下窗口仍能跑满一条流水线。
/// 不设这个下限，预算摊到千级 socket 时会摊出几 KB 的窗口，吞吐直接崩。
const MIN_SOCK_BUF: usize = 64 * 1024;
// 下限必须容得下 4×MSS，否则高并发时窗口跑不满一条流水线。编译期钉死，
// 防止有人日后「顺手调小省内存」。
const _: () = assert!(MIN_SOCK_BUF >= 4 * 1460);
/// 应用侧缓冲上限。高水位只需覆盖「一轮突发内应用来不及取走的数据」，
/// 再大只会让应用不读时环被反复瞬间抽干，触发对端 SWS/零窗探测回退。
const MAX_APP_BUF: usize = 128 * 1024;
/// 空闲收缩目标：keep-alive 连接不保留突发期撑出的容量。
/// 静默 5 s 后的保留容量（每方向）。
const IDLE_SHRINK: usize = 16 * 1024;
/// 静默 60 s 后的保留容量：彻底释放，下次请求再分配。
///
/// `Vec::shrink_to(64 KiB)` 在 `len == 0` 时**仍会保留 64 KiB 分配**，
/// 所以旧实现只有一档、且永不归零：512 条 keep-alive 连接光空闲保留就 64 MiB。
const IDLE_RELEASE: usize = 0;
/// 进入彻底释放的静默时长。
const IDLE_RELEASE_AFTER: StdDuration = StdDuration::from_secs(60);
/// 全局 socket 缓冲预算默认 192MB。
const BUF_BUDGET_DEFAULT: usize = 192 * 1024 * 1024;

/// 全局预算（MCLASH_TUN_BUF_BUDGET，单位 MB）。
/// 非法值回落默认；clamp 32..1024——低于 32MB 高并发窗口不可用，
/// 高于 1GB 就失去了约束内存的意义。
fn buf_budget() -> usize {
    static BUDGET: std::sync::LazyLock<usize> = std::sync::LazyLock::new(|| {
        std::env::var("MCLASH_TUN_BUF_BUDGET")
            .ok()
            .and_then(|v| v.parse::<usize>().ok())
            .map_or(BUF_BUDGET_DEFAULT, |mb| mb.clamp(32, 1024) * 1024 * 1024)
    });
    *BUDGET
}

/// 宽通道（满宽 `tcp_buf`）的数量上限。
///
/// 32 × 2 × 512 KiB = 32 MiB。判据用「当前活跃 socket 数」而不是维护计数器：
/// 活跃数低（单流下载、刚启动）时给满宽，活跃数高时全员走窄档。
/// 计数器方案在 socket 删除路径上漏减会**永久**少给宽通道，而按活跃数判断
/// 天然自愈——活跃数就是真实值。
const WIDE_SOCKETS: usize = 32;

/// 窄通道环宽：按「最坏 socket 数」把剩余预算摊平。
///
/// 最坏 = `MAX_CONNS + MAX_LISTEN_TOTAL`。32 个宽通道占 `32 MiB`，其余按
/// 每 socket 4 份占用（rx 环 + tx 环 + 应用侧 rx + 应用侧 tx）分摊剩余预算。
/// 192 MiB 预算下算出 40 KiB，被 `MIN_SOCK_BUF` 抬到 64 KiB；于是总环量上界
/// = 32 MiB + 992 × 128 KiB ≈ 156 MiB < 192 MiB，**与爬坡历史无关**。
fn tail_sock_buf(budget: usize, hi: usize) -> usize {
    let wide_bytes = WIDE_SOCKETS.saturating_mul(2).saturating_mul(hi);
    let slots = (MAX_CONNS + MAX_LISTEN_TOTAL).max(1);
    let left = budget.saturating_sub(wide_bytes);
    (left / (4 * slots)).clamp(MIN_SOCK_BUF, hi)
}

/// 单 socket 环缓冲宽度（分级）。
///
/// 旧实现是 `budget / (4 × 当前活跃数)`：看似收敛，实际因为 smoltcp 环
/// **不可 resize**，爬坡期建立的连接会终身保留当时的宽环，总和是调和级数，
/// 实测 256 连接达 191 MiB（名义值只有 95 MiB）。
/// 分级方案让总量由构造决定，不再依赖建立顺序。
fn sock_buf_for(active_sockets: usize, budget: usize, max: usize) -> usize {
    // max 可能被 MCLASH_TUN_TCP_BUF 配到下限之下，而 usize::clamp 要求
    // min<=max（否则 panic 在栈线程里，整栈停摆）；这里把上界抬到下限。
    let hi = max.max(MIN_SOCK_BUF);
    if active_sockets < WIDE_SOCKETS {
        hi
    } else {
        tail_sock_buf(budget, hi)
    }
}

/// 应用侧高水位：跟随本 socket 的环宽，且不超过 [`MAX_APP_BUF`]。
fn app_high_for(sock_buf: usize) -> usize {
    sock_buf.min(MAX_APP_BUF)
}

const MAX_CONNS: usize = 512;
const MAX_LISTEN_PORTS: usize = 128;
const MAX_LISTEN_PER_PORT: usize = 128;
const LISTEN_IDLE: StdDuration = StdDuration::from_secs(120);
const CONN_IDLE: StdDuration = StdDuration::from_secs(600);
const MAX_LISTEN_TOTAL: usize = 512;
/// 每端口常驻的空闲 Listen 数量。只留 1 个会让「几乎同时到达的第二个 SYN」
/// 撞上下一次 poll 前的空窗；2 个足以覆盖常规并发握手，同时砍掉突发期
/// 预建的其余副本（每个 2×sock_buf 常驻到端口空闲 120s）。
const LISTEN_RESERVE: usize = 2;

pub enum Incoming {
    /// 单个收包（Windows 零拷贝持有驱动环；Android 为 TUN 读出缓冲）。
    Packet(RxPacket),
    /// 一批收包（一次通道投递，减少唤醒）。
    #[cfg_attr(target_os = "android", allow(dead_code))]
    Batch(Vec<RxPacket>),
    Wake,
    Stop,
}

/// 回注 IPv4+UDP 包（DNS/代理 UDP 回包）。
#[derive(Clone)]
pub struct Injector {
    #[cfg(windows)]
    session: Arc<Session>,
    #[cfg(target_os = "android")]
    writer: Arc<super::device::FdWriter>,
}

/// 构造 IPv4+UDP 包（校验和已算好）；Android 回注路径使用。
#[cfg(target_os = "android")]
fn build_udp_packet(
    src_ip: std::net::Ipv4Addr,
    dst_ip: std::net::Ipv4Addr,
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
) -> Option<Vec<u8>> {
    let total = 20 + 8 + payload.len();
    if total > 65535 {
        return None;
    }
    let mut b = vec![0u8; total];
    b[0] = 0x45;
    b[2..4].copy_from_slice(&(total as u16).to_be_bytes());
    b[8] = 64;
    b[9] = 17;
    b[12..16].copy_from_slice(&src_ip.octets());
    b[16..20].copy_from_slice(&dst_ip.octets());
    let ipc = checksum(&b[..20]);
    b[10..12].copy_from_slice(&ipc.to_be_bytes());
    b[20..22].copy_from_slice(&src_port.to_be_bytes());
    b[22..24].copy_from_slice(&dst_port.to_be_bytes());
    b[24..26].copy_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
    b[28..].copy_from_slice(payload);
    Some(b)
}

#[cfg(windows)]
impl Injector {
    /// 环满时以异步退避重试，避免阻塞 tokio worker（调用方均为 async 任务）。
    pub async fn send_udp(&self, src: SocketAddr, dst: SocketAddr, payload: &[u8]) -> bool {
        let (IpAddr::V4(src_ip), IpAddr::V4(dst_ip)) = (src.ip(), dst.ip()) else {
            return false;
        };
        let total = 20 + 8 + payload.len();
        if total > 65535 {
            return false;
        }
        let mut pkt = None;
        for _ in 0..20 {
            if let Ok(p) = self.session.allocate_send_packet(total as u16) {
                pkt = Some(p);
                break;
            }
            tokio::time::sleep(StdDuration::from_millis(1)).await;
        }
        let Some(mut pkt) = pkt else {
            return false;
        };
        let b = pkt.bytes_mut();
        b.fill(0);
        b[0] = 0x45;
        b[2..4].copy_from_slice(&(total as u16).to_be_bytes());
        b[8] = 64;
        b[9] = 17;
        b[12..16].copy_from_slice(&src_ip.octets());
        b[16..20].copy_from_slice(&dst_ip.octets());
        let ipc = checksum(&b[..20]);
        b[10..12].copy_from_slice(&ipc.to_be_bytes());
        b[20..22].copy_from_slice(&src.port().to_be_bytes());
        b[22..24].copy_from_slice(&dst.port().to_be_bytes());
        b[24..26].copy_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
        b[28..].copy_from_slice(payload);
        self.session.send_packet(pkt);
        true
    }
}

#[cfg(target_os = "android")]
impl Injector {
    /// 直接写 TUN fd；写失败即视为丢弃（UDP 无重传语义，由上层应用重试）。
    pub async fn send_udp(&self, src: SocketAddr, dst: SocketAddr, payload: &[u8]) -> bool {
        let (IpAddr::V4(src_ip), IpAddr::V4(dst_ip)) = (src.ip(), dst.ip()) else {
            return false;
        };
        let Some(packet) = build_udp_packet(src_ip, dst_ip, src.port(), dst.port(), payload) else {
            return false;
        };
        self.writer.write_packet(&packet);
        true
    }
}

fn checksum(h: &[u8]) -> u16 {
    let mut sum = 0u32;
    let mut i = 0;
    while i + 1 < h.len() {
        sum += u16::from_be_bytes([h[i], h[i + 1]]) as u32;
        i += 2;
    }
    if i < h.len() {
        sum += (h[i] as u32) << 8;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

pub struct UdpDatagram {
    pub data: Vec<u8>,
    pub src: SocketAddr,
    pub dst: SocketAddr,
}

struct ConnState {
    tx: Vec<u8>,
    tx_off: usize,
    tx_waker: Option<Waker>,
    rx: Vec<u8>,
    rx_off: usize,
    rx_waker: Option<Waker>,
    eof: bool,
    failed: bool,
    shutdown: bool,
}

struct Shared {
    state: StdMutex<ConnState>,
    tx_dirty: AtomicBool,
    close_req: AtomicBool,
    aborted: AtomicBool,
    /// 栈因高水位暂停读 socket；读者消费到低水位后需唤醒栈继续读。
    rx_paused: AtomicBool,
    /// 应用侧 rx/tx 高水位（字节）。建连时按 socket 实际环宽定死：
    /// 高水位与环宽脱钩时（R14 遗留：rx 取 512KB 常量、tx 固定 512KB），
    /// 应用来不及消费会让环被瞬间抽干、窗口开合抖动。
    rx_high: usize,
    tx_high: usize,
}

impl Shared {
    fn new(sock_buf: usize) -> Self {
        let high = app_high_for(sock_buf);
        Self {
            state: StdMutex::new(ConnState {
                tx: Vec::new(),
                tx_off: 0,
                tx_waker: None,
                rx: Vec::new(),
                rx_off: 0,
                rx_waker: None,
                eof: false,
                failed: false,
                shutdown: false,
            }),
            tx_dirty: AtomicBool::new(false),
            close_req: AtomicBool::new(false),
            aborted: AtomicBool::new(false),
            rx_paused: AtomicBool::new(false),
            rx_high: high,
            tx_high: high,
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, ConnState> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }
}

/// tokio 侧 TCP 流：读写走共享缓冲，仅状态变化发唤醒信号。
pub struct TcpStream {
    id: u64,
    dst: SocketAddr,
    shared: Arc<Shared>,
    signal: std_mpsc::Sender<Incoming>,
}

impl TcpStream {
    #[must_use]
    pub fn id(&self) -> u64 {
        self.id
    }

    /// 原 SYN 的目标地址（代理目标）。
    #[must_use]
    pub fn dst(&self) -> SocketAddr {
        self.dst
    }

    fn closed_err() -> io::Error {
        io::Error::new(io::ErrorKind::ConnectionReset, "tun tcp closed")
    }
}

impl Drop for TcpStream {
    /// 只请求关闭，不 abort。
    ///
    /// `TcpStream` 的 drop 是 relay 正常收尾的必经路径（读完 EOF → shutdown →
    /// split 两半 drop）。无条件 `aborted` 会让栈侧紧接着 `sock.abort()`，
    /// 把 graceful close 全部降级成 RST：客户端 `recv` 拿到 `ECONNRESET`
    /// 而不是干净 EOF，keep-alive 无法复用。异常终止留给栈侧的兜底超时。
    fn drop(&mut self) {
        self.shared.close_req.store(true, Ordering::Release);
        let _ = self.signal.send(Incoming::Wake);
    }
}

impl AsyncRead for TcpStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let mut st = self.shared.lock();
        let avail = st.rx.len() - st.rx_off;
        if avail > 0 {
            let n = avail.min(buf.remaining());
            buf.put_slice(&st.rx[st.rx_off..st.rx_off + n]);
            st.rx_off += n;
            if st.rx_off == st.rx.len() {
                st.rx.clear();
                st.rx_off = 0;
            } else if st.rx_off > 64 * 1024 {
                let off = st.rx_off;
                st.rx.drain(..off);
                st.rx_off = 0;
            }
            let below_low = st.rx.len() - st.rx_off < self.shared.rx_high / 2;
            drop(st);
            if below_low {
                // 反压解除必须无条件唤醒栈线程：填充循环可能因 smoltcp 环暂时读空
                // 而未置 rx_paused，若此时读者也不唤醒，窗口更新会拖到下一个 500ms
                // 定时器（实测单流上传塌到 9 Mbit/s、并发 p99≈500ms）。
                self.shared.rx_paused.store(false, Ordering::Release);
                let _ = self.signal.send(Incoming::Wake);
            }
            return Poll::Ready(Ok(()));
        }
        if st.failed {
            return Poll::Ready(Err(Self::closed_err()));
        }
        if st.eof {
            return Poll::Ready(Ok(()));
        }
        st.rx_waker = Some(cx.waker().clone());
        Poll::Pending
    }
}

impl AsyncWrite for TcpStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let mut st = self.shared.lock();
        if st.failed {
            return Poll::Ready(Err(Self::closed_err()));
        }
        let pending = st.tx.len() - st.tx_off;
        // 只写到剩余额度为止（短写）：原实现按整块 `extend_from_slice` 追加，
        // 可越过 `tx_high` 一整块，容量按 2× 扩张后能到高水位的两倍。
        let room = self.shared.tx_high.saturating_sub(pending);
        if room == 0 {
            st.tx_waker = Some(cx.waker().clone());
            return Poll::Pending;
        }
        let n = data.len().min(room);
        st.tx.extend_from_slice(&data[..n]);
        drop(st);
        self.shared.tx_dirty.store(true, Ordering::Release);
        let _ = self.signal.send(Incoming::Wake);
        Poll::Ready(Ok(n))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        self.shared.close_req.store(true, Ordering::Release);
        let _ = self.signal.send(Incoming::Wake);
        Poll::Ready(Ok(()))
    }
}

struct Conn {
    handle: SocketHandle,
    shared: Arc<Shared>,
    last_active: std::time::Instant,
}

/// UDP 分发队列容量。UDP 无重传语义，满了就丢——但必须有界：
/// 无界队列在 QUIC 高 PPS / 恶意洪水下会把进程内存打爆。
const UDP_QUEUE_CAPACITY: usize = 1024;

/// 因队列满丢弃的 UDP 数据报计数（供诊断与长稳观测）。
static UDP_DROPS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// 栈线程分桶计时（`MCLASH_TUN_PROFILE=1` 时生效）。
///
/// 用自埋点而不是 ETW：本机只有 wpr、没有 xperf/WPA，采到 .etl 也无法做符号
/// 聚合。四项加起来近似等于整轮循环时间，用于回答「时间花在等待还是处理」。
#[derive(Default)]
pub struct Profile {
    pub wait_ns: AtomicU64,
    pub wait_calls: AtomicU64,
    pub poll_ns: AtomicU64,
    pub poll_calls: AtomicU64,
    pub tx_ns: AtomicU64,
    pub rx_ns: AtomicU64,
    pub iters: AtomicU64,
    /// 通告窗口采样（字节）：次数、总和、归零次数。
    ///
    /// 关键判据：如果窗口经常接近 0，说明**是我们把发送端卡住的**，
    /// 那 10 倍差距就在窗口/ACK 节拍上，而不是收包交接。
    pub win_samples: AtomicU64,
    pub win_sum: AtomicU64,
    pub win_zero: AtomicU64,
}

/// 分桶快照（对外只读）。
#[derive(Debug, Clone, Copy, Default)]
#[cfg_attr(target_os = "android", allow(dead_code))]
pub struct ProfileSnapshot {
    pub wait_ns: u64,
    pub wait_calls: u64,
    pub poll_ns: u64,
    pub poll_calls: u64,
    pub tx_ns: u64,
    pub rx_ns: u64,
    pub iters: u64,
    pub win_samples: u64,
    pub win_sum: u64,
    pub win_zero: u64,
}

fn profile_on() -> bool {
    static ON: std::sync::LazyLock<bool> =
        std::sync::LazyLock::new(|| std::env::var_os("MCLASH_TUN_PROFILE").is_some());
    *ON
}

/// 可选计时点：关闭时是 `None`，`since` 恒为 0，热路径只多一次分支。
#[derive(Clone, Copy)]
struct Tick(Option<std::time::Instant>);
impl Tick {
    fn now(on: bool) -> Self {
        Self(on.then(std::time::Instant::now))
    }
    fn since(self, earlier: Self) -> u64 {
        match (self.0, earlier.0) {
            (Some(a), Some(b)) => a.saturating_duration_since(b).as_nanos() as u64,
            _ => 0,
        }
    }
}

#[cfg_attr(target_os = "android", allow(dead_code))]
pub struct Stack {
    signal: std_mpsc::Sender<Incoming>,
    /// 栈线程分桶计时（`MCLASH_TUN_PROFILE=1` 才累计）。
    profile: Arc<Profile>,
    /// 真实环缓冲账本（所有 conn + listener 的 recv_capacity + send_capacity 之和）。
    ///
    /// 预算模型用的是「当前活跃数 × 当时单价」，而 smoltcp 的环**不可 resize**：
    /// 爬坡期建立的连接会终身保留更宽的环。这个账本按对象实际容量求和，
    /// 用来回答「预算到底有没有被击穿」，而不是靠名义值推算。
    ring_bytes: Arc<AtomicU64>,
    accepted: TokioMutex<tokio_mpsc::UnboundedReceiver<TcpStream>>,
    udp_rx: TokioMutex<tokio_mpsc::Receiver<UdpDatagram>>,
    injector: Injector,
}

impl Stack {
    pub fn new(
        device: TunDevice,
        signal_rx: std_mpsc::Receiver<Incoming>,
        signal_tx: std_mpsc::Sender<Incoming>,
        sink: TunSink,
    ) -> (Self, std::thread::JoinHandle<()>) {
        let (accept_tx, accept_rx) = tokio_mpsc::unbounded_channel();
        // UDP 走有界队列：发送侧用 try_send，满即丢（见 UDP_QUEUE_CAPACITY 注释）。
        let (udp_tx, udp_rx) = tokio_mpsc::channel(UDP_QUEUE_CAPACITY);
        let thread_signal = signal_tx.clone();
        let injector = Injector {
            #[cfg(windows)]
            session: Arc::clone(&sink),
            #[cfg(target_os = "android")]
            writer: Arc::clone(&sink),
        };
        let ring_bytes = Arc::new(AtomicU64::new(0));
        let thread_ring = Arc::clone(&ring_bytes);
        let profile = Arc::new(Profile::default());
        let thread_profile = Arc::clone(&profile);
        let thread = std::thread::spawn(move || {
            run(
                device,
                signal_rx,
                thread_signal,
                accept_tx,
                udp_tx,
                thread_ring,
                thread_profile,
            );
        });
        (
            Self {
                signal: signal_tx,
                profile,
                ring_bytes,
                accepted: TokioMutex::new(accept_rx),
                udp_rx: TokioMutex::new(udp_rx),
                injector,
            },
            thread,
        )
    }

    pub async fn next_tcp(&self) -> Option<TcpStream> {
        self.accepted.lock().await.recv().await
    }

    pub async fn next_udp(&self) -> Option<UdpDatagram> {
        self.udp_rx.lock().await.recv().await
    }

    #[must_use]
    pub fn injector(&self) -> Injector {
        self.injector.clone()
    }

    pub fn shutdown(&self) {
        let _ = self.signal.send(Incoming::Stop);
    }

    /// 分桶计时快照；未开启 `MCLASH_TUN_PROFILE` 时全为 0。
    #[must_use]
    #[cfg_attr(target_os = "android", allow(dead_code))]
    pub fn profile(&self) -> ProfileSnapshot {
        let p = &self.profile;
        ProfileSnapshot {
            wait_ns: p.wait_ns.load(Ordering::Relaxed),
            wait_calls: p.wait_calls.load(Ordering::Relaxed),
            poll_ns: p.poll_ns.load(Ordering::Relaxed),
            poll_calls: p.poll_calls.load(Ordering::Relaxed),
            tx_ns: p.tx_ns.load(Ordering::Relaxed),
            rx_ns: p.rx_ns.load(Ordering::Relaxed),
            iters: p.iters.load(Ordering::Relaxed),
            win_samples: p.win_samples.load(Ordering::Relaxed),
            win_sum: p.win_sum.load(Ordering::Relaxed),
            win_zero: p.win_zero.load(Ordering::Relaxed),
        }
    }

    /// 真实环缓冲占用（字节）。采样值在 socket 增删时更新，5 s 兜底重算。
    #[must_use]
    #[cfg_attr(target_os = "android", allow(dead_code))]
    pub fn ring_bytes(&self) -> u64 {
        self.ring_bytes.load(Ordering::Relaxed)
    }
}

fn v4(ip: Ipv4Addr) -> IpAddress {
    let o = ip.octets();
    IpAddress::v4(o[0], o[1], o[2], o[3])
}

/// 解析 IPv4 TCP SYN 的目标端口（透明接受用）。
/// 构造 IPv4 ICMP echo reply（仅 type=8/code=0；分片不处理）。
/// 返回完整 IPv4 包；校验和全部重算。
fn icmp_echo_reply(pkt: &[u8]) -> Option<Vec<u8>> {
    if pkt.len() < 28 || pkt[0] >> 4 != 4 || pkt[9] != 1 {
        return None;
    }
    if u16::from_be_bytes([pkt[6], pkt[7]]) & 0x3fff != 0 {
        return None;
    }
    let ihl = usize::from(pkt[0] & 0x0f) * 4;
    if ihl < 20 || pkt.len() < ihl + 8 {
        return None;
    }
    if pkt[ihl] != 8 || pkt[ihl + 1] != 0 {
        return None;
    }
    let total = usize::from(u16::from_be_bytes([pkt[2], pkt[3]]));
    let end = total.min(pkt.len());
    if end < ihl + 8 {
        return None;
    }
    let mut reply = pkt[..end].to_vec();
    reply[12..16].copy_from_slice(&pkt[16..20]); // src <- 原 dst
    reply[16..20].copy_from_slice(&pkt[12..16]); // dst <- 原 src
    reply[8] = 64;
    reply[ihl] = 0; // echo reply
    reply[ihl + 2] = 0;
    reply[ihl + 3] = 0;
    let csum = checksum(&reply[ihl..]);
    reply[ihl + 2..ihl + 4].copy_from_slice(&csum.to_be_bytes());
    reply[10] = 0;
    reply[11] = 0;
    let ipc = checksum(&reply[..ihl]);
    reply[10..12].copy_from_slice(&ipc.to_be_bytes());
    Some(reply)
}

fn syn_dst_port(pkt: &[u8]) -> Option<u16> {
    if pkt.len() < 40 || pkt[0] >> 4 != 4 || pkt[9] != 6 {
        return None;
    }
    if u16::from_be_bytes([pkt[6], pkt[7]]) & 0x3fff != 0 {
        return None; // 分片不支持：MF 或 offset≠0 一律拒绝
    }
    let ihl = usize::from(pkt[0] & 0x0f) * 4;
    if ihl < 20 || pkt.len() < ihl + 20 {
        return None;
    }
    let flags = pkt[ihl + 13];
    let dst_port = u16::from_be_bytes([pkt[ihl + 2], pkt[ihl + 3]]);
    (flags & 0x02 != 0 && flags & 0x10 == 0 && dst_port != 0).then_some(dst_port)
}

fn parse_udp(pkt: &[u8]) -> Option<UdpDatagram> {
    if pkt.len() < 28 || pkt[0] >> 4 != 4 || pkt[9] != 17 {
        return None;
    }
    if u16::from_be_bytes([pkt[6], pkt[7]]) & 0x3fff != 0 {
        return None; // 分片不支持
    }
    let ihl = usize::from(pkt[0] & 0x0f) * 4;
    if ihl < 20 || pkt.len() < ihl + 8 {
        return None;
    }
    let total = usize::from(u16::from_be_bytes([pkt[2], pkt[3]]));
    let udp_len = usize::from(u16::from_be_bytes([pkt[ihl + 4], pkt[ihl + 5]]));
    if udp_len < 8 || ihl + udp_len > total.min(pkt.len()) {
        return None;
    }
    let src_ip = Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]);
    let dst_ip = Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]);
    let sport = u16::from_be_bytes([pkt[ihl], pkt[ihl + 1]]);
    let dport = u16::from_be_bytes([pkt[ihl + 2], pkt[ihl + 3]]);
    Some(UdpDatagram {
        data: pkt[ihl + 8..ihl + udp_len].to_vec(),
        src: SocketAddr::new(IpAddr::V4(src_ip), sport),
        dst: SocketAddr::new(IpAddr::V4(dst_ip), dport),
    })
}

fn new_listener(sockets: &mut SocketSet<'_>, port: u16, sock_buf: usize) -> Option<SocketHandle> {
    let mut sock = tcp::Socket::new(
        RingBuffer::new(vec![0u8; sock_buf]),
        RingBuffer::new(vec![0u8; sock_buf]),
    );
    sock.set_congestion_control(tcp::CongestionControl::Cubic);
    sock.set_nagle_enabled(false);
    sock.set_ack_delay(None);
    // smoltcp 的 `set_timeout` 是「对端最后一次发包起算的静默上限」，到期直接
    // 置 Closed 并发 RST（不是握手超时、也不是重传上限）。设 120s 会误杀
    // SSH / IMAP IDLE / WebSocket（心跳 >2min）这类空闲长连接，并使
    // `CONN_IDLE`（600s）分支永远走不到。必须留出 CONN_IDLE 主动回收的窗口。
    sock.set_timeout(Some(smoltcp::time::Duration::from_secs(900)));
    sock.listen(port).ok()?;
    Some(sockets.add(sock))
}

/// 缓冲账本（诊断用）：返回（当前单 socket 环宽、应用侧占用、估算总量）。
///
/// 只在 5s 诊断与停止终态调用，不进入数据面；逐连接短暂加锁取容量是
/// 为了暴露「应用侧 Vec 未按高水位收缩」这类只有实测能看出来的偏差。
fn buf_ledger(
    conns: &HashMap<u64, Conn>,
    listeners: &HashMap<u16, Vec<SocketHandle>>,
) -> (usize, usize, usize) {
    let total_listeners: usize = listeners.values().map(Vec::len).sum();
    let active = conns.len() + total_listeners;
    let sock_buf = sock_buf_for(active, buf_budget(), tcp_buf());
    let app_bytes: usize = conns
        .values()
        .map(|c| {
            let st = c.shared.lock();
            st.rx.capacity() + st.tx.capacity()
        })
        .sum();
    // 每个 socket 两块环；应用侧只统计连接的 Vec（listener 没有应用侧缓冲）。
    (sock_buf, app_bytes, active * 2 * sock_buf + app_bytes)
}

fn run(
    mut device: TunDevice,
    signal_rx: std_mpsc::Receiver<Incoming>,
    signal_tx: std_mpsc::Sender<Incoming>,
    accept_tx: tokio_mpsc::UnboundedSender<TcpStream>,
    udp_tx: tokio_mpsc::Sender<UdpDatagram>,
    ring_bytes: Arc<AtomicU64>,
    profile: Arc<Profile>,
) {
    let tun_ip = super::netcfg::tun_ip_v4();
    let mut config = IfaceConfig::new(HardwareAddress::Ip);
    config.random_seed = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0x4d43_6c61_7368, |d| d.as_nanos() as u64);
    let mut iface = Interface::new(config, &mut device, Instant::now());
    iface.update_ip_addrs(|addrs| {
        let _ = addrs.push(IpCidr::new(v4(tun_ip), 32));
    });
    iface.set_any_ip(true);
    let _ = iface
        .routes_mut()
        .add_default_ipv4_route(Ipv4Address::new(0, 0, 0, 0));

    let mut sockets = SocketSet::new(vec![]);
    let mut conns: HashMap<u64, Conn> = HashMap::new();
    let mut listeners: HashMap<u16, Vec<SocketHandle>> = HashMap::new();
    let mut listener_last: HashMap<u16, std::time::Instant> = HashMap::new();
    let mut over_cap_close: Vec<SocketHandle> = Vec::new();
    let mut over_cap_remove: Vec<SocketHandle> = Vec::new();
    let mut last_sweep = std::time::Instant::now();
    let mut next_id = 1u64;
    let mut scratch = vec![0u8; 64 * 1024];
    let mut drained_any = false;

    let mut pending_tx = false;
    // smoltcp 的下一定时器（重传/等待）到期前的最大空闲等待；缺失时宁可
    // 提早 poll，也不能把 TCP 重传拖慢到 500ms 级。
    let mut timer_wait = StdDuration::from_millis(500);
    let (mut stat_pkts, mut stat_bytes, mut stat_delivered, mut stat_polls) =
        (0u64, 0u64, 0u64, 0u64);
    let mut pending: std::collections::VecDeque<Incoming> = std::collections::VecDeque::new();
    let mut syn_ports: HashMap<u16, usize> = HashMap::new();
    let mut last_diag = std::time::Instant::now();
    let prof = profile_on();
    let mut ring_seen = usize::MAX;
    let mut last_ring = std::time::Instant::now();
    'main: loop {
        let tp0 = Tick::now(prof);
        pending.clear();
        syn_ports.clear();
        // 只有「上一轮把数据从 smoltcp 环搬进了应用侧」才需要立刻再跑一轮：
        // 那一轮的 poll 要把新的接收窗口通告出去，否则对端要等到下一次唤醒
        // （最长 timer_wait）才继续发。其余情况一律阻塞在信号通道上——
        // 新包到达会通过 `Incoming::Batch` 唤醒，不需要空转。
        if drained_any {
            while let Ok(msg) = signal_rx.try_recv() {
                pending.push_back(msg);
            }
        } else {
            let wait = if pending_tx {
                StdDuration::from_millis(1)
            } else {
                timer_wait
            };
            match signal_rx.recv_timeout(wait) {
                Ok(msg) => pending.push_back(msg),
                Err(std_mpsc::RecvTimeoutError::Timeout) => {}
                Err(std_mpsc::RecvTimeoutError::Disconnected) => break,
            }
            while let Ok(msg) = signal_rx.try_recv() {
                pending.push_back(msg);
            }
        }
        // 等待结束：之后的入包处理计入 rx 桶（两者都属"非阻塞处理"）。
        let tp1 = Tick::now(prof);
        profile.wait_ns.fetch_add(tp1.since(tp0), Ordering::Relaxed);
        profile.wait_calls.fetch_add(1, Ordering::Relaxed);
        while let Some(msg) = pending.pop_front() {
            match msg {
                Incoming::Stop => {
                    // 栈线程退出后没人再驱动这些 socket；不主动失败化，tokio 侧
                    // relay 的 poll_read 会永远 Pending，任务、缓冲与出站连接随
                    // 停止一起滞留（实测停止后内存继续涨到 900MB）。
                    for c in conns.values() {
                        let mut st = c.shared.lock();
                        st.failed = true;
                        let rw = st.rx_waker.take();
                        let tw = st.tx_waker.take();
                        drop(st);
                        if let Some(w) = rw {
                            w.wake();
                        }
                        if let Some(w) = tw {
                            w.wake();
                        }
                        sockets.get_mut::<tcp::Socket>(c.handle).abort();
                    }
                    let (tx_sent, tx_drops, tx_direct, tx_fallback, tx_ns) = device.tx_stats();
                    if profile_on() {
                        let samples = profile.win_samples.load(Ordering::Relaxed);
                        let sum = profile.win_sum.load(Ordering::Relaxed);
                        let zero = profile.win_zero.load(Ordering::Relaxed);
                        eprintln!(
                            "[tun] window: samples={samples} avg_kb={} zero_pct={:.1}%",
                            sum / samples.max(1) / 1024,
                            100.0 * zero as f64 / samples.max(1) as f64
                        );
                    }
                    if super::debug_on() {
                        // 停止前留最后一份账本：停止路径本身的残留（S3 负责）
                        // 与数据面预算混在一起时，没有这份快照无法区分。
                        let (sock_buf, app_bytes, est_bytes) = buf_ledger(&conns, &listeners);
                        eprintln!(
                            "[tun] stats pkts={stat_pkts} rx_bytes={stat_bytes} delivered={stat_delivered} polls={stat_polls} conns={} listeners={} sock_kb={} app_kb={} est_mb={} rx_drops={} tx_sent={tx_sent} tx_drops={tx_drops} tx_direct={tx_direct} tx_fb={tx_fallback} tx_ns_per={}",
                            conns.len(),
                            listeners.values().map(Vec::len).sum::<usize>(),
                            sock_buf / 1024,
                            app_bytes / 1024,
                            est_bytes / (1024 * 1024),
                            device.rx_drops(),
                            tx_ns / tx_direct.max(1)
                        );
                    }
                    break 'main;
                }
                Incoming::Batch(batch) => {
                    for p in batch {
                        pending.push_back(Incoming::Packet(p));
                    }
                }
                Incoming::Wake => {}
                Incoming::Packet(packet) => {
                    let pkt = packet.bytes();
                    stat_pkts += 1;
                    stat_bytes += pkt.len() as u64;
                    if pkt.len() >= 20 && pkt[0] >> 4 == 4 && pkt[9] == 1 {
                        if let Some(reply) = icmp_echo_reply(pkt) {
                            device.send_raw(reply);
                        }
                        continue;
                    }
                    if pkt.len() >= 20 && pkt[0] >> 4 == 4 && pkt[9] == 17 {
                        if let Some(d) = parse_udp(pkt)
                            && udp_tx.try_send(d).is_err()
                        {
                            UDP_DROPS.fetch_add(1, Ordering::Relaxed);
                        }
                        continue;
                    }
                    if super::trace_on() && pkt.len() >= 40 && pkt[0] >> 4 == 4 && pkt[9] == 6 {
                        let ihl = usize::from(pkt[0] & 0x0f) * 4;
                        if pkt.len() >= ihl + 14 {
                            let src = Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]);
                            let dst = Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]);
                            let seq = u32::from_be_bytes([
                                pkt[ihl + 4],
                                pkt[ihl + 5],
                                pkt[ihl + 6],
                                pkt[ihl + 7],
                            ]);
                            let ackn = u32::from_be_bytes([
                                pkt[ihl + 8],
                                pkt[ihl + 9],
                                pkt[ihl + 10],
                                pkt[ihl + 11],
                            ]);
                            eprintln!(
                                "[tun] t={:.3} rx tcp sport={} flags={:#04x} seq={seq} ack={ackn} {src} -> {dst}",
                                super::trace_elapsed(),
                                u16::from_be_bytes([pkt[ihl], pkt[ihl + 1]]),
                                pkt[ihl + 13]
                            );
                        }
                    }
                    if let Some(port) = syn_dst_port(pkt) {
                        *syn_ports.entry(port).or_insert(0) += 1;
                    }
                    device.push_rx(packet);
                }
            }
        }

        // 同批 N 个 SYN 需要 N 个 Listen socket（前一个会转 SynReceived），
        // 否则多余的 SYN 会被 RST。按计数补位。
        for (&port, &n) in syn_ports.iter() {
            listener_last.insert(port, std::time::Instant::now());
            // listener 同样吃环缓冲，必须计入活跃 socket：漏掉它们会让突发 SYN
            // 按「只有连接在占内存」的乐观假设建 socket，预算当场被击穿。
            let active_sockets = conns.len() + listeners.values().map(Vec::len).sum::<usize>();
            ensure_listeners(
                &mut sockets,
                &mut listeners,
                port,
                n,
                MAX_LISTEN_PER_PORT,
                active_sockets,
            );
        }

        pending_tx = false;
        let tp2 = Tick::now(prof);
        for c in conns.values_mut() {
            let dirty = c.shared.tx_dirty.load(Ordering::Acquire)
                || c.shared.close_req.load(Ordering::Acquire)
                || c.shared.aborted.load(Ordering::Acquire);
            let sock = sockets.get_mut::<tcp::Socket>(c.handle);
            if dirty {
                c.last_active = std::time::Instant::now();
                let mut wake: Option<Waker> = None;
                let mut st = c.shared.lock();
                if c.shared.close_req.swap(false, Ordering::AcqRel) {
                    st.shutdown = true;
                }
                if st.tx_off < st.tx.len()
                    && let Ok(n) = sock.send_slice(&st.tx[st.tx_off..])
                {
                    st.tx_off += n;
                }
                if st.tx_off >= st.tx.len() {
                    st.tx.clear();
                    st.tx_off = 0;
                    c.shared.tx_dirty.store(false, Ordering::Release);
                    wake = st.tx_waker.take();
                    // 这里**不能**置 drained_any：数据已交给 smoltcp，本轮
                    // 紧接着的 poll 就会把它们发出去，多跑一轮是纯浪费。
                } else if st.tx_off > 64 * 1024 {
                    let off = st.tx_off;
                    st.tx.drain(..off);
                    st.tx_off = 0;
                }
                if st.tx.len() - st.tx_off < c.shared.tx_high / 2 && wake.is_none() {
                    wake = st.tx_waker.take();
                }
                if st.shutdown && st.tx.is_empty() {
                    sock.close();
                    st.shutdown = false;
                }
                if st.tx_off < st.tx.len() || st.shutdown {
                    pending_tx = true;
                }
                drop(st);
                if let Some(w) = wake {
                    w.wake();
                }
                if c.shared.aborted.load(Ordering::Acquire) {
                    sock.abort();
                }
            }
            if sock.can_recv() {
                c.last_active = std::time::Instant::now();
                let mut st = c.shared.lock();
                // 每次只读到「剩余高水位」为止：`rx_high` 是进入阈值，不是单次拷贝
                // 上限。原实现一次可读满 64 KiB scratch，越过阈值一整块，Vec 按
                // 2× 扩容后容量可达 256 KiB（高水位的两倍）。
                loop {
                    if !sock.can_recv() {
                        break;
                    }
                    let pending = st.rx.len() - st.rx_off;
                    let room = c.shared.rx_high.saturating_sub(pending);
                    if room == 0 {
                        break;
                    }
                    let want = room.min(scratch.len());
                    match sock.recv_slice(&mut scratch[..want]) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            st.rx.extend_from_slice(&scratch[..n]);
                            stat_delivered += n as u64;
                            drained_any = true;
                        }
                    }
                }
                if sock.can_recv() {
                    // 仍有数据但受高水位限制：标记暂停，等待读者降到低水位后唤醒。
                    c.shared.rx_paused.store(true, Ordering::Release);
                }
                let wake = st.rx_waker.take();
                drop(st);
                if let Some(w) = wake {
                    w.wake();
                }
            }
        }

        let tp3 = Tick::now(prof);
        profile.tx_ns.fetch_add(tp3.since(tp2), Ordering::Relaxed);
        let ts = Instant::now();
        stat_polls += 1;
        iface.poll(ts, &mut device, &mut sockets);
        if drained_any {
            // 应用消费后立即二次 poll：让窗口更新/ACK 立刻发出，避免客户端等窗口。
            drained_any = false;
            iface.poll(Instant::now(), &mut device, &mut sockets);
        }
        let tp4 = Tick::now(prof);
        profile.poll_ns.fetch_add(tp4.since(tp3), Ordering::Relaxed);
        profile.poll_calls.fetch_add(1, Ordering::Relaxed);
        // 超限连接的回收必须排在本轮 poll 之后：若在 loop 顶部就 remove，
        // promote 阶段 close() 掉的 socket 还没被 poll 把 FIN 发出去就消失了，
        // 对端只能干等重传（≈1–2s 的连接建立失败）。
        for h in over_cap_remove.drain(..) {
            sockets.remove(h);
        }

        if super::trace_on() {
            for (&port, handles) in listeners.iter() {
                let states: Vec<String> = handles
                    .iter()
                    .map(|h| format!("{:?}", sockets.get::<tcp::Socket>(*h).state()))
                    .collect();
                eprintln!(
                    "[tun] after poll port={port} states={states:?} conns={}",
                    conns.len()
                );
            }
        }
        promote_established(
            &mut sockets,
            &mut listeners,
            &mut conns,
            &mut next_id,
            &accept_tx,
            &signal_tx,
            &mut over_cap_close,
        );
        let active_sockets = conns.len() + listeners.values().map(Vec::len).sum::<usize>();
        replenish_listeners(&mut sockets, &mut listeners, active_sockets);

        let mut dead: Vec<u64> = Vec::new();
        for (id, c) in conns.iter_mut() {
            let sock = sockets.get_mut::<tcp::Socket>(c.handle);
            let state = sock.state();
            // 对端 FIN 后 socket 仍 is_active，若不处理会长期占用连接槽
            // 且读者永远等不到 EOF。先等数据排干，再 EOF 并回收。
            // 空闲收缩：静默 5s 且收发缓冲为空时把保留容量压回本连接的高水位档
            // （不超过 IDLE_SHRINK）——突发流量会把 Vec 撑到高水位，浏览器数百条
            // keep-alive 连接的保留量叠加起来就是数百 MB（R14 实测 600MB）。
            let idle = c.last_active.elapsed();
            if idle >= StdDuration::from_secs(5) {
                let (tx_keep, rx_keep) = if idle >= IDLE_RELEASE_AFTER {
                    (IDLE_RELEASE, IDLE_RELEASE)
                } else {
                    (
                        c.shared.tx_high.min(IDLE_SHRINK),
                        c.shared.rx_high.min(IDLE_SHRINK),
                    )
                };
                let mut st = c.shared.lock();
                if st.tx.is_empty() && st.rx.is_empty() {
                    if st.tx.capacity() > tx_keep {
                        st.tx.shrink_to(tx_keep);
                    }
                    if st.rx.capacity() > rx_keep {
                        st.rx.shrink_to(rx_keep);
                    }
                }
            }
            // 对端发 FIN（CloseWait）：只关读方向，写方向继续。**不能立刻 close/摘除**——
            // smoltcp 的 close() 只是把状态置 LastAck，FIN 要等下一次 poll 才写进环；
            // 此时把 socket 从 SocketSet 摘掉，FIN 永远发不出去，客户端停在 FIN_WAIT_2；
            // 而半关闭场景（客户端 shutdown 后仍等响应）的响应会被静默截断。
            if state == tcp::State::CloseWait {
                let mut st = c.shared.lock();
                if !st.eof {
                    st.eof = true;
                    let rw = st.rx_waker.take();
                    let tw = st.tx_waker.take();
                    drop(st);
                    if let Some(w) = rw {
                        w.wake();
                    }
                    if let Some(w) = tw {
                        w.wake();
                    }
                } else {
                    drop(st);
                }
                // 应用侧已 shutdown 且待发数据排空 → 才发 FIN。
                let (close_req, drained) = {
                    let st = c.shared.lock();
                    (
                        c.shared.close_req.load(Ordering::Acquire),
                        st.tx_off >= st.tx.len(),
                    )
                };
                if close_req && drained {
                    sock.close();
                }
                continue; // 不摘：等 Closed 由 `!sock.is_active()` 分支处理
            }
            // LastAck（我方 FIN 已发、等 ACK）与 Closing：保留，FIN 可能需重传。
            // 兜底：对端彻底失联时 FIN 重传不会成功，60s 后强制 abort 并摘除，
            // 避免连接卡到 socket 的 900s 静默上限。
            if matches!(state, tcp::State::LastAck | tcp::State::Closing) {
                if c.last_active.elapsed() >= std::time::Duration::from_secs(60) {
                    tracing::debug!(id = *id, ?state, "tun: close handshake timed out");
                    sock.abort();
                    dead.push(*id);
                }
                continue;
            }
            // TimeWait：四次挥手已完成，可以摘。
            if state == tcp::State::TimeWait {
                let mut st = c.shared.lock();
                if !st.eof {
                    st.eof = true;
                    let rw = st.rx_waker.take();
                    let tw = st.tx_waker.take();
                    drop(st);
                    if let Some(w) = rw {
                        w.wake();
                    }
                    if let Some(w) = tw {
                        w.wake();
                    }
                }
                dead.push(*id);
                continue;
            }
            if c.last_active.elapsed() >= CONN_IDLE && sock.state() == tcp::State::Established {
                let st = c.shared.lock();
                let idle_ok = st.tx.is_empty() && st.rx.is_empty();
                drop(st);
                if idle_ok {
                    sock.close();
                    c.last_active = std::time::Instant::now();
                    continue;
                }
            }
            if !sock.is_active() {
                let mut st = c.shared.lock();
                st.eof = true;
                if !st.tx.is_empty() && st.tx_off < st.tx.len() {
                    st.failed = true;
                }
                let rw = st.rx_waker.take();
                let tw = st.tx_waker.take();
                drop(st);
                if let Some(w) = rw {
                    w.wake();
                }
                if let Some(w) = tw {
                    w.wake();
                }
                dead.push(*id);
            }
        }
        for id in dead {
            if let Some(c) = conns.remove(&id) {
                sockets.remove(c.handle);
            }
        }

        over_cap_remove.append(&mut over_cap_close);
        if last_sweep.elapsed() >= StdDuration::from_secs(5) {
            last_sweep = std::time::Instant::now();
            let idle: Vec<u16> = listener_last
                .iter()
                .filter(|(_, t)| t.elapsed() >= LISTEN_IDLE)
                .map(|(p, _)| *p)
                .collect();
            for port in idle {
                if let Some(handles) = listeners.remove(&port) {
                    for h in handles {
                        sockets.remove(h);
                    }
                }
                listener_last.remove(&port);
            }
            // 监听器池按最坏并发预建（MAX_LISTEN_TOTAL=512），突发 SYN 过后多余的
            // 纯 Listen socket 会一直占着 2×sock_buf 直到端口空闲 120s（实测常驻
            // 512MB 级）。这里把每端口压到 LISTEN_RESERVE 个；SynReceived/Established
            // 等握手中或已承载连接的 socket 一律保留，裁掉会直接丢连接。
            let mut trimmed: Vec<SocketHandle> = Vec::new();
            let mut drained_ports: Vec<u16> = Vec::new();
            for (&port, handles) in listeners.iter_mut() {
                // 本轮有 SYN 的端口刚由 ensure_listeners 按并发补位，立即裁剪会把
                // 尚未被 poll 消化的握手 socket 删掉（对端只能等 SYN 重传）。
                if syn_ports.contains_key(&port) {
                    continue;
                }
                let mut kept = 0usize;
                handles.retain(|h| {
                    if sockets.get::<tcp::Socket>(*h).state() != tcp::State::Listen {
                        return true;
                    }
                    kept += 1;
                    let keep = kept <= LISTEN_RESERVE;
                    if !keep {
                        trimmed.push(*h);
                    }
                    keep
                });
                if handles.is_empty() {
                    // 理论上不会发生（保留者不被裁），留个兜底避免空壳条目
                    // 让 MAX_LISTEN_PORTS 名额被白占。
                    drained_ports.push(port);
                }
            }
            for h in trimmed {
                sockets.remove(h);
            }
            for port in drained_ports {
                listeners.remove(&port);
            }
        }
        if super::debug_on() && last_diag.elapsed() >= StdDuration::from_secs(5) {
            last_diag = std::time::Instant::now();
            let (tx_sent, tx_drops, ..) = device.tx_stats();
            let (sock_buf, app_bytes, est_bytes) = buf_ledger(&conns, &listeners);
            eprintln!(
                "[tun] diag conns={} ports={} listeners={} sock_kb={} ring_kb={} app_kb={} est_mb={} rx_drops={} tx_sent={tx_sent} tx_drops={tx_drops}",
                conns.len(),
                listeners.len(),
                listeners.values().map(Vec::len).sum::<usize>(),
                sock_buf / 1024,
                ring_bytes.load(Ordering::Relaxed) / 1024,
                app_bytes / 1024,
                est_bytes / (1024 * 1024),
                device.rx_drops()
            );
        }
        // 真实环账本：socket 数量变化时重算；另每 5 s 兜底重算一次（自愈）。
        // 常态下这一块是 O(1) 的计数比较，不进入求和。
        let socket_count = conns.len() + listeners.values().map(Vec::len).sum::<usize>();
        if socket_count != ring_seen || last_ring.elapsed() >= StdDuration::from_secs(5) {
            let conns_bytes: u64 = conns
                .values()
                .map(|c| {
                    let s = sockets.get::<tcp::Socket>(c.handle);
                    (s.recv_capacity() + s.send_capacity()) as u64
                })
                .sum();
            let listen_bytes: u64 = listeners
                .values()
                .flatten()
                .map(|h| {
                    let s = sockets.get::<tcp::Socket>(*h);
                    (s.recv_capacity() + s.send_capacity()) as u64
                })
                .sum();
            ring_bytes.store(conns_bytes + listen_bytes, Ordering::Relaxed);
            ring_seen = socket_count;
            last_ring = std::time::Instant::now();
        }
        if prof
            && stat_polls % 32 == 0
            && let Some(c) = conns.values().next()
        {
            let sock = sockets.get::<tcp::Socket>(c.handle);
            let cap = sock.recv_capacity() as u64;
            profile.win_samples.fetch_add(1, Ordering::Relaxed);
            profile.win_sum.fetch_add(cap, Ordering::Relaxed);
            if cap == 0 {
                profile.win_zero.fetch_add(1, Ordering::Relaxed);
            }
        }
        let tp5 = Tick::now(prof);
        profile.rx_ns.fetch_add(tp5.since(tp4), Ordering::Relaxed);
        profile.iters.fetch_add(1, Ordering::Relaxed);
        timer_wait = iface
            .poll_delay(ts, &sockets)
            .map_or(StdDuration::from_millis(500), |d| {
                StdDuration::from_millis(d.total_millis())
                    .clamp(StdDuration::from_millis(1), StdDuration::from_millis(500))
            });
    }
}

fn ensure_listeners(
    sockets: &mut SocketSet<'_>,
    listeners: &mut HashMap<u16, Vec<SocketHandle>>,
    port: u16,
    want: usize,
    per_port_cap: usize,
    active_sockets: usize,
) {
    if !listeners.contains_key(&port) && listeners.len() >= MAX_LISTEN_PORTS {
        // 端口表已满：不建 listener，由 smoltcp 对未知端口回 RST（显式拒绝）。
        return;
    }
    let total_listeners: usize = listeners.values().map(Vec::len).sum();
    if total_listeners >= MAX_LISTEN_TOTAL {
        return;
    }
    let hi = tcp_buf().max(MIN_SOCK_BUF);
    let entry = listeners.entry(port).or_default();
    // 只从列表剪掉还不够：Closed 的 listener socket 仍占着 2×tcp_buf 缓冲，
    // 必须同步从 SocketSet 删除，否则每 poll 扫描与内存都会随异常握手累积。
    let mut closed: Vec<SocketHandle> = Vec::new();
    entry.retain(|h| {
        let keep = sockets.get::<tcp::Socket>(*h).state() != tcp::State::Closed;
        if !keep {
            closed.push(*h);
        }
        keep
    });
    for h in closed {
        sockets.remove(h);
    }
    // SynReceived 也计入容量：重传 SYN 不应放大 listener 数量。
    let mut active = entry
        .iter()
        .filter(|h| {
            matches!(
                sockets.get::<tcp::Socket>(**h).state(),
                tcp::State::Listen | tcp::State::SynReceived
            )
        })
        .count();
    let want = want
        .min(per_port_cap)
        .min(MAX_LISTEN_TOTAL.saturating_sub(total_listeners + active));
    let mut created = 0usize;
    while active < want {
        // 逐个定价：同一批里前几个仍可能落在宽通道额度内，不能整批共用一个宽度
        // （整批共用正是「一次 ensure 瞬时超预算」的来源）。
        let sock_buf = sock_buf_for(active_sockets + created, buf_budget(), hi);
        match new_listener(sockets, port, sock_buf) {
            Some(h) => {
                entry.push(h);
                active += 1;
                created += 1;
            }
            None => break,
        }
    }
}

/// 端口上仍有半开/活跃 socket 时保证有一个备用 Listen，处理并发 SYN。
fn replenish_listeners(
    sockets: &mut SocketSet<'_>,
    listeners: &mut HashMap<u16, Vec<SocketHandle>>,
    active_sockets: usize,
) {
    let sock_buf = sock_buf_for(active_sockets, buf_budget(), tcp_buf());
    let mut empty_ports: Vec<u16> = Vec::new();
    let mut dead: Vec<SocketHandle> = Vec::new();
    for (&port, handles) in listeners.iter_mut() {
        handles.retain(|h| {
            let state = sockets.get::<tcp::Socket>(*h).state();
            let keep = matches!(
                state,
                tcp::State::Listen | tcp::State::SynReceived | tcp::State::Established
            );
            if !keep {
                dead.push(*h);
            }
            keep
        });
        if handles.is_empty() {
            empty_ports.push(port);
            continue;
        }
        let has_listen = handles
            .iter()
            .any(|h| sockets.get::<tcp::Socket>(*h).state() == tcp::State::Listen);
        if !has_listen && let Some(h) = new_listener(sockets, port, sock_buf) {
            handles.push(h);
        }
    }
    for handle in dead {
        sockets.remove(handle);
    }
    for port in empty_ports {
        listeners.remove(&port);
    }
}

/// 该状态的 socket 是否应当提升为应用可见连接。
///
/// `CloseWait` 必须在列：客户端「建连后立刻发数据再 shutdown」时，握手完成与
/// FIN 会落在同一个 `iface.poll` 里，socket 直接越过 `Established`。漏掉它会让
/// 连接永远留在 listener 表里——没人读、没人回，客户端干等到 `LISTEN_IDLE`。
fn is_promotable(state: tcp::State) -> bool {
    matches!(state, tcp::State::Established | tcp::State::CloseWait)
}

fn promote_established(
    sockets: &mut SocketSet<'_>,
    listeners: &mut HashMap<u16, Vec<SocketHandle>>,
    conns: &mut HashMap<u64, Conn>,
    next_id: &mut u64,
    accept_tx: &tokio_mpsc::UnboundedSender<TcpStream>,
    signal_tx: &std_mpsc::Sender<Incoming>,
    over_cap: &mut Vec<SocketHandle>,
) {
    let mut converted: Vec<(u16, SocketHandle)> = Vec::new();
    for (&port, handles) in listeners.iter() {
        for h in handles {
            // `CloseWait` 与 `Established` 一样必须提升：客户端「建连后立刻发数据
            // 再 shutdown」时（HTTP/1.0、写完就半关闭的 RPC、`nc -N` 等），
            // 握手完成和 FIN 会落在同一个 `iface.poll` 里，socket 直接越过
            // Established 进入 CloseWait。只认 Established 会让这类连接**永远
            // 不被交给应用**：没人读、没人回，客户端一直干等到 LISTEN_IDLE
            // 才被回收（实测半关闭后 256 KiB 响应 30 s 收不到即由此而来）。
            let state = sockets.get::<tcp::Socket>(*h).state();
            if is_promotable(state) {
                converted.push((port, *h));
            }
        }
    }
    for (port, handle) in converted {
        if let Some(v) = listeners.get_mut(&port) {
            v.retain(|h| *h != handle);
        }
        if conns.len() >= MAX_CONNS {
            // 达上限：主动 FIN 拒绝，避免"握手成功但永不响应"的黑洞；
            // 关闭后的 socket 在下一次 poll 发出 FIN，随后从集合移除。
            sockets.get_mut::<tcp::Socket>(handle).close();
            over_cap.push(handle);
            continue;
        }
        let dst = sockets
            .get::<tcp::Socket>(handle)
            .local_endpoint()
            .map(|ep| {
                let IpAddress::Ipv4(v4addr) = ep.addr;
                let o = v4addr.octets();
                SocketAddr::new(IpAddr::V4(Ipv4Addr::new(o[0], o[1], o[2], o[3])), ep.port)
            });
        let Some(dst) = dst else {
            sockets.remove(handle);
            continue;
        };
        let id = *next_id;
        *next_id += 1;
        // 应用侧高水位取该 socket 的真实环宽，而不是「此刻并发下的理论预算值」：
        // 环宽在 listen 期就已定死，两者不一致会让窗口开合抖动（SWS 回退）。
        let sock_buf = sockets.get::<tcp::Socket>(handle).recv_capacity();
        let shared = Arc::new(Shared::new(sock_buf));
        let stream = TcpStream {
            id,
            dst,
            shared: Arc::clone(&shared),
            signal: signal_tx.clone(),
        };
        if accept_tx.send(stream).is_err() {
            sockets.remove(handle);
            continue;
        }
        conns.insert(
            id,
            Conn {
                handle,
                shared,
                last_active: std::time::Instant::now(),
            },
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 提升判据必须包含 `CloseWait`（TUN-7）。
    ///
    /// 客户端「connect → write → shutdown」时 FIN 与握手同轮 poll，socket 会
    /// 直接进 CloseWait；漏掉它会让连接永远不被交给应用，客户端永久挂起。
    /// 实机 TUN 测试进不了 CI，这条用纯函数守护。
    #[test]
    fn promotable_states_include_closewait() {
        assert!(is_promotable(tcp::State::Established));
        assert!(is_promotable(tcp::State::CloseWait));
        for state in [
            tcp::State::Closed,
            tcp::State::Listen,
            tcp::State::SynSent,
            tcp::State::SynReceived,
            tcp::State::FinWait1,
            tcp::State::FinWait2,
            tcp::State::TimeWait,
            tcp::State::Closing,
            tcp::State::LastAck,
        ] {
            assert!(!is_promotable(state), "{state:?} 不应被提升");
        }
    }

    fn ipv4_udp(src: [u8; 4], dst: [u8; 4], sport: u16, dport: u16, payload: &[u8]) -> Vec<u8> {
        let mut p = vec![0u8; 20 + 8 + payload.len()];
        p[0] = 0x45;
        let total = p.len() as u16;
        p[2..4].copy_from_slice(&total.to_be_bytes());
        p[8] = 64;
        p[9] = 17;
        p[12..16].copy_from_slice(&src);
        p[16..20].copy_from_slice(&dst);
        let c = checksum(&p[..20]);
        p[10..12].copy_from_slice(&c.to_be_bytes());
        p[20..22].copy_from_slice(&sport.to_be_bytes());
        p[22..24].copy_from_slice(&dport.to_be_bytes());
        p[24..26].copy_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
        p[28..].copy_from_slice(payload);
        p
    }

    fn ipv4_tcp(src: [u8; 4], dst: [u8; 4], sport: u16, dport: u16, flags: u8) -> Vec<u8> {
        let mut p = vec![0u8; 40];
        p[0] = 0x45;
        p[2..4].copy_from_slice(&40u16.to_be_bytes());
        p[8] = 64;
        p[9] = 6;
        p[12..16].copy_from_slice(&src);
        p[16..20].copy_from_slice(&dst);
        p[20..22].copy_from_slice(&sport.to_be_bytes());
        p[22..24].copy_from_slice(&dport.to_be_bytes());
        p[32] = 0x50;
        p[33] = flags;
        p
    }

    #[test]
    fn checksum_of_zero_header_is_ffff() {
        let h = [0u8; 20];
        assert_eq!(checksum(&h), 0xffff);
    }

    #[test]
    fn parse_udp_extracts_endpoints_and_payload() {
        let pkt = ipv4_udp([192, 168, 1, 2], [8, 8, 8, 8], 5353, 53, b"hello");
        let d = parse_udp(&pkt).expect("parse");
        assert_eq!(d.src.to_string(), "192.168.1.2:5353");
        assert_eq!(d.dst.to_string(), "8.8.8.8:53");
        assert_eq!(d.data, b"hello");
    }

    #[test]
    fn parse_udp_rejects_non_udp_and_truncated() {
        let tcp = ipv4_tcp([10, 0, 0, 2], [1, 1, 1, 1], 1234, 443, 0x02);
        assert!(parse_udp(&tcp).is_none());
        assert!(parse_udp(&[0u8; 12]).is_none());
        let mut bad = ipv4_udp([10, 0, 0, 2], [1, 1, 1, 1], 1, 2, b"x");
        bad[24..26].copy_from_slice(&200u16.to_be_bytes());
        assert!(parse_udp(&bad).is_none());
    }

    #[test]
    fn syn_detects_syn_only_and_port() {
        let syn = ipv4_tcp([10, 0, 0, 2], [93, 184, 216, 34], 50000, 443, 0x02);
        assert_eq!(syn_dst_port(&syn), Some(443));
        let ack = ipv4_tcp([10, 0, 0, 2], [93, 184, 216, 34], 50000, 443, 0x12);
        assert_eq!(syn_dst_port(&ack), None);
        let rst = ipv4_tcp([10, 0, 0, 2], [93, 184, 216, 34], 50000, 443, 0x04);
        assert_eq!(syn_dst_port(&rst), None);
    }

    #[test]
    fn icmp_echo_reply_is_valid() {
        let mut pkt = vec![0u8; 20 + 8 + 4];
        pkt[0] = 0x45;
        let total = pkt.len() as u16;
        pkt[2..4].copy_from_slice(&total.to_be_bytes());
        pkt[8] = 64;
        pkt[9] = 1;
        pkt[12..16].copy_from_slice(&[10, 99, 0, 1]);
        pkt[16..20].copy_from_slice(&[1, 1, 1, 1]);
        let ipc = checksum(&pkt[..20]);
        pkt[10..12].copy_from_slice(&ipc.to_be_bytes());
        pkt[20] = 8;
        pkt[24..26].copy_from_slice(&0x1234u16.to_be_bytes());
        pkt[26..28].copy_from_slice(&1u16.to_be_bytes());
        let c = checksum(&pkt[20..]);
        pkt[22..24].copy_from_slice(&c.to_be_bytes());
        let reply = icmp_echo_reply(&pkt).expect("reply");
        assert_eq!(reply[9], 1);
        assert_eq!(&reply[12..16], &[1, 1, 1, 1]);
        assert_eq!(&reply[16..20], &[10, 99, 0, 1]);
        assert_eq!(reply[20], 0);
        assert_eq!(u16::from_be_bytes([reply[24], reply[25]]), 0x1234);
        assert_eq!(checksum(&reply[20..]), 0);
        assert_eq!(checksum(&reply[..20]), 0);
    }

    #[test]
    fn fragmented_packets_are_rejected() {
        let mut syn = ipv4_tcp([10, 0, 0, 2], [93, 184, 216, 34], 50000, 443, 0x02);
        syn[6] = 0x20; // MF
        assert_eq!(syn_dst_port(&syn), None);
        let mut udp = ipv4_udp([192, 168, 1, 2], [8, 8, 8, 8], 5353, 53, b"hello");
        udp[7] = 0x01; // 非零片偏移
        assert!(parse_udp(&udp).is_none());
    }

    #[test]
    fn syn_rejects_short_and_wrong_version() {
        assert_eq!(syn_dst_port(&[0u8; 20]), None);
        let mut v6 = ipv4_tcp([10, 0, 0, 2], [1, 1, 1, 1], 1, 80, 0x02);
        v6[0] = 0x65;
        assert_eq!(syn_dst_port(&v6), None);
    }

    const TEST_BUDGET: usize = 192 * 1024 * 1024;
    const TEST_MAX: usize = 512 * 1024;

    #[test]
    fn sock_buf_for_gives_wide_channel_below_threshold() {
        // 低并发（单流下载、刚启动）必须给满宽，否则等于自废吞吐。
        for active in [0, 1, WIDE_SOCKETS - 1] {
            assert_eq!(
                sock_buf_for(active, TEST_BUDGET, TEST_MAX),
                TEST_MAX,
                "active={active}"
            );
        }
    }

    #[test]
    fn sock_buf_for_switches_to_tail_at_threshold() {
        let tail = sock_buf_for(WIDE_SOCKETS, TEST_BUDGET, TEST_MAX);
        assert_eq!(tail, MIN_SOCK_BUF);
        // 高并发一律窄档，且不随并发继续缩小（避免"越多越小"的抖动）。
        assert_eq!(sock_buf_for(1024, TEST_BUDGET, TEST_MAX), tail);
        assert_eq!(sock_buf_for(4096, TEST_BUDGET, TEST_MAX), tail);
    }

    /// 关键不变量：环总量上界与建立顺序无关。
    ///
    /// 旧实现按「当时的活跃数」定价，爬坡期建立的连接终身保留宽环，总和是
    /// 调和级数（实测 256 连接 191 MiB，名义只有 95 MiB）。分级方案下最坏
    /// 情况 = 宽通道满额 + 其余全部窄档，必须 ≤ 预算。
    #[test]
    fn ring_total_stays_within_budget() {
        let slots = MAX_CONNS + MAX_LISTEN_TOTAL;
        let tail = sock_buf_for(slots, TEST_BUDGET, TEST_MAX);
        let worst = WIDE_SOCKETS * 2 * TEST_MAX + (slots - WIDE_SOCKETS) * 2 * tail;
        assert!(
            worst <= TEST_BUDGET,
            "worst={worst} budget={TEST_BUDGET} tail={tail}"
        );
    }

    #[test]
    fn sock_buf_for_handles_zero_and_tiny_max() {
        // active=0 走 max(1)，除以 0 会 panic 在栈线程里。
        assert_eq!(sock_buf_for(0, TEST_BUDGET, TEST_MAX), TEST_MAX);
        // MCLASH_TUN_TCP_BUF 配到下限以下时 clamp 的 min>max 也不能 panic。
        assert_eq!(sock_buf_for(100_000, TEST_BUDGET, 32 * 1024), MIN_SOCK_BUF);
    }

    #[test]
    fn app_high_for_tracks_ring_width_up_to_cap() {
        assert_eq!(app_high_for(512 * 1024), MAX_APP_BUF);
        assert_eq!(app_high_for(96 * 1024), 96 * 1024);
        assert_eq!(app_high_for(MIN_SOCK_BUF), MIN_SOCK_BUF);
        // 高水位不得超过环宽，否则应用不及时读会抽干环、窗口抖动。
        let sock_buf = sock_buf_for(512, TEST_BUDGET, TEST_MAX);
        assert!(app_high_for(sock_buf) <= sock_buf);
        assert!(app_high_for(sock_buf) <= MAX_APP_BUF);
        assert_eq!(app_high_for(sock_buf), sock_buf.min(MAX_APP_BUF));
    }

    #[test]
    fn idle_shrink_target_never_exceeds_high_water() {
        for active in [1usize, 64, 512, 1024, 4096] {
            let sock_buf = sock_buf_for(active, TEST_BUDGET, TEST_MAX);
            let high = app_high_for(sock_buf);
            assert!(high.min(IDLE_SHRINK) <= high);
            assert!(high.min(IDLE_SHRINK) <= IDLE_SHRINK);
        }
    }
}
