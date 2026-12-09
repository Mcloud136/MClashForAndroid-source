//! SOCKS5 UDP ASSOCIATE 与 VLESS UDP（`command=2`）中继。
//!
//! 协议事实（对齐服务端 `src/vless.rs` 的 `relay_udp`）：
//!
//! - 目标地址只在 VLESS 请求头里出现一次，服务端据此 `connect` 一个
//!   `UdpSocket`，因此**一条 VLESS 连接只服务一个目标**；
//! - 连接上的载荷是 `length(u16 BE) + payload`，上下行同构。
//!
//! 因此这里按 `(目标, 出站策略)` 维护会话：首个数据报触发建连（握手在
//! 后台任务完成，期间数据报进队列），之后复用同一条连接；会话空闲
//! 超时后自动释放。
//!
//! 实现细节：VLESS 的 `length` 头是**有状态**的（读满 2 字节才能解析），
//! 若把读操作放进 `select!` 里被取消会丢失半个头、导致后续帧全部错位。
//! 所以下行读取放在独立任务中独占 reader，上行写独占 writer，主循环只
//! 负责在两者之间搬运数据并判空闲。

use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
    sync::{
        Arc,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, Result, bail};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpStream, UdpSocket},
    sync::{Mutex, mpsc, oneshot},
    time::timeout,
};

use crate::{
    context::AppContext,
    outbound,
    profile::Proxy,
    router::Route,
    socks5::{
        ATYP_DOMAIN, ATYP_IPV4, ATYP_IPV6, REP_SUCCEEDED, SOCKS5_VERSION, Target, TargetAddr,
        resolve_fake_ip,
    },
};

/// 单会话待发队列长度（握手期间缓冲数据报，UDP 无重传，不能直接丢）。
/// QUIC/浏览器的并发目标极多（实测数百），队列与缓冲按实际报文尺寸（≤MTU）
/// 配置，防止单会话内存放大。
const SESSION_QUEUE: usize = 16;
/// 单会话空闲超时：上行与下行均静默超过此时长则释放连接。
const SESSION_IDLE: Duration = Duration::from_secs(60);
/// 单帧 VLESS UDP 写入上限：远端停止读取时终止会话，避免永久占用队列与连接。
const SESSION_WRITE_TIMEOUT: Duration = Duration::from_secs(5);
/// 下行回写上限：SOCKS5/TUN 消费端停读时终止会话，避免永久占用 reader 与 pump。
const SESSION_DELIVER_TIMEOUT: Duration = Duration::from_secs(5);
/// UDP 数据报上限。
const MAX_DATAGRAM: usize = 65_535;
/// 会话内缓冲尺寸：跟随 TUN MTU，下限 2 KiB。
///
/// 旧值是硬编码 9 KiB——按当时已默认的 MTU 9000 取整。MTU 降到 1500 后，
/// 每个会话仍占 9 KiB，1024 个会话就是 9 MiB 纯浪费（还稀释缓存）。
/// 下行 `recv` 必须能装下一个完整数据报，所以按 MTU 取整而非固定值；
/// 2 KiB 下限覆盖最小 MTU 1280 的载荷并留余量。
fn udp_buf_size() -> usize {
    #[cfg(windows)]
    {
        crate::tun::netcfg::mtu().max(2048)
    }
    #[cfg(not(windows))]
    {
        2048
    }
}

type SessionKey = (Target, String, Option<SocketAddr>);
const SESSION_SHARDS: usize = 8;
/// 会话总数上限：每条会话可挂队列与两个 64KB 缓冲，必须防目标枚举导致
/// 任务/内存无界增长（UDP 无重传语义，超限丢新会话可接受）。
const SESSION_MAX: usize = 1024;

/// UDP 会话表（分片锁）：降低高并发数据报下的全局锁竞争。
pub(crate) struct Sessions {
    shards: Vec<Mutex<HashMap<SessionKey, mpsc::Sender<Vec<u8>>>>>,
    count: AtomicUsize,
}

impl Sessions {
    pub(crate) fn new() -> Arc<Self> {
        Arc::new(Self {
            shards: (0..SESSION_SHARDS)
                .map(|_| Mutex::new(HashMap::new()))
                .collect(),
            count: AtomicUsize::new(0),
        })
    }

    fn shard(&self, key: &SessionKey) -> &Mutex<HashMap<SessionKey, mpsc::Sender<Vec<u8>>>> {
        use std::hash::{Hash, Hasher};
        let mut hasher = std::collections::hash_map::DefaultHasher::new();
        key.hash(&mut hasher);
        &self.shards[(hasher.finish() as usize) % SESSION_SHARDS]
    }

    async fn get(&self, key: &SessionKey) -> Option<mpsc::Sender<Vec<u8>>> {
        self.shard(key).lock().await.get(key).cloned()
    }

    async fn remove(&self, key: &SessionKey) {
        if self.shard(key).lock().await.remove(key).is_some() {
            self.count.fetch_sub(1, Ordering::Relaxed);
        }
    }

    pub(crate) async fn clear(&self) {
        for shard in &self.shards {
            shard.lock().await.clear();
        }
        self.count.store(0, Ordering::Relaxed);
    }

    /// 同步清空会话表，让各会话任务收到的 `Sender` 被 drop 而尽快退出。
    ///
    /// 供 `Drop` 等不能 `await` 的路径使用：用 `try_lock` 拿不到的 shard
    /// 直接跳过，不阻塞调用方（正常路径的 `clear()` 会补上）。
    #[cfg_attr(not(windows), allow(dead_code))]
    pub(crate) fn shutdown_all(&self) {
        for shard in &self.shards {
            if let Ok(mut guard) = shard.try_lock() {
                guard.clear();
            }
        }
        self.count.store(0, Ordering::Relaxed);
    }
}

/// 下行回写抽象：SOCKS5 写回客户端 UDP 头＋socket；TUN 经栈回注。
pub(crate) trait Sink: Clone + Send + Sync + 'static {
    fn deliver<'a>(
        &'a self,
        payload: &'a [u8],
    ) -> impl std::future::Future<Output = ()> + Send + 'a;
}

#[derive(Clone)]
pub(crate) struct SocksSink {
    socket: Arc<UdpSocket>,
    client: SocketAddr,
    header: Vec<u8>,
}

impl Sink for SocksSink {
    async fn deliver(&self, payload: &[u8]) {
        let mut packet = Vec::with_capacity(self.header.len() + payload.len());
        packet.extend_from_slice(&self.header);
        packet.extend_from_slice(payload);
        if self.socket.send_to(&packet, self.client).await.is_err() {
            tracing::debug!("udp deliver to client failed");
        }
    }
}

async fn deliver_bounded<S: Sink>(sink: &S, payload: &[u8]) -> bool {
    if timeout(SESSION_DELIVER_TIMEOUT, sink.deliver(payload))
        .await
        .is_ok()
    {
        return true;
    }
    tracing::debug!("udp downstream deliver timeout");
    false
}

/// 处理一条 SOCKS5 UDP ASSOCIATE 控制连接。
///
/// 控制连接保持打开期间关联有效；任一方向关闭即结束并释放所有会话。
///
/// # Errors
///
/// 绑定本地 UDP 端口失败或写响应失败时返回错误。
pub async fn serve_associate(control: TcpStream, context: Arc<AppContext>) -> Result<()> {
    let local_ip = control
        .local_addr()
        .context("socks5 control local addr")?
        .ip();
    let udp = Arc::new(
        UdpSocket::bind(SocketAddr::new(local_ip, 0))
            .await
            .context("bind socks5 udp socket")?,
    );
    let bound = udp.local_addr().context("socks5 udp local addr")?;

    let (mut control_r, mut control_w) = tokio::io::split(control);
    control_w
        .write_all(&associate_reply(bound))
        .await
        .context("write udp associate reply")?;
    control_w.flush().await?;
    tracing::debug!(%bound, "socks5 udp associate established");

    let sessions = Sessions::new();
    let mut client: Option<SocketAddr> = None;
    let mut buffer = vec![0u8; MAX_DATAGRAM];
    let mut discard = [0u8; 1];

    loop {
        let received = tokio::select! {
            result = udp.recv_from(&mut buffer) => result,
            result = control_r.read(&mut discard) => {
                match result {
                    // 控制连接关闭（或异常）即结束关联。
                    Ok(0) | Err(_) => break,
                    Ok(_) => continue,
                }
            }
        };
        let (len, source) = match received {
            Ok(value) => value,
            Err(error) => {
                tracing::debug!(%error, "udp associate recv failed");
                break;
            }
        };
        let client_addr = *client.get_or_insert(source);
        let Some((target, payload)) = parse_request(&buffer[..len]) else {
            tracing::debug!(len, "drop malformed socks5 udp datagram");
            continue;
        };
        let relay = Relay {
            udp: Arc::clone(&udp),
            client: client_addr,
            sessions: Arc::clone(&sessions),
            context: Arc::clone(&context),
        };
        if let Err(error) = relay.dispatch(target, payload).await {
            tracing::debug!(%error, "udp dispatch failed");
        }
    }

    sessions.clear().await;
    Ok(())
}

/// 一个 UDP 关联的转发上下文。
struct Relay {
    udp: Arc<UdpSocket>,
    client: SocketAddr,
    sessions: Arc<Sessions>,
    context: Arc<AppContext>,
}

/// 会话的出站类型。
enum SessionKind {
    Proxy(Box<Proxy>),
    Direct,
}

impl Relay {
    async fn dispatch(&self, target: Target, payload: &[u8]) -> Result<()> {
        let Some(header) = reply_header(&target) else {
            bail!("udp target address too long");
        };
        let sink = SocksSink {
            socket: Arc::clone(&self.udp),
            client: self.client,
            header,
        };
        dispatch(
            Arc::clone(&self.context),
            Arc::clone(&self.sessions),
            None,
            target,
            payload,
            sink,
        )
        .await
    }
}

/// 共享 UDP 分发：路由→会话复用→首包建连（SOCKS5 与 TUN 共用）。
pub(crate) async fn dispatch<S: Sink>(
    context: Arc<AppContext>,
    sessions: Arc<Sessions>,
    client: Option<SocketAddr>,
    mut target: Target,
    payload: &[u8],
    sink: S,
) -> Result<()> {
    let rule_target = resolve_fake_ip(&mut target, &context.fakeip);
    let route = context.router().route(&rule_target)?;
    let (key, kind) = match route {
        Route::Reject => {
            tracing::debug!(dest = ?target, "udp reject");
            return Ok(());
        }
        Route::Proxy(proxy) => (
            (target.clone(), proxy.name.clone(), client),
            SessionKind::Proxy(proxy),
        ),
        Route::Direct => (
            (target.clone(), String::from("DIRECT"), client),
            SessionKind::Direct,
        ),
    };
    let sender = sender_with_sink(
        sessions,
        key,
        kind,
        &target,
        sink,
        Arc::clone(&context.metrics),
    )
    .await?;
    enqueue_payload(&sender, payload)
}

fn enqueue_payload(sender: &mpsc::Sender<Vec<u8>>, payload: &[u8]) -> Result<()> {
    match sender.try_send(payload.to_vec()) {
        Ok(()) => Ok(()),
        Err(mpsc::error::TrySendError::Full(_)) => {
            tracing::debug!("udp session queue full; dropping new datagram");
            Ok(())
        }
        Err(mpsc::error::TrySendError::Closed(_)) => bail!("udp session closed"),
    }
}

async fn sender_with_sink<S: Sink>(
    sessions: Arc<Sessions>,
    key: SessionKey,
    kind: SessionKind,
    target: &Target,
    downlink: S,
    metrics: Arc<crate::metrics::KernelMetrics>,
) -> Result<mpsc::Sender<Vec<u8>>> {
    if let Some(existing) = sessions.get(&key).await {
        return Ok(existing);
    }
    if sessions.count.load(Ordering::Relaxed) >= SESSION_MAX {
        bail!("udp session table full");
    }
    let (tx, rx) = mpsc::channel(SESSION_QUEUE);
    {
        let mut guard = sessions.shard(&key).lock().await;
        // 双检：并发首包只允许一个会话建立。
        if let Some(existing) = guard.get(&key).cloned() {
            return Ok(existing);
        }
        guard.insert(key.clone(), tx.clone());
        sessions.count.fetch_add(1, Ordering::Relaxed);
    }
    let session_key = key;
    let target = target.clone();
    tokio::spawn(async move {
        let result = match kind {
            SessionKind::Proxy(proxy) => run_proxy(*proxy, target, rx, downlink, metrics).await,
            SessionKind::Direct => run_direct(target, rx, downlink).await,
        };
        if let Err(error) = result {
            tracing::debug!(%error, "udp session ended");
        }
        sessions.remove(&session_key).await;
    });
    Ok(tx)
}

/// 代理会话：VLESS UDP 收发。
async fn run_proxy<S: Sink>(
    proxy: Proxy,
    target: Target,
    mut rx: mpsc::Receiver<Vec<u8>>,
    downlink: S,
    metrics: Arc<crate::metrics::KernelMetrics>,
) -> Result<()> {
    let (plain, pumps) = outbound::connect_proxy_udp_with_metrics(&proxy, &target, metrics)
        .await
        .context("vless udp connect")?;
    tracing::debug!(dest = ?target, proxy = %proxy.name, "udp session established");
    let (reader, mut writer) = tokio::io::split(plain);
    let activity = Arc::new(AtomicU64::new(now_millis()));
    let (downstream, mut downstream_done) =
        spawn_vless_downstream(reader, downlink, Arc::clone(&activity));

    let result = pump_vless_upstream(&mut writer, &mut rx, &activity, &mut downstream_done).await;
    downstream.abort();
    for pump in pumps {
        pump.abort();
    }
    result
}

/// 下行任务：独占 reader，读到完整帧后再回写客户端。
fn spawn_vless_downstream<R, S: Sink>(
    mut reader: R,
    downlink: S,
    activity: Arc<AtomicU64>,
) -> (outbound::PumpHandle, oneshot::Receiver<()>)
where
    R: AsyncRead + Unpin + Send + 'static,
{
    let (done_tx, done_rx) = oneshot::channel();
    let handle = outbound::PumpHandle::new(tokio::spawn(async move {
        // 帧长来自 u16 头（最大 65535），而固定 9216 的缓冲会让 `[..size]`
        // 直接 panic —— 远端节点发一个大 UDP 帧即可触发，且 panic 会让
        // `sessions.remove` 不执行，会话条目一直滞留到 60 s 超时。
        // 改为按实际长度扩容（复用容量，稳态不产生新分配）。
        let mut buffer: Vec<u8> = Vec::with_capacity(udp_buf_size());
        while let Ok(value) = reader.read_u16().await {
            let size = usize::from(value);
            if buffer.len() < size {
                buffer.resize(size, 0);
            }
            if reader.read_exact(&mut buffer[..size]).await.is_err() {
                break;
            }
            activity.store(now_millis(), Ordering::Relaxed);
            if !deliver_bounded(&downlink, &buffer[..size]).await {
                break;
            }
        }
        if done_tx.send(()).is_err() {
            tracing::debug!("udp downstream completion receiver dropped");
        }
    }));
    (handle, done_rx)
}

/// 上行：待发队列 → `length + payload`，静默超时后检查下行是否也静默。
async fn pump_vless_upstream<W>(
    writer: &mut W,
    rx: &mut mpsc::Receiver<Vec<u8>>,
    activity: &Arc<AtomicU64>,
    downstream_done: &mut oneshot::Receiver<()>,
) -> Result<()>
where
    W: AsyncWrite + Unpin,
{
    loop {
        let incoming = tokio::select! {
            result = timeout(SESSION_IDLE, rx.recv()) => result,
            _ = &mut *downstream_done => break,
        };
        let incoming = match incoming {
            Ok(Some(payload)) => payload,
            Ok(None) => break,
            Err(_) => {
                if idle_for(activity) >= SESSION_IDLE {
                    break;
                }
                continue;
            }
        };
        let size = u16::try_from(incoming.len()).unwrap_or(u16::MAX);
        let write = async {
            writer.write_all(&size.to_be_bytes()).await?;
            writer.write_all(&incoming[..usize::from(size)]).await?;
            writer.flush().await?;
            Ok::<(), std::io::Error>(())
        };
        timeout(SESSION_WRITE_TIMEOUT, write)
            .await
            .context("udp frame write timeout")?
            .context("write udp frame")?;
        activity.store(now_millis(), Ordering::Relaxed);
    }
    Ok(())
}

/// 直连会话：系统 UDP socket 收发。
async fn run_direct<S: Sink>(
    target: Target,
    mut rx: mpsc::Receiver<Vec<u8>>,
    downlink: S,
) -> Result<()> {
    // 必须走 net_bind：TUN 接管 0.0.0.0/1 后，裸 bind 的包会顺着默认路由回到
    // TUN 自身，形成自激循环（每跳新建会话，1024 上限打满后全部丢弃）。
    let socket = Arc::new(crate::net_bind::bind_udp().context("bind direct udp socket")?);
    match &target.addr {
        TargetAddr::Domain(domain) => socket
            .connect((domain.as_str(), target.port))
            .await
            .context("connect direct udp")?,
        TargetAddr::Ip(ip) => socket
            .connect((*ip, target.port))
            .await
            .context("connect direct udp")?,
    }
    tracing::debug!(dest = ?target, "udp direct session established");

    let activity = Arc::new(AtomicU64::new(now_millis()));
    let down_socket = Arc::clone(&socket);
    let down_activity = Arc::clone(&activity);
    let down_link = downlink.clone();
    let (down_done_tx, mut down_done_rx) = oneshot::channel();
    let downstream = outbound::PumpHandle::new(tokio::spawn(async move {
        let mut buffer = vec![0u8; udp_buf_size()];
        loop {
            let Ok(read) = down_socket.recv(&mut buffer).await else {
                break;
            };
            down_activity.store(now_millis(), Ordering::Relaxed);
            if !deliver_bounded(&down_link, &buffer[..read]).await {
                break;
            }
        }
        if down_done_tx.send(()).is_err() {
            tracing::debug!("udp direct downstream completion receiver dropped");
        }
    }));

    loop {
        let incoming = tokio::select! {
            result = timeout(SESSION_IDLE, rx.recv()) => result,
            _ = &mut down_done_rx => break,
        };
        let incoming = match incoming {
            Ok(Some(payload)) => payload,
            Ok(None) => break,
            Err(_) => {
                if idle_for(&activity) >= SESSION_IDLE {
                    break;
                }
                continue;
            }
        };
        if socket.send(&incoming).await.is_err() {
            break;
        }
        activity.store(now_millis(), Ordering::Relaxed);
    }
    downstream.abort();
    Ok(())
}

/// 当前 Unix 毫秒时间戳。
fn now_millis() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or_default()
}

/// 距上次活动已过去的时长。
fn idle_for(activity: &AtomicU64) -> Duration {
    let idle_ms = u64::try_from(SESSION_IDLE.as_millis()).unwrap_or(u64::MAX);
    let last = activity.load(Ordering::Relaxed);
    let elapsed = now_millis().saturating_sub(last);
    Duration::from_millis(elapsed.min(idle_ms.saturating_mul(2)))
}

/// 解析 SOCKS5 UDP 请求数据报，返回目标与载荷。
///
/// 布局：`RSV(2) FRAG(1) ATYP(1) DST.ADDR DST.PORT(2) DATA`。
/// `FRAG != 0`（分片）不支持，直接丢弃。
fn parse_request(data: &[u8]) -> Option<(Target, &[u8])> {
    if data.len() < 4 || data[0] != 0 || data[1] != 0 || data[2] != 0 {
        return None;
    }
    let (addr, mut offset) = match data[3] {
        ATYP_IPV4 => {
            if data.len() < 8 {
                return None;
            }
            let mut octets = [0u8; 4];
            octets.copy_from_slice(&data[4..8]);
            (TargetAddr::Ip(IpAddr::V4(octets.into())), 8)
        }
        ATYP_IPV6 => {
            if data.len() < 20 {
                return None;
            }
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&data[4..20]);
            (TargetAddr::Ip(IpAddr::V6(octets.into())), 20)
        }
        ATYP_DOMAIN => {
            if data.len() < 5 {
                return None;
            }
            let len = usize::from(data[4]);
            if data.len() < 5 + len + 2 {
                return None;
            }
            let domain = std::str::from_utf8(&data[5..5 + len]).ok()?.to_owned();
            (TargetAddr::Domain(domain), 5 + len)
        }
        _ => return None,
    };
    if data.len() < offset + 2 {
        return None;
    }
    let port = u16::from_be_bytes([data[offset], data[offset + 1]]);
    offset += 2;
    Some((Target { addr, port }, &data[offset..]))
}

/// 构造回写用的 SOCKS5 UDP 头。
fn reply_header(target: &Target) -> Option<Vec<u8>> {
    let mut data = vec![0x00, 0x00, 0x00];
    match &target.addr {
        TargetAddr::Ip(IpAddr::V4(ip)) => {
            data.push(ATYP_IPV4);
            data.extend_from_slice(&ip.octets());
        }
        TargetAddr::Ip(IpAddr::V6(ip)) => {
            data.push(ATYP_IPV6);
            data.extend_from_slice(&ip.octets());
        }
        TargetAddr::Domain(domain) => {
            let len = u8::try_from(domain.len()).ok()?;
            data.push(ATYP_DOMAIN);
            data.push(len);
            data.extend_from_slice(domain.as_bytes());
        }
    }
    data.extend_from_slice(&target.port.to_be_bytes());
    Some(data)
}

/// 构造 UDP ASSOCIATE 成功响应（携带实际绑定的地址）。
fn associate_reply(bound: SocketAddr) -> Vec<u8> {
    let mut data = vec![SOCKS5_VERSION, REP_SUCCEEDED, 0x00];
    match bound.ip() {
        IpAddr::V4(ip) => {
            data.push(ATYP_IPV4);
            data.extend_from_slice(&ip.octets());
        }
        IpAddr::V6(ip) => {
            data.push(ATYP_IPV6);
            data.extend_from_slice(&ip.octets());
        }
    }
    data.extend_from_slice(&bound.port().to_be_bytes());
    data
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 缓冲必须装得下 MTU 允许的最大 UDP 载荷（IPv4 20 + UDP 8 = 28 字节头），
    /// 否则入向数据报会被截断或 panic。这是 MTU 可配后最容易踩的回归点。
    #[test]
    fn udp_buf_holds_max_datagram() {
        #[cfg(windows)]
        let mtu = crate::tun::netcfg::mtu();
        #[cfg(not(windows))]
        let mtu: usize = 1500;
        let max_payload = mtu.saturating_sub(28);
        assert!(
            udp_buf_size() >= max_payload,
            "buf={} mtu={} payload={max_payload}",
            udp_buf_size(),
            mtu
        );
        assert!(udp_buf_size() >= 2048);
    }

    /// 会话键区分客户端源地址（QUIC 多连接回包不串台），且计数随增删归零。
    #[tokio::test]
    async fn sessions_key_separates_clients() {
        let sessions = Sessions::new();
        let target = Target {
            addr: TargetAddr::Ip("1.2.3.4".parse().expect("ip")),
            port: 443,
        };
        let k1 = (
            target.clone(),
            "DIRECT".to_owned(),
            Some("10.0.0.2:1000".parse().expect("addr1")),
        );
        let k2 = (
            target.clone(),
            "DIRECT".to_owned(),
            Some("10.0.0.2:1001".parse().expect("addr2")),
        );
        let (tx1, _rx1) = mpsc::channel(1);
        let (tx2, _rx2) = mpsc::channel(1);
        for (key, tx) in [(k1.clone(), tx1), (k2.clone(), tx2)] {
            sessions.shard(&key).lock().await.insert(key, tx);
            sessions.count.fetch_add(1, Ordering::Relaxed);
        }
        assert_eq!(sessions.count.load(Ordering::Relaxed), 2);
        assert!(sessions.get(&k1).await.is_some());
        assert!(sessions.get(&k2).await.is_some());

        sessions.remove(&k1).await;
        assert!(sessions.get(&k1).await.is_none());
        assert!(sessions.get(&k2).await.is_some());
        assert_eq!(sessions.count.load(Ordering::Relaxed), 1);

        sessions.clear().await;
        assert!(sessions.get(&k2).await.is_none());
        assert_eq!(sessions.count.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn parse_ipv4_datagram() {
        let mut data = vec![0, 0, 0, ATYP_IPV4, 1, 2, 3, 4];
        data.extend_from_slice(&53u16.to_be_bytes());
        data.extend_from_slice(b"payload");
        let (target, payload) = parse_request(&data).unwrap();
        assert_eq!(target.port, 53);
        assert_eq!(target.addr, TargetAddr::Ip("1.2.3.4".parse().unwrap()));
        assert_eq!(payload, b"payload");
    }

    #[test]
    fn parse_domain_datagram_roundtrip() {
        let mut data = vec![0, 0, 0, ATYP_DOMAIN, 11];
        data.extend_from_slice(b"example.com");
        data.extend_from_slice(&443u16.to_be_bytes());
        data.extend_from_slice(b"x");
        let (target, payload) = parse_request(&data).unwrap();
        assert_eq!(target.addr, TargetAddr::Domain("example.com".into()));
        assert_eq!(target.port, 443);
        assert_eq!(payload, b"x");

        let header = reply_header(&target).unwrap();
        assert_eq!(header, data[..data.len() - 1].to_vec());
    }

    #[test]
    fn reject_fragmented_and_truncated() {
        // FRAG != 0
        assert!(parse_request(&[0, 0, 1, ATYP_IPV4, 1, 2, 3, 4, 0, 53]).is_none());
        // IPv4 但数据不足
        assert!(parse_request(&[0, 0, 0, ATYP_IPV4, 1, 2]).is_none());
        // 域名长度超出剩余数据
        assert!(parse_request(&[0, 0, 0, ATYP_DOMAIN, 200, b'a']).is_none());
        // 缺少端口
        assert!(parse_request(&[0, 0, 0, ATYP_IPV4, 1, 2, 3, 4, 0]).is_none());
    }

    #[test]
    fn associate_reply_encodes_bound_port() {
        let reply = associate_reply("127.0.0.1:1081".parse().unwrap());
        assert_eq!(reply[0], SOCKS5_VERSION);
        assert_eq!(reply[1], REP_SUCCEEDED);
        assert_eq!(reply[3], ATYP_IPV4);
        assert_eq!(u16::from_be_bytes([reply[8], reply[9]]), 1081);
    }

    #[tokio::test]
    async fn full_session_queue_drops_new_datagram_without_blocking() {
        let (tx, mut rx) = mpsc::channel(1);
        tx.try_send(vec![1]).expect("fill queue");
        enqueue_payload(&tx, &[2]).expect("full queue drops new datagram");
        assert_eq!(rx.recv().await, Some(vec![1]));
        drop(rx);
        assert!(enqueue_payload(&tx, &[3]).is_err());
    }

    struct StalledWriter {
        started: Option<oneshot::Sender<()>>,
    }

    impl tokio::io::AsyncWrite for StalledWriter {
        fn poll_write(
            mut self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            _buf: &[u8],
        ) -> std::task::Poll<std::io::Result<usize>> {
            if let Some(started) = self.started.take()
                && started.send(()).is_err()
            {
                return std::task::Poll::Ready(Err(std::io::ErrorKind::BrokenPipe.into()));
            }
            std::task::Poll::Pending
        }

        fn poll_flush(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Pending
        }

        fn poll_shutdown(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Pending
        }
    }

    #[tokio::test(start_paused = true)]
    async fn stalled_vless_writer_times_out_instead_of_blocking_session() {
        let (tx, mut rx) = mpsc::channel(1);
        tx.try_send(vec![1, 2, 3]).expect("queue payload");
        let activity = Arc::new(AtomicU64::new(now_millis()));
        let (_done_tx, mut done_rx) = oneshot::channel();
        let (started_tx, started_rx) = oneshot::channel();
        let mut writer = StalledWriter {
            started: Some(started_tx),
        };
        let pump = tokio::spawn(async move {
            pump_vless_upstream(&mut writer, &mut rx, &activity, &mut done_rx).await
        });
        timeout(Duration::from_secs(1), started_rx)
            .await
            .expect("writer polled")
            .expect("writer started");
        tokio::time::advance(SESSION_WRITE_TIMEOUT + Duration::from_millis(1)).await;
        let result = timeout(Duration::from_secs(1), pump)
            .await
            .expect("pump exits after write timeout")
            .expect("pump task");
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn downstream_eof_ends_upstream_without_idle_wait() {
        let (_tx, mut rx) = mpsc::channel(1);
        let (done_tx, mut done_rx) = oneshot::channel();
        done_tx.send(()).expect("signal downstream done");
        let activity = Arc::new(AtomicU64::new(now_millis()));
        let (mut writer, _reader) = tokio::io::duplex(64);
        let result = timeout(
            Duration::from_millis(100),
            pump_vless_upstream(&mut writer, &mut rx, &activity, &mut done_rx),
        )
        .await
        .expect("upstream stops on downstream EOF");
        assert!(result.is_ok());
    }

    #[derive(Clone)]
    struct CollectSink(Arc<Mutex<Vec<Vec<u8>>>>);

    impl Sink for CollectSink {
        async fn deliver(&self, payload: &[u8]) {
            self.0.lock().await.push(payload.to_vec());
        }
    }

    #[derive(Clone)]
    struct StalledSink {
        started: Arc<tokio::sync::Notify>,
    }

    impl Sink for StalledSink {
        async fn deliver(&self, _payload: &[u8]) {
            self.started.notify_one();
            std::future::pending::<()>().await;
        }
    }

    #[tokio::test(start_paused = true)]
    async fn downstream_deliver_timeout_is_bounded() {
        let sink = StalledSink {
            started: Arc::new(tokio::sync::Notify::new()),
        };
        let started = sink.started.clone();
        let task = tokio::spawn(async move { deliver_bounded(&sink, b"payload").await });
        started.notified().await;
        tokio::time::advance(SESSION_DELIVER_TIMEOUT + Duration::from_millis(1)).await;
        assert!(
            !timeout(Duration::from_secs(1), task)
                .await
                .expect("deliver timeout task")
                .expect("deliver task")
        );
    }

    #[tokio::test]
    async fn downstream_forwards_zero_length_frame() {
        let (mut writer, reader) = tokio::io::duplex(64);
        writer.write_all(&[0, 0]).await.expect("write empty frame");
        drop(writer);
        let sink = CollectSink(Arc::new(Mutex::new(Vec::new())));
        let activity = Arc::new(AtomicU64::new(now_millis()));
        let (handle, done) = spawn_vless_downstream(reader, sink.clone(), activity);
        timeout(Duration::from_secs(1), done)
            .await
            .expect("downstream completion timeout")
            .expect("downstream completion");
        assert_eq!(sink.0.lock().await.as_slice(), &[Vec::<u8>::new()]);
        handle.abort();
    }

    #[tokio::test]
    async fn direct_udp_forwards_zero_length_datagram() {
        let server = UdpSocket::bind(("127.0.0.1", 0))
            .await
            .expect("bind udp server");
        let server_addr = server.local_addr().expect("udp server address");
        let server_task = tokio::spawn(async move {
            let mut buffer = [0u8; 16];
            let (read, peer) = server.recv_from(&mut buffer).await.expect("recv udp");
            assert!(read > 0);
            server.send_to(&[], peer).await.expect("send empty udp");
        });
        let target = Target {
            addr: TargetAddr::Ip(server_addr.ip()),
            port: server_addr.port(),
        };
        let (tx, rx) = mpsc::channel(1);
        let sink = CollectSink(Arc::new(Mutex::new(Vec::new())));
        let task_sink = sink.clone();
        let task = tokio::spawn(async move { run_direct(target, rx, task_sink).await });
        tx.send(vec![1, 2, 3]).await.expect("queue direct udp");
        timeout(Duration::from_secs(2), async {
            while sink.0.lock().await.is_empty() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("empty datagram delivered");
        assert_eq!(sink.0.lock().await.as_slice(), &[Vec::<u8>::new()]);
        drop(tx);
        timeout(Duration::from_secs(1), task)
            .await
            .expect("direct session exit")
            .expect("direct session task")
            .expect("direct session result");
        server_task.await.expect("udp server task");
    }

    #[tokio::test]
    async fn downstream_decodes_frame_and_signals_eof() {
        let (mut writer, reader) = tokio::io::duplex(64);
        writer.write_all(&[0, 1, b'x']).await.expect("write frame");
        drop(writer);
        let sink = CollectSink(Arc::new(Mutex::new(Vec::new())));
        let activity = Arc::new(AtomicU64::new(now_millis()));
        let (handle, done) = spawn_vless_downstream(reader, sink.clone(), activity);
        timeout(Duration::from_secs(1), done)
            .await
            .expect("downstream completion timeout")
            .expect("downstream completion");
        assert_eq!(sink.0.lock().await.as_slice(), &[vec![b'x']]);
        handle.abort();
    }
}
