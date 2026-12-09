//! TUN 模式（Windows wintun / Android VpnService fd ＋ 自研用户态端点栈）。
//!
//! 数据面（smoltcp、TCP/UDP 终结、DNS）两平台共用；平台差异只在设备读写
//! 与接口/路由编排：Windows 走 wintun + IP Helper，Android 由 VpnService
//! 负责地址/路由/DNS，Rust 只持有 `detachFd()` 后的 TUN fd。

#![cfg(any(windows, target_os = "android"))]

#[cfg(windows)]
mod adapter;
#[cfg(windows)]
#[path = "device.rs"]
mod device;
#[cfg(target_os = "android")]
#[path = "device_fd.rs"]
mod device;
#[cfg(windows)]
mod dns_cache;
mod flow;
#[cfg(windows)]
pub(crate) mod netcfg;
#[cfg(target_os = "android")]
#[path = "netcfg_android.rs"]
pub(crate) mod netcfg;
mod stack;

use std::sync::Arc;
use std::sync::mpsc as std_mpsc;

#[cfg(windows)]
use anyhow::Context;
use anyhow::Result;
use tokio::sync::broadcast;
use tokio::task::JoinHandle;

use crate::context::AppContext;
use crate::dns::DnsServer;

#[cfg(windows)]
use adapter::TunAdapter;

pub(crate) fn debug_on() -> bool {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ON.get_or_init(|| std::env::var("MCLASH_TUN_DEBUG").is_ok())
}

/// 逐包/逐 poll 追踪（日志量可达 GB/小时），仅显式排障时开启，
/// 与 debug_on 的低频统计分离，避免诊断开关写爆磁盘。
pub(crate) fn trace_on() -> bool {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ON.get_or_init(|| std::env::var("MCLASH_TUN_TRACE").is_ok())
}

/// TRACE 时间戳（秒，自首次调用起），用于分析停顿窗口内的收发时序。
pub(crate) fn trace_elapsed() -> f64 {
    static START: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
    START
        .get_or_init(std::time::Instant::now)
        .elapsed()
        .as_secs_f64()
}
use device::TunDevice;
use stack::Stack;

/// 在飞连接/UDP 任务计数。停止时不能只 abort accept 循环就宣布完成：
/// 每条连接的任务是独立 spawn 的，必须等它们真正退出，资源才算归还。
#[derive(Clone, Default)]
struct Inflight {
    n: Arc<std::sync::atomic::AtomicUsize>,
    idle: Arc<tokio::sync::Notify>,
}

struct InflightGuard {
    n: Arc<std::sync::atomic::AtomicUsize>,
    idle: Arc<tokio::sync::Notify>,
}

impl Inflight {
    fn enter(&self) -> InflightGuard {
        self.n.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
        InflightGuard {
            n: Arc::clone(&self.n),
            idle: Arc::clone(&self.idle),
        }
    }

    /// 等计数归零；超时只告警不阻塞（IPC worker 不能被一个卡住的连接拖死）。
    async fn wait_idle(&self, max: std::time::Duration) {
        let deadline = tokio::time::Instant::now() + max;
        loop {
            if self.n.load(std::sync::atomic::Ordering::Acquire) == 0 {
                return;
            }
            let left = deadline.saturating_duration_since(tokio::time::Instant::now());
            if left.is_zero() {
                tracing::error!(
                    inflight = self.n.load(std::sync::atomic::Ordering::Relaxed),
                    "tun: connection tasks still running after stop timeout"
                );
                return;
            }
            let _ = tokio::time::timeout(left, self.idle.notified()).await;
        }
    }
}

impl Drop for InflightGuard {
    fn drop(&mut self) {
        // notify_one 会保存 permit：即便最后一个任务在进入 wait_idle 的
        // check-then-wait 之间退出，等待方也不会漏掉这次唤醒。
        if self.n.fetch_sub(1, std::sync::atomic::Ordering::AcqRel) == 1 {
            self.idle.notify_one();
        }
    }
}

#[cfg(windows)]
pub struct TunRuntime {
    stop_tx: broadcast::Sender<()>,
    tasks: Vec<JoinHandle<()>>,
    stack_thread: Option<std::thread::JoinHandle<()>>,
    adapter: Option<TunAdapter>,
    stack: Arc<Stack>,
    exclude_routes: Vec<(std::net::Ipv4Addr, u32)>,
    inflight: Inflight,
    sessions: flow::UdpSessions,
}

/// 预创建 Wintun 适配器（服务启动时后台调用）。
///
/// 冷建一次约 2.2 s（PnP 设备节点安装），放到服务启动的后台线程后，
/// 用户点「开启 TUN」时只需 open + 建会话，实测可把这段挪出用户等待路径。
#[cfg(windows)]
pub fn prewarm_adapter() {
    adapter::prewarm();
}

/// 释放预创建句柄（会删除由本进程创建的适配器）。服务停止时调用。
#[cfg(windows)]
pub fn release_prewarm_adapter() {
    adapter::release_prewarm();
}

#[cfg(windows)]
impl TunRuntime {
    /// 已交给 wintun 的字节数（下行对账用）。
    #[must_use]
    pub fn tx_bytes(&self) -> u64 {
        self.adapter
            .as_ref()
            .map_or(0, adapter::TunAdapter::tx_bytes)
    }

    /// 栈线程分桶计时快照（需 `MCLASH_TUN_PROFILE=1`）。
    #[must_use]
    pub fn profile(&self) -> stack::ProfileSnapshot {
        self.stack.profile()
    }

    /// 真实环缓冲占用（字节）：所有 conn + listener 的 recv/send 容量之和。
    ///
    /// 与「名义预算」（活跃数 × 当前单价）不同，这是按对象实际容量求和，
    /// 因此能暴露「爬坡期建立的连接终身保留宽环」这类偏差。
    #[must_use]
    pub fn ring_bytes(&self) -> u64 {
        self.stack.ring_bytes()
    }

    /// 启动 TUN：适配器→接口配置→栈→事件循环。auto_route 时接管默认路由。
    pub async fn start(context: Arc<AppContext>, auto_route: bool) -> Result<Self> {
        adapter::ensure_admin()?;
        let started = std::time::Instant::now();
        let mut adapter = TunAdapter::start().context("tun adapter start")?;
        tracing::info!(ms = started.elapsed().as_millis(), "tun: adapter ready");
        let adapter_name = adapter.name().to_owned();
        netcfg::configure_interface(&adapter_name).context("tun interface config")?;
        tracing::info!(
            ms = started.elapsed().as_millis(),
            "tun: interface configured"
        );
        let mut exclude_routes = Vec::new();
        if auto_route {
            // 物理出口探测与节点预解析互不依赖，并行执行可省 3–4 秒启动时间。
            let egress = tokio::task::spawn_blocking(netcfg::physical_default_route);
            let (egress, (overrides, node_ips)) =
                tokio::join!(egress, resolve_node_hosts(&context));
            // 探测失败必须中止启动：否则默认路由被 TUN 接管后内核出站无物理出口，
            // 表现为整机断网且难以自愈。
            let Some((index, gw)) = egress.ok().flatten() else {
                adapter.stop();
                anyhow::bail!("tun: no usable physical default route; refuse auto-route");
            };
            crate::net_bind::set_interface(index);
            tracing::info!(
                if_index = index,
                ms = started.elapsed().as_millis(),
                "tun: outbound bound to physical interface"
            );
            // 节点域名预解析必须在默认路由接管前完成，并注入 net_bind，避免
            // TUN 内 OS 解析拿到 fake-ip。
            crate::net_bind::set_host_overrides(overrides);
            tracing::info!(
                ms = started.elapsed().as_millis(),
                "tun: nodes pre-resolved"
            );
            // 节点 IP 与面板域名合并成一次批量排除路由：逐条 netsh 在 40 节点
            // 订阅下要 5–7 秒，是启动时间的大头。
            //
            // 面板域名已由 resolve_node_hosts 一并解析并写入 dns_cache，
            // node_ips 里已含它们的 IP；这里不再传域名，否则每次启动都要
            // 重新 DoH 解析（实测占 1.1s）。
            let hosts: Vec<&str> = node_ips.iter().map(String::as_str).collect();
            let mut routes = netcfg::add_exclude_host_routes_via(&hosts, index, gw).await;
            exclude_routes.append(&mut routes);
            // 默认路由不在这里接管：必须等用户态栈就绪后再接管，否则接管到栈
            // 可用的这段时间是纯黑洞（浏览器白屏、DNS 无响应，恢复瞬间请求爆发）。
        }

        let (signal_tx, signal_rx) = std_mpsc::channel();
        adapter.spawn_rx(signal_tx.clone());
        let device = TunDevice::new(Arc::clone(&adapter.tx_queue));
        let (stack, stack_thread) =
            Stack::new(device, signal_rx, signal_tx, adapter.session.clone());
        let stack = Arc::new(stack);
        let (stop_tx, _) = broadcast::channel(8);
        let dns = Arc::new(DnsServer::new(Arc::clone(&context)));
        let sessions = flow::new_sessions();
        let inflight = Inflight::default();
        let mut tasks = Vec::new();

        // TCP 接受循环。
        {
            let stack = Arc::clone(&stack);
            let context = Arc::clone(&context);
            let inflight = inflight.clone();
            let conn_stop = stop_tx.clone();
            let mut stop = stop_tx.subscribe();
            tasks.push(tokio::spawn(async move {
                loop {
                    tokio::select! {
                        _ = stop.recv() => break,
                        stream = stack.next_tcp() => match stream {
                            Some(stream) => {
                                let ctx = Arc::clone(&context);
                                let guard = inflight.enter();
                                let mut stop_rx = conn_stop.subscribe();
                                tokio::spawn(async move {
                                    let _guard = guard;
                                    // relay 可能停在 poll_read 等栈线程；不与停止信号
                                    // 竞速就只能等栈线程自己失败化，任务会滞留在
                                    // JoinSet 之外无人回收。
                                    tokio::select! {
                                        _ = stop_rx.recv() => {}
                                        () = flow::handle_tcp(ctx, stream) => {}
                                    }
                                });
                            }
                            None => break,
                        },
                    }
                }
            }));
        }
        // UDP 分发循环（DNS 内联处理，其余走共享会话层）。
        {
            let stack = Arc::clone(&stack);
            let context = Arc::clone(&context);
            let dns = Arc::clone(&dns);
            let sessions = Arc::clone(&sessions);
            let inflight = inflight.clone();
            let udp_stop = stop_tx.clone();
            let permits = Arc::new(tokio::sync::Semaphore::new(64));
            let mut stop = stop_tx.subscribe();
            tasks.push(tokio::spawn(async move {
                loop {
                    tokio::select! {
                        _ = stop.recv() => break,
                        dgram = stack.next_udp() => match dgram {
                            Some(dgram) => {
                                let Ok(permit) = Arc::clone(&permits).try_acquire_owned() else {
                                    // 过载保护：丢弃 UDP（无重传语义），避免任务风暴。
                                    continue;
                                };
                                let ctx = Arc::clone(&context);
                                let injector = stack.injector();
                                let dns = Arc::clone(&dns);
                                let sessions = Arc::clone(&sessions);
                                // handle_udp 是短任务，但 DNS/会话建连同样会阻塞，
                                // 停止时一并打断，避免收尾被单条 UDP 拖住。
                                let guard = inflight.enter();
                                let mut stop_rx = udp_stop.subscribe();
                                tokio::spawn(async move {
                                    let _guard = guard;
                                    let _permit = permit;
                                    tokio::select! {
                                        _ = stop_rx.recv() => {}
                                        () = flow::handle_udp(ctx, injector, dns, sessions, dgram) => {}
                                    }
                                });
                            }
                            None => break,
                        },
                    }
                }
            }));
        }
        // 先落运行时再探测：探测/接管失败要能回滚已启动的栈与适配器，不能留下半启动状态。
        let runtime = Self {
            stop_tx,
            tasks,
            stack_thread: Some(stack_thread),
            adapter: Some(adapter),
            stack,
            exclude_routes,
            inflight,
            sessions,
        };
        tracing::info!(ms = started.elapsed().as_millis(), "tun: stack started");

        // 就绪探测：新适配器的地址/路由在 Windows 内注册有延迟，期间首批 TCP
        // 连接会被静默丢弃。用一次自连（子网内 .2:1）作为就绪信号，最多等 8s。
        let probe_ip = {
            let mut o = netcfg::tun_ip_text_octets();
            o[3] = 2;
            std::net::Ipv4Addr::from(o)
        };
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(8);
        let mut ready = false;
        while tokio::time::Instant::now() < deadline {
            let addr = std::net::SocketAddr::from((probe_ip, 1));
            let first_ok = tokio::time::timeout(
                std::time::Duration::from_millis(300),
                tokio::net::TcpStream::connect(addr),
            )
            .await
            .is_ok_and(|r| r.is_ok());
            if first_ok {
                // 其它进程的路由/缓存结算略滞后：二次确认后再宣布就绪。
                tokio::time::sleep(std::time::Duration::from_millis(200)).await;
                let second_ok = tokio::time::timeout(
                    std::time::Duration::from_millis(300),
                    tokio::net::TcpStream::connect(addr),
                )
                .await
                .is_ok_and(|r| r.is_ok());
                if second_ok {
                    ready = true;
                    break;
                }
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        if !ready {
            // 栈没就绪就接管默认路由 = 全量黑洞（白屏、DNS 空白，恢复瞬间请求爆发）。
            runtime.stop().await;
            anyhow::bail!("tun: readiness probe timeout; refuse auto-route");
        }
        tracing::info!(
            ms = started.elapsed().as_millis(),
            "tun: readiness probe ok (double)"
        );

        if auto_route {
            // 关键顺序：先证明栈能收发包，再接管默认路由。反过来会让用户在
            // 启动的十几秒里所有流量进 TUN 但无人处理，表现为网页打不开、
            // 最近请求/DNS 全空，栈就绪后又爆发式补处理。
            if let Err(e) = netcfg::add_default_routes(&adapter_name) {
                runtime.stop().await;
                return Err(e).context("tun default routes");
            }
            tracing::info!(
                ms = started.elapsed().as_millis(),
                "tun: default routes taken over"
            );
        }
        Ok(runtime)
    }

    /// 配置热更新：重解析节点域名并刷新 overrides/物理路由（不重启 TUN）。
    pub async fn refresh_nodes(&mut self, context: &Arc<AppContext>) {
        let (overrides, node_ips) = resolve_node_hosts(context).await;
        crate::net_bind::set_host_overrides(overrides);
        let ip_texts: Vec<&str> = node_ips.iter().map(String::as_str).collect();
        let mut routes = netcfg::add_exclude_host_routes(&ip_texts).await;
        self.exclude_routes.append(&mut routes);
    }

    /// 停止：撤路由→停会话/连接任务→停栈→关 session→删适配器（幂等清理）。
    pub async fn stop(mut self) {
        let _ = self.stop_tx.send(());
        for t in self.tasks.drain(..) {
            t.abort();
        }
        // 先清 UDP 会话表：会话任务各自持有 Injector→Arc<Session>，
        // 不结束它们会把 wintun session（4MB 内核环）一起拖到 60s 空闲超时之后。
        self.sessions.clear().await;
        self.inflight
            .wait_idle(std::time::Duration::from_secs(2))
            .await;
        if let Some(adapter) = &self.adapter {
            netcfg::remove_default_routes(adapter.name());
            // 预创建让适配器在 TUN 关闭后仍然存活；不清地址会留下一张
            // 「带 IP 的 Up 网卡」。1168 = ERROR_NOT_FOUND，本就没加过，视为成功。
            let rc = netcfg::remove_tun_addr(adapter.name(), netcfg::tun_ip_v4());
            if rc != 0 && rc != 1168 {
                tracing::warn!(rc, "tun: remove interface address failed");
            }
        }
        netcfg::remove_host_routes(&self.exclude_routes);
        crate::net_bind::clear_interface();
        self.stack.shutdown();
        if let Some(t) = self.stack_thread.take() {
            // join 不能直接阻塞 async worker：栈线程若卡在 recv 上会把整个 IPC
            // 一起挂死，超时后放行、由 Drop 兜底强关 session。
            let joined = tokio::time::timeout(
                std::time::Duration::from_secs(2),
                tokio::task::spawn_blocking(move || {
                    let _ = t.join();
                }),
            )
            .await;
            if joined.is_err() {
                tracing::error!("tun: stack thread did not stop within 2s");
            }
        }
        if let Some(a) = self.adapter.take() {
            // adapter.stop 内部要 join 收包线程；驱动异常时 join 可能不返回，
            // 不能让它把 async worker 一起挂住。超时只告警：适配器由 Drop 链兜底。
            let stopped = tokio::time::timeout(
                std::time::Duration::from_secs(3),
                tokio::task::spawn_blocking(move || a.stop()),
            )
            .await;
            if stopped.is_err() {
                tracing::error!("tun: adapter stop did not finish within 3s");
            }
        }
    }
}

#[cfg(windows)]
impl Drop for TunRuntime {
    /// 兜底：调用方若忘记 stop()（panic/提前返回/进程被 SCM 回收前的最后机会），
    /// 把能同步做的清理做完。
    ///
    /// 缺了这些步骤的后果：UDP 会话各持 `Arc<Session>`，要等 `SESSION_IDLE`（60s）
    /// 才释放 → wintun session 存活 → 网卡保持 link up → `0.0.0.0/1` 与
    /// `128.0.0.0/1` 继续接管全机流量，而栈线程已退出、无人收包 = 断网。
    fn drop(&mut self) {
        if self.stack_thread.is_none() {
            return;
        }
        tracing::error!("tun runtime dropped without stop(); forcing cleanup");
        // 1. 广播取消：让每连接 / UDP 任务尽快退出。
        let _ = self.stop_tx.send(());
        // 2. 停栈线程。
        self.stack.shutdown();
        if let Some(a) = &self.adapter {
            // 3. 清 UDP 会话表：令各会话持有的 Arc<Session> 归零，wintun session 才能关。
            self.sessions.shutdown_all();
            // 4. 关 wintun session，让网卡尽快 down。
            let _ = a.session.shutdown();
            // 5. 撤默认路由：同步 IPHLPAPI、幂等（按 LUID + PrefixLength 扫表整行删）。
            netcfg::remove_default_routes(a.name());
        }
        // 6. 撤排除路由（/32 旁路；本会话登记过的才在 Vec 里）。
        netcfg::remove_host_routes(&self.exclude_routes);
    }
}

/// 网络切换后重探物理出口并刷新防回环绑定（TUN 运行中由 `network.changed` 触发）。
#[cfg(windows)]
pub(crate) fn refresh_physical_egress() {
    match netcfg::physical_default_route() {
        Some((index, _gw)) => {
            crate::net_bind::set_interface(index);
            tracing::info!(if_index = index, "tun: physical egress refreshed");
        }
        None => {
            // 无合格出口（全部断开）：撤销绑定，让 OS 自行选择，避免绑死在旧接口。
            crate::net_bind::clear_binding();
            tracing::warn!("tun: no usable physical egress; bindings cleared");
        }
    }
}

/// 节点域名解析预算：慢 DNS 也不能把启动拖死（R13 实测可挂起两分钟）。
#[cfg(windows)]
const NODE_DNS_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(4);
/// 面板域名只用于排除路由与 host overrides，不参与节点拨号，
/// 给它 1s 就够：等满 4s 会让冷启动多花 3s 以上（实测 B 协议 4.0s 主因）。
#[cfg(windows)]
const PANEL_DNS_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(1);
/// 面板域名清单：与排除路由共用同一份，避免两处各写一遍。
#[cfg(windows)]
const PANEL_HOSTS: [&str; 2] = ["app.wxmuma.cn", "www.wxmuma.cn"];

#[cfg(windows)]
fn is_panel_host(host: &str) -> bool {
    PANEL_HOSTS.iter().any(|p| host.eq_ignore_ascii_case(p))
}

/// 系统 DNS 兜底：DoH 超时后走物理网卡的系统解析（此时默认路由尚未被 TUN 接管）。
/// 同样 1s 上限，失败返回空——调用方降级跳过，不阻塞启动。
#[cfg(windows)]
async fn system_resolve_v4(host: &str) -> Vec<std::net::Ipv4Addr> {
    use std::net::ToSocketAddrs;
    let owned = host.to_owned();
    let res = tokio::time::timeout(
        PANEL_DNS_TIMEOUT,
        tokio::task::spawn_blocking(move || (owned.as_str(), 443u16).to_socket_addrs().ok()),
    )
    .await;
    match res {
        Ok(Ok(Some(addrs))) => addrs
            .filter_map(|addr| match addr.ip() {
                std::net::IpAddr::V4(v4) => Some(v4),
                std::net::IpAddr::V6(_) => None,
            })
            .take(4)
            .collect(),
        _ => Vec::new(),
    }
}

/// 用真实解析器（物理出口）预解析全部节点域名；IP 直填。
/// 去重后并发解析，单域名 4s 超时：DNS 不可达时启动也不能被拖死（R13 实测
/// 阻塞式解析可挂起启动流程两分钟以上，导致默认路由接管未完成）。
///
/// 命中 [`dns_cache`] 的域名直接采用落盘结果，只对缺失项发起 DoH 查询：
/// 常规冷启动因此省掉整轮解析，新增节点仍能即时补上。
#[cfg(windows)]
async fn resolve_node_hosts(
    context: &Arc<AppContext>,
) -> (
    std::collections::HashMap<String, Vec<std::net::Ipv4Addr>>,
    Vec<String>,
) {
    use std::net::Ipv4Addr;
    let mut overrides: std::collections::HashMap<String, Vec<Ipv4Addr>> =
        std::collections::HashMap::new();
    let mut ips: Vec<String> = Vec::new();
    let mut domains: Vec<String> = Vec::new();
    for (_, host_port) in context.router().probe_targets() {
        let host = host_port
            .rsplit_once(':')
            .map_or(host_port.as_str(), |(h, _)| h)
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_owned();
        if let Ok(ip) = host.parse::<Ipv4Addr>() {
            overrides.entry(host.clone()).or_default().push(ip);
            if !ips.contains(&host) {
                ips.push(host);
            }
            continue;
        }
        if !domains.contains(&host) {
            domains.push(host);
        }
    }
    // 面板域名与节点同批解析：它们也要下发 /32 排除路由，不并入缓存的话
    // 每次启动都要重新 DoH（实测 1.1s）。
    for host in PANEL_HOSTS {
        let owned = host.to_owned();
        if !domains.contains(&owned) {
            domains.push(owned);
        }
    }

    // 先吃缓存：命中项直接进 overrides / 排除路由，不再等 DoH。
    let cached = dns_cache::load_fresh();
    let mut need_resolve: Vec<String> = Vec::new();
    for host in &domains {
        // 缓存键统一小写（写入侧也是），否则大小写混写的域名永远穿透到实时解析。
        let key = host.to_ascii_lowercase();
        match cached.as_ref().and_then(|map| map.get(&key)) {
            Some(addrs) if !addrs.is_empty() => {
                ips.extend(addrs.iter().map(ToString::to_string));
                overrides.insert(key, addrs.clone());
            }
            _ => need_resolve.push(host.clone()),
        }
    }
    if need_resolve.is_empty() {
        if !domains.is_empty() {
            tracing::info!(hosts = domains.len(), "tun: node dns cache hit");
        }
        ips.sort_unstable();
        ips.dedup();
        return (overrides, ips);
    }

    let mut futs = Vec::new();
    for host in &need_resolve {
        let resolver = context.resolver();
        let host = host.clone();
        let is_panel = is_panel_host(&host);
        futs.push(async move {
            let started = std::time::Instant::now();
            // 面板域名 1s、节点域名 4s：前者只影响排除路由与 overrides，
            // 不该让整个启动等满 DoH 超时。
            let budget = if is_panel {
                PANEL_DNS_TIMEOUT
            } else {
                NODE_DNS_TIMEOUT
            };
            let (answers, source) =
                match tokio::time::timeout(budget, resolver.resolve_a(&host)).await {
                    Ok(r) => {
                        let addrs: Vec<Ipv4Addr> = r
                            .answers
                            .iter()
                            .filter_map(|a| a.parse::<Ipv4Addr>().ok())
                            .take(4)
                            .collect();
                        (addrs, "doh")
                    }
                    // 只有面板域名值得再试一次系统 DNS：节点域名超时说明
                    // DoH 上游不可用，换系统 DNS 也大概率不通，省掉这次等待。
                    Err(_) if is_panel => (system_resolve_v4(&host).await, "system"),
                    Err(_) => (Vec::new(), "timeout"),
                };
            let dur_ms = started.elapsed().as_millis() as u64;
            (host, answers, dur_ms, source)
        });
    }
    let results = futures::future::join_all(futs).await;
    let mut fresh: std::collections::HashMap<String, Vec<Ipv4Addr>> =
        std::collections::HashMap::new();
    for (host, answers, dur_ms, source) in results {
        if answers.is_empty() {
            tracing::warn!(%host, source, dur_ms, "tun: resolve failed before route hijack");
            continue;
        }
        tracing::info!(
            %host,
            source,
            dur_ms,
            addrs = answers.len(),
            "tun: resolved before route hijack"
        );
        ips.extend(answers.iter().map(ToString::to_string));
        overrides.insert(host.to_ascii_lowercase(), answers.clone());
        fresh.insert(host.to_ascii_lowercase(), answers);
    }
    // 合并写回：保留本次启动未涉及、但仍在缓存里的域名，避免订阅切换时丢条目。
    if !fresh.is_empty() {
        let mut merged = cached.unwrap_or_default();
        merged.extend(fresh);
        dns_cache::store(&merged);
    }
    ips.sort_unstable();
    ips.dedup();
    (overrides, ips)
}

/// Android TUN 运行时：VpnService 负责地址/路由/DNS，Rust 持有 detachFd 后的 fd。
#[cfg(target_os = "android")]
pub struct FdTunRuntime {
    stop_tx: broadcast::Sender<()>,
    tasks: Vec<JoinHandle<()>>,
    stack_thread: Option<std::thread::JoinHandle<()>>,
    stack: Arc<Stack>,
    inflight: Inflight,
    sessions: flow::UdpSessions,
    writer: Arc<device::FdWriter>,
    rx_stop: Arc<std::sync::atomic::AtomicBool>,
    rx_wake: device::RxWake,
    rx_thread: Option<std::thread::JoinHandle<()>>,
}

#[cfg(target_os = "android")]
impl FdTunRuntime {
    /// 接管 VpnService 的 TUN fd，启动用户态栈与 TCP/UDP 分发。
    ///
    /// fd 所有权在 `TunDevice::new` 后归本运行时；`stop` 释放最后一个
    /// `Arc<FdWriter>` 时关闭。
    pub async fn start(context: Arc<AppContext>, fd: std::os::fd::RawFd) -> Result<Self> {
        let (signal_tx, signal_rx) = std_mpsc::channel();
        let rx_stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let device = TunDevice::new(fd).map_err(|e| anyhow::anyhow!("tun fd wrap: {e}"))?;
        let writer = device.writer();
        let (rx_thread, rx_wake) = device::spawn_rx(
            Arc::clone(&writer),
            signal_tx.clone(),
            netcfg::mtu(),
            Arc::clone(&rx_stop),
        )
        .map_err(|e| anyhow::anyhow!("tun rx thread: {e}"))?;
        let (stack, stack_thread) = Stack::new(device, signal_rx, signal_tx, Arc::clone(&writer));
        let stack = Arc::new(stack);
        let (stop_tx, _) = broadcast::channel(8);
        let dns = Arc::new(DnsServer::new(Arc::clone(&context)));
        let sessions = flow::new_sessions();
        let inflight = Inflight::default();
        let mut tasks = Vec::new();

        // TCP 接受循环。
        {
            let stack = Arc::clone(&stack);
            let context = Arc::clone(&context);
            let inflight = inflight.clone();
            let conn_stop = stop_tx.clone();
            let mut stop = stop_tx.subscribe();
            tasks.push(tokio::spawn(async move {
                loop {
                    tokio::select! {
                        _ = stop.recv() => break,
                        stream = stack.next_tcp() => match stream {
                            Some(stream) => {
                                let ctx = Arc::clone(&context);
                                let guard = inflight.enter();
                                let mut stop_rx = conn_stop.subscribe();
                                tokio::spawn(async move {
                                    let _guard = guard;
                                    tokio::select! {
                                        _ = stop_rx.recv() => {}
                                        () = flow::handle_tcp(ctx, stream) => {}
                                    }
                                });
                            }
                            None => break,
                        },
                    }
                }
            }));
        }
        // UDP 分发循环（DNS 内联处理，其余走共享会话层）。
        {
            let stack = Arc::clone(&stack);
            let context = Arc::clone(&context);
            let dns = Arc::clone(&dns);
            let sessions = Arc::clone(&sessions);
            let inflight = inflight.clone();
            let udp_stop = stop_tx.clone();
            let permits = Arc::new(tokio::sync::Semaphore::new(64));
            let mut stop = stop_tx.subscribe();
            tasks.push(tokio::spawn(async move {
                loop {
                    tokio::select! {
                        _ = stop.recv() => break,
                        dgram = stack.next_udp() => match dgram {
                            Some(dgram) => {
                                let Ok(permit) = Arc::clone(&permits).try_acquire_owned() else {
                                    continue;
                                };
                                let ctx = Arc::clone(&context);
                                let injector = stack.injector();
                                let dns = Arc::clone(&dns);
                                let sessions = Arc::clone(&sessions);
                                let guard = inflight.enter();
                                let mut stop_rx = udp_stop.subscribe();
                                tokio::spawn(async move {
                                    let _guard = guard;
                                    let _permit = permit;
                                    tokio::select! {
                                        _ = stop_rx.recv() => {}
                                        () = flow::handle_udp(ctx, injector, dns, sessions, dgram) => {}
                                    }
                                });
                            }
                            None => break,
                        },
                    }
                }
            }));
        }
        tracing::info!("tun: android fd stack started");
        Ok(Self {
            stop_tx,
            tasks,
            stack_thread: Some(stack_thread),
            stack,
            inflight,
            sessions,
            writer,
            rx_stop,
            rx_wake,
            rx_thread: Some(rx_thread),
        })
    }

    /// 物理网络切换：清空 UDP 会话，让旧网络上的会话任务尽快退出；
    /// fake-ip 映射与 TUN 本身保留（见 `resetNetwork` 调用方）。
    pub async fn reset_network(&self) {
        self.sessions.clear().await;
    }

    /// 停止：停任务→清 UDP 会话→停栈→关 fd→等读线程退出（幂等）。
    pub async fn stop(mut self) {
        let _ = self.stop_tx.send(());
        for t in self.tasks.drain(..) {
            t.abort();
        }
        self.sessions.clear().await;
        self.inflight
            .wait_idle(std::time::Duration::from_secs(2))
            .await;
        self.stack.shutdown();
        if let Some(t) = self.stack_thread.take() {
            let _ = tokio::time::timeout(
                std::time::Duration::from_secs(2),
                tokio::task::spawn_blocking(move || {
                    let _ = t.join();
                }),
            )
            .await;
        }
        // 先让读线程退出（它自持 writer 的 Arc，关 fd 无法唤醒阻塞读）：
        // 置停止标志并写 eventfd，poll 立即返回；rx 线程结束后本函数返回，
        // self 的 Drop 释放 stack/writer 并关闭 fd。
        self.rx_stop
            .store(true, std::sync::atomic::Ordering::Release);
        self.rx_wake.signal();
        if let Some(t) = self.rx_thread.take() {
            let _ = tokio::time::timeout(
                std::time::Duration::from_secs(2),
                tokio::task::spawn_blocking(move || {
                    let _ = t.join();
                }),
            )
            .await;
        }
        tracing::info!("tun: android fd stack stopped");
    }
}

#[cfg(target_os = "android")]
impl Drop for FdTunRuntime {
    /// 兜底：正常路径都走 `stop().await`；若调用方 panic 导致直接 drop，
    /// 至少唤醒并回收读线程，避免 eventfd 被线程持有的 Arc 永久保活。
    fn drop(&mut self) {
        if self.rx_thread.is_some() {
            tracing::error!("tun: android runtime dropped without stop(); stopping rx thread");
            self.rx_stop
                .store(true, std::sync::atomic::Ordering::Release);
            self.rx_wake.signal();
            if let Some(t) = self.rx_thread.take() {
                let _ = t.join();
            }
        }
    }
}
