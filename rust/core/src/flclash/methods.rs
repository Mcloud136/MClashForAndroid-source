//! FlClash 兼容层：方法分发与数据面桥接。
//!
//! 把 FlClash `area.verb` 方法映射到 client-core 既有数据面（router/metrics/tracker/health）。
//! 数据面仍只拨 vless+ws；shareLink 编解码、代理/过滤器结构校验已补齐，mitm/ruleSet 不做。
//!
//! 状态：`CompatState` 持有 home-dir、初始化标志、当前配置路径、监听句柄、
//! 路由 epoch/version（供 route.watch）、日志开关、事件通道。

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde_json::{Value, json};
use tokio::io::AsyncReadExt;
use tokio::sync::{Mutex, OnceCell, broadcast};

use client_panel::controller::PanelController;
use client_panel::error::{Error as PanelError, PanelErrorCategory};

use crate::context::AppContext;
use crate::dns::FakeIp;
use crate::geo::GeoData;
use crate::health;
use crate::router::Router;
use crate::{procinfo, tracker};

use super::profile;
use super::transport::Event;
use super::{filter_validate, proxy_validate, share_link};

/// 兼容层共享状态。
pub struct CompatState {
    /// core.init 设定的 home-dir（FlClash 数据目录）。
    pub home_dir: Mutex<Option<PathBuf>>,
    /// core.init 是否已调用。
    pub initialized: AtomicBool,
    /// 当前生效的订阅 YAML 路径（config.setup base.path）。
    pub config_path: Mutex<Option<PathBuf>>,
    /// 数据面上下文（config.setup 后构建）。
    pub context: Mutex<Option<Arc<AppContext>>>,
    /// geo 数据（启动时加载，geo.update 原子替换，跨重载复用）。
    pub geo: arc_swap::ArcSwap<GeoData>,
    /// 路由 epoch（core.init/config.setup 递增）。
    pub core_epoch: AtomicU64,
    /// 路由 version（选路/健康变化递增）。
    pub route_version: AtomicU64,
    /// 日志事件开关（log.start/stop）。
    pub log_enabled: AtomicBool,
    /// 监听是否运行（listener.start/stop）。
    pub listening: AtomicBool,
    /// listener.stop 代际序号：作废仍在等 context 的 listener.start（autoRun 竞态）。
    pub stop_seq: AtomicU64,
    /// TUN 开关（config.setup overlay tun.enable）。
    pub tun_enable: AtomicBool,
    /// TUN 运行时（listener 启停联动）。
    pub tun_runtime: Mutex<Option<crate::tun::TunRuntime>>,
    /// 事件广播（methods → 写帧任务）。
    pub events: broadcast::Sender<Event>,
    /// 监听任务句柄（stop 时 abort）。
    pub listener_task: Mutex<Option<tokio::task::JoinHandle<()>>>,
    /// 混合端口（config.setup/update 设定）。
    pub mixed_port: Mutex<u16>,
    /// TUN 运行期间面板请求要走的本地代理端口（0 = 直连）。
    ///
    /// 只在 TUN 真正接管默认路由时置位。面板请求随后走 `127.0.0.1:<port>`，
    /// 与 Clash Verge Rev 的 `self_proxy = Localhost`、FlClash 的
    /// `findProxyForReader` 同一思路：loopback 不会被 TUN 抓，控制面就不会
    /// 被自己的隧道接管；同时显式设置代理会让 reqwest 不再读环境变量代理。
    pub panel_proxy_port: Arc<AtomicU16>,
    /// 出站模式缓存（rule/global/direct）。
    pub allow_lan: AtomicBool,
    /// 速率采样（traffic.current 用）。
    pub rate_sample: Mutex<(std::time::Instant, u64, u64)>,
    /// 默认测速 URL（config.setup options.test-url）。
    pub test_url: Mutex<String>,
    /// geox-url 覆写（config.setup/update 的 geox-url，geo.update 下载源）。
    pub geo_urls: Mutex<std::collections::HashMap<String, String>>,
    /// 进行中的 geo.update（type → 去重，同 Go claimGeoUpdate）。
    pub geo_updating: Mutex<std::collections::HashSet<String>>,
    /// 面板控制面（auth-only，首次 panel.* 调用时惰性构造；数据面测试不触发）。
    pub panel: OnceCell<PanelController>,
}

impl CompatState {
    pub fn new(geo: Arc<GeoData>) -> Arc<Self> {
        let (events, _) = broadcast::channel(256);
        Arc::new(Self {
            home_dir: Mutex::new(None),
            initialized: AtomicBool::new(false),
            config_path: Mutex::new(None),
            context: Mutex::new(None),
            geo: arc_swap::ArcSwap::from(geo),
            core_epoch: AtomicU64::new(0),
            route_version: AtomicU64::new(0),
            log_enabled: AtomicBool::new(false),
            listening: AtomicBool::new(false),
            stop_seq: AtomicU64::new(0),
            tun_enable: AtomicBool::new(false),
            tun_runtime: Mutex::new(None),
            events,
            listener_task: Mutex::new(None),
            mixed_port: Mutex::new(7890),
            panel_proxy_port: Arc::new(AtomicU16::new(0)),
            allow_lan: AtomicBool::new(false),
            rate_sample: Mutex::new((std::time::Instant::now(), 0, 0)),
            test_url: Mutex::new("https://1.1.1.1/cdn-cgi/trace".to_owned()),
            geo_urls: Mutex::new(std::collections::HashMap::new()),
            geo_updating: Mutex::new(std::collections::HashSet::new()),
            panel: OnceCell::new(),
        })
    }

    /// 面板控制面（惰性构造）：首次 panel.* 调用时建立 auth-only 门面。
    async fn panel(&self) -> Result<&PanelController, String> {
        let port = Arc::clone(&self.panel_proxy_port);
        self.panel
            .get_or_try_init(|| async move {
                // 端口每次请求现读：TUN 启停或用户改端口都不会留下过期绑定。
                let provider: client_panel::client::ProxyPortFn =
                    Arc::new(move || match port.load(Ordering::Acquire) {
                        0 => None,
                        p => Some(p),
                    });
                PanelController::new_auth_only_with_proxy_port(Some(provider)).map_err(panel_error)
            })
            .await
    }

    /// 推送一条事件（满时丢弃最旧，不阻塞数据面）。
    pub fn emit(&self, kind: &str, data: Value) {
        let _ = self.events.send(Event::new(kind, data));
    }

    /// 递增路由 version 并推送 routeChanged。
    pub fn bump_route(&self) {
        let version = self.route_version.fetch_add(1, Ordering::Relaxed) + 1;
        let epoch = self.core_epoch.load(Ordering::Relaxed);
        self.emit(
            "routeChanged",
            json!({"core-epoch": epoch, "route-version": version}),
        );
    }

    fn route_state(&self) -> Value {
        json!({
            "core-epoch": self.core_epoch.load(Ordering::Relaxed),
            "route-version": self.route_version.load(Ordering::Relaxed),
        })
    }
}

/// 方法分发入口。返回 FlClash MethodResponse 的 result/error。
pub async fn dispatch(
    state: &Arc<CompatState>,
    method: &str,
    args: Value,
) -> Result<Value, String> {
    match method {
        "core.init" => core_init(state, args).await,
        "core.initialized" => Ok(json!(state.initialized.load(Ordering::Relaxed))),
        "core.gc" => {
            // Rust 无 Go 式 GC；返回 null（command）。
            Ok(Value::Null)
        }
        "core.memory" => core_memory(state).await,
        "config.setup" => config_setup(state, args).await,
        "config.update" => config_update(state, args).await,
        "config.validate" => config_validate(args),
        "config.decrypt" => config_decrypt(args),
        "config.read" => config_read(args),
        "profile.base" => profile_base(args),
        "profile.outbounds" => profile_outbounds(args),
        "profile.build" => profile_build(args),
        "profile.clearEffect" => profile_clear_effect(state, args).await,
        "capability.injectSecrets" | "inject_capability_secrets" => {
            capability_inject_secrets(state, args).await
        }
        "metrics.connection" => metrics_connection(state).await,
        "metrics.setNetworkContext" => metrics_set_network_context(state, args).await,
        "proxy.list" => proxy_list(state).await,
        "proxy.select" => proxy_select(state, args).await,
        "proxy.testDelay" => proxy_test_delay(state, args).await,
        "proxy.definition" => proxy_definition(state, args).await,
        "proxy.validate" => proxy_validate(args),
        "proxy.convert" => proxy_convert(args),
        "shareLink.encode" => share_link_encode(args),
        "shareLink.decode" => share_link_decode(args),
        "filter.validate" => filter_validate(args),
        "provider.list" => Ok(json!([])),
        "provider.get" => Ok(Value::Null),
        "traffic.current" => traffic_current(state, args).await,
        "traffic.total" => traffic_total(state, args).await,
        "traffic.reset" => traffic_reset(state).await,
        "connection.list" => connection_list(state).await,
        "connection.count" => connection_count(state).await,
        "connection.close" => connection_close(state, args).await,
        "connection.closeAll" => connection_close_all(state).await,
        // Go handleResetConnections 仅重置 resolver 的池化 DNS 连接；
        // client-core 每次解析新建 UDP socket、无池可重置，忠实 no-op。
        "connection.reset" => Ok(Value::Null),
        // Go dns.ClearAll / handleNetworkChanged 清 mihomo 的 TTL 缓存；
        // 这里真清解析器缓存（fake-ip 池须跨重载保留，不在清理范围）。
        "dns.clearCache" | "network.changed" => {
            if let Some(ctx) = state.context.lock().await.as_ref() {
                ctx.resolver().clear_cache();
            }
            // 网络切换（Wi-Fi/有线/VPN）：重探物理出口并刷新防回环绑定，
            // 避免继续绑在已消失的接口/地址上（R10 的 10065 根因）。
            // 探测内部会起 PowerShell（数百 ms），放到阻塞线程池，别占 async worker。
            if state.tun_runtime.lock().await.is_some() {
                let _ = tokio::task::spawn_blocking(crate::tun::refresh_physical_egress).await;
            }
            Ok(Value::Null)
        }
        "log.start" => {
            state.log_enabled.store(true, Ordering::Relaxed);
            Ok(Value::Null)
        }
        "log.stop" => {
            state.log_enabled.store(false, Ordering::Relaxed);
            Ok(Value::Null)
        }
        "listener.start" => listener_start(state).await,
        "listener.stop" => listener_stop(state).await,
        "route.watch" => route_watch(state, args).await,
        "route.check" => route_check(state, args).await,
        "probe.outboundIp" => probe_outbound_ip(state, args).await,
        "probe.services" => probe_services(state, args).await,
        "geo.update" => geo_update(state, args).await,
        "panel.login" => panel_login(state, args).await,
        "panel.autoLogin" => panel_auto_login(state).await,
        "panel.hasSavedCredential" => panel_has_saved_credential(state).await,
        "panel.logout" => panel_logout(state).await,
        "panel.info" => panel_info(state).await,
        "panel.getSubscribe" => panel_get_subscribe(state).await,
        "panel.changePassword" => panel_change_password(state, args).await,
        "panel.resetSubscribe" => panel_reset_subscribe(state).await,
        _ => {
            tracing::warn!(method = %method, "flclash unknown method");
            Err(format!("not_implemented:{method}"))
        }
    }
}

/// 面板错误 → RPC 错误字符串（"panel_<分类>:<原文>"，mod.rs 按 ':' 拆分透传）。
fn panel_error(e: PanelError) -> String {
    let code = match e.panel_category() {
        Some(PanelErrorCategory::Network) => "panel_network",
        Some(PanelErrorCategory::BadCredentials) => "panel_bad_credentials",
        Some(PanelErrorCategory::Expired) => "panel_expired",
        Some(PanelErrorCategory::Locked) => "panel_locked",
        Some(PanelErrorCategory::Gateway) => "panel_gateway",
        Some(PanelErrorCategory::Server) => "panel_server",
        // 传输/IO/JSON/凭据库等非业务错误：HTTP 归网络，其余归服务端。
        None => match &e {
            PanelError::Http(_) => "panel_network",
            _ => "panel_server",
        },
    };
    format!("{code}:{e}")
}

/// 脱敏视图序列化为 JSON（序列化失败归服务端错误）。
fn panel_json<T: serde::Serialize>(view: T) -> Result<Value, String> {
    serde_json::to_value(view).map_err(|e| format!("panel_server:{e}"))
}

/// panel.login：密码仅入 Rust；remember-me 开→写 keyring，关→清旧凭据。
async fn panel_login(state: &Arc<CompatState>, args: Value) -> Result<Value, String> {
    let email = args
        .get("email")
        .and_then(Value::as_str)
        .ok_or("missing email")?;
    let password = args
        .get("password")
        .and_then(Value::as_str)
        .ok_or("missing password")?;
    let remember_me = args
        .get("remember-me")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let view = state
        .panel()
        .await?
        .login(email, password, remember_me)
        .await
        .map_err(panel_error)?;
    panel_json(view)
}

/// panel.autoLogin：Rust 读 keyring 静默登录；无凭据→panel_no_credential（密码不出 Rust）。
async fn panel_auto_login(state: &Arc<CompatState>) -> Result<Value, String> {
    match state
        .panel()
        .await?
        .auto_login()
        .await
        .map_err(panel_error)?
    {
        Some(view) => panel_json(view),
        None => Err("panel_no_credential:无已保存凭据".to_owned()),
    }
}

/// panel.hasSavedCredential：{has}（lastEmail 由 Dart prefs 提供，见 P2）。
async fn panel_has_saved_credential(state: &Arc<CompatState>) -> Result<Value, String> {
    let has = state
        .panel()
        .await?
        .has_saved_credential()
        .map_err(panel_error)?;
    Ok(json!({ "has": has }))
}

/// panel.logout：仅清本地会话＋keyring（不调服务端 logout）。
async fn panel_logout(state: &Arc<CompatState>) -> Result<Value, String> {
    state.panel().await?.logout().await.map_err(panel_error)?;
    Ok(json!(true))
}

/// panel.info：刷新完整账户视图（并发 info＋getSubscribe）。
async fn panel_info(state: &Arc<CompatState>) -> Result<Value, String> {
    let view = state.panel().await?.info().await.map_err(panel_error)?;
    panel_json(view)
}

/// panel.getSubscribe：{email, subscribeUrl, account}（URL 禁展示禁日志）。
async fn panel_get_subscribe(state: &Arc<CompatState>) -> Result<Value, String> {
    let view = state
        .panel()
        .await?
        .get_subscribe()
        .await
        .map_err(panel_error)?;
    panel_json(view)
}

/// panel.changePassword：成功后清会话＋按 rememberMe 更新 keyring（不自动重登）。
async fn panel_change_password(state: &Arc<CompatState>, args: Value) -> Result<Value, String> {
    let old = args
        .get("old-password")
        .and_then(Value::as_str)
        .ok_or("missing old-password")?;
    let new = args
        .get("new-password")
        .and_then(Value::as_str)
        .ok_or("missing new-password")?;
    state
        .panel()
        .await?
        .change_password(old, new)
        .await
        .map_err(panel_error)?;
    Ok(json!(true))
}

/// panel.resetSubscribe：{subscribeUrl}（resetSecurity 裸字符串新 URL，Rust 不缓存）。
async fn panel_reset_subscribe(state: &Arc<CompatState>) -> Result<Value, String> {
    let view = state
        .panel()
        .await?
        .reset_subscribe()
        .await
        .map_err(panel_error)?;
    panel_json(view)
}

async fn core_init(state: &Arc<CompatState>, args: Value) -> Result<Value, String> {
    let home = args
        .get("home-dir")
        .and_then(Value::as_str)
        .ok_or("missing home-dir")?;
    let home = PathBuf::from(home);
    *state.home_dir.lock().await = Some(home.clone());
    // ECH 配置落盘缓存：home/cache/ech-cache.json，内核重启后免重拉。
    crate::ech::set_cache_dir(home.join("cache"));
    crate::ech::load_disk_cache();
    state.initialized.store(true, Ordering::Relaxed);
    state.core_epoch.fetch_add(1, Ordering::Relaxed);
    Ok(Value::Null)
}

async fn core_memory(state: &Arc<CompatState>) -> Result<Value, String> {
    let rss = procinfo::rss_bytes();
    // Rust 无 Go heap 细分；用 RSS 填充 rss，其余置 0（Dart 仅显示 rss/total）。
    let _ = state;
    Ok(json!({
        "rss": rss,
        "heap-inuse": 0,
        "heap-idle": 0,
        "stack-inuse": 0,
        "runtime-other": 0,
    }))
}

/// config.setup：解析 base.path YAML + overlay → 构建路由器 → 替换上下文 → 启动监听。
async fn config_setup(state: &Arc<CompatState>, args: Value) -> Result<Value, String> {
    if !state.initialized.load(Ordering::Relaxed) {
        return Err("not_initialized".to_owned());
    }
    let base = args.get("base");
    let path = base
        .and_then(|b| b.get("path"))
        .and_then(Value::as_str)
        .ok_or("missing base.path")?;
    let overlay = base
        .and_then(|b| b.get("overlay"))
        .and_then(Value::as_str)
        .unwrap_or("");

    // 读订阅 YAML，合并 overlay 的 mixed-port/mode/allow-lan 等顶层覆写。
    let bytes = std::fs::read(path).map_err(|e| format!("read profile: {e}"))?;
    let mut parsed = profile::parse_yaml(&bytes).map_err(|e| format!("parse profile: {e}"))?;
    let secrets = parsed
        .profile
        .take_capability_secrets()
        .map_err(|e| format!("config_rejected:{e}"))?;
    if parsed.skipped > 0 {
        tracing::info!(
            skipped = parsed.skipped,
            "flclash: skipped non-vless+ws nodes"
        );
    }

    // overlay 是宿主生成的 YAML（含 mixed-port/mode/allow-lan/log-level 等）。
    let mut mixed_port = *state.mixed_port.lock().await;
    let mut mode = crate::contract::OutboundMode::Rule;
    let mut pending_sniffer: Option<crate::sniffer::Config> = None;
    let mut pending_dns: Option<crate::resolver::Config> = None;
    if !overlay.is_empty()
        && let Ok(ov) = serde_yaml_ng::from_str::<serde_yaml_ng::Value>(overlay)
        && let Some(map) = ov.as_mapping()
    {
        if let Some(raw) = map.get("mixed-port").and_then(|v| v.as_u64()) {
            // overlay 由宿主生成，非法值不该让整次 setup 失败，但必须留痕：
            // 静默保留旧端口会让 GUI 以为设置已生效。
            match u16::try_from(raw) {
                Ok(p) => mixed_port = p,
                Err(_) => tracing::warn!(
                    port = raw,
                    "overlay mixed-port out of range; keeping previous"
                ),
            }
        }
        if let Some(m) = map.get("mode").and_then(|v| v.as_str()) {
            mode = match m {
                "global" => crate::contract::OutboundMode::Global,
                "direct" => crate::contract::OutboundMode::Direct,
                _ => crate::contract::OutboundMode::Rule,
            };
        }
        if let Some(lan) = map.get("allow-lan").and_then(|v| v.as_bool()) {
            state.allow_lan.store(lan, Ordering::Relaxed);
        }
        if let Some(tun) = map.get("tun").and_then(|v| v.as_mapping())
            && let Some(enable) = tun.get("enable").and_then(|v| v.as_bool())
        {
            state.tun_enable.store(enable, Ordering::Relaxed);
        }
        if let Some(urls) = map.get("geox-url").and_then(|v| v.as_mapping()) {
            let mut guard = state.geo_urls.lock().await;
            for (kind, url) in urls {
                if let (Some(kind), Some(url)) = (kind.as_str(), url.as_str())
                    && !url.is_empty()
                {
                    guard.insert(kind.to_ascii_lowercase(), url.to_owned());
                }
            }
        }
        if let Some(sniffer) = map.get("sniffer") {
            pending_sniffer = Some(crate::sniffer::Config::from_yaml(sniffer));
        }
        if let Some(dns) = map.get("dns") {
            pending_dns = Some(crate::resolver::Config::from_yaml(dns));
        }
    }
    *state.mixed_port.lock().await = mixed_port;

    // selected-map：组名 → 成员名。
    let selected_map = args.get("selected-map").and_then(Value::as_object);

    // options.test-url。
    if let Some(url) = args
        .get("options")
        .and_then(|o| o.get("test-url"))
        .and_then(Value::as_str)
        && !url.is_empty()
    {
        *state.test_url.lock().await = url.to_owned();
    }

    // 构建路由器。
    let router = Router::from_profile(parsed.profile, state.geo.load_full())
        .map_err(|e| format!("config_rejected:{e}"))?;
    router.set_outbound_mode(mode);
    if let Some(map) = selected_map {
        for (group, node) in map {
            if let Some(node) = node.as_str() {
                let _ = router.set_selection(group, Some(node));
            }
        }
    }

    // 替换/创建上下文。
    let context = {
        let mut guard = state.context.lock().await;
        match guard.as_ref() {
            Some(existing) => {
                existing
                    .capability_secrets
                    .replace(secrets)
                    .map_err(|e| format!("config_rejected:{e}"))?;
                existing.replace_router(router);
                Arc::clone(existing)
            }
            None => {
                let ctx = AppContext::new(router, Arc::new(FakeIp::default()));
                ctx.capability_secrets
                    .replace(secrets)
                    .map_err(|e| format!("config_rejected:{e}"))?;
                *guard = Some(Arc::clone(&ctx));
                ctx
            }
        }
    };

    *state.config_path.lock().await = Some(PathBuf::from(path));
    if let Some(sniffer) = pending_sniffer {
        context.set_sniffer_config(sniffer);
    }
    if let Some(dns) = pending_dns {
        context.set_resolver(crate::resolver::Resolver::new(dns, state.geo.load_full()));
    }
    state.core_epoch.fetch_add(1, Ordering::Relaxed);
    state.bump_route();

    // 启动数据面事件桥接（request/dns → FlClash message 帧）+ 1s 流量增量推送。
    spawn_event_bridge(state, &context);

    // 宿主关闭（listener.stop）期间应用新配置只替换路由器，不擅自启动监听；
    // 仅当监听已在运行时幂等确保，启动时机交由 listener.start（点击启动）。
    if state.listening.load(Ordering::Relaxed) {
        start_listener_inner(state, &context, mixed_port).await?;
        if let Err(e) = sync_tun(state, &context).await {
            tracing::warn!(%e, "tun sync after config.setup failed");
        }
    }

    Ok(Value::Null)
}

/// 桥接数据面事件到 FlClash 事件通道，并周期推送 requestTraffic。
fn spawn_event_bridge(state: &Arc<CompatState>, context: &Arc<AppContext>) {
    // request / dns 事件转发。
    let mut sub = context.subscribe();
    let st = Arc::clone(state);
    tokio::spawn(async move {
        while let Ok(ev) = sub.recv().await {
            st.emit(ev.kind, ev.data);
        }
    });
    // 1s requestTraffic：活跃连接的字节增量（Dart Requests.updateTraffic）。
    let st = Arc::clone(state);
    let ctx = Arc::clone(context);
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(Duration::from_secs(1));
        ticker.tick().await;
        let mut last: std::collections::HashMap<u64, (u64, u64)> = std::collections::HashMap::new();
        loop {
            ticker.tick().await;
            let views = ctx.tracker.snapshot();
            let mut changed = Vec::new();
            let mut current = std::collections::HashMap::new();
            for v in &views {
                current.insert(v.id, (v.up, v.down));
                let prev = last.get(&v.id).copied().unwrap_or((0, 0));
                if v.up != prev.0 || v.down != prev.1 {
                    changed
                        .push(json!({"id": v.id.to_string(), "upload": v.up, "download": v.down}));
                }
            }
            last = current;
            if !changed.is_empty() {
                st.emit("requestTraffic", Value::Array(changed));
            }
        }
    });
}

async fn config_update(state: &Arc<CompatState>, args: Value) -> Result<Value, String> {
    if let Some(mode) = args.get("mode").and_then(Value::as_str) {
        let m = match mode {
            "global" => crate::contract::OutboundMode::Global,
            "direct" => crate::contract::OutboundMode::Direct,
            _ => crate::contract::OutboundMode::Rule,
        };
        if let Some(ctx) = state.context.lock().await.as_ref() {
            ctx.router().set_outbound_mode(m);
        }
        state.bump_route();
    }
    if let Some(raw) = args.get("mixed-port").and_then(Value::as_u64) {
        // 不做 `as u16`：65536 会被截成 0，进而 bind 到随机端口，GUI 显示与实际
        // 监听不一致，全网连不上却只有一行 info 日志可查。
        let port = u16::try_from(raw).map_err(|_| format!("mixed-port out of range: {raw}"))?;
        let changed = {
            let mut guard = state.mixed_port.lock().await;
            let changed = *guard != port;
            *guard = port;
            // TUN 正在接管时，面板请求的代理端口要跟着改，否则会指向旧端口。
            if state.panel_proxy_port.load(Ordering::Acquire) != 0 {
                state.panel_proxy_port.store(port, Ordering::Release);
            }
            changed
        };
        if changed && state.listening.load(Ordering::Relaxed) {
            // 端口变化：重启监听。
            let ctx = state.context.lock().await.clone();
            if let Some(ctx) = ctx {
                stop_listener_inner(state).await;
                start_listener_inner(state, &ctx, port).await?;
            }
        }
    }
    if let Some(lan) = args.get("allow-lan").and_then(Value::as_bool) {
        state.allow_lan.store(lan, Ordering::Relaxed);
    }
    if let Some(urls) = args.get("geox-url").and_then(Value::as_object) {
        let mut guard = state.geo_urls.lock().await;
        for (kind, url) in urls {
            if let Some(url) = url.as_str()
                && !url.is_empty()
            {
                guard.insert(kind.to_ascii_lowercase(), url.to_owned());
            }
        }
    }
    Ok(Value::Null)
}

fn config_validate(args: Value) -> Result<Value, String> {
    let path = args
        .get("path")
        .and_then(Value::as_str)
        .ok_or("missing path")?;
    let bytes = std::fs::read(path).map_err(|e| format!("read: {e}"))?;
    match profile::parse_yaml(&bytes) {
        Ok(_) => Ok(Value::Null),
        Err(e) => Ok(json!(e.to_string())),
    }
}

fn config_decrypt(args: Value) -> Result<Value, String> {
    let path = args
        .get("path")
        .and_then(Value::as_str)
        .ok_or("missing path")?;
    let secret_key = args
        .get("age-secret-key")
        .and_then(Value::as_str)
        .ok_or("missing age-secret-key")?;
    let bytes = std::fs::read(path).map_err(|e| format!("read: {e}"))?;
    let identities = parse_age_identities(secret_key)?;
    let decryptor = age::Decryptor::new(age::armor::ArmoredReader::new(bytes.as_slice()))
        .map_err(|e| format!("decrypt: {e}"))?;
    let identity_refs: Vec<&dyn age::Identity> = identities
        .iter()
        .map(|identity| identity as &dyn age::Identity)
        .collect();
    let mut reader = decryptor
        .decrypt(identity_refs.into_iter())
        .map_err(|e| format!("decrypt: {e}"))?;
    let mut plaintext = Vec::new();
    std::io::Read::read_to_end(&mut reader, &mut plaintext).map_err(|e| format!("decrypt: {e}"))?;
    let text = String::from_utf8(plaintext).map_err(|e| format!("decrypt: {e}"))?;
    Ok(json!(text))
}

fn parse_age_identities(secret_key: &str) -> Result<Vec<age::x25519::Identity>, String> {
    let mut identities = Vec::new();
    for line in secret_key.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if !line.to_ascii_uppercase().starts_with("AGE-SECRET-KEY-") {
            continue;
        }
        identities.push(
            line.parse::<age::x25519::Identity>()
                .map_err(|e| format!("age identity: {e}"))?,
        );
    }
    if identities.is_empty() {
        return Err("age identity: no AGE-SECRET-KEY found".to_owned());
    }
    Ok(identities)
}

fn proxy_validate(args: Value) -> Result<Value, String> {
    let proxies = args
        .get("proxies")
        .and_then(Value::as_array)
        .ok_or("missing proxies")?;
    if proxies.iter().any(|proxy| !proxy.is_object()) {
        return Err("invalid proxies".to_owned());
    }
    Ok(Value::Array(proxy_validate::validate(proxies)))
}

fn proxy_convert(args: Value) -> Result<Value, String> {
    let path = args
        .get("path")
        .and_then(Value::as_str)
        .ok_or("missing path")?;
    let bytes = std::fs::read(path).map_err(|e| format!("read: {e}"))?;
    Ok(Value::Array(share_link::convert_document(&bytes)))
}

fn share_link_encode(args: Value) -> Result<Value, String> {
    let proxies = args
        .get("proxies")
        .and_then(Value::as_array)
        .ok_or("missing proxies")?;
    if proxies.iter().any(|proxy| !proxy.is_object()) {
        return Err("invalid proxies".to_owned());
    }
    Ok(json!(share_link::encode_proxies(proxies)))
}

fn share_link_decode(args: Value) -> Result<Value, String> {
    let lines: Vec<String> = args
        .get("lines")
        .and_then(Value::as_array)
        .ok_or("missing lines")?
        .iter()
        .map(|line| {
            line.as_str()
                .map(ToOwned::to_owned)
                .ok_or_else(|| "invalid lines".to_owned())
        })
        .collect::<Result<_, _>>()?;
    let results = share_link::decode_lines(&lines);
    Ok(Value::Array(
        results.into_iter().map(Value::Array).collect(),
    ))
}

fn filter_validate(args: Value) -> Result<Value, String> {
    let filters: Vec<String> = args
        .get("filters")
        .and_then(Value::as_array)
        .ok_or("missing filters")?
        .iter()
        .map(|filter| {
            filter
                .as_str()
                .map(ToOwned::to_owned)
                .ok_or_else(|| "invalid filters".to_owned())
        })
        .collect::<Result<_, _>>()?;
    Ok(Value::Array(filter_validate::validate(&filters)))
}

fn config_read(args: Value) -> Result<Value, String> {
    let path = args
        .get("path")
        .and_then(Value::as_str)
        .ok_or("missing path")?;
    let bytes = std::fs::read(path).map_err(|e| format!("read: {e}"))?;
    let root: serde_yaml_ng::Value =
        serde_yaml_ng::from_slice(&bytes).map_err(|e| format!("parse: {e}"))?;
    // 转 JSON，rules 键改名 rule（Dart readConfig 期望）。
    let mut json_val = yaml_value_to_json(&root);
    strip_capability_secrets(&mut json_val);
    if let Some(obj) = json_val.as_object_mut()
        && let Some(rules) = obj.remove("rules")
    {
        obj.insert("rule".to_owned(), rules);
    }
    Ok(json_val)
}

fn yaml_value_to_json(value: &serde_yaml_ng::Value) -> Value {
    match value {
        serde_yaml_ng::Value::Null => Value::Null,
        serde_yaml_ng::Value::Bool(b) => Value::Bool(*b),
        serde_yaml_ng::Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                json!(i)
            } else if let Some(u) = n.as_u64() {
                json!(u)
            } else {
                json!(n.as_f64().unwrap_or(0.0))
            }
        }
        serde_yaml_ng::Value::String(s) => Value::String(s.clone()),
        serde_yaml_ng::Value::Sequence(seq) => {
            Value::Array(seq.iter().map(yaml_value_to_json).collect())
        }
        serde_yaml_ng::Value::Mapping(map) => {
            let mut obj = serde_json::Map::new();
            for (k, v) in map {
                if let Some(key) = k.as_str() {
                    obj.insert(key.to_owned(), yaml_value_to_json(v));
                }
            }
            Value::Object(obj)
        }
        serde_yaml_ng::Value::Tagged(t) => yaml_value_to_json(&t.value),
    }
}

fn strip_capability_secrets_yaml(value: &mut serde_yaml_ng::Value) {
    match value {
        serde_yaml_ng::Value::Mapping(map) => {
            if let Some(capability) = map
                .get_mut("capability")
                .and_then(serde_yaml_ng::Value::as_mapping_mut)
            {
                capability.remove("secret");
                for key in ["current", "previous"] {
                    if let Some(rotation) = capability
                        .get_mut(key)
                        .and_then(serde_yaml_ng::Value::as_mapping_mut)
                    {
                        rotation.remove("secret");
                    }
                }
            }
            for child in map.values_mut() {
                strip_capability_secrets_yaml(child);
            }
        }
        serde_yaml_ng::Value::Sequence(sequence) => {
            for child in sequence {
                strip_capability_secrets_yaml(child);
            }
        }
        _ => {}
    }
}

fn strip_capability_secrets(value: &mut Value) {
    let Some(object) = value.as_object_mut() else {
        return;
    };
    if let Some(capability) = object.get_mut("capability").and_then(Value::as_object_mut) {
        capability.remove("secret");
        for key in ["current", "previous"] {
            if let Some(rotation) = capability.get_mut(key).and_then(Value::as_object_mut) {
                rotation.remove("secret");
            }
        }
    }
    for child in object.values_mut() {
        strip_capability_secrets(child);
    }
}

async fn metrics_connection(state: &Arc<CompatState>) -> Result<Value, String> {
    let context = state
        .context
        .lock()
        .await
        .clone()
        .ok_or("core not configured")?;
    Ok(json!(context.metrics.connection_snapshot()))
}

async fn metrics_set_network_context(
    state: &Arc<CompatState>,
    args: Value,
) -> Result<Value, String> {
    let context = serde_json::from_value::<crate::metrics::NetworkContext>(args)
        .map_err(|_| "invalid network context".to_owned())?;
    let ctx = state
        .context
        .lock()
        .await
        .clone()
        .ok_or("core not configured")?;
    ctx.metrics.set_network_context(context);
    Ok(json!({ "updated": true }))
}

async fn capability_inject_secrets(state: &Arc<CompatState>, args: Value) -> Result<Value, String> {
    let inputs = serde_json::from_value::<Vec<crate::capability::SecretInput>>(
        args.get("secrets").cloned().ok_or("missing secrets")?,
    )
    .map_err(|_| "invalid capability secret snapshot".to_owned())?;
    let context = state
        .context
        .lock()
        .await
        .clone()
        .ok_or("core not configured")?;
    let count = context
        .capability_secrets
        .replace(inputs)
        .map_err(|_| "invalid capability secret snapshot".to_owned())?;
    Ok(json!({ "count": count }))
}

fn profile_base(args: Value) -> Result<Value, String> {
    let path = args
        .get("path")
        .and_then(Value::as_str)
        .ok_or("missing path")?;
    profile::profile_base(Path::new(path)).map_err(|e| e.to_string())
}

fn profile_outbounds(args: Value) -> Result<Value, String> {
    let path = args
        .get("path")
        .and_then(Value::as_str)
        .ok_or("missing path")?;
    profile::profile_outbounds(Path::new(path)).map_err(|e| e.to_string())
}

fn profile_build(args: Value) -> Result<Value, String> {
    // 合并 base.path + overlay 写临时 YAML，返回路径（预览用）。
    let path = args
        .get("path")
        .and_then(Value::as_str)
        .ok_or("missing path")?;
    let overlay = args.get("overlay").and_then(Value::as_str).unwrap_or("");
    let base_bytes = std::fs::read(path).map_err(|e| format!("read: {e}"))?;
    let mut root: serde_yaml_ng::Value =
        serde_yaml_ng::from_slice(&base_bytes).map_err(|e| format!("parse: {e}"))?;
    if !overlay.is_empty()
        && let Ok(ov) = serde_yaml_ng::from_str::<serde_yaml_ng::Value>(overlay)
        && let (Some(base_map), Some(ov_map)) = (root.as_mapping_mut(), ov.as_mapping())
    {
        for (k, v) in ov_map {
            // proxies/proxy-groups/sub-rules 保留 base；rules 追加；其余覆写。
            let key = k.as_str().unwrap_or("");
            if matches!(key, "proxies" | "proxy-groups" | "sub-rules") {
                continue;
            }
            base_map.insert(k.clone(), v.clone());
        }
    }
    strip_capability_secrets_yaml(&mut root);
    let merged = serde_yaml_ng::to_string(&root).map_err(|e| format!("encode: {e}"))?;
    let dir = std::env::temp_dir().join("flclash-compat");
    std::fs::create_dir_all(&dir).map_err(|e| format!("mkdir: {e}"))?;
    let out = dir.join(format!("built-{}.yaml", std::process::id()));
    std::fs::write(&out, merged).map_err(|e| format!("write: {e}"))?;
    Ok(json!(out.to_string_lossy()))
}

/// profile.clearEffect：删除订阅的 provider 缓存目录（同 Go handleClearEffect）。
///
/// 仅允许删除 `home-dir/profiles/providers/<profile-id>`；profile-id 为正整数，
/// 渲染为十进制字符串后不含分隔符/`..`，杜绝越权删除（同 Go providerPaths 注释）。
async fn profile_clear_effect(state: &Arc<CompatState>, args: Value) -> Result<Value, String> {
    if !state.initialized.load(Ordering::Relaxed) {
        return Err("not_initialized".to_owned());
    }
    let profile_id = args
        .get("profile-id")
        .and_then(Value::as_i64)
        .ok_or("missing profile-id")?;
    if profile_id <= 0 {
        return Err("invalid profile id".to_owned());
    }
    let home = state
        .home_dir
        .lock()
        .await
        .clone()
        .ok_or("not_initialized")?;
    let root = home.join("profiles").join("providers");
    let target = root.join(profile_id.to_string());
    if target.exists() {
        tokio::fs::remove_dir_all(&target)
            .await
            .map_err(|e| format!("remove provider cache: {e}"))?;
    }
    // 父目录空了才删（同 Go os.Remove 非递归）。
    let _ = tokio::fs::remove_dir(&root).await;
    Ok(Value::Null)
}

async fn proxy_list(state: &Arc<CompatState>) -> Result<Value, String> {
    let ctx = state.context.lock().await.clone();
    let Some(ctx) = ctx else {
        tracing::warn!("flclash proxy.list: no context (config.setup not done?)");
        return Ok(json!({"proxies": {}, "all": []}));
    };
    let snapshot = ctx.router().node_snapshot();
    tracing::info!(
        groups = snapshot.groups.len(),
        nodes = snapshot.nodes.len(),
        "flclash proxy.list"
    );
    if let Some(g) = snapshot.groups.first() {
        tracing::info!(group = %g.name, members = g.members.len(), sample = ?g.members.iter().take(3).collect::<Vec<_>>(), "flclash proxy.list first group");
    }
    let mut proxies = serde_json::Map::new();
    let mut all = Vec::new();
    for group in &snapshot.groups {
        all.push(group.name.clone());
        proxies.insert(
            group.name.clone(),
            json!({
                "name": group.name,
                "type": group_type_wire(&group.kind),
                "all": group.members,
                "now": group.selected,
                "hidden": false,
                "testUrl": "",
                "icon": "",
            }),
        );
    }
    for node in &snapshot.nodes {
        proxies.insert(
            node.name.clone(),
            json!({"name": node.name, "type": node_type_wire(&node.kind)}),
        );
    }
    Ok(json!({"proxies": Value::Object(proxies), "all": all}))
}

/// client-core 组类型 → FlClash Go AdapterType.String 枚举名。
/// Dart buildGroups 用 GroupType.values 枚举名过滤，须首字母大写。
fn group_type_wire(kind: &str) -> &'static str {
    match kind {
        "select" => "Selector",
        "url-test" => "URLTest",
        "fallback" => "Fallback",
        "load-balance" => "LoadBalance",
        "relay" => "Relay",
        _ => "Unknown",
    }
}

/// client-core 节点类型 → FlClash Go AdapterType.String 枚举名。
fn node_type_wire(kind: &str) -> &'static str {
    match kind {
        "vless" => "Vless",
        "vmess" => "Vmess",
        "trojan" => "Trojan",
        "ss" | "shadowsocks" => "Shadowsocks",
        "direct" => "Direct",
        "reject" => "Reject",
        _ => "Unknown",
    }
}

async fn proxy_select(state: &Arc<CompatState>, args: Value) -> Result<Value, String> {
    let group = args
        .get("group-name")
        .and_then(Value::as_str)
        .ok_or("missing group-name")?;
    let node = args.get("proxy-name").and_then(Value::as_str).unwrap_or("");
    tracing::info!(%group, %node, "flclash proxy.select called");
    let ctx = state.context.lock().await.clone();
    let Some(ctx) = ctx else {
        return Ok(json!({"message": "core not configured", "changed": false}));
    };
    let router = ctx.router();
    let before = router
        .node_snapshot()
        .groups
        .into_iter()
        .find(|g| g.name == group)
        .map(|g| g.selected);
    let node_opt = if node.is_empty() { None } else { Some(node) };
    if let Err(e) = router.set_selection(group, node_opt) {
        return Ok(json!({"message": format!("{e:?}"), "changed": false}));
    }
    let after = router
        .node_snapshot()
        .groups
        .into_iter()
        .find(|g| g.name == group)
        .map(|g| g.selected);
    let changed = before != after;
    if changed {
        state.bump_route();
    }
    Ok(json!({"message": "", "changed": changed}))
}

async fn proxy_test_delay(state: &Arc<CompatState>, args: Value) -> Result<Value, String> {
    let name = args
        .get("proxy-name")
        .and_then(Value::as_str)
        .ok_or("missing proxy-name")?;
    let url = match args
        .get("test-url")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    {
        Some(u) => u.to_owned(),
        None => state.test_url.lock().await.clone(),
    };
    let timeout = args.get("timeout").and_then(Value::as_u64).unwrap_or(5000);
    let ctx = state.context.lock().await.clone();
    let Some(ctx) = ctx else {
        return Ok(json!({"name": name, "url": url, "value": -2}));
    };
    let proxy = ctx.router().resolve_proxy_named(name);
    let value = match proxy {
        Ok(proxy) => match health::probe_one_detailed_with_metrics(
            &proxy,
            &url,
            timeout,
            Arc::clone(&ctx.metrics),
        )
        .await
        {
            health::DelayOutcome::Ms(ms) => ms as i32,
            health::DelayOutcome::Failed => -2,
            health::DelayOutcome::TimedOut => -1,
        },
        Err(_) => -2,
    };
    // 推送 delay 事件（Dart onDelay 更新延迟图）。
    state.emit("delay", json!({"name": name, "url": url, "value": value}));
    Ok(json!({"name": name, "url": url, "value": value}))
}

async fn proxy_definition(state: &Arc<CompatState>, args: Value) -> Result<Value, String> {
    let name = args
        .get("name")
        .and_then(Value::as_str)
        .ok_or("missing name")?;
    let path = state.config_path.lock().await.clone();
    let Some(path) = path else {
        return Ok(Value::Null);
    };
    let bytes = std::fs::read(&path).map_err(|e| format!("read: {e}"))?;
    let root: serde_yaml_ng::Value =
        serde_yaml_ng::from_slice(&bytes).map_err(|e| format!("parse: {e}"))?;
    if let Some(map) = root.as_mapping() {
        for section in ["proxies", "proxy-groups"] {
            if let Some(list) = map.get(section).and_then(|v| v.as_sequence()) {
                for item in list {
                    if let Some(obj) = item.as_mapping()
                        && obj.get("name").and_then(|v| v.as_str()) == Some(name)
                    {
                        let mut value = yaml_value_to_json(item);
                        strip_capability_secrets(&mut value);
                        return Ok(value);
                    }
                }
            }
        }
    }
    Ok(Value::Null)
}

async fn traffic_current(state: &Arc<CompatState>, _args: Value) -> Result<Value, String> {
    let ctx = state.context.lock().await.clone();
    let Some(ctx) = ctx else {
        return Ok(json!({"up": 0, "down": 0}));
    };
    let (_, _, up, down) = ctx.metrics.snapshot();
    let (up_rate, down_rate) = sample_rate(state, up, down).await;
    Ok(json!({"up": up_rate, "down": down_rate}))
}

async fn traffic_total(state: &Arc<CompatState>, _args: Value) -> Result<Value, String> {
    let ctx = state.context.lock().await.clone();
    let Some(ctx) = ctx else {
        return Ok(json!({"up": 0, "down": 0}));
    };
    let (_, _, up, down) = ctx.metrics.snapshot();
    Ok(json!({"up": up, "down": down}))
}

async fn traffic_reset(state: &Arc<CompatState>) -> Result<Value, String> {
    // client-core metrics 无 reset；重置速率采样基线。
    let ctx = state.context.lock().await.clone();
    if let Some(ctx) = ctx {
        let (_, _, up, down) = ctx.metrics.snapshot();
        *state.rate_sample.lock().await = (std::time::Instant::now(), up, down);
    }
    Ok(Value::Null)
}

async fn sample_rate(state: &Arc<CompatState>, up: u64, down: u64) -> (u64, u64) {
    let mut sample = state.rate_sample.lock().await;
    let now = std::time::Instant::now();
    let dt = now.duration_since(sample.0).as_secs_f64();
    let (ur, dr) = if dt > 0.05 {
        (
            ((up.saturating_sub(sample.1)) as f64 / dt) as u64,
            ((down.saturating_sub(sample.2)) as f64 / dt) as u64,
        )
    } else {
        (0, 0)
    };
    *sample = (now, up, down);
    (ur, dr)
}

async fn connection_list(state: &Arc<CompatState>) -> Result<Value, String> {
    let ctx = state.context.lock().await.clone();
    let Some(ctx) = ctx else {
        return Ok(json!({"connections": [], "uploadTotal": 0, "downloadTotal": 0, "memory": 0}));
    };
    let views = ctx.tracker.snapshot();
    let conns: Vec<Value> = views.iter().map(conn_to_tracker_info).collect();
    let (_, _, up, down) = ctx.metrics.snapshot();
    Ok(json!({
        "connections": conns,
        "uploadTotal": up,
        "downloadTotal": down,
        "memory": procinfo::rss_bytes(),
    }))
}

async fn connection_count(state: &Arc<CompatState>) -> Result<Value, String> {
    let ctx = state.context.lock().await.clone();
    let count = ctx.map_or(0, |c| c.tracker.snapshot().len());
    Ok(json!(count))
}

async fn connection_close(state: &Arc<CompatState>, args: Value) -> Result<Value, String> {
    let id = args.get("id").and_then(Value::as_str).ok_or("missing id")?;
    let ctx = state.context.lock().await.clone();
    if let Some(ctx) = ctx
        && let Ok(id) = id.parse::<u64>()
    {
        ctx.tracker.close(id);
    }
    Ok(Value::Null)
}

async fn connection_close_all(state: &Arc<CompatState>) -> Result<Value, String> {
    let ctx = state.context.lock().await.clone();
    if let Some(ctx) = ctx {
        ctx.tracker.close_all();
    }
    Ok(Value::Null)
}

/// ConnView → FlClash TrackerInfo JSON（复用 tracker 公共构造）。
fn conn_to_tracker_info(c: &tracker::ConnView) -> Value {
    tracker::tracker_request_json(c.id, &c.host, &c.chain, &c.rule, c.up, c.down)
}

/// 宿主把 `config.setup` 与 `listener.start` 并发下发（controller.dart 用
/// `.wait`），`listener.start` 可能早到 1–2ms 而 context 尚未建立。旧实现立即
/// `Err("core not configured")`，宿主只回滚不重试，而 `config_setup` 尾部因
/// `listening=false` 刻意不补启动 —— 这就是 autoRun 永远起不来的原因。
/// 这里给一个有界短等：context 就绪后继续执行原启动路径（返回 Ok 时是真启动），
/// 超时仍返回 Err，不改变返回语义、不引入持久 pending 状态，也不触碰
/// `config_setup:487` 的「停核期间不擅自启动监听」设计。
const CONTEXT_WAIT: Duration = Duration::from_secs(5);
const CONTEXT_POLL: Duration = Duration::from_millis(10);

async fn listener_start(state: &Arc<CompatState>) -> Result<Value, String> {
    listener_start_inner(state, CONTEXT_WAIT).await
}

async fn listener_start_inner(state: &Arc<CompatState>, wait: Duration) -> Result<Value, String> {
    tracing::info!("flclash listener.start called");
    let stop_seq = state.stop_seq.load(Ordering::SeqCst);
    let Some(ctx) = wait_for_context(state, stop_seq, wait).await else {
        return Err("core not configured".to_owned());
    };
    let port = *state.mixed_port.lock().await;
    start_listener_inner(state, &ctx, port).await?;
    sync_tun(state, &ctx).await?;
    Ok(Value::Null)
}

/// 等 `config.setup` 建立 context；期间若用户点了停止（stop_seq 变化）立即放弃，
/// 避免「停核期间擅自自启」；超时返回 None 让上层照旧报未配置。
/// 每次只在极短时间内持有 context 锁读取，绝不持锁 await，避免与 config_setup
/// 的写入锁死锁。抽成带超时参数的函数便于并发时序单测。
async fn wait_for_context(
    state: &Arc<CompatState>,
    stop_seq: u64,
    timeout: Duration,
) -> Option<Arc<AppContext>> {
    if let Some(ctx) = state.context.lock().await.clone() {
        return Some(ctx);
    }
    tracing::info!("flclash listener.start: context pending, awaiting config.setup");
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        tokio::time::sleep(CONTEXT_POLL).await;
        if state.stop_seq.load(Ordering::SeqCst) != stop_seq {
            tracing::info!("flclash listener.start: superseded by listener.stop");
            return None;
        }
        if let Some(ctx) = state.context.lock().await.clone() {
            tracing::info!("flclash listener.start: context ready after short wait");
            return Some(ctx);
        }
        if tokio::time::Instant::now() >= deadline {
            tracing::warn!("flclash listener.start: no context (timeout)");
            return None;
        }
    }
}

async fn listener_stop(state: &Arc<CompatState>) -> Result<Value, String> {
    // 先推进代际，作废可能正在等 context 的 listener.start。
    state.stop_seq.fetch_add(1, Ordering::SeqCst);
    stop_listener_inner(state).await;
    stop_tun(state).await;
    Ok(Value::Null)
}

/// TUN 随配置/监听状态联动启动或停止；启用时启动失败向上返回（需管理员）。
async fn sync_tun(state: &Arc<CompatState>, context: &Arc<AppContext>) -> Result<(), String> {
    let enable = state.tun_enable.load(Ordering::Relaxed);
    // 先取端口再锁 tun_runtime，避免两把锁嵌套。
    let proxy_port = *state.mixed_port.lock().await;
    let mut guard = state.tun_runtime.lock().await;
    match (enable, guard.is_some()) {
        (true, false) => match crate::tun::TunRuntime::start(Arc::clone(context), true).await {
            Ok(runtime) => {
                *guard = Some(runtime);
                // TUN 已接管默认路由：面板请求改走 loopback 进混合端口。
                state.panel_proxy_port.store(proxy_port, Ordering::Release);
                tracing::info!(panel_proxy_port = proxy_port, "tun started");
            }
            Err(e) => {
                tracing::warn!(%e, "tun start failed (admin required?)");
                return Err(format!("tun_start_failed:{e}"));
            }
        },
        (false, true) => {
            if let Some(runtime) = guard.take() {
                runtime.stop().await;
                state.panel_proxy_port.store(0, Ordering::Release);
                tracing::info!("tun stopped");
            }
        }
        (true, true) => {
            if let Some(runtime) = guard.as_mut() {
                runtime.refresh_nodes(context).await;
            }
        }
        _ => {}
    }
    Ok(())
}

pub(crate) async fn stop_tun(state: &Arc<CompatState>) {
    if let Some(runtime) = state.tun_runtime.lock().await.take() {
        runtime.stop().await;
        state.panel_proxy_port.store(0, Ordering::Release);
        tracing::info!("tun stopped");
    }
}

async fn start_listener_inner(
    state: &Arc<CompatState>,
    context: &Arc<AppContext>,
    port: u16,
) -> Result<(), String> {
    if state.listening.load(Ordering::Relaxed) {
        return Ok(());
    }
    let bind = if state.allow_lan.load(Ordering::Relaxed) {
        format!("0.0.0.0:{port}")
    } else {
        format!("127.0.0.1:{port}")
    };
    let listener = tokio::net::TcpListener::bind(&bind)
        .await
        .map_err(|e| format!("bind {bind}: {e}"))?;
    state.listening.store(true, Ordering::Relaxed);
    let ctx = Arc::clone(context);
    let task = tokio::spawn(async move {
        loop {
            match listener.accept().await {
                Ok((stream, _peer)) => {
                    let session_ctx = Arc::clone(&ctx);
                    tokio::spawn(async move {
                        let _ = serve_inbound(stream, session_ctx).await;
                    });
                }
                Err(e) => {
                    tracing::warn!(%e, "flclash accept failed");
                    break;
                }
            }
        }
    });
    *state.listener_task.lock().await = Some(task);
    tracing::info!(%bind, "flclash compat listening");
    Ok(())
}

pub(crate) async fn stop_listener_inner(state: &Arc<CompatState>) {
    state.listening.store(false, Ordering::Relaxed);
    if let Some(task) = state.listener_task.lock().await.take() {
        task.abort();
    }
}

/// 混合端口入站：0x05 → SOCKS5；ASCII → HTTP 代理。
async fn serve_inbound(
    stream: tokio::net::TcpStream,
    context: Arc<AppContext>,
) -> anyhow::Result<()> {
    let _ = stream.set_nodelay(true);
    let mut first = [0u8; 1];
    stream.peek(&mut first).await?;
    if first[0] == crate::socks5::SOCKS5_VERSION {
        crate::socks5::serve(stream, context).await
    } else {
        crate::httpproxy::serve(stream, context).await
    }
}

async fn route_watch(state: &Arc<CompatState>, args: Value) -> Result<Value, String> {
    let watch = args.get("watch").and_then(Value::as_bool).unwrap_or(false);
    let snap = state.route_state();
    tracing::info!(watch, epoch = ?snap.get("core-epoch"), version = ?snap.get("route-version"), "flclash route.watch");
    if watch {
        // 周期检查选路变化（1s，同 Go routePollInterval）；仅 picks 实际变化才
        // 递增 route-version 并推 routeChanged。无条件递增会让宿主探测应答的
        // 路由戳立即过期，IP/质量/服务状态永远空白。
        let st = Arc::clone(state);
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_secs(1));
            ticker.tick().await;
            let mut last: Vec<(String, String)> = Vec::new();
            loop {
                ticker.tick().await;
                if !st.listening.load(Ordering::Relaxed) {
                    continue;
                }
                let ctx = st.context.lock().await.clone();
                let Some(ctx) = ctx else { continue };
                let snap = ctx.router().node_snapshot();
                // load-balance 的 selected 是「下一条连接」预览值，健康检查等
                // 内部流量也会推进它；Go 原版 LB 的 Now() 恒定、连接分散不算
                // 路由移动。纳入 picks 会每秒 bump route-version，使探测应答
                // 的路由戳永远过期 → IP/质量/服务状态永远空白。
                let picks: Vec<(String, String)> = snap
                    .groups
                    .iter()
                    .filter(|g| g.kind != "load-balance")
                    .map(|g| (g.name.clone(), g.selected.clone()))
                    .collect();
                if picks != last {
                    let changed: Vec<String> = picks
                        .iter()
                        .filter(|p| !last.contains(p))
                        .map(|(g, n)| format!("{g}={n}"))
                        .collect();
                    tracing::info!(changed = ?changed, "flclash route picks moved");
                    last = picks;
                    st.bump_route();
                }
            }
        });
    }
    Ok(state.route_state())
}

/// route.check：复核宿主已落地的探测应答是否仍走同一出口（Go handleCheckRoutes）。
///
/// routes 是按目标分组的命中链（首个命中带出口标识，其余为链上节点）；
/// 逐条按当前路由重解析出口，任一命中出口变化即整组 held=false。
/// 无 context 或无 routes 时返回 null（Dart `_find` → 视为全部过期）。
async fn route_check(state: &Arc<CompatState>, args: Value) -> Result<Value, String> {
    // 戳在任何解析之前读取（Go handleCheckRoutes 注释）：期间发生的路由移动
    // 会在新版本下再次复核，而不是被本次应答吞掉。
    let epoch = state.core_epoch.load(Ordering::Relaxed);
    let version = state.route_version.load(Ordering::Relaxed);
    let Some(routes) = args.get("routes").and_then(Value::as_array) else {
        return Ok(Value::Null);
    };
    if routes.is_empty() {
        return Ok(Value::Null);
    }
    let ctx = state.context.lock().await.clone();
    // 出口解析缓存：同 host+proxy 只解析一次（Go exits map 语义）。
    let mut exits: std::collections::HashMap<(String, String), String> =
        std::collections::HashMap::new();
    let mut held = Vec::with_capacity(routes.len());
    for route in routes {
        let hits = route.as_array().map(Vec::as_slice).unwrap_or(&[]);
        let mut ok = !hits.is_empty();
        for hit in hits {
            let host = hit.get("host").and_then(Value::as_str).unwrap_or("");
            let proxy = hit.get("proxy").and_then(Value::as_str).unwrap_or("");
            let claimed = hit.get("exit").and_then(Value::as_str).unwrap_or("");
            let key = (host.to_owned(), proxy.to_owned());
            let resolved = match exits.get(&key) {
                Some(exit) => exit.clone(),
                None => {
                    let exit = match &ctx {
                        Some(ctx) => {
                            resolve_exit(&ctx.router(), &ctx.resolver(), host, proxy).await
                        }
                        None => String::new(),
                    };
                    exits.insert(key, exit.clone());
                    exit
                }
            };
            if resolved != claimed {
                ok = false;
                break;
            }
        }
        held.push(Value::Bool(ok));
    }
    Ok(json!({
        "core-epoch": epoch,
        "route-version": version,
        "held": held,
    }))
}

/// 解析一条命中的当前出口标识；解析失败返回空串（必然不等于任何已落地出口）。
pub(super) async fn resolve_exit(
    router: &Router,
    resolver: &crate::resolver::Resolver,
    host: &str,
    proxy: &str,
) -> String {
    let exit = if proxy.is_empty() {
        router
            .exit_for_host(host, |domain| async move {
                resolver
                    .resolve_a(&domain)
                    .await
                    .answers
                    .first()
                    .and_then(|ip| ip.parse().ok())
            })
            .await
            .ok()
    } else {
        router.exit_of_named(proxy).ok()
    };
    exit.map(|e| e.wire_name()).unwrap_or_default()
}

/// 单源探测超时：对齐 mihomo 健康检查默认 5s。
/// 原实现让单个源吃掉整轮预算，前面几个不可用时后面的源全被饿死。
const PROBE_PER_SOURCE_MS: u64 = 5000;
/// 总请求数：等于探针源数量（Dart 目前传 8 个），正好占 8 条入口，留 2 条给真实流量。
///
/// 实测对比（同一节点，均为「最早成功者」的 delay）：
/// - 8 个请求：1229 / 1254 / 1282 / 1322
/// - 10 个请求：4458 / 1450（源不足 10，前 2 个源补发）
/// - 16 个请求：4990 / 5270 / 4871（超过 10 入口，排队）
///
/// 结论：探针请求只有几百字节，瓶颈是 RTT 而非带宽，多占入口没有收益，
/// 超过入口数反而更慢。多入口只对「大流量传输」有效（下载器多线程），
/// 对单次小请求无帮助——所以不要靠加请求数来提速。
const PROBE_TOTAL_REQUESTS: usize = 8;
/// 单个源最多发几次：源很少时不把请求全压在同一个源上。
const PROBE_MAX_PER_SOURCE: usize = 2;
/// 同参数去重窗口：GUI 刷新 IP 卡片的频率远高于探测耗时。
const PROBE_DEDUP_MS: u128 = 1000;

/// 最近一次成功结果 `(时刻, proxy_name, payload)`，用于 1s 去重。
/// 对齐 mihomo 的 `singledo.Single(1s)`：并发重复触发只跑一次。
static PROBE_LAST: std::sync::LazyLock<
    tokio::sync::Mutex<Option<(std::time::Instant, String, Value)>>,
> = std::sync::LazyLock::new(|| tokio::sync::Mutex::new(None));

async fn probe_outbound_ip(state: &Arc<CompatState>, args: Value) -> Result<Value, String> {
    let urls = args.get("urls").and_then(Value::as_array);
    let timeout = args.get("timeout").and_then(Value::as_u64).unwrap_or(8000);
    let proxy_name = args.get("proxy-name").and_then(Value::as_str).unwrap_or("");
    let ctx = state.context.lock().await.clone();
    let epoch = state.core_epoch.load(Ordering::Relaxed);
    let version = state.route_version.load(Ordering::Relaxed);
    let Some(ctx) = ctx else {
        return Ok(
            json!({"error": "failed", "core-epoch": epoch, "route-version": version, "hits": []}),
        );
    };
    let router = ctx.router();
    // 1s 内同参数重复调用直接复用：GUI 反复刷新 IP 卡片时避免叠加探测负载。
    {
        let guard = PROBE_LAST.lock().await;
        if let Some((at, name, payload)) = guard.as_ref()
            && name == proxy_name
            && at.elapsed().as_millis() < PROBE_DEDUP_MS
        {
            tracing::debug!(proxy = %proxy_name, "flclash probe.outboundIp dedup hit");
            return Ok(payload.clone());
        }
    }
    // 解析出口节点：指定节点名 → 该节点；DIRECT 强制直连；空名按路由规则。
    let proxy = probe_outbound(&router, "www.cloudflare.com", proxy_name);
    let chain_name = proxy
        .as_ref()
        .map(|p| p.name.clone())
        .unwrap_or_else(|| "DIRECT".to_owned());
    // 逐个尝试 Dart 传来的 IP 信息源，返回第一个成功的（body 须为纯 HTTP body）。
    let url_list: Vec<String> = urls
        .map(|a| {
            a.iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default();
    let candidates = if url_list.is_empty() {
        vec!["https://www.cloudflare.com/cdn-cgi/trace".to_owned()]
    } else {
        url_list
    };
    tracing::info!(proxy = %chain_name, sources = candidates.len(), "flclash probe.outboundIp start");
    // 跨源累计拨号记录（Go hitRecorder）：失败源的尝试也进命中链。
    let dials = std::sync::Mutex::new(Vec::new());
    // 8 源并发 race（Google《The Tail at Scale》的 hedged requests）：
    // 串行版本下尾延迟由最慢的源决定——实测 8 源串行会累积到 10.08s，
    // 刚好撞破宿主 10s 预算显示「检测失败」。并发后取最先成功的那个。
    use futures::stream::{FuturesUnordered, StreamExt};
    let per_source = PROBE_PER_SOURCE_MS.min(timeout.max(1000));
    let metrics = Arc::clone(&ctx.metrics);
    let mut probes = FuturesUnordered::new();
    // 按「总请求数」分配，而不是按「源数」截断：源只有 8 个、入口有 10 条，
    // 要让 10 条入口都跑起来就得发 10 个请求——前 2 个源各补发一次
    // （入口轮询会把同一 URL 的两次请求分到不同入口）。
    let total = PROBE_TOTAL_REQUESTS.min(candidates.len().saturating_mul(PROBE_MAX_PER_SOURCE));
    for i in 0..total {
        let url = candidates[i % candidates.len()].clone();
        let proxy_ref = proxy.as_ref();
        let dials_ref = &dials;
        let metrics = Arc::clone(&metrics);
        probes.push(async move {
            match probe_via_proxy(proxy_ref, &url, per_source, dials_ref, metrics).await {
                Ok((code, body, delay)) if code == 200 && !body.is_empty() => {
                    Ok((url, body, delay))
                }
                Ok((code, _, delay)) => Err(format!("{url}: code {code} in {delay}ms")),
                Err(e) => Err(format!("{url}: {e}")),
            }
        });
    }
    let mut found: Option<(String, String, i64)> = None;
    let mut last_err = String::from("no sources");
    while let Some(outcome) = probes.next().await {
        match outcome {
            Ok(v) => {
                found = Some(v);
                break;
            }
            Err(e) => last_err = e,
        }
    }
    // drop 剩余 future：未完成的拨号随之取消，不再占用节点连接。
    drop(probes);
    if let Some((url, body, delay)) = found {
        tracing::info!(%url, body_len = body.len(), delay, "flclash probe.outboundIp source");
        let hits = probe_hits(&router, &ctx.resolver(), &dials, proxy_name).await;
        let payload = json!({
            "url": url, "body": body, "delay": delay,
            "chains": [chain_name],
            "core-epoch": epoch, "route-version": version, "hits": hits,
        });
        // 1s 内同参数复用结果：GUI 刷新频率远高于探测耗时，避免叠加负载。
        *PROBE_LAST.lock().await = Some((
            std::time::Instant::now(),
            proxy_name.to_owned(),
            payload.clone(),
        ));
        return Ok(payload);
    }
    tracing::warn!(error = %last_err, "flclash probe.outboundIp all sources failed");
    let hits = probe_hits(&router, &ctx.resolver(), &dials, proxy_name).await;
    Ok(json!({"error": "failed", "core-epoch": epoch, "route-version": version, "hits": hits}))
}

/// 拨号记录 → route.check 命中链：每个 `host:port` 一条，出口按当前路由重解析。
pub(super) async fn probe_hits(
    router: &Router,
    resolver: &crate::resolver::Resolver,
    dials: &std::sync::Mutex<Vec<String>>,
    proxy_name: &str,
) -> Vec<Value> {
    let addrs = dials.lock().map(|guard| guard.clone()).unwrap_or_default();
    let mut hits: Vec<Value> = Vec::new();
    for address in addrs {
        if hits
            .iter()
            .any(|hit| hit.get("host").and_then(Value::as_str) == Some(address.as_str()))
        {
            continue;
        }
        let exit = resolve_exit(router, resolver, &address, proxy_name).await;
        hits.push(json!({"host": address, "proxy": proxy_name, "exit": exit}));
    }
    hits
}

async fn probe_services(state: &Arc<CompatState>, args: Value) -> Result<Value, String> {
    let names: Vec<String> = args
        .get("names")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default();
    let timeout = args.get("timeout").and_then(Value::as_u64).unwrap_or(8000);
    let proxy_name = args.get("proxy-name").and_then(Value::as_str).unwrap_or("");
    tracing::info!(names = ?names, timeout, proxy_name, "flclash probe.services start");
    let ctx = state.context.lock().await.clone();
    let epoch = state.core_epoch.load(Ordering::Relaxed);
    let version = state.route_version.load(Ordering::Relaxed);
    let checked_at = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0);
    let Some(ctx) = ctx else {
        return Ok(json!([]));
    };
    let router = ctx.router();
    let wanted: Vec<String> = if names.is_empty() {
        vec![
            "google",
            "github",
            "youtube",
            "chatgpt",
            "claude",
            "gemini",
            "netflix",
            "disney-plus",
            "prime-video",
            "spotify",
            "tiktok",
            "discord",
            "bilibili",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect()
    } else {
        names
    };
    let mut items = Vec::new();
    for name in wanted {
        // 出口：指定节点名优先；DIRECT 强制直连；空名按首跳域名路由。
        let proxy = probe_outbound(&router, service_probe_host(&name), proxy_name);
        let chain = proxy
            .as_ref()
            .map(|p| p.name.clone())
            .unwrap_or_else(|| "DIRECT".to_owned());
        let env = super::services::Env {
            proxy: proxy.as_ref(),
            metrics: Arc::clone(&ctx.metrics),
            deadline: std::time::Instant::now() + Duration::from_millis(timeout.max(1000)),
            per_request: Duration::from_millis(timeout.max(1000)),
            dials: std::sync::Mutex::new(Vec::new()),
        };
        let started = std::time::Instant::now();
        let outcome = super::services::check_service(&name, &env).await;
        let delay = if outcome.status == "timeout" || outcome.status == "failed" {
            0
        } else {
            started.elapsed().as_millis() as i64
        };
        let hits = env.route_hits(&router, &ctx.resolver(), proxy_name).await;
        tracing::info!(service = %name, status = outcome.status, region = %outcome.region, delay, "flclash probe.services result");
        items.push(super::services::item_json(
            &name, &outcome, delay, &chain, epoch, version, checked_at, hits,
        ));
    }
    Ok(Value::Array(items))
}

/// geo.update：异步下载/提取 geo 数据（同 Go handleUpdateGeoData：立即返回，
/// 进度经 geoUpdate 事件上报）。type 大小写不敏感（Dart 传小写枚举名）。
async fn geo_update(state: &Arc<CompatState>, args: Value) -> Result<Value, String> {
    let kind = args
        .get("type")
        .and_then(Value::as_str)
        .ok_or("missing type")?
        .to_ascii_lowercase();
    let canonical = match kind.as_str() {
        "mmdb" => "MMDB",
        "asn" => "ASN",
        "geoip" | "geo-ip" => "GEOIP",
        "geosite" | "geo-site" => "GEOSITE",
        other => return Err(format!("unknown geo resource: {other}")),
    };
    {
        let mut updating = state.geo_updating.lock().await;
        if updating.contains(canonical) {
            return Err(format!("geo update already in progress: {canonical}"));
        }
        updating.insert(canonical.to_owned());
    }
    let st = Arc::clone(state);
    let kind_owned = canonical.to_owned();
    tokio::spawn(async move {
        run_geo_update(&st, &kind_owned).await;
        st.geo_updating.lock().await.remove(kind_owned.as_str());
    });
    Ok(Value::Null)
}

/// 执行一次 geo 更新：下载 → 校验/提取 → 写回 home-dir → 热替换 → 事件收尾。
async fn run_geo_update(state: &Arc<CompatState>, kind: &str) {
    state.emit("geoUpdate", json!({"type": kind, "updating": true}));
    let result = geo_update_inner(state, kind).await;
    let (skipped, error) = match result {
        Ok(skipped) => (skipped, String::new()),
        Err(e) => (false, e),
    };
    let mut status = json!({"type": kind, "updating": false, "skipped": skipped});
    if !error.is_empty() {
        status["error"] = json!(error);
    }
    state.emit("geoUpdate", status);
    if !skipped && error.is_empty() {
        state.bump_route();
    }
}

async fn geo_update_inner(state: &Arc<CompatState>, kind: &str) -> Result<bool, String> {
    let home = state
        .home_dir
        .lock()
        .await
        .clone()
        .ok_or("core not initialized")?;
    let url = geo_resource_url(state, kind).await;
    let file_name = match kind {
        "MMDB" => "GEOIP.metadb",
        "ASN" => "ASN.mmdb",
        "GEOIP" => "GEOIP.dat",
        _ => "GEOSITE.dat",
    };
    let path = home.join(file_name);
    let temp_path = geo_temp_path(&home, file_name);
    let mut guard = GeoTempGuard::new(temp_path.clone());
    let written =
        crate::fetch::fetch_to_file_with_policy(&url, crate::fetch::FetchPolicy::GEO, &temp_path)
            .await
            .map_err(|e| format!("can't download {kind} database file: {e}"))?;
    if written == 0 {
        return Err(format!("can't download {kind} database file: no data"));
    }
    if files_equal(&path, &temp_path).await? {
        return Ok(true);
    }
    // 运行期 CN 路由数据用现成的完整离线 txt（apnic+chnroutes2 / v2fly cn），
    // 不从这些 db 提取替换；此处仅把宿主资源文件刷新到最新（同 Go 写回语义）。
    tokio::fs::rename(&temp_path, &path)
        .await
        .map_err(|e| format!("can't save {kind} database file: {e}"))?;
    guard.commit();
    Ok(false)
}

static GEO_TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

fn geo_temp_path(home: &Path, file_name: &str) -> PathBuf {
    let seq = GEO_TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .unwrap_or(0);
    home.join(format!(
        ".{file_name}.{}.{nanos}.{seq}.tmp",
        std::process::id()
    ))
}

struct GeoTempGuard {
    path: PathBuf,
    armed: bool,
}

impl GeoTempGuard {
    fn new(path: PathBuf) -> Self {
        Self { path, armed: true }
    }

    fn commit(&mut self) {
        self.armed = false;
    }
}

impl Drop for GeoTempGuard {
    fn drop(&mut self) {
        if self.armed {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

async fn files_equal(left: &Path, right: &Path) -> Result<bool, String> {
    let left_meta = match tokio::fs::metadata(left).await {
        Ok(meta) => meta,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(format!("can't stat old database file: {error}")),
    };
    let right_meta = tokio::fs::metadata(right)
        .await
        .map_err(|e| format!("can't stat downloaded database file: {e}"))?;
    if left_meta.len() != right_meta.len() {
        return Ok(false);
    }
    let mut left_file = tokio::fs::File::open(left)
        .await
        .map_err(|e| format!("can't open old database file: {e}"))?;
    let mut right_file = tokio::fs::File::open(right)
        .await
        .map_err(|e| format!("can't open downloaded database file: {e}"))?;
    let mut left_buf = vec![0u8; 64 * 1024];
    let mut right_buf = vec![0u8; 64 * 1024];
    let mut remaining = left_meta.len();
    while remaining > 0 {
        let chunk = usize::try_from(remaining.min(left_buf.len() as u64))
            .map_err(|_| "database size overflow".to_owned())?;
        left_file
            .read_exact(&mut left_buf[..chunk])
            .await
            .map_err(|e| format!("can't read old database file: {e}"))?;
        right_file
            .read_exact(&mut right_buf[..chunk])
            .await
            .map_err(|e| format!("can't read downloaded database file: {e}"))?;
        if left_buf[..chunk] != right_buf[..chunk] {
            return Ok(false);
        }
        remaining -= chunk as u64;
    }
    Ok(true)
}

/// geo 下载源：geox-url 覆写优先，否则 mihomo 默认（MetaCubeX meta-rules-dat）。
async fn geo_resource_url(state: &Arc<CompatState>, kind: &str) -> String {
    let key = kind.to_ascii_lowercase();
    if let Some(url) = state.geo_urls.lock().await.get(&key)
        && !url.is_empty()
    {
        return url.clone();
    }
    match kind {
        "MMDB" => {
            "https://github.com/MetaCubeX/meta-rules-dat/releases/download/latest/geoip.metadb"
        }
        "ASN" => {
            "https://github.com/MetaCubeX/meta-rules-dat/releases/download/latest/GeoLite2-ASN.mmdb"
        }
        "GEOIP" => "https://github.com/MetaCubeX/meta-rules-dat/releases/download/latest/geoip.dat",
        _ => "https://github.com/MetaCubeX/meta-rules-dat/releases/download/latest/geosite.dat",
    }
    .to_owned()
}

/// 各服务首跳域名（路由出口判定用，同 Go checker 表首个 URL）。
fn service_probe_host(name: &str) -> &'static str {
    match name {
        "google" => "www.google.com",
        "github" => "github.com",
        "youtube" => "www.youtube.com",
        "chatgpt" => "ios.chat.openai.com",
        "claude" => "claude.ai",
        "gemini" => "gemini.google.com",
        "netflix" => "api.fast.com",
        "disney-plus" => "disney.api.edge.bamgrid.com",
        "prime-video" => "www.primevideo.com",
        "spotify" => "www.spotify.com",
        "tiktok" => "www.tiktok.com",
        "discord" => "discord.com",
        "bilibili" => "api.bilibili.com",
        _ => "",
    }
}

/// 探测出口选择（同 Go probeDialer）：空名按该服务首跳域名的路由规则；
/// DIRECT 是内置直连策略、无代理实体，强制直连且绕过规则。
fn probe_outbound(
    router: &crate::router::Router,
    host: &str,
    proxy_name: &str,
) -> Option<crate::profile::Proxy> {
    if proxy_name.eq_ignore_ascii_case("DIRECT") {
        return None;
    }
    if proxy_name.is_empty() {
        let target = crate::rules::Target::Domain(host.to_owned());
        return match router.route(&target) {
            Ok(crate::router::Route::Proxy(p)) => Some(*p),
            _ => None,
        };
    }
    router.resolve_proxy_named(proxy_name).ok()
}

/// 经代理（或直连）发 HTTP GET，返回 (status_code, body, delay_ms)。
async fn probe_via_proxy(
    proxy: Option<&crate::profile::Proxy>,
    url: &str,
    timeout_ms: u64,
    dials: &std::sync::Mutex<Vec<String>>,
    metrics: Arc<crate::metrics::KernelMetrics>,
) -> Result<(u16, String, i64), String> {
    let started = std::time::Instant::now();
    let limit = Duration::from_millis(if timeout_ms == 0 { 8000 } else { timeout_ms });
    let (host, port, path, https) = parse_probe_url(url)?;
    if let Ok(mut guard) = dials.lock() {
        guard.push(format!("{host}:{port}"));
    }
    let target = crate::socks5::Target {
        addr: crate::socks5::TargetAddr::Domain(host.clone()),
        port,
    };
    let stream: Box<dyn crate::outbound::AsyncReadWrite> = match proxy {
        Some(p) => {
            let (s, pumps) =
                crate::outbound::connect_proxy_with_budget_and_metrics(p, &target, limit, metrics)
                    .await
                    .map_err(|e| e.to_string())?;
            let pump_handles: Vec<_> = pumps;
            let result = http_get(s, &host, &path, https, limit).await;
            for h in pump_handles {
                h.abort();
            }
            return result.map(|(code, body)| (code, body, started.elapsed().as_millis() as i64));
        }
        None => {
            let connected = crate::net_bind::connect_host_detailed(&host, port)
                .await
                .map_err(|e| e.to_string())?;
            let mut recorder = crate::metrics::ConnectionRecorder::new(metrics, None, "direct");
            recorder.set_dns(connected.dns_duration);
            recorder.set_tcp(connected.tcp_duration);
            recorder.set_address_family(crate::network::AddressFamily::from(connected.remote.ip()));
            recorder.set_first_byte(started.elapsed());
            recorder.finish(Ok(()));
            Box::new(connected.stream)
        }
    };
    let (code, body) = http_get(stream, &host, &path, https, limit).await?;
    Ok((code, body, started.elapsed().as_millis() as i64))
}

pub(super) fn parse_probe_url(url: &str) -> Result<(String, u16, String, bool), String> {
    let (https, rest) = match url.strip_prefix("https://") {
        Some(r) => (true, r),
        None => (false, url.strip_prefix("http://").ok_or("bad url")?),
    };
    let (authority, path) = match rest.split_once('/') {
        Some((a, p)) => (a, format!("/{p}")),
        None => (rest, "/".to_owned()),
    };
    let default_port = if https { 443 } else { 80 };
    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p)) => (h.to_owned(), p.parse().unwrap_or(default_port)),
        None => (authority.to_owned(), default_port),
    };
    Ok((host, port, path, https))
}

async fn http_get<S>(
    mut stream: S,
    host: &str,
    path: &str,
    https: bool,
    limit: Duration,
) -> Result<(u16, String), String>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    http_request(
        &mut stream,
        host,
        "GET",
        path,
        &[],
        None,
        https,
        limit,
        512 * 1024,
        false,
        |_| false,
    )
    .await
    .map(|(code, body, _)| (code, body))
}

/// 增量 HTTP 请求：头部到达即解析状态码，body 收满即返回。
///
/// 不依赖 close_notify / EOF：Google 等服务器响应后直接关连接，
/// rustls `read_to_end` 会报 UnexpectedEof 丢掉已收响应。
///
/// `scan=true` 时对齐 Go `readProbeBody`：在**解码后**（chunked/gzip）body
/// 的最新 chunk + 前 256 字节窗口上跑 `stop`，命中即提前停读；出错/EOF
/// 返回已收部分（不报错）。普通请求 `scan=false`，`stop` 忽略。
#[allow(clippy::too_many_arguments)]
pub(super) async fn http_request<S>(
    stream: &mut S,
    host: &str,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: Option<&[u8]>,
    https: bool,
    limit: Duration,
    max_body: usize,
    scan: bool,
    stop: impl Fn(&str) -> bool,
) -> Result<(u16, String, String), String>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: Mozilla/5.0\r\nAccept: */*\r\nAccept-Encoding: gzip\r\n"
    );
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    if let Some(b) = body {
        req.push_str(&format!("Content-Length: {}\r\n", b.len()));
    }
    req.push_str("Connection: close\r\n\r\n");
    let deadline = tokio::time::Instant::now() + limit;
    let mut raw: Vec<u8> = Vec::new();
    let mut tmp = [0u8; 32 * 1024];
    let mut dec = BodyDecoder::default();
    let mut hit = false;

    macro_rules! read_loop {
        ($reader:expr) => {
            loop {
                match tokio::time::timeout_at(deadline, $reader.read(&mut tmp)).await {
                    Ok(Ok(0)) => break,
                    Ok(Ok(n)) => raw.extend_from_slice(&tmp[..n]),
                    Ok(Err(e)) => {
                        if scan && dec.head_ready() {
                            break;
                        }
                        return Err(e.to_string());
                    }
                    Err(_) => {
                        if scan && dec.head_ready() {
                            break;
                        }
                        return Err("read timeout".to_owned());
                    }
                }
                if dec.feed(&raw, max_body, scan, &stop) {
                    hit = true;
                    break;
                }
                if dec.finished(max_body) {
                    break;
                }
            }
        };
    }

    if https {
        let config = crate::outbound::tls_client_config(false).map_err(|e| e.to_string())?;
        let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
        let server_name =
            rustls_pki_types::ServerName::try_from(host.to_owned()).map_err(|e| e.to_string())?;
        let mut tls =
            tokio::time::timeout_at(deadline, connector.connect(server_name, &mut *stream))
                .await
                .map_err(|_| "tls timeout".to_owned())?
                .map_err(|e| e.to_string())?;
        tls.write_all(req.as_bytes())
            .await
            .map_err(|e| e.to_string())?;
        if let Some(b) = body {
            tls.write_all(b).await.map_err(|e| e.to_string())?;
        }
        read_loop!(tls);
    } else {
        stream
            .write_all(req.as_bytes())
            .await
            .map_err(|e| e.to_string())?;
        if let Some(b) = body {
            stream.write_all(b).await.map_err(|e| e.to_string())?;
        }
        read_loop!(stream);
    }
    let _ = hit;
    Ok(dec.into_result(&raw))
}

/// 增量 body 解码器：解 chunked + gzip，维护已解码 body 与 scan 窗口。
#[derive(Default)]
struct BodyDecoder {
    head_end: Option<usize>,
    code: u16,
    location: String,
    chunked: bool,
    gzip: bool,
    compressed: Vec<u8>,
    content_length: Option<usize>,
    feed_from: usize,
    decoded: Vec<u8>,
    chunk_state: ChunkState,
    chunk_remaining: usize,
    body_done: bool,
}

#[derive(Default, PartialEq)]
enum ChunkState {
    #[default]
    Size,
    Data,
    DataCrlf,
    Trailer,
    Done,
}

impl BodyDecoder {
    fn head_ready(&self) -> bool {
        self.head_end.is_some()
    }

    fn finished(&self, max_body: usize) -> bool {
        self.body_done || self.decoded.len() >= max_body
    }

    /// 喂入新增 raw 字节，解码进 `decoded`；scan 命中返回 true。
    fn feed(
        &mut self,
        raw: &[u8],
        max_body: usize,
        scan: bool,
        stop: &impl Fn(&str) -> bool,
    ) -> bool {
        if self.head_end.is_none() {
            let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") else {
                return false;
            };
            self.head_end = Some(pos);
            let head = String::from_utf8_lossy(&raw[..pos]).to_ascii_lowercase();
            self.code = head
                .lines()
                .next()
                .and_then(|l| l.split(' ').nth(1))
                .and_then(|c| c.parse::<u16>().ok())
                .unwrap_or(0);
            self.location = head
                .lines()
                .find(|l| l.starts_with("location:"))
                .map(|l| l[9..].trim().to_owned())
                .unwrap_or_default();
            for line in head.lines() {
                if let Some(v) = line.strip_prefix("transfer-encoding:") {
                    self.chunked = v.contains("chunked");
                } else if let Some(v) = line.strip_prefix("content-encoding:") {
                    self.gzip = v.contains("gzip");
                } else if let Some(v) = line.strip_prefix("content-length:") {
                    self.content_length = v.trim().parse::<usize>().ok();
                }
            }
            self.feed_from = pos + 4;
        }
        if self.feed_from >= raw.len() || self.body_done {
            return false;
        }
        let mut input = &raw[self.feed_from..];
        let mut plain: Vec<u8> = Vec::new();
        if self.chunked {
            self.dechunk(&mut input, &mut plain);
        } else {
            plain.extend_from_slice(input);
            input = &[];
            // Content-Length 计的是传输字节：gzip 时它是压缩后长度，不能拿
            // 已解码长度去截断；仅无压缩时按它判收满。
            if !self.gzip
                && let Some(cl) = self.content_length
            {
                let total = self.decoded.len() + plain.len();
                if total >= cl {
                    let keep = cl.saturating_sub(self.decoded.len());
                    plain.truncate(keep);
                    self.body_done = true;
                }
            }
        }
        self.feed_from = raw.len() - input.len();
        let before = self.decoded.len();
        if self.gzip {
            // 累积全部已收压缩字节，每轮用 GzDecoder 重解（gzip 探测页压缩后
            // 体量小，重解代价可接受；裸 Decompress 增量 API 对 gzip 头需
            // any_zlib feature，此处用 read::GzDecoder 保证正确）。
            self.compressed.extend_from_slice(&plain);
            use std::io::Read;
            let mut dec = flate2::read::GzDecoder::new(&self.compressed[..]);
            let mut out = Vec::new();
            let _ = dec.read_to_end(&mut out);
            self.decoded = out;
        } else {
            self.decoded.extend_from_slice(&plain);
        }
        if self.decoded.len() > max_body {
            self.decoded.truncate(max_body);
            self.body_done = true;
        }
        if scan && self.decoded.len() > before {
            let win_start = before.saturating_sub(256);
            let tail = String::from_utf8_lossy(&self.decoded[win_start..]);
            if stop(&tail) {
                return true;
            }
        }
        false
    }

    fn dechunk(&mut self, input: &mut &[u8], plain: &mut Vec<u8>) {
        loop {
            match self.chunk_state {
                ChunkState::Size => {
                    let Some(nl) = input.windows(2).position(|w| w == b"\r\n") else {
                        return;
                    };
                    let line = String::from_utf8_lossy(&input[..nl]);
                    let size_str = line.split(';').next().unwrap_or("").trim();
                    let Ok(size) = usize::from_str_radix(size_str, 16) else {
                        self.chunk_state = ChunkState::Done;
                        self.body_done = true;
                        return;
                    };
                    *input = &input[nl + 2..];
                    if size == 0 {
                        self.chunk_state = ChunkState::Trailer;
                    } else {
                        self.chunk_remaining = size;
                        self.chunk_state = ChunkState::Data;
                    }
                }
                ChunkState::Data => {
                    let take = self.chunk_remaining.min(input.len());
                    plain.extend_from_slice(&input[..take]);
                    *input = &input[take..];
                    self.chunk_remaining -= take;
                    if self.chunk_remaining == 0 {
                        self.chunk_state = ChunkState::DataCrlf;
                    } else {
                        return;
                    }
                }
                ChunkState::DataCrlf => {
                    if input.len() < 2 {
                        return;
                    }
                    *input = &input[2..];
                    self.chunk_state = ChunkState::Size;
                }
                ChunkState::Trailer => {
                    let Some(nl) = input.windows(2).position(|w| w == b"\r\n") else {
                        return;
                    };
                    if nl == 0 {
                        *input = &input[2..];
                        self.chunk_state = ChunkState::Done;
                        self.body_done = true;
                        return;
                    }
                    *input = &input[nl + 2..];
                }
                ChunkState::Done => {
                    self.body_done = true;
                    return;
                }
            }
        }
    }

    fn into_result(self, raw: &[u8]) -> (u16, String, String) {
        let body = if self.head_end.is_some() {
            String::from_utf8_lossy(&self.decoded).into_owned()
        } else {
            String::from_utf8_lossy(raw).into_owned()
        };
        (self.code, body, self.location)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 面板错误分类 → RPC 错误码前缀（Dart 决策树据此分类）。
    #[test]
    fn panel_error_maps_categories() {
        use client_panel::error::PanelError as BizError;
        let case = |cat: PanelErrorCategory, code: &str| {
            let s = panel_error(BizError::new(cat, "原文").into());
            assert!(s.starts_with(&format!("{code}:")), "{s}");
            assert!(s.ends_with("原文"), "{s}");
        };
        case(PanelErrorCategory::Network, "panel_network");
        case(PanelErrorCategory::BadCredentials, "panel_bad_credentials");
        case(PanelErrorCategory::Expired, "panel_expired");
        case(PanelErrorCategory::Locked, "panel_locked");
        case(PanelErrorCategory::Server, "panel_server");
        case(PanelErrorCategory::Gateway, "panel_gateway");
    }

    /// 脱敏视图序列化为 camelCase（Dart 按 camelCase 读字段）。
    #[test]
    fn panel_json_serializes_camel_case() {
        let view = client_panel::auth::AccountView {
            email_masked: "a***@b.c".to_owned(),
            balance: 1.5,
            expired_at: None,
            upload: 1,
            download: 2,
            transfer_enable: 3,
            plan_name: Some("套餐".to_owned()),
            reset_day: Some(1),
            alive_ip: 2,
        };
        let v = panel_json(view).expect("serialize");
        assert_eq!(v["emailMasked"], json!("a***@b.c"));
        assert_eq!(v["transferEnable"], json!(3));
        assert_eq!(v["planName"], json!("套餐"));
        assert!(v.get("email_masked").is_none());
    }

    /// panel.* 缺参在构造控制面前报错（不触网/不触 keyring），验证 dispatch 接线。
    #[tokio::test]
    async fn panel_dispatch_validates_args_before_panel() {
        let state = test_state(&["MATCH,g"]).await;
        assert_eq!(
            dispatch(&state, "panel.login", json!({}))
                .await
                .unwrap_err(),
            "missing email"
        );
        assert_eq!(
            dispatch(&state, "panel.login", json!({"email": "a@b.c"}))
                .await
                .unwrap_err(),
            "missing password"
        );
        assert_eq!(
            dispatch(&state, "panel.changePassword", json!({}))
                .await
                .unwrap_err(),
            "missing old-password"
        );
        assert_eq!(
            dispatch(&state, "panel.changePassword", json!({"old-password": "x"}))
                .await
                .unwrap_err(),
            "missing new-password"
        );
    }

    fn test_proxy(name: &str) -> crate::profile::Proxy {
        crate::profile::Proxy {
            name: name.to_owned(),
            kind: "vless".to_owned(),
            server: format!("{name}.example.com"),
            port: 443,
            uuid: "11111111-1111-1111-1111-111111111111".to_owned(),
            network: "ws".to_owned(),
            tls: true,
            servername: None,
            encryption: None,
            ws_opts: None,
            xhttp_opts: None,
            ech_opts: None,
            alpn: Vec::new(),
            require_alpn: false,
            happy_eyeballs: None,
            http_headers: Default::default(),
            capability: None,
            skip_cert_verify: false,
        }
    }

    async fn test_state(rules: &[&str]) -> Arc<CompatState> {
        let profile = crate::profile::Profile {
            proxies: vec![test_proxy("a"), test_proxy("b")],
            proxy_groups: vec![crate::profile::ProxyGroup {
                name: "g".to_owned(),
                kind: "select".to_owned(),
                proxies: vec!["a".to_owned(), "b".to_owned()],
                url: None,
                interval: None,
                tolerance: None,
            }],
            rule_providers: std::collections::HashMap::new(),
            rules: rules.iter().map(|line| (*line).to_owned()).collect(),
        };
        let router =
            crate::router::Router::from_profile(profile, Arc::new(crate::geo::GeoData::default()))
                .expect("router");
        let state = CompatState::new(Arc::new(crate::geo::GeoData::default()));
        *state.mixed_port.lock().await = 0; // 端口 0 由 OS 分配，避免与宿主机已运行的服务冲突
        let context = AppContext::new(router, Arc::new(FakeIp::default()));
        *state.context.lock().await = Some(context);
        state.initialized.store(true, Ordering::Relaxed);
        state
    }

    fn hit(host: &str, proxy: &str, exit: &str) -> Value {
        json!({"host": host, "proxy": proxy, "exit": exit})
    }

    #[tokio::test]
    async fn geo_files_equal_and_temp_guard() {
        let dir = std::env::temp_dir().join(format!(
            "mclash-geo-test-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        tokio::fs::create_dir_all(&dir).await.expect("mkdir");
        let left = dir.join("left.bin");
        let right = dir.join("right.bin");
        tokio::fs::write(&left, b"same").await.expect("left");
        tokio::fs::write(&right, b"same").await.expect("right");
        assert!(files_equal(&left, &right).await.expect("equal"));
        tokio::fs::write(&right, b"diff").await.expect("diff");
        assert!(!files_equal(&left, &right).await.expect("different"));
        assert!(
            !files_equal(&dir.join("missing.bin"), &right)
                .await
                .expect("missing")
        );

        let temp = dir.join("temp.bin");
        tokio::fs::write(&temp, b"temp").await.expect("temp");
        {
            let _guard = GeoTempGuard::new(temp.clone());
        }
        assert!(!temp.exists());

        let kept = dir.join("kept.bin");
        tokio::fs::write(&kept, b"kept").await.expect("kept");
        {
            let mut guard = GeoTempGuard::new(kept.clone());
            guard.commit();
        }
        assert!(kept.exists());
        let _ = tokio::fs::remove_dir_all(&dir).await;
    }

    /// geo.update：未知类型报错；并发去重；合法类型立即返回 Null 并后台执行。
    #[tokio::test]
    async fn geo_update_validates_type_and_dedups() {
        let state = test_state(&["MATCH,g"]).await;
        assert!(geo_update(&state, json!({})).await.is_err());
        assert!(geo_update(&state, json!({"type": "nope"})).await.is_err());
        // 占位进行中 → 重复请求报错。
        state.geo_updating.lock().await.insert("GEOSITE".to_owned());
        let err = geo_update(&state, json!({"type": "geosite"}))
            .await
            .expect_err("dup");
        assert!(err.contains("already in progress"));
        state.geo_updating.lock().await.remove("GEOSITE");
        // 合法类型立即返回（后台下载会因无网络/无 home 失败，但方法本身不报错）。
        let answer = geo_update(&state, json!({"type": "geoip"}))
            .await
            .expect("accepted");
        assert!(answer.is_null());
        // 等后台任务收尾，避免悬挂。
        for _ in 0..50 {
            if !state.geo_updating.lock().await.contains("GEOIP") {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    /// geox-url 覆写优先于默认源。
    #[tokio::test]
    async fn geo_resource_url_prefers_override() {
        let state = test_state(&["MATCH,g"]).await;
        state.geo_urls.lock().await.insert(
            "geosite".to_owned(),
            "https://example.test/geosite.dat".to_owned(),
        );
        assert_eq!(
            geo_resource_url(&state, "GEOSITE").await,
            "https://example.test/geosite.dat"
        );
        assert!(
            geo_resource_url(&state, "GEOIP")
                .await
                .contains("geoip.dat")
        );
    }

    /// profile.clearEffect：正整数 id 删对应目录；非法 id/未初始化报错；
    /// 目录不存在幂等成功；父目录空了才删。
    #[tokio::test]
    async fn profile_clear_effect_removes_only_target_dir() {
        let state = test_state(&["MATCH,g"]).await;
        let home =
            std::env::temp_dir().join(format!("flclash-clear-effect-{}", std::process::id()));
        let root = home.join("profiles").join("providers");
        let target = root.join("42");
        let sibling = root.join("43");
        tokio::fs::create_dir_all(&target)
            .await
            .expect("mkdir target");
        tokio::fs::create_dir_all(&sibling)
            .await
            .expect("mkdir sibling");
        tokio::fs::write(target.join("cache.yaml"), b"x")
            .await
            .expect("write cache");
        *state.home_dir.lock().await = Some(home.clone());

        // 非法 id。
        assert!(
            profile_clear_effect(&state, json!({"profile-id": 0}))
                .await
                .is_err()
        );
        assert!(
            profile_clear_effect(&state, json!({"profile-id": -1}))
                .await
                .is_err()
        );
        assert!(profile_clear_effect(&state, json!({})).await.is_err());

        // 删 42：目录消失，43 保留，父目录因非空保留。
        profile_clear_effect(&state, json!({"profile-id": 42}))
            .await
            .expect("clear");
        assert!(!target.exists());
        assert!(sibling.exists());
        assert!(root.exists());

        // 幂等：再删 42 不报错。
        profile_clear_effect(&state, json!({"profile-id": 42}))
            .await
            .expect("idempotent");

        // 删 43 后父目录空 → 一并移除。
        profile_clear_effect(&state, json!({"profile-id": 43}))
            .await
            .expect("clear sibling");
        assert!(!root.exists());

        let _ = tokio::fs::remove_dir_all(&home).await;
    }

    #[tokio::test]
    async fn config_setup_while_stopped_swaps_router_without_listening() {
        let state = test_state(&["MATCH,g"]).await;
        let path = std::env::temp_dir().join(format!("flclash-setup-{}.yaml", std::process::id()));
        tokio::fs::write(
            &path,
            b"proxies:\n  - {name: hk1, type: vless, server: a.com, port: 443, uuid: u1, network: ws, tls: true}\nproxy-groups:\n  - {name: g, type: select, proxies: [hk1]}\nrules:\n  - MATCH,g\n",
        )
        .await
        .expect("write profile");
        let args = json!({"base": {"path": path.to_str().expect("path"), "overlay": ""}});

        // 关闭状态应用新配置：只换路由器，不启动监听。
        config_setup(&state, args.clone())
            .await
            .expect("setup stopped");
        assert!(!state.listening.load(Ordering::Relaxed));

        // 点击启动：listener.start 正常监听。
        listener_start(&state).await.expect("start");
        assert!(state.listening.load(Ordering::Relaxed));

        // 运行中再次应用：幂等保持监听。
        config_setup(&state, args).await.expect("setup running");
        assert!(state.listening.load(Ordering::Relaxed));

        stop_listener_inner(&state).await;
        let _ = tokio::fs::remove_file(&path).await;
    }

    /// autoRun 竞态：listener.start 早于 config.setup 约 1–2ms 到达，必须短等
    /// context 后继续启动，而不是直接 Err（宿主只回滚不重试）。
    #[tokio::test]
    async fn listener_start_defers_until_context_ready() {
        let state = test_state(&["MATCH,g"]).await;
        // 制造竞态窗口：先拿走 context，20ms 后由「config.setup」放回。
        let saved = state.context.lock().await.clone().expect("ctx");
        *state.context.lock().await = None;
        *state.mixed_port.lock().await = 0; // 端口 0 由 OS 分配，测试间不冲突
        let deferred = Arc::clone(&state);
        let setup = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(20)).await;
            *deferred.context.lock().await = Some(saved);
        });

        listener_start_inner(&state, Duration::from_secs(2))
            .await
            .expect("listener.start 应短等 context 后成功");
        assert!(state.listening.load(Ordering::Relaxed));
        setup.await.expect("join");
        stop_listener_inner(&state).await;
    }

    /// 无 context 且 config.setup 永不到来：有界超时后仍返回 Err，
    /// 宿主按既有逻辑回滚；不得留下「运行中」假象或持久状态。
    #[tokio::test]
    async fn listener_start_times_out_without_context() {
        let state = test_state(&["MATCH,g"]).await;
        *state.context.lock().await = None;
        assert_eq!(
            listener_start_inner(&state, Duration::from_millis(60))
                .await
                .expect_err("no context must fail"),
            "core not configured"
        );
        assert!(!state.listening.load(Ordering::Relaxed));
    }

    /// R16 回归：用户在 start 短等期间点了停止，context 随后才就绪，
    /// 内核不得擅自自启（停核期间不启动监听的语义不能被打破）。
    #[tokio::test]
    async fn listener_stop_supersedes_pending_start() {
        let state = test_state(&["MATCH,g"]).await;
        let saved = state.context.lock().await.clone().expect("ctx");
        *state.context.lock().await = None;
        let stopped = Arc::clone(&state);
        let stop = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(20)).await;
            listener_stop(&stopped).await.expect("stop");
            *stopped.context.lock().await = Some(saved);
        });

        assert_eq!(
            listener_start_inner(&state, Duration::from_secs(2))
                .await
                .expect_err("stop 期间不得启动"),
            "core not configured"
        );
        stop.await.expect("join");
        assert!(!state.listening.load(Ordering::Relaxed));
    }

    /// route.check：出口未变 held=true；选择切换后 held=false；空组 false。
    #[tokio::test]
    async fn route_check_holds_until_selection_moves() {
        let state = test_state(&["MATCH,g"]).await;
        let exit_a = "\"a\" vless a.example.com:443";
        let routes = json!({"routes": [[hit("x.test:443", "", exit_a)]]});
        let answer = route_check(&state, routes.clone()).await.expect("check");
        assert_eq!(answer["held"], json!([true]));

        // 手动切到 b：同一命中链不再成立。
        let ctx = state.context.lock().await.clone().expect("ctx");
        ctx.router().set_selection("g", Some("b")).expect("select");
        let answer = route_check(&state, routes).await.expect("check");
        assert_eq!(answer["held"], json!([false]));

        // 空命中组恒 false；无 routes → null。
        let answer = route_check(&state, json!({"routes": [[]]}))
            .await
            .expect("check");
        assert_eq!(answer["held"], json!([false]));
        let answer = route_check(&state, json!({})).await.expect("check");
        assert!(answer.is_null());
    }

    /// route.check：指定节点名不受模式影响；DIRECT 出口标识稳定。
    #[tokio::test]
    async fn route_check_named_proxy_and_direct() {
        let state = test_state(&["MATCH,g"]).await;
        let ctx = state.context.lock().await.clone().expect("ctx");
        ctx.router()
            .set_outbound_mode(crate::contract::OutboundMode::Direct);
        let routes = json!({"routes": [
            [hit("x.test:443", "a", "\"a\" vless a.example.com:443")],
            [hit("x.test:443", "DIRECT", "\"DIRECT\" Direct ")],
            [hit("x.test:443", "", "\"DIRECT\" Direct ")],
        ]});
        let answer = route_check(&state, routes).await.expect("check");
        assert_eq!(answer["held"], json!([true, true, true]));
    }

    /// probe.hits：拨号记录去重保序，出口按当前路由解析。
    #[tokio::test]
    async fn probe_hits_dedup_and_resolve() {
        let state = test_state(&["MATCH,g"]).await;
        let ctx = state.context.lock().await.clone().expect("ctx");
        let dials = std::sync::Mutex::new(vec![
            "x.test:443".to_owned(),
            "y.test:443".to_owned(),
            "x.test:443".to_owned(),
        ]);
        let hits = probe_hits(&ctx.router(), &ctx.resolver(), &dials, "").await;
        assert_eq!(hits.len(), 2);
        assert_eq!(hits[0]["host"], json!("x.test:443"));
        assert_eq!(hits[0]["exit"], json!("\"a\" vless a.example.com:443"));
        assert_eq!(hits[1]["host"], json!("y.test:443"));
    }

    /// 出口选择契约（同 Go probeDialer）：空名走隧道路由；DIRECT 强制直连、
    /// 绕过规则（未启动代理时 UI 传 DIRECT，不得经代理节点）。
    #[test]
    fn probe_outbound_direct_pins_direct_empty_routes() {
        let profile = crate::profile::Profile {
            proxies: vec![crate::profile::Proxy {
                name: "a".to_owned(),
                kind: "vless".to_owned(),
                server: "a.example.com".to_owned(),
                port: 443,
                uuid: "11111111-1111-1111-1111-111111111111".to_owned(),
                network: "ws".to_owned(),
                tls: true,
                servername: None,
                encryption: None,
                ws_opts: None,
                xhttp_opts: None,
                ech_opts: None,
                alpn: Vec::new(),
                require_alpn: false,
                happy_eyeballs: None,
                http_headers: Default::default(),
                capability: None,
                skip_cert_verify: false,
            }],
            proxy_groups: vec![crate::profile::ProxyGroup {
                name: "g".to_owned(),
                kind: "select".to_owned(),
                proxies: vec!["a".to_owned()],
                url: None,
                interval: None,
                tolerance: None,
            }],
            rule_providers: std::collections::HashMap::new(),
            rules: vec!["MATCH,g".to_owned()],
        };
        let router = crate::router::Router::from_profile(
            profile,
            std::sync::Arc::new(crate::geo::GeoData::default()),
        )
        .unwrap();
        assert!(probe_outbound(&router, "claude.ai", "").is_some());
        assert!(probe_outbound(&router, "claude.ai", "DIRECT").is_none());
        assert!(probe_outbound(&router, "claude.ai", "direct").is_none());
        assert!(probe_outbound(&router, "claude.ai", "a").is_some());
    }

    fn gzip_bytes(data: &[u8]) -> Vec<u8> {
        use flate2::write::GzEncoder;
        use std::io::Write;
        let mut enc = GzEncoder::new(Vec::new(), flate2::Compression::default());
        enc.write_all(data).unwrap();
        enc.finish().unwrap()
    }

    /// 分块喂入 raw，返回 (命中, 解码器)。
    fn feed_chunks(
        raw: &[u8],
        chunk: usize,
        max_body: usize,
        scan: bool,
        stop: impl Fn(&str) -> bool,
    ) -> (bool, BodyDecoder) {
        let mut dec = BodyDecoder::default();
        let mut hit = false;
        let mut end = 0;
        while end < raw.len() {
            end = (end + chunk).min(raw.len());
            if dec.feed(&raw[..end], max_body, scan, &stop) {
                hit = true;
                break;
            }
            if dec.finished(max_body) {
                break;
            }
        }
        (hit, dec)
    }

    #[test]
    fn plain_content_length_body() {
        let raw = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello";
        let (hit, dec) = feed_chunks(raw, 4, 1024, false, |_| false);
        assert!(!hit);
        let (code, body, _) = dec.into_result(raw);
        assert_eq!(code, 200);
        assert_eq!(body, "hello");
    }

    #[test]
    fn chunked_body_decoded() {
        let raw = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n";
        let (_, dec) = feed_chunks(raw, 3, 1024, false, |_| false);
        assert!(dec.body_done);
        let (code, body, _) = dec.into_result(raw);
        assert_eq!(code, 200);
        assert_eq!(body, "hello world");
    }

    #[test]
    fn gzip_body_decoded_incrementally() {
        let payload = "region=US&marker=abcdef0123456789".repeat(20);
        let gz = gzip_bytes(payload.as_bytes());
        let mut raw = format!(
            "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\n\r\n",
            gz.len()
        )
        .into_bytes();
        raw.extend_from_slice(&gz);
        let (_, dec) = feed_chunks(&raw, 7, 1 << 20, false, |_| false);
        let (code, body, _) = dec.into_result(&raw);
        assert_eq!(code, 200);
        assert_eq!(body, payload);
    }

    #[test]
    fn chunked_gzip_combined() {
        let payload = "x".repeat(5000) + "NEEDLE" + &"y".repeat(5000);
        let gz = gzip_bytes(payload.as_bytes());
        let mut raw =
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Encoding: gzip\r\n\r\n"
                .to_vec();
        // 把 gzip 流切成两个 chunk。
        let mid = gz.len() / 2;
        raw.extend_from_slice(format!("{:x}\r\n", mid).as_bytes());
        raw.extend_from_slice(&gz[..mid]);
        raw.extend_from_slice(b"\r\n");
        raw.extend_from_slice(format!("{:x}\r\n", gz.len() - mid).as_bytes());
        raw.extend_from_slice(&gz[mid..]);
        raw.extend_from_slice(b"\r\n0\r\n\r\n");
        let (_, dec) = feed_chunks(&raw, 11, 1 << 20, false, |_| false);
        let (_, body, _) = dec.into_result(&raw);
        assert_eq!(body, payload);
    }

    #[test]
    fn scan_stops_on_marker() {
        let payload = "a".repeat(1000) + ",2,1,200,\"USA" + &"b".repeat(100_000);
        let raw = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{}",
            payload.len(),
            payload
        )
        .into_bytes();
        let marker = ",2,1,200,\"";
        let (hit, dec) = feed_chunks(&raw, 256, 8 << 20, true, |tail| {
            tail.find(marker)
                .is_some_and(|i| i + marker.len() + 3 <= tail.len())
        });
        assert!(hit, "scan must stop once marker + 3 bytes arrive");
        let (_, body, _) = dec.into_result(&raw);
        assert!(body.contains(",2,1,200,\"USA"));
        assert!(body.len() < payload.len(), "must not read the whole body");
    }

    #[test]
    fn scan_window_spans_chunk_boundary() {
        // marker 恰好被 256 字节窗口前的 chunk 边界切开，靠 overlap 命中。
        let prefix = "p".repeat(300);
        let payload = format!("{prefix},2,1,200,\"HKG");
        let raw = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{}",
            payload.len(),
            payload
        )
        .into_bytes();
        let marker = ",2,1,200,\"";
        let (hit, _) = feed_chunks(&raw, 300, 8 << 20, true, |tail| {
            tail.find(marker)
                .is_some_and(|i| i + marker.len() + 3 <= tail.len())
        });
        assert!(hit);
    }

    #[test]
    fn scan_eof_returns_partial_without_error() {
        let raw = b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\nshort";
        let (hit, dec) = feed_chunks(raw, 8, 8 << 20, true, |_| false);
        assert!(!hit);
        let (code, body, _) = dec.into_result(raw);
        assert_eq!(code, 200);
        assert_eq!(body, "short");
    }

    #[test]
    fn max_body_truncates() {
        let payload = "z".repeat(5000);
        let raw = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{}",
            payload.len(),
            payload
        )
        .into_bytes();
        let (_, dec) = feed_chunks(&raw, 64, 1000, false, |_| false);
        let (_, body, _) = dec.into_result(&raw);
        assert_eq!(body.len(), 1000);
    }

    #[test]
    fn location_header_parsed() {
        let raw =
            b"HTTP/1.1 302 Found\r\nLocation: https://example.com/x\r\nContent-Length: 0\r\n\r\n";
        let (_, dec) = feed_chunks(raw, 16, 1024, false, |_| false);
        let (code, _, loc) = dec.into_result(raw);
        assert_eq!(code, 302);
        assert_eq!(loc, "https://example.com/x");
    }
}

#[cfg(test)]
mod wire_contract_tests {
    use std::collections::HashSet;
    use std::time::{SystemTime, UNIX_EPOCH};

    use age::secrecy::ExposeSecret;
    use serde_json::json;

    use super::config_decrypt;

    const NEW_METHODS: &[&str] = &[
        "config.decrypt",
        "proxy.validate",
        "proxy.convert",
        "shareLink.encode",
        "shareLink.decode",
        "filter.validate",
    ];

    fn dart_methods() -> Vec<String> {
        let source = include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../gui/lib/core/method.dart"
        ));
        let mut methods = Vec::new();
        for line in source.lines() {
            let line = line.trim();
            if line.starts_with("///") {
                continue;
            }
            let Some(start) = line.find("('") else {
                continue;
            };
            let rest = &line[start + 2..];
            let Some(end) = rest.find("')") else {
                continue;
            };
            let name = &rest[..end];
            if name.contains('.') {
                methods.push(name.to_owned());
            }
        }
        methods
    }

    fn dispatch_arms() -> HashSet<String> {
        let source = include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/src/flclash/methods.rs"
        ));
        let dispatch = source
            .split_once("pub async fn dispatch")
            .map(|(_, tail)| tail)
            .expect("dispatch function");
        let arms = dispatch
            .split_once("\n        _ =>")
            .map(|(head, _)| head)
            .expect("dispatch default arm");
        let mut names = HashSet::new();
        for line in arms.lines() {
            if !line.contains("=>") {
                continue;
            }
            let pattern = line
                .split_once("=>")
                .map(|(pattern, _)| pattern)
                .unwrap_or("");
            let mut rest = pattern;
            while let Some(start) = rest.find('"') {
                let after = &rest[start + 1..];
                let Some(end) = after.find('"') else {
                    break;
                };
                names.insert(after[..end].to_owned());
                rest = &after[end + 1..];
            }
        }
        names
    }

    #[test]
    fn dart_core_methods_have_dispatch_arms() {
        let arms = dispatch_arms();
        let mut mitm = Vec::new();
        for method in dart_methods() {
            // Go 的 core.crash 是故意 panic 的诊断入口；Rust 侧没有等价物。
            if method == "message" || method == "core.crash" {
                continue;
            }
            if method.starts_with("mitm.") {
                mitm.push(method);
                continue;
            }
            assert!(
                arms.contains(&method),
                "CoreMethod {method} has no flclash dispatch arm"
            );
        }
        assert_eq!(mitm.len(), 8, "MITM method count changed: {mitm:?}");
        for method in mitm {
            assert!(
                !arms.contains(&method),
                "MITM method {method} must stay not_implemented"
            );
        }
        for method in NEW_METHODS {
            assert!(arms.contains(*method), "missing new method {method}");
        }
    }

    #[test]
    fn config_decrypt_uses_age_armor_and_rejects_the_wrong_identity() {
        let identity = age::x25519::Identity::generate();
        let recipient = identity.to_public();
        let ciphertext =
            age::encrypt_and_armor(&recipient, b"mixed-port: 7890\n").expect("encrypt age fixture");
        let path = std::env::temp_dir().join(format!(
            "mclash-age-{}-{}.age",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |duration| duration.as_nanos())
        ));
        std::fs::write(&path, ciphertext).expect("write age fixture");
        let secret = identity.to_string();
        let decrypted = config_decrypt(json!({
            "path": path,
            "age-secret-key": secret.expose_secret(),
        }))
        .expect("decrypt");
        assert_eq!(decrypted, json!("mixed-port: 7890\n"));

        let other = age::x25519::Identity::generate().to_string();
        assert!(
            config_decrypt(json!({
                "path": path,
                "age-secret-key": other.expose_secret(),
            }))
            .is_err()
        );
        let _ = std::fs::remove_file(path);
    }
}

#[cfg(test)]
mod dispatch_contract_tests {
    use std::sync::Arc;

    use serde_json::json;

    use super::{CompatState, dispatch};

    #[tokio::test]
    async fn new_methods_do_not_fall_through_to_not_implemented() {
        let state = Arc::new(CompatState::new(Arc::new(crate::geo::GeoData::default())));
        for method in [
            "config.decrypt",
            "proxy.validate",
            "proxy.convert",
            "shareLink.encode",
            "shareLink.decode",
            "filter.validate",
        ] {
            let error = dispatch(&state, method, json!({})).await.expect_err(method);
            assert!(
                !error.starts_with("not_implemented:"),
                "{method} still falls through: {error}"
            );
        }
    }

    #[tokio::test]
    async fn mitm_methods_stay_not_implemented() {
        let state = Arc::new(CompatState::new(Arc::new(crate::geo::GeoData::default())));
        for method in [
            "mitm.certificate",
            "mitm.generateCertificate",
            "mitm.validate",
            "mitm.issueCertificate",
            "mitm.runScript",
            "mitm.exchanges",
            "mitm.exchange",
            "mitm.body",
        ] {
            let error = dispatch(&state, method, json!({})).await.expect_err(method);
            assert!(
                error.starts_with("not_implemented:"),
                "{method} is no longer a MITM stub: {error}"
            );
        }
    }
}
