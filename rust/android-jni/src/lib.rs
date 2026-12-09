use std::any::Any;
use std::fs;
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};
use std::time::{Duration, Instant};

use clap::Parser;
use jni::JNIEnv;
use jni::objects::{JObject, JString};
use jni::sys::{jint, jstring};
use serde_json::{Value, json};

const SOCKS_LISTEN: &str = "127.0.0.1:7890";
const START_TIMEOUT: Duration = Duration::from_secs(5);

static CORE: OnceLock<Mutex<Option<RunningCore>>> = OnceLock::new();
/// 日志 guard 必须在进程生命周期内保活；不具名类型避免暴露 tracing-appender。
static LOG_GUARD: Mutex<Option<Box<dyn Any + Send>>> = Mutex::new(None);

#[cfg(target_os = "android")]
static VPN_RUNTIME: OnceLock<tokio::runtime::Runtime> = OnceLock::new();
#[cfg(target_os = "android")]
static VPN: OnceLock<Mutex<Option<client_core::tun::FdTunRuntime>>> = OnceLock::new();

#[cfg(target_os = "android")]
fn vpn_runtime() -> &'static tokio::runtime::Runtime {
    VPN_RUNTIME.get_or_init(|| {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("vpn runtime")
    })
}

#[cfg(target_os = "android")]
fn vpn_slot() -> &'static Mutex<Option<client_core::tun::FdTunRuntime>> {
    VPN.get_or_init(|| Mutex::new(None))
}

#[cfg(target_os = "android")]
fn install_protector(env: &mut JNIEnv) -> Result<(), String> {
    let vm = env.get_java_vm().map_err(|error| error.to_string())?;
    let class = env
        .find_class("cn/mcloud/mclash/service/VpnProtector")
        .map_err(|error| error.to_string())?;
    let class = env
        .new_global_ref(class)
        .map_err(|error| error.to_string())?;
    let vm = std::sync::Arc::new(vm);
    client_core::net_bind::set_android_socket_protector(std::sync::Arc::new(move |fd| {
        let Ok(mut env) = vm.attach_current_thread() else {
            return false;
        };
        env.call_static_method(&class, "protect", "(I)Z", &[jni::objects::JValue::Int(fd)])
            .ok()
            .and_then(|value| value.z().ok())
            .unwrap_or(false)
    }));
    Ok(())
}

#[cfg(target_os = "android")]
fn start_vpn(fd: i32) -> Result<Value, (String, String)> {
    use std::os::fd::{FromRawFd, IntoRawFd, OwnedFd};

    let owned = unsafe { OwnedFd::from_raw_fd(fd) };
    let mut slot = vpn_slot().lock().unwrap_or_else(PoisonError::into_inner);
    if slot.is_some() {
        return Err(("already_running".to_owned(), "VPN 已在运行".to_owned()));
    }
    let Some(context) = client_core::context::current_context() else {
        return Err(("no_core".to_owned(), "内核未运行".to_owned()));
    };
    let raw = owned.into_raw_fd();
    match vpn_runtime().block_on(client_core::tun::FdTunRuntime::start(context, raw)) {
        Ok(runtime) => {
            *slot = Some(runtime);
            Ok(json!({}))
        }
        Err(error) => Err(("start".to_owned(), error.to_string())),
    }
}

#[cfg(target_os = "android")]
fn stop_vpn() -> Result<Value, (String, String)> {
    let runtime = {
        let mut slot = vpn_slot().lock().unwrap_or_else(PoisonError::into_inner);
        let Some(runtime) = slot.take() else {
            return Err(("not_running".to_owned(), "VPN 未运行".to_owned()));
        };
        runtime
    };
    vpn_runtime().block_on(runtime.stop());
    Ok(json!({}))
}

#[cfg(target_os = "android")]
fn node_snapshot_json() -> Result<Value, (String, String)> {
    let Some(context) = client_core::context::current_context() else {
        return Err(("no_core".to_owned(), "内核未运行".to_owned()));
    };
    let snapshot = context.router().node_snapshot();
    serde_json::to_value(snapshot).map_err(|error| ("encode".to_owned(), error.to_string()))
}

#[cfg(target_os = "android")]
fn select_node(group: &str, node: &str) -> Result<Value, (String, String)> {
    let Some(context) = client_core::context::current_context() else {
        return Err(("no_core".to_owned(), "内核未运行".to_owned()));
    };
    let target = if node.is_empty() { None } else { Some(node) };
    context
        .router()
        .set_selection(group, target)
        .map_err(|_| ("selection".to_owned(), "节点选择失败".to_owned()))?;
    Ok(json!({ "group": group, "node": node }))
}

#[cfg(target_os = "android")]
fn connections_json() -> Result<Value, (String, String)> {
    let Some(context) = client_core::context::current_context() else {
        return Err(("no_core".to_owned(), "内核未运行".to_owned()));
    };
    let (total, active, up, down) = context.metrics.snapshot();
    let connections: Vec<Value> = context
        .tracker
        .snapshot()
        .into_iter()
        .map(|conn| {
            json!({
                "id": conn.id,
                "host": conn.host,
                "chain": conn.chain,
                "rule": conn.rule,
                "up": conn.up,
                "down": conn.down,
                "start": conn.start,
            })
        })
        .collect();
    Ok(json!({
        "connections": connections,
        "total": total,
        "active": active,
        "up": up,
        "down": down,
    }))
}

/// 调试用连接分段快照；只包含固定枚举/时长/节点稳定 ID，不含目标域名或地址。
#[cfg(all(target_os = "android", feature = "debug-metrics"))]
fn metrics_snapshot_json() -> Result<Value, (String, String)> {
    let Some(context) = client_core::context::current_context() else {
        return Err(("no_core".to_owned(), "内核未运行".to_owned()));
    };
    serde_json::to_value(context.metrics.connection_snapshot())
        .map_err(|error| ("encode".to_owned(), error.to_string()))
}

/// 物理网络切换：关闭所有已登记的中继，让应用立即重连到新网络
/// （旧 socket 仍绑定在已离开的网络上，不主动关闭要等 TCP 超时）。
#[cfg(target_os = "android")]
fn reset_network() -> Result<Value, (String, String)> {
    let Some(context) = client_core::context::current_context() else {
        return Err(("no_core".to_owned(), "内核未运行".to_owned()));
    };
    let closed = context.tracker.snapshot().len();
    context.tracker.close_all();
    // 网络切换后旧上游的 TTL 缓存可能不再可达（与 FlClash network.changed 同口径）。
    context.resolver().clear_cache();
    // UDP 会话仍绑在旧物理网络，一并清空；fake-ip 映射保留。
    let udp_cleared = {
        let slot = vpn_slot().lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(runtime) = slot.as_ref() {
            vpn_runtime().block_on(runtime.reset_network());
            true
        } else {
            false
        }
    };
    Ok(json!({ "closed": closed, "udp_cleared": udp_cleared }))
}

#[cfg(target_os = "android")]
fn vpn_status() -> Value {
    let slot = vpn_slot().lock().unwrap_or_else(PoisonError::into_inner);
    let vpn_running = slot.is_some();
    drop(slot);
    let core = core_status();
    let core_state = core
        .get("state")
        .and_then(Value::as_str)
        .unwrap_or("unknown");
    json!({
        "state": if vpn_running { "running" } else { "stopped" },
        "core_state": core_state,
        "degraded": vpn_running && core_state != "running",
    })
}

struct RunningCore {
    shutdown: tokio::sync::watch::Sender<bool>,
    running: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

fn core_slot() -> &'static Mutex<Option<RunningCore>> {
    CORE.get_or_init(|| Mutex::new(None))
}

fn lock_core() -> MutexGuard<'static, Option<RunningCore>> {
    core_slot().lock().unwrap_or_else(PoisonError::into_inner)
}

fn version_string() -> String {
    format!("core {} (android-jni)", env!("CARGO_PKG_VERSION"))
}

fn ok_json(extra: Value) -> String {
    let mut value = json!({ "ok": true });
    if let (Some(map), Some(extra)) = (value.as_object_mut(), extra.as_object()) {
        for (key, item) in extra {
            map.insert(key.clone(), item.clone());
        }
    }
    value.to_string()
}

fn err_json(code: &str, message: &str) -> String {
    json!({ "ok": false, "code": code, "message": message }).to_string()
}

/// 订阅 YAML → client-core JSON profile（先写临时文件再原子替换）。
fn convert_profile_file(yaml_path: &str, json_path: &str) -> Result<(usize, usize, usize), String> {
    let yaml = fs::read_to_string(yaml_path).map_err(|error| format!("read yaml: {error}"))?;
    let profile = client_core::profile::Profile::from_clash_yaml(&yaml)
        .map_err(|error| format!("parse yaml: {error}"))?;
    let counts = (
        profile.proxies.len(),
        profile.proxy_groups.len(),
        profile.rules.len(),
    );
    let bytes =
        serde_json::to_vec_pretty(&profile).map_err(|error| format!("encode profile: {error}"))?;
    let tmp = format!("{json_path}.tmp");
    fs::write(&tmp, &bytes).map_err(|error| format!("write profile: {error}"))?;
    fs::rename(&tmp, json_path).map_err(|error| format!("replace profile: {error}"))?;
    Ok(counts)
}

fn ensure_logging(log_dir: &str) -> Result<(), String> {
    let mut guard = LOG_GUARD.lock().unwrap_or_else(PoisonError::into_inner);
    if guard.is_none() {
        let appender = client_core::logging::init_with(Some(PathBuf::from(log_dir)), "core")
            .map_err(|error| format!("logging init: {error}"))?;
        *guard = Some(Box::new(appender));
    }
    Ok(())
}

fn geo_file(dir: &Path, name: &str) -> Option<String> {
    let path = dir.join(name);
    path.is_file().then(|| path.to_string_lossy().into_owned())
}

fn listen_port(listen: &str) -> Option<u16> {
    listen.parse::<SocketAddr>().ok().map(|addr| addr.port())
}

fn wait_listen(listen: &str, running: &AtomicBool) -> bool {
    let Some(port) = listen_port(listen) else {
        return false;
    };
    if port == 0 {
        return true;
    }
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let deadline = Instant::now() + START_TIMEOUT;
    while Instant::now() < deadline {
        if !running.load(Ordering::SeqCst) {
            return false;
        }
        if TcpStream::connect_timeout(&addr, Duration::from_millis(200)).is_ok() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    false
}

fn start_core(
    listen: String,
    profile_path: String,
    log_dir: String,
    geo_dir: String,
) -> Result<Value, (String, String)> {
    let mut slot = lock_core();
    if let Some(core) = slot.as_ref()
        && core.running.load(Ordering::SeqCst)
    {
        return Err(("already_running".to_owned(), "内核已在运行".to_owned()));
    }
    if let Some(mut stale) = slot.take()
        && let Some(handle) = stale.thread.take()
    {
        let _ = handle.join();
    }
    #[cfg(target_os = "android")]
    client_core::context::clear_current_context();

    ensure_logging(&log_dir).map_err(|message| ("logging".to_owned(), message))?;

    let mut args: Vec<String> = vec![
        "client-core".to_owned(),
        "--listen".to_owned(),
        listen.clone(),
        "--profile".to_owned(),
        profile_path,
        "--log-dir".to_owned(),
        log_dir.clone(),
    ];
    let geo = PathBuf::from(&geo_dir);
    if let Some(path) = geo_file(&geo, "geoip-cn.txt") {
        args.push("--geoip".to_owned());
        args.push(path);
    }
    if let Some(path) = geo_file(&geo, "geosite-cn.txt") {
        args.push("--geosite".to_owned());
        args.push(path);
    }
    let config = client_core::config::Config::try_parse_from(&args)
        .map_err(|error| ("config".to_owned(), error.to_string()))?;
    config
        .validate()
        .map_err(|error| ("config".to_owned(), error.to_string()))?;

    let (shutdown, shutdown_rx) = tokio::sync::watch::channel(false);
    let running = Arc::new(AtomicBool::new(true));
    let thread_running = Arc::clone(&running);
    let thread = std::thread::Builder::new()
        .name("mclash-core".to_owned())
        .spawn(move || {
            let result = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .enable_all()
                .build();
            if let Ok(runtime) = result {
                let _ = runtime.block_on(client_core::app::run(config, shutdown_rx));
            }
            // 正常停止或 app::run 异常退出都要撤销 context，避免 vpn 拿到旧快照。
            #[cfg(target_os = "android")]
            client_core::context::clear_current_context();
            thread_running.store(false, Ordering::SeqCst);
        })
        .map_err(|error| ("spawn".to_owned(), format!("spawn core: {error}")))?;

    // 先登记句柄再等端口：等待期间 stop/status 不被长临界区阻塞。
    *slot = Some(RunningCore {
        shutdown,
        running: Arc::clone(&running),
        thread: Some(thread),
    });
    drop(slot);

    if !wait_listen(&listen, &running) {
        let _ = stop_core();
        return Err(("start_timeout".to_owned(), "内核启动超时".to_owned()));
    }
    Ok(json!({ "listen": listen, "log_dir": log_dir }))
}

fn stop_core() -> Result<Value, (String, String)> {
    // 即使槽位已空，也不能把上次运行留下的 context 暴露给 VPN。
    #[cfg(target_os = "android")]
    client_core::context::clear_current_context();
    let mut slot = lock_core();
    let Some(mut core) = slot.take() else {
        return Err(("not_running".to_owned(), "内核未运行".to_owned()));
    };
    let _ = core.shutdown.send(true);
    if let Some(handle) = core.thread.take() {
        let _ = handle.join();
    }
    #[cfg(target_os = "android")]
    client_core::context::clear_current_context();
    Ok(json!({}))
}

fn core_status() -> Value {
    let mut slot = lock_core();
    match slot.as_ref() {
        Some(core) if core.running.load(Ordering::SeqCst) => json!({ "state": "running" }),
        Some(_) => {
            if let Some(mut stale) = slot.take()
                && let Some(handle) = stale.thread.take()
            {
                let _ = handle.join();
            }
            json!({ "state": "exited" })
        }
        None => json!({ "state": "stopped" }),
    }
}

fn read_string(env: &mut JNIEnv, value: &JString) -> Option<String> {
    env.get_string(value).ok().map(Into::into)
}

fn string_result(env: JNIEnv, value: String) -> jstring {
    match env.new_string(value) {
        Ok(java_string) => java_string.into_raw(),
        Err(_) => std::ptr::null_mut(),
    }
}

fn guard<F: FnOnce() -> String>(env: JNIEnv, action: F) -> jstring {
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(action));
    match result {
        Ok(value) => string_result(env, value),
        Err(_) => string_result(env, err_json("panic", "内核调用发生内部错误").to_owned()),
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_cn_mcloud_mclash_core_CoreNative_nativeVersion(
    env: JNIEnv,
    _this: JObject,
) -> jstring {
    guard(env, version_string)
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_cn_mcloud_mclash_core_CoreNative_nativeConvertSubscription(
    mut env: JNIEnv,
    _this: JObject,
    yaml_path: JString,
    json_path: JString,
) -> jstring {
    let yaml_path = read_string(&mut env, &yaml_path).unwrap_or_default();
    let json_path = read_string(&mut env, &json_path).unwrap_or_default();
    guard(env, move || {
        match convert_profile_file(&yaml_path, &json_path) {
            Ok((proxies, groups, rules)) => ok_json(json!({
                "proxies": proxies,
                "groups": groups,
                "rules": rules,
            })),
            Err(message) => err_json("convert", &message),
        }
    })
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_cn_mcloud_mclash_core_CoreNative_nativeStartCore(
    mut env: JNIEnv,
    _this: JObject,
    listen: JString,
    profile_path: JString,
    log_dir: JString,
    geo_dir: JString,
) -> jstring {
    let listen = read_string(&mut env, &listen).unwrap_or_else(|| SOCKS_LISTEN.to_owned());
    let profile_path = read_string(&mut env, &profile_path).unwrap_or_default();
    let log_dir = read_string(&mut env, &log_dir).unwrap_or_default();
    let geo_dir = read_string(&mut env, &geo_dir).unwrap_or_default();
    guard(env, move || {
        match start_core(listen, profile_path, log_dir, geo_dir) {
            Ok(value) => ok_json(value),
            Err((code, message)) => err_json(&code, &message),
        }
    })
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_cn_mcloud_mclash_core_CoreNative_nativeStopCore(
    env: JNIEnv,
    _this: JObject,
) -> jstring {
    guard(env, || match stop_core() {
        Ok(value) => ok_json(value),
        Err((code, message)) => err_json(&code, &message),
    })
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_cn_mcloud_mclash_core_CoreNative_nativeCoreStatus(
    env: JNIEnv,
    _this: JObject,
) -> jstring {
    guard(env, || core_status().to_string())
}

#[unsafe(no_mangle)]
#[cfg(target_os = "android")]
pub extern "system" fn Java_cn_mcloud_mclash_core_CoreNative_nativeStartVpn(
    mut env: JNIEnv,
    _this: JObject,
    fd: jint,
) -> jstring {
    if let Err(message) = install_protector(&mut env) {
        return string_result(env, err_json("protector", &message));
    }
    guard(env, move || match start_vpn(fd) {
        Ok(value) => ok_json(value),
        Err((code, message)) => err_json(&code, &message),
    })
}

#[unsafe(no_mangle)]
#[cfg(target_os = "android")]
pub extern "system" fn Java_cn_mcloud_mclash_core_CoreNative_nativeStopVpn(
    env: JNIEnv,
    _this: JObject,
) -> jstring {
    guard(env, || match stop_vpn() {
        Ok(value) => ok_json(value),
        Err((code, message)) => err_json(&code, &message),
    })
}

#[unsafe(no_mangle)]
#[cfg(target_os = "android")]
pub extern "system" fn Java_cn_mcloud_mclash_core_CoreNative_nativeVpnStatus(
    env: JNIEnv,
    _this: JObject,
) -> jstring {
    guard(env, || vpn_status().to_string())
}

#[unsafe(no_mangle)]
#[cfg(target_os = "android")]
pub extern "system" fn Java_cn_mcloud_mclash_core_CoreNative_nativeNodeSnapshot(
    env: JNIEnv,
    _this: JObject,
) -> jstring {
    guard(env, || match node_snapshot_json() {
        Ok(value) => ok_json(value),
        Err((code, message)) => err_json(&code, &message),
    })
}

#[unsafe(no_mangle)]
#[cfg(target_os = "android")]
pub extern "system" fn Java_cn_mcloud_mclash_core_CoreNative_nativeSelectNode(
    mut env: JNIEnv,
    _this: JObject,
    group: JString,
    node: JString,
) -> jstring {
    let group = read_string(&mut env, &group).unwrap_or_default();
    let node = read_string(&mut env, &node).unwrap_or_default();
    guard(env, move || match select_node(&group, &node) {
        Ok(value) => ok_json(value),
        Err((code, message)) => err_json(&code, &message),
    })
}

#[unsafe(no_mangle)]
#[cfg(target_os = "android")]
pub extern "system" fn Java_cn_mcloud_mclash_core_CoreNative_nativeConnections(
    env: JNIEnv,
    _this: JObject,
) -> jstring {
    guard(env, || match connections_json() {
        Ok(value) => ok_json(value),
        Err((code, message)) => err_json(&code, &message),
    })
}

#[unsafe(no_mangle)]
#[cfg(target_os = "android")]
pub extern "system" fn Java_cn_mcloud_mclash_core_CoreNative_nativeResetNetwork(
    env: JNIEnv,
    _this: JObject,
) -> jstring {
    guard(env, || match reset_network() {
        Ok(value) => ok_json(value),
        Err((code, message)) => err_json(&code, &message),
    })
}

/// 仅 debug 组件 `DebugMetrics` 调用；debug APK 专用构建启用
/// `debug-metrics` feature；release 不导出该符号。
#[unsafe(no_mangle)]
#[cfg(all(target_os = "android", feature = "debug-metrics"))]
pub extern "system" fn Java_cn_mcloud_mclash_service_DebugMetrics_nativeMetrics(
    env: JNIEnv,
    _this: JObject,
) -> jstring {
    guard(env, || match metrics_snapshot_json() {
        Ok(value) => value.to_string(),
        Err((code, message)) => err_json(&code, &message),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const YAML: &str = r#"
proxies:
  - name: hk1
    type: vless
    server: hk1.example.com
    port: 443
    uuid: 11111111-1111-1111-1111-111111111111
    tls: true
    network: xhttp
    ech-opts:
      enable: true
proxy-groups:
  - name: proxy
    type: select
    proxies: [hk1]
rules:
  - MATCH,proxy
"#;

    #[test]
    fn converts_yaml_to_profile_json() {
        let dir = std::env::temp_dir().join(format!("mclash-core-jni-{}", std::process::id()));
        fs::create_dir_all(&dir).expect("temp dir");
        let yaml_path = dir.join("sub.yaml");
        let json_path = dir.join("profile.json");
        fs::write(&yaml_path, YAML).expect("write yaml");
        let counts =
            convert_profile_file(&yaml_path.to_string_lossy(), &json_path.to_string_lossy())
                .expect("convert");
        assert_eq!(counts, (1, 1, 1));
        let json_text = fs::read_to_string(&json_path).expect("read json");
        let value: Value = serde_json::from_str(&json_text).expect("parse json");
        assert_eq!(value["proxies"][0]["network"], "xhttp");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn listen_port_parses() {
        assert_eq!(listen_port("127.0.0.1:7890"), Some(7890));
        assert_eq!(listen_port("bad"), None);
    }

    #[test]
    fn status_starts_stopped() {
        assert_eq!(core_status()["state"], "stopped");
    }
}
