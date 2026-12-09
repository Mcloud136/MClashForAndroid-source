use client_panel::controller::PanelController;
use client_panel::error::{Error, PanelErrorCategory};
use jni::JNIEnv;
use jni::objects::{JObject, JString};
use jni::sys::jstring;
use serde_json::{Value, json};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::Path;
use std::sync::OnceLock;
use std::time::Duration;
use tokio::sync::Mutex;

static RUNTIME: OnceLock<tokio::runtime::Runtime> = OnceLock::new();
static CONTROLLER: OnceLock<Mutex<Option<PanelController>>> = OnceLock::new();

fn runtime() -> &'static tokio::runtime::Runtime {
    RUNTIME.get_or_init(|| {
        // Android 进程内与 client-core 共用默认 provider：client-core 启动时
        // 安装 aws-lc-rs（ECH/HPKE 需要）；面板 TLS 均使用显式 ring 配置，
        // 不再抢占进程默认 provider。
        #[cfg(not(target_os = "android"))]
        let _ = rustls::crypto::ring::default_provider().install_default();
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("panel runtime")
    })
}

fn controller_slot() -> &'static Mutex<Option<PanelController>> {
    CONTROLLER.get_or_init(|| Mutex::new(None))
}

fn error_json(error: &Error) -> Value {
    eprintln!("MCLASH_PANEL error_category={:?}", error.panel_category());
    let (code, message) = match error.panel_category() {
        Some(PanelErrorCategory::BadCredentials) => ("bad_credentials", "邮箱或密码错误"),
        Some(PanelErrorCategory::Locked) => ("locked", "尝试次数过多，请稍后再试"),
        Some(PanelErrorCategory::Expired) => ("expired", "登录已过期，请重新登录"),
        Some(PanelErrorCategory::Network) => ("network", "网络不可用，请检查连接"),
        Some(PanelErrorCategory::Gateway) => ("gateway", "服务暂不可用，请稍后重试"),
        Some(PanelErrorCategory::Server) => ("server", "服务异常，请稍后重试"),
        None => ("error", "操作失败，请重试"),
    };
    json!({ "ok": false, "code": code, "message": message })
}

async fn login_async(email: String, password: String) -> Value {
    let slot = controller_slot();
    let mut guard = slot.lock().await;
    if guard.is_none() {
        match PanelController::new_auth_only() {
            Ok(controller) => *guard = Some(controller),
            Err(error) => return error_json(&error),
        }
    }
    let Some(controller) = guard.as_ref() else {
        return json!({ "ok": false, "code": "error", "message": "初始化失败，请重试" });
    };
    match tokio::time::timeout(
        Duration::from_secs(20),
        controller.login(&email, &password, false),
    )
    .await
    {
        Ok(Ok(account)) => json!({ "ok": true, "account": account }),
        Ok(Err(error)) => error_json(&error),
        Err(_) => json!({ "ok": false, "code": "network", "message": "登录超时，请检查网络" }),
    }
}

async fn account_async() -> Value {
    let slot = controller_slot();
    let guard = slot.lock().await;
    let Some(controller) = guard.as_ref() else {
        return json!({ "ok": false, "code": "no_session", "message": "请先登录" });
    };
    match tokio::time::timeout(Duration::from_secs(20), controller.info()).await {
        Ok(Ok(account)) => json!({ "ok": true, "account": account }),
        Ok(Err(error)) => error_json(&error),
        Err(_) => json!({ "ok": false, "code": "network", "message": "账户请求超时，请重试" }),
    }
}

fn download_client() -> Result<reqwest::Client, reqwest::Error> {
    let mut builder = reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(30))
        .redirect(reqwest::redirect::Policy::limited(5))
        .user_agent("Mclash/2.0.0-beta.2 clash-verge Platform/android");
    #[cfg(target_os = "android")]
    {
        let mut roots = rustls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let provider = std::sync::Arc::new(rustls::crypto::ring::default_provider());
        if let Ok(config) = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map(|builder| builder.with_root_certificates(roots).with_no_client_auth())
        {
            builder = builder.use_preconfigured_tls(config);
        }
    }
    builder.build()
}

fn count_proxies(text: &str) -> (String, usize) {
    if let Ok(value) = serde_yaml_ng::from_str::<serde_yaml_ng::Value>(text) {
        let count = value
            .get("proxies")
            .and_then(|proxies| proxies.as_sequence())
            .map(|proxies| proxies.len())
            .unwrap_or(0);
        return ("yaml".to_owned(), count);
    }
    if let Ok(value) = serde_json::from_str::<Value>(text) {
        let count = value
            .get("proxies")
            .and_then(|proxies| proxies.as_array())
            .map(|proxies| proxies.len())
            .unwrap_or(0);
        return ("json".to_owned(), count);
    }
    ("unknown".to_owned(), 0)
}

async fn subscribe_async(path: String) -> Value {
    let slot = controller_slot();
    let guard = slot.lock().await;
    let Some(controller) = guard.as_ref() else {
        return json!({ "ok": false, "code": "no_session", "message": "请先登录" });
    };
    let view = match tokio::time::timeout(Duration::from_secs(15), controller.get_subscribe()).await
    {
        Ok(Ok(view)) => view,
        Ok(Err(error)) => return error_json(&error),
        Err(_) => {
            return json!({ "ok": false, "code": "network", "message": "订阅地址获取超时" });
        }
    };
    let client = match download_client() {
        Ok(client) => client,
        Err(error) => {
            eprintln!("MCLASH_PANEL subscribe client error={error}");
            return json!({ "ok": false, "code": "error", "message": "订阅下载初始化失败" });
        }
    };
    let response = client
        .get(&view.subscribe_url)
        .header("X-Mclash-Client", "MClash")
        .header("X-Mclash-Transport", "xhttp")
        .header("X-Mclash-Version", "2.0.0-beta.2")
        .header("X-Mclash-Xhttp-Modes", "packet-up,stream-up")
        .send()
        .await;
    let response = match response {
        Ok(response) => response,
        Err(error) => {
            eprintln!("MCLASH_PANEL subscribe transport error={error}");
            return json!({ "ok": false, "code": "network", "message": "订阅下载失败，请检查网络" });
        }
    };
    if !response.status().is_success() {
        eprintln!("MCLASH_PANEL subscribe http status={}", response.status());
        return json!({ "ok": false, "code": "server", "message": "订阅下载失败，请稍后重试" });
    }
    let bytes = match response.bytes().await {
        Ok(bytes) => bytes,
        Err(error) => {
            eprintln!("MCLASH_PANEL subscribe body error={error}");
            return json!({ "ok": false, "code": "network", "message": "订阅下载失败，请检查网络" });
        }
    };
    if bytes.is_empty() || bytes.len() > 5 * 1024 * 1024 {
        return json!({ "ok": false, "code": "server", "message": "订阅内容异常" });
    }
    let file = Path::new(&path);
    if let Some(parent) = file.parent()
        && std::fs::create_dir_all(parent).is_err()
    {
        return json!({ "ok": false, "code": "error", "message": "订阅保存失败" });
    }
    if std::fs::write(file, &bytes).is_err() {
        return json!({ "ok": false, "code": "error", "message": "订阅保存失败" });
    }
    let text = String::from_utf8_lossy(&bytes);
    let (format, proxies) = count_proxies(&text);
    json!({ "ok": true, "bytes": bytes.len(), "proxies": proxies, "format": format })
}

async fn logout_async() -> Value {
    let slot = controller_slot();
    let mut guard = slot.lock().await;
    if let Some(controller) = guard.as_ref() {
        let _ = controller.logout().await;
    }
    *guard = None;
    json!({ "ok": true })
}

fn string_result(env: JNIEnv, value: String) -> jstring {
    match env.new_string(value) {
        Ok(java_string) => java_string.into_raw(),
        Err(_) => std::ptr::null_mut(),
    }
}

fn read_string(env: &mut JNIEnv, value: &JString) -> Option<String> {
    env.get_string(value).ok().map(Into::into)
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_cn_mcloud_mclash_core_PanelNative_nativeLogin(
    mut env: JNIEnv,
    _this: JObject,
    email: JString,
    password: JString,
) -> jstring {
    let result = catch_unwind(AssertUnwindSafe(|| {
        let email = read_string(&mut env, &email).unwrap_or_default();
        let password = read_string(&mut env, &password).unwrap_or_default();
        if email.trim().is_empty() || password.is_empty() {
            return json!({ "ok": false, "code": "bad_input", "message": "请输入邮箱和密码" });
        }
        runtime().block_on(login_async(email, password))
    }))
    .unwrap_or_else(|_| json!({ "ok": false, "code": "error", "message": "操作失败，请重试" }));
    string_result(env, result.to_string())
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_cn_mcloud_mclash_core_PanelNative_nativeSubscribe(
    mut env: JNIEnv,
    _this: JObject,
    path: JString,
) -> jstring {
    let result = catch_unwind(AssertUnwindSafe(|| {
        let path = read_string(&mut env, &path).unwrap_or_default();
        if path.is_empty() {
            return json!({ "ok": false, "code": "bad_input", "message": "订阅路径无效" });
        }
        runtime().block_on(subscribe_async(path))
    }))
    .unwrap_or_else(|_| json!({ "ok": false, "code": "error", "message": "操作失败，请重试" }));
    string_result(env, result.to_string())
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_cn_mcloud_mclash_core_PanelNative_nativeAccount(
    env: JNIEnv,
    _this: JObject,
) -> jstring {
    let result = catch_unwind(AssertUnwindSafe(|| runtime().block_on(account_async())))
        .unwrap_or_else(|_| json!({ "ok": false, "code": "error", "message": "操作失败，请重试" }));
    string_result(env, result.to_string())
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_cn_mcloud_mclash_core_PanelNative_nativeLogout(
    env: JNIEnv,
    _this: JObject,
) -> jstring {
    let result = catch_unwind(AssertUnwindSafe(|| runtime().block_on(logout_async())))
        .unwrap_or_else(|_| json!({ "ok": false, "code": "error", "message": "操作失败，请重试" }));
    string_result(env, result.to_string())
}
