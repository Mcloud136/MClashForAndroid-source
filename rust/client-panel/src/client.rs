//! 面板 HTTP 客户端（g2a-login-plan §1/§3.5，与 C# PanelClient 等价）。
//!
//! 超时：连接 10s / 请求 30s；重试：仅 GET 幂等 1s/2s/4s 上限 3 次，login/POST 永不重试。
//! 日志只写方法/路径名/状态码/耗时（不写 URL query/body/头，防凭据泄漏）。
//! TLS 用 rustls（与内核同栈），进程级 CryptoProvider 由调用方安装。

use std::error::Error as _;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use reqwest::header::{AUTHORIZATION, CONTENT_TYPE, HeaderMap, HeaderValue};
use serde_json::Value;

use crate::config::{SITE_BASE_URL, USER_AGENT as UA};
use crate::crypto::embedded;
use crate::error::{Error, PanelError, PanelErrorCategory, Result};

/// GET 幂等退避延迟。
const RETRY_DELAYS: [Duration; 3] = [
    Duration::from_secs(1),
    Duration::from_secs(2),
    Duration::from_secs(4),
];

/// 本地代理端口提供者：`Some(port)` 表示本次请求走 `127.0.0.1:port`。
///
/// 由调用方（内核）注入，只在 **TUN 真正接管默认路由** 时返回端口。此时面板请求
/// 走 loopback 进自家混合端口，由内核按规则出站——与 Clash Verge Rev 的
/// `self_proxy = Localhost`、FlClash 的 `findProxyForReader` 同一思路：
/// loopback 不会被 TUN 抓，也就不存在「自己的隧道套自己的控制面」。
pub type ProxyPortFn = Arc<dyn Fn() -> Option<u16> + Send + Sync>;

/// 面板加密 HTTP 客户端。
pub struct PanelClient {
    /// 直连客户端。**必须显式 `no_proxy()`**：reqwest 默认会读
    /// `HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY`（`system-proxy` feature 只额外
    /// 叠加 Windows/macOS 系统设置，环境变量那条路与 feature 无关），
    /// 环境里残留一个失效代理就会让面板请求全部失败，且报错看起来像「服务异常」。
    http_direct: reqwest::Client,
    /// 走本地混合端口的客户端缓存；端口变化时重建。
    http_via: Mutex<Option<(u16, reqwest::Client)>>,
    base_url: String,
    proxy_port: Option<ProxyPortFn>,
}

/// 构造 reqwest 客户端；`proxy_port = None` 时显式直连。
fn build_http(
    proxy_port: Option<u16>,
    extra_root: Option<reqwest::Certificate>,
) -> Result<reqwest::Client> {
    let mut builder = reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(10))
        .redirect(reqwest::redirect::Policy::none())
        .user_agent(UA);
    #[cfg(target_os = "android")]
    {
        // Android 没有可供 rustls-platform-verifier 使用的 JVM Context；
        // 面板是公网 HTTPS，使用内置 Mozilla 根库 + ring provider。
        let mut roots = rustls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let provider = std::sync::Arc::new(rustls::crypto::ring::default_provider());
        let config = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|error| PanelError::new(PanelErrorCategory::Server, error.to_string()))?
            .with_root_certificates(roots)
            .with_no_client_auth();
        builder = builder.use_preconfigured_tls(config);
    }
    if let Some(cert) = extra_root {
        builder = builder.add_root_certificate(cert);
    }
    builder = match proxy_port {
        Some(port) => {
            let proxy = reqwest::Proxy::http(format!("http://127.0.0.1:{port}")).map_err(|e| {
                PanelError::new(PanelErrorCategory::Server, format!("代理配置非法: {e}"))
            })?;
            builder.proxy(proxy)
        }
        None => builder.no_proxy(),
    };
    Ok(builder.build()?)
}

/// 目标是否为本机（loopback）。loopback 一律直连，绝不能再送进代理——
/// 否则访问内核自身接口会绕一圈回到自己。
fn target_is_loopback(base_url: &str) -> bool {
    let rest = base_url.split("://").nth(1).unwrap_or(base_url);
    let host_port = rest.split('/').next().unwrap_or("");
    let host = if let Some(stripped) = host_port.strip_prefix('[') {
        stripped.split(']').next().unwrap_or("")
    } else {
        host_port.split(':').next().unwrap_or("")
    };
    matches!(host, "localhost" | "127.0.0.1" | "::1")
}

impl PanelClient {
    /// 构造客户端（连接 10s 超时；请求级 30s 超时在每次请求设置）。
    pub fn new() -> Result<Self> {
        Self::with_proxy_port(None)
    }

    /// 构造客户端并注入「本地代理端口」提供者（内核在 TUN 启用时注入）。
    pub fn with_proxy_port(proxy_port: Option<ProxyPortFn>) -> Result<Self> {
        Ok(Self {
            http_direct: build_http(None, None)?,
            http_via: Mutex::new(None),
            base_url: SITE_BASE_URL.to_string(),
            proxy_port,
        })
    }

    /// 取本次请求要用的客户端：需要时走本地混合端口，否则直连。
    ///
    /// 端口在**每次请求时**读取，不做构造期快照——Wi-Fi 重连或用户改端口后
    /// 不会留下「过期代理」这种比不走代理更糟的故障。
    fn http(&self) -> Result<reqwest::Client> {
        let Some(port) = self.proxy_port.as_ref().and_then(|f| f()) else {
            return Ok(self.http_direct.clone());
        };
        if target_is_loopback(&self.base_url) {
            return Ok(self.http_direct.clone());
        }
        let mut guard = self.http_via.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((cached, client)) = guard.as_ref()
            && *cached == port
        {
            return Ok(client.clone());
        }
        let client = build_http(Some(port), None)?;
        *guard = Some((port, client.clone()));
        Ok(client)
    }

    /// 测试专用：指向本地 mock 面板（自签证书经 root 信任）。生产 [`Self::new`] 不受影响。
    #[cfg(test)]
    pub(crate) fn new_with_mock(base_url: String, root_cert_der: &[u8]) -> Result<Self> {
        let cert = reqwest::Certificate::from_der(root_cert_der)
            .map_err(|_| PanelError::new(PanelErrorCategory::Server, "mock 证书非法"))?;
        Ok(Self {
            // mock 同样是本机地址：直连，且显式关掉环境变量代理。
            http_direct: build_http(None, Some(cert))?,
            http_via: Mutex::new(None),
            base_url,
            proxy_port: None,
        })
    }

    /// 发送加密请求，返回解密后的 JSON 值。
    ///
    /// `method` 为 GET/POST；`pathname` 为白名单内 API 路径；`body` 为请求体（GET 带参经 ?q= 透传）；
    /// `auth` 为裸 JWT（无 Bearer 前缀）。GET 幂等自动退避重试，POST 不重试。
    pub async fn request(
        &self,
        method: &str,
        pathname: &str,
        body: Option<&Value>,
        auth: Option<&str>,
    ) -> Result<Value> {
        let is_get = method.eq_ignore_ascii_case("GET");
        // 只有**纯读取**的 GET 才重试。`/api/v1/user/resetSecurity` 虽然也是 GET，
        // 但每次调用都会轮换订阅 token——重试会把客户端手里的凭据换掉，随后
        // 所有节点 401（表现为「登录正常但完全没网」）。登录/改密是 POST，本就不重试。
        let retryable = is_get
            && matches!(
                pathname,
                "/api/v1/user/info" | "/api/v1/user/getSubscribe" | "/api/v1/guest/comm/config"
            );

        let mut attempt = 0usize;
        let error = loop {
            match self.send_once(pathname, body, auth, is_get).await {
                Ok(value) => return Ok(value),
                Err(error) => {
                    // POST 默认不重试（有副作用）。唯一例外是「连接期失败」：
                    // DNS 抖动 / SYN 超时 / TLS 握手被 reset 时一个字节都没发出去，
                    // 重试不会重复下单，却能救掉新机器首次登录的偶发失败。
                    let connect_only = matches!(&error, Error::Panel(panel) if panel.pre_request);
                    let max_attempts = if retryable {
                        RETRY_DELAYS.len() + 1
                    } else if connect_only {
                        2
                    } else {
                        1
                    };
                    if attempt + 1 >= max_attempts {
                        break error;
                    }
                    tokio::time::sleep(RETRY_DELAYS[attempt]).await;
                    attempt += 1;
                }
            }
        };
        Err(error)
    }

    async fn send_once(
        &self,
        pathname: &str,
        body: Option<&Value>,
        auth: Option<&str>,
        is_get: bool,
    ) -> Result<Value> {
        let hashed = embedded::hash_path(pathname);
        let mut url = format!("{}{hashed}", self.base_url);
        let mut headers = HeaderMap::new();
        headers.insert("x-encrypt-response", HeaderValue::from_static("1"));
        if let Some(token) = auth {
            let v = HeaderValue::from_str(token)
                .map_err(|_| PanelError::new(PanelErrorCategory::Server, "鉴权头非法"))?;
            headers.insert(AUTHORIZATION, v);
        }

        let req = if is_get {
            let iv = embedded::new_iv_b64()?;
            set_header(&mut headers, "x-salt", &iv)?;
            if let Some(obj) = body {
                let q = embedded::encrypt_query(&obj.to_string(), &iv)?;
                url.push_str("?q=");
                url.push_str(&urlencode(&q));
            }
            self.http()?.get(&url)
        } else {
            let payload = body
                .map(|v| v.to_string())
                .unwrap_or_else(|| "{}".to_string());
            let (cipher, iv) = embedded::encrypt_body(&payload)?;
            set_header(&mut headers, "x-salt", &iv)?;
            set_header(&mut headers, "x-origin-content-type", "application/json")?;
            headers.insert(CONTENT_TYPE, HeaderValue::from_static("text/plain"));
            self.http()?.post(&url).body(cipher)
        };

        let resp = req
            .headers(headers)
            .timeout(Duration::from_secs(30))
            .send()
            .await
            .map_err(classify_reqwest)?;

        let status = resp.status().as_u16();
        // `Policy::none` 不跟随重定向，3xx 会被当成普通响应；body 通常为空，
        // 若不记 Location 的 host，现场只看到「服务异常」，无法区分是 CDN 规范
        // 跳转、回源跳转还是网关登录页。这里只取 host，不记完整 URL（带 query）。
        let redirect_host = if (300..400).contains(&status) {
            resp.headers()
                .get(reqwest::header::LOCATION)
                .and_then(|v| v.to_str().ok())
                .and_then(|loc| {
                    reqwest::Url::parse(loc)
                        .ok()
                        .or_else(|| reqwest::Url::parse(&format!("{}{loc}", self.base_url)).ok())
                })
                .and_then(|u| u.host_str().map(str::to_owned))
        } else {
            None
        };
        let resp_iv = resp
            .headers()
            .get("x-salt")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_string();
        let text = resp.text().await.map_err(classify_reqwest)?;

        if status == 200 {
            let plain = embedded::decrypt_body(&text, &resp_iv)?;
            return serde_json::from_str(&plain).map_err(Error::from);
        }
        if let Some(host) = redirect_host {
            tracing::warn!(status, %host, "panel redirect not followed");
        }
        Err(classify_status(status, &text, &resp_iv).into())
    }
}

fn set_header(headers: &mut HeaderMap, name: &'static str, value: &str) -> Result<()> {
    let v = HeaderValue::from_str(value)
        .map_err(|_| PanelError::new(PanelErrorCategory::Server, "请求头非法"))?;
    headers.insert(name, v);
    Ok(())
}

/// 百分号编码（base64 含 +/=，query 透传须编码）。
fn urlencode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char);
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

/// reqwest 传输错误归类：超时/连接错误 → `Network`；其余（TLS 证书、DNS、
/// HTTP/2 协商、响应体）→ `Server`。
///
/// 关键：把底层 `source()` 写进日志并尽量体现在消息里。此前统一压成
/// 「网络请求失败」，导致「面板服务异常」在现场完全无法判断是证书、DNS
/// 还是服务端 5xx——真实用户首次安装遇到的就是这一类。
fn classify_reqwest(e: reqwest::Error) -> Error {
    let timeout = e.is_timeout();
    let connect = e.is_connect();
    let source = e
        .source()
        .map(ToString::to_string)
        .unwrap_or_else(|| e.to_string());
    tracing::warn!(
        error = %e,
        %source,
        is_timeout = timeout,
        is_connect = connect,
        is_request = e.is_request(),
        is_body = e.is_body(),
        is_decode = e.is_decode(),
        "panel request failed"
    );
    let cat = if timeout || connect {
        PanelErrorCategory::Network
    } else {
        PanelErrorCategory::Server
    };
    // 连接期失败（DNS/SYN/TLS 握手）：请求字节一个都没发出去，重试无副作用。
    // 用 reqwest 的语义判定，而不是靠错误字符串猜。
    let pre_request = connect && !timeout && !e.is_request() && !e.is_body();
    let lower = source.to_lowercase();
    let looks_like_tls = lower.contains("certificate")
        || lower.contains("tls")
        || lower.contains("handshake")
        || lower.contains("verify");
    // 先判 TLS 再判超时/连接：`is_connect()` 在 rustls 握手失败时**也会为真**
    // （连接阶段的错误一律算 connect），若按它优先分类，证书问题会被报成
    // 「无法连接（网络或 DNS）」，把排查引到错误方向。
    let message = if looks_like_tls {
        format!("面板证书校验失败（请检查系统时间与根证书）：{source}")
    } else if timeout {
        "请求超时，请检查网络".to_string()
    } else if connect {
        "无法连接面板服务（请检查网络/DNS 能否解析 app.wxmuma.cn）".to_string()
    } else {
        format!("面板服务异常：{source}")
    };
    let error = PanelError::new(cat, message);
    if pre_request {
        error.at_connect().into()
    } else {
        error.into()
    }
}

/// 非 200 状态码分类（状态码优先 + 双语关键词 + 原文兜底）。
fn classify_status(status: u16, body: &str, iv: &str) -> PanelError {
    let message = extract_message(body, iv);
    // 状态码必须记录：`request()` 在所有非 2xx 分支都直接返回，现场只看到
    // 用户文案；此前 401/404/5xx 全被压成「服务异常」，无从定位（真实用户
    // 反馈的『面板服务异常』就属于这一类）。
    tracing::warn!(status, %message, "panel status classified");
    let lower = message.to_lowercase();
    // 3xx：客户端用 `Policy::none` 不跟随重定向，必须给独立文案——否则 301/302
    // 会被压成「服务异常」，而这类响应 body 通常是空的，现场无从判断。
    if (300..400).contains(&status) {
        return PanelError::new(
            PanelErrorCategory::Server,
            format!("面板返回重定向(HTTP {status})，客户端不跟随"),
        );
    }
    let cat = match status {
        // 只在「确实像凭据错误」时才归 BadCredentials。原先用 `password` /
        // `incorrect` 这两个宽词：`incorrect request parameters`、
        // `password reset failed` 都会被判成密码错，把用户引向反复重试，
        // 进而撞上 5 次/60 min 的登录限流。
        500 if lower.contains("邮箱或密码")
            || lower.contains("密码错误")
            || lower.contains("密码不正确")
            || lower.contains("email or password")
            || lower.contains("password is incorrect")
            || lower.contains("incorrect password")
            || lower.contains("invalid password")
            || lower.contains("wrong password") =>
        {
            PanelErrorCategory::BadCredentials
        }
        // 限流文案有时落在 500；按语义归 Locked 才能提示「稍后再试」而不是
        // 「密码错误」，避免用户继续试。
        500 if lower.contains("次数过多") || lower.contains("too many") => {
            PanelErrorCategory::Locked
        }
        403 => PanelErrorCategory::Expired,
        429 => PanelErrorCategory::Locked,
        504 | 502 => PanelErrorCategory::Gateway,
        _ => PanelErrorCategory::Server,
    };
    let fallback = match cat {
        PanelErrorCategory::BadCredentials => "邮箱或密码错误",
        PanelErrorCategory::Expired => "未登录或登录已过期",
        PanelErrorCategory::Locked => "密码错误次数过多，请稍后再试",
        PanelErrorCategory::Gateway => "网关超时，请稍后重试",
        _ => "服务异常，请稍后重试",
    };
    let msg = if message.is_empty() {
        // 服务端没给 message 时把状态码带出去，至少能区分 404/500/503。
        if matches!(cat, PanelErrorCategory::Server) {
            format!("服务异常(HTTP {status})，请稍后重试")
        } else {
            fallback.to_string()
        }
    } else {
        message
    };
    PanelError::new(cat, msg)
}

/// 从错误响应体提取 message（可能是加密 JSON 或明文 JSON）。
fn extract_message(body: &str, iv: &str) -> String {
    let plain = if iv.is_empty() {
        body.to_string()
    } else {
        embedded::decrypt_body(body, iv).unwrap_or_else(|_| body.to_string())
    };
    if let Ok(v) = serde_json::from_str::<Value>(&plain)
        && let Some(m) = v.get("message").and_then(Value::as_str)
    {
        return m.to_string();
    }
    String::new()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classify_bad_credentials_bilingual() {
        let zh = classify_status(500, r#"{"message":"邮箱或密码错误"}"#, "");
        assert_eq!(zh.category, PanelErrorCategory::BadCredentials);
        let en = classify_status(500, r#"{"message":"Incorrect email or password"}"#, "");
        assert_eq!(en.category, PanelErrorCategory::BadCredentials);
        // 500 但非凭据关键词 → Server。
        let other = classify_status(500, r#"{"message":"内部错误"}"#, "");
        assert_eq!(other.category, PanelErrorCategory::Server);
    }

    #[test]
    fn classify_status_codes() {
        assert_eq!(
            classify_status(403, "", "").category,
            PanelErrorCategory::Expired
        );
        assert_eq!(
            classify_status(429, "", "").category,
            PanelErrorCategory::Locked
        );
        assert_eq!(
            classify_status(504, "", "").category,
            PanelErrorCategory::Gateway
        );
        assert_eq!(
            classify_status(502, "", "").category,
            PanelErrorCategory::Gateway
        );
        assert_eq!(
            classify_status(418, "", "").category,
            PanelErrorCategory::Server
        );
    }

    #[test]
    fn classify_fallback_message_when_empty() {
        let e = classify_status(403, "", "");
        assert_eq!(e.message, "未登录或登录已过期");
        let e = classify_status(429, "not json", "");
        assert_eq!(e.message, "密码错误次数过多，请稍后再试");
    }

    #[test]
    fn classify_preserves_server_message() {
        let e = classify_status(403, r#"{"message":"账号已被封禁"}"#, "");
        assert_eq!(e.category, PanelErrorCategory::Expired);
        assert_eq!(e.message, "账号已被封禁");
    }

    /// 500 + 关键词必须窄：宽词会把服务端参数错误/重置失败误判成密码错，
    /// 用户被引导反复重试，最终撞上登录限流。
    #[test]
    fn classify_500_keywords_are_narrow() {
        let bad = classify_status(500, r#"{"message":"password is incorrect"}"#, "");
        assert_eq!(bad.category, PanelErrorCategory::BadCredentials);

        let param = classify_status(500, r#"{"message":"incorrect request parameters"}"#, "");
        assert_eq!(param.category, PanelErrorCategory::Server);

        let reset = classify_status(500, r#"{"message":"password reset failed"}"#, "");
        assert_eq!(reset.category, PanelErrorCategory::Server);

        let limited = classify_status(500, r#"{"message":"尝试次数过多，请稍后再试"}"#, "");
        assert_eq!(limited.category, PanelErrorCategory::Locked);
    }

    /// 3xx 不跟随，必须给独立文案而不是「服务异常」。
    #[test]
    fn classify_redirect_is_explicit() {
        let e = classify_status(302, "", "");
        assert_eq!(e.category, PanelErrorCategory::Server);
        assert!(e.message.contains("302"), "{}", e.message);
        assert!(e.message.contains("重定向"), "{}", e.message);
    }

    #[test]
    fn extract_message_plain_json() {
        assert_eq!(extract_message(r#"{"message":"hello"}"#, ""), "hello");
        assert_eq!(extract_message("not json", ""), "");
        assert_eq!(extract_message(r#"{"data":1}"#, ""), "");
    }

    #[test]
    fn urlencode_base64_chars() {
        assert_eq!(urlencode("abcXYZ09-_.~"), "abcXYZ09-_.~");
        assert_eq!(urlencode("a+b/c="), "a%2Bb%2Fc%3D");
        assert_eq!(urlencode(" "), "%20");
    }

    /// loopback 目标必须直连：把访问本机接口的请求再送进代理会绕回自己。
    #[test]
    fn loopback_targets_are_detected() {
        for url in [
            "https://127.0.0.1:8443/api",
            "http://localhost:8080/x",
            "https://[::1]:443/",
            "http://127.0.0.1",
        ] {
            assert!(target_is_loopback(url), "{url}");
        }
        for url in [
            "https://app.wxmuma.cn",
            "https://www.wxmuma.cn/api/v1",
            "https://127.0.0.1.example.com",
        ] {
            assert!(!target_is_loopback(url), "{url}");
        }
    }

    /// 直连客户端必须显式 `no_proxy()`：reqwest 默认会读 HTTP_PROXY/ALL_PROXY，
    /// 环境里残留一个失效代理就会让面板全部请求失败。
    #[test]
    fn direct_client_builds_without_env_proxy() {
        // 仅验证可构建（reqwest 不暴露「当前是否启用代理」的读取接口）；
        // 真正生效由 `no_proxy()` 的语义保证，见 build_http 的注释。
        assert!(build_http(None, None).is_ok());
        assert!(build_http(Some(7890), None).is_ok());
    }
}
