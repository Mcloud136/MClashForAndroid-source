//! 测试专用 mock 面板服务器（G2b P5 §7.1）。
//!
//! 复用 client-core health.rs 的 mock TLS 约定（rcgen 自签 + tokio-rustls + 127.0.0.1:0），
//!  speaks 真实中间件加密协议：用 [`crate::crypto::embedded`] 解密请求、加密 200 响应，
//! 按 [`crate::crypto::embedded::hash_path`] 路由白名单路径。错误分支返回明文 JSON + 状态码
//! （与真实中间件一致，client.rs classify_status 处理明文/加密两种）。
//!
//! 安全纪律：本模块仅 `#[cfg(test)]` 编译，不进生产二进制；端到端测试**绝不触碰真实 keyring
//! 写入**（login 用 login_silent；changePassword 仅测未认证路径＋HTTP 接线＋纯决策），
//! 完整 keyring 语义由实机测试 7 覆盖。测试 URL 均为占位符，无真实凭据。

use std::collections::{HashMap, VecDeque};
use std::sync::Arc;

use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::Mutex;
use tokio_rustls::TlsAcceptor;

use crate::auth::AuthService;
use crate::client::PanelClient;
use crate::controller::PanelController;
use crate::crypto::embedded;
use crate::error::PanelErrorCategory;

/// 白名单路径（与生产 dispatch 一致）。
const PATHS: &[&str] = &[
    "/api/v1/passport/auth/login",
    "/api/v1/user/info",
    "/api/v1/user/getSubscribe",
    "/api/v1/user/changePassword",
    "/api/v1/user/resetSecurity",
];

const LOGIN: &str = "/api/v1/passport/auth/login";
const INFO: &str = "/api/v1/user/info";
const SUBSCRIBE: &str = "/api/v1/user/getSubscribe";
const CHANGE_PASSWORD: &str = "/api/v1/user/changePassword";
const RESET: &str = "/api/v1/user/resetSecurity";

/// mock 响应：200 加密 JSON，或错误状态码 + 明文 message。
#[derive(Clone)]
struct MockResp {
    status: u16,
    body: Value,
    encrypt: bool,
}

impl MockResp {
    fn ok(body: Value) -> Self {
        Self {
            status: 200,
            body,
            encrypt: true,
        }
    }

    fn err(status: u16, message: &str) -> Self {
        Self {
            status,
            body: json!({ "message": message }),
            encrypt: false,
        }
    }
}

#[derive(Default)]
struct MockState {
    scripts: HashMap<String, VecDeque<MockResp>>,
    last: HashMap<String, MockResp>,
    requests: Vec<(String, Value)>,
}

/// 本地 mock 面板：启动后返回 base_url + 自签证书 DER（供 reqwest root 信任）。
struct MockPanel {
    state: Arc<Mutex<MockState>>,
    base_url: String,
    cert_der: Vec<u8>,
}

impl MockPanel {
    async fn start() -> Self {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
        let cert_der = cert.cert.der().to_vec();
        let key_der =
            rustls_pki_types::PrivateKeyDer::try_from(cert.signing_key.serialize_der()).unwrap();
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut server_config = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![rustls_pki_types::CertificateDer::from(cert_der.clone())],
                key_der,
            )
            .unwrap();
        server_config.alpn_protocols = vec![b"http/1.1".to_vec()];
        let acceptor = TlsAcceptor::from(Arc::new(server_config));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let base_url = format!("https://localhost:{port}");
        let state = Arc::new(Mutex::new(MockState::default()));

        let loop_state = state.clone();
        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let acceptor = acceptor.clone();
                let conn_state = loop_state.clone();
                tokio::spawn(async move {
                    let Ok(mut tls) = acceptor.accept(stream).await else {
                        return;
                    };
                    let _ = handle_one(&mut tls, &conn_state).await;
                });
            }
        });

        Self {
            state,
            base_url,
            cert_der,
        }
    }

    /// 追加某路径的响应序列（按请求顺序弹出；耗尽后重复最后一个）。
    async fn push(&self, pathname: &str, resp: MockResp) {
        self.state
            .lock()
            .await
            .scripts
            .entry(pathname.to_string())
            .or_default()
            .push_back(resp);
    }

    async fn requests(&self) -> Vec<(String, Value)> {
        self.state.lock().await.requests.clone()
    }

    fn client(&self) -> PanelClient {
        PanelClient::new_with_mock(self.base_url.clone(), &self.cert_der).unwrap()
    }

    fn auth(&self) -> AuthService {
        AuthService::new_with_client(self.client())
    }
}

/// 处理单个 HTTP/1.1 请求（Connection: close）。
async fn handle_one(
    tls: &mut tokio_rustls::server::TlsStream<tokio::net::TcpStream>,
    state: &Arc<Mutex<MockState>>,
) -> std::io::Result<()> {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 2048];
    let header_end = loop {
        let n = tls.read(&mut tmp).await?;
        if n == 0 {
            return Ok(());
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = find_subsequence(&buf, b"\r\n\r\n") {
            break pos;
        }
    };
    let header_str = String::from_utf8_lossy(&buf[..header_end]).to_string();
    let mut lines = header_str.split("\r\n");
    let request_line = lines.next().unwrap_or("");
    let mut parts = request_line.split(' ');
    let method = parts.next().unwrap_or("").to_string();
    let target = parts.next().unwrap_or("");
    let path = target.split('?').next().unwrap_or("").to_string();
    let query = target.split_once('?').map(|(_, q)| q.to_string());

    let mut content_length = 0usize;
    let mut salt = String::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim();
            if key == "content-length" {
                content_length = val.parse().unwrap_or(0);
            } else if key == "x-salt" {
                salt = val.to_string();
            }
        }
    }

    let mut body = buf[header_end + 4..].to_vec();
    while body.len() < content_length {
        let n = tls.read(&mut tmp).await?;
        if n == 0 {
            break;
        }
        body.extend_from_slice(&tmp[..n]);
    }
    body.truncate(content_length);

    let req_json: Value = if method.eq_ignore_ascii_case("GET") {
        match query {
            Some(q) => {
                let plain = embedded::decrypt_body(&percent_decode(&q), &salt)
                    .unwrap_or_else(|_| "{}".to_string());
                serde_json::from_str(&plain).unwrap_or_else(|_| json!({}))
            }
            None => json!({}),
        }
    } else {
        let cipher = String::from_utf8_lossy(&body).to_string();
        let plain = embedded::decrypt_body(&cipher, &salt).unwrap_or_else(|_| "{}".to_string());
        serde_json::from_str(&plain).unwrap_or_else(|_| json!({}))
    };

    let pathname = path_to_name(&path);
    let resp = {
        let mut st = state.lock().await;
        st.requests.push((pathname.clone(), req_json));
        let next = st
            .scripts
            .get_mut(&pathname)
            .and_then(|q| q.pop_front())
            .or_else(|| st.last.get(&pathname).cloned());
        match next {
            Some(r) => {
                st.last.insert(pathname.clone(), r.clone());
                r
            }
            None => MockResp::ok(json!({ "data": {} })),
        }
    };

    let (status, body_bytes, resp_salt, content_type) = if resp.encrypt {
        let (cipher, iv) = embedded::encrypt_body(&resp.body.to_string()).unwrap();
        (200u16, cipher.into_bytes(), iv, "text/plain")
    } else {
        (
            resp.status,
            resp.body.to_string().into_bytes(),
            String::new(),
            "application/json",
        )
    };
    let mut head = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n",
        status,
        reason(status),
        content_type,
        body_bytes.len()
    );
    if !resp_salt.is_empty() {
        head.push_str(&format!("x-salt: {resp_salt}\r\n"));
    }
    head.push_str("\r\n");
    tls.write_all(head.as_bytes()).await?;
    tls.write_all(&body_bytes).await?;
    tls.flush().await?;
    let _ = tls.shutdown().await;
    Ok(())
}

fn path_to_name(path: &str) -> String {
    for name in PATHS {
        if embedded::hash_path(name) == path {
            return (*name).to_string();
        }
    }
    path.to_string()
}

fn find_subsequence(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let hex = std::str::from_utf8(&bytes[i + 1..i + 3]).unwrap_or("");
            if let Ok(b) = u8::from_str_radix(hex, 16) {
                out.push(b);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).to_string()
}

fn reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        403 => "Forbidden",
        422 => "Unprocessable Entity",
        429 => "Too Many Requests",
        500 => "Internal Server Error",
        502 => "Bad Gateway",
        504 => "Gateway Timeout",
        _ => "Status",
    }
}

/// 登录响应 fixture（auth_data 为占位 JWT，非真实凭据）。
fn login_resp() -> MockResp {
    MockResp::ok(json!({ "data": { "auth_data": "TEST_JWT_PLACEHOLDER", "token": "x" } }))
}

/// info 响应 fixture（含 balance，无 plan）。
fn info_resp() -> MockResp {
    MockResp::ok(json!({
        "data": {
            "email": "bob@test.com", "balance": 1250, "u": 100, "d": 200,
            "transfer_enable": 107374182400_i64, "expired_at": 1893456000_i64
        }
    }))
}

/// getSubscribe 响应 fixture（plan.name 嵌套 + reset_day/alive_ip + 占位 URL）。
fn subscribe_resp() -> MockResp {
    subscribe_resp_with_url("https://example.com/sub?token=PLACEHOLDER")
}

/// getSubscribe 响应 fixture，指定 subscribe_url（用于重置生效确认序列）。
fn subscribe_resp_with_url(url: &str) -> MockResp {
    MockResp::ok(json!({
        "data": {
            "email": "bob@test.com", "u": 100, "d": 200,
            "transfer_enable": 107374182400_i64, "expired_at": 1893456000_i64,
            "plan": { "id": 3, "name": "高级版" }, "reset_day": 1, "alive_ip": 2,
            "subscribe_url": url
        }
    }))
}

/// 建立已认证会话（login_silent 不触碰 keyring）。
async fn login_silent(mock: &MockPanel) -> AuthService {
    mock.push(LOGIN, login_resp()).await;
    mock.push(INFO, info_resp()).await;
    mock.push(SUBSCRIBE, subscribe_resp()).await;
    let auth = mock.auth();
    auth.login_silent("bob@test.com", "test-password")
        .await
        .unwrap();
    auth
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn client_login_post_roundtrip() {
    let mock = MockPanel::start().await;
    mock.push(LOGIN, login_resp()).await;
    let client = mock.client();
    let body = json!({ "email": "bob@test.com", "password": "test-password" });
    let resp = client
        .request("POST", LOGIN, Some(&body), None)
        .await
        .unwrap();
    assert_eq!(
        resp.get("data")
            .and_then(|d| d.get("auth_data"))
            .and_then(Value::as_str),
        Some("TEST_JWT_PLACEHOLDER")
    );
    // mock 收到的请求体经解密后含 email/password（验证加密上行接线）。
    let reqs = mock.requests().await;
    assert_eq!(reqs.len(), 1);
    assert_eq!(reqs[0].0, LOGIN);
    assert_eq!(
        reqs[0].1.get("email").and_then(Value::as_str),
        Some("bob@test.com")
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn client_get_info_roundtrip() {
    let mock = MockPanel::start().await;
    mock.push(INFO, info_resp()).await;
    let client = mock.client();
    let resp = client
        .request("GET", INFO, None, Some("TEST_JWT_PLACEHOLDER"))
        .await
        .unwrap();
    assert_eq!(
        resp.get("data")
            .and_then(|d| d.get("balance"))
            .and_then(Value::as_i64),
        Some(1250)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn client_error_branches_map_categories() {
    let cases = [
        (403u16, "未登录", PanelErrorCategory::Expired),
        (429, "稍后再试", PanelErrorCategory::Locked),
        (500, "邮箱或密码错误", PanelErrorCategory::BadCredentials),
        (
            500,
            "Incorrect email or password",
            PanelErrorCategory::BadCredentials,
        ),
        (500, "内部错误", PanelErrorCategory::Server),
        (422, "参数校验失败", PanelErrorCategory::Server),
        (502, "网关", PanelErrorCategory::Gateway),
        (504, "超时", PanelErrorCategory::Gateway),
    ];
    for (status, message, expected) in cases {
        let mock = MockPanel::start().await;
        // GET 幂等会重试 3 次（退避 1/2/4s）；错误分支用 POST 避免重试耗时。
        mock.push(CHANGE_PASSWORD, MockResp::err(status, message))
            .await;
        let client = mock.client();
        let err = client
            .request("POST", CHANGE_PASSWORD, Some(&json!({})), Some("TEST_JWT"))
            .await
            .unwrap_err();
        assert_eq!(
            err.panel_category(),
            Some(expected),
            "status {status} {message}"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn auth_login_silent_merges_account() {
    let mock = MockPanel::start().await;
    let auth = login_silent(&mock).await;
    assert!(auth.is_authenticated().await);
    let account = auth.fetch_account().await.unwrap();
    // balance 取自 info（12.5 元），plan_name 取自 getSubscribe 嵌套 plan.name。
    assert!((account.balance - 12.5).abs() < f64::EPSILON);
    assert_eq!(account.plan_name.as_deref(), Some("高级版"));
    assert_eq!(account.reset_day, Some(1));
    assert_eq!(account.alive_ip, 2);
    assert_eq!(account.email_masked, "b***@test.com");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn auth_fetch_subscribe_email_url_account() {
    let mock = MockPanel::start().await;
    let auth = login_silent(&mock).await;
    let view = auth.fetch_subscribe().await.unwrap();
    assert_eq!(view.email, "bob@test.com");
    assert_eq!(
        view.subscribe_url,
        "https://example.com/sub?token=PLACEHOLDER"
    );
    assert_eq!(view.account.plan_name.as_deref(), Some("高级版"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn auth_reset_subscribe_bare_string() {
    let mock = MockPanel::start().await;
    let auth = login_silent(&mock).await;
    mock.push(
        RESET,
        MockResp::ok(json!({ "data": "https://example.com/sub?token=NEW" })),
    )
    .await;
    // 重置生效确认：getSubscribe 立即返回新 URL。
    mock.push(
        SUBSCRIBE,
        subscribe_resp_with_url("https://example.com/sub?token=NEW"),
    )
    .await;
    let view = auth.reset_subscribe().await.unwrap();
    assert_eq!(view.subscribe_url, "https://example.com/sub?token=NEW");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn auth_reset_subscribe_waits_until_middleware_confirms() {
    let mock = MockPanel::start().await;
    let auth = login_silent(&mock).await;
    mock.push(
        RESET,
        MockResp::ok(json!({ "data": "https://example.com/sub?token=NEW" })),
    )
    .await;
    // 中间件异步生效：前两次 getSubscribe 仍返回旧 URL，第三次才返回新 URL。
    mock.push(SUBSCRIBE, subscribe_resp()).await;
    mock.push(SUBSCRIBE, subscribe_resp()).await;
    mock.push(
        SUBSCRIBE,
        subscribe_resp_with_url("https://example.com/sub?token=NEW"),
    )
    .await;
    let view = auth.reset_subscribe().await.unwrap();
    assert_eq!(view.subscribe_url, "https://example.com/sub?token=NEW");
    // 确认轮询确实发生（login 1 次＋确认 3 次）。
    let sub_requests = mock
        .requests()
        .await
        .iter()
        .filter(|(p, _)| p == SUBSCRIBE)
        .count();
    assert!(
        sub_requests >= 4,
        "expected confirmation polls, got {sub_requests}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn auth_reset_subscribe_empty_data_errors() {
    let mock = MockPanel::start().await;
    let auth = login_silent(&mock).await;
    mock.push(RESET, MockResp::ok(json!({ "data": "" }))).await;
    let err = auth.reset_subscribe().await.unwrap_err();
    assert_eq!(err.panel_category(), Some(PanelErrorCategory::Server));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn auth_change_password_requires_auth() {
    let mock = MockPanel::start().await;
    let auth = mock.auth();
    // 未登录 → require_auth 失败 → Expired（不触碰 keyring）。
    let err = auth.change_password("old", "new").await.unwrap_err();
    assert_eq!(err.panel_category(), Some(PanelErrorCategory::Expired));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn client_change_password_post_wiring() {
    let mock = MockPanel::start().await;
    mock.push(CHANGE_PASSWORD, MockResp::ok(json!({ "data": true })))
        .await;
    let client = mock.client();
    let body = json!({ "old_password": "old", "new_password": "new-password-123" });
    let resp = client
        .request("POST", CHANGE_PASSWORD, Some(&body), Some("TEST_JWT"))
        .await
        .unwrap();
    assert_eq!(resp.get("data").and_then(Value::as_bool), Some(true));
    let reqs = mock.requests().await;
    assert_eq!(reqs[0].0, CHANGE_PASSWORD);
    assert_eq!(
        reqs[0].1.get("new_password").and_then(Value::as_str),
        Some("new-password-123")
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn controller_info_relogin_on_403_then_success() {
    let mock = MockPanel::start().await;
    let auth = login_silent(&mock).await;
    let controller = PanelController::new_with_auth(auth);
    // 首次 info 403 → 静默重登（login 200）→ 重试 info 200。
    mock.push(INFO, MockResp::err(403, "登录已过期")).await;
    mock.push(INFO, info_resp()).await;
    mock.push(SUBSCRIBE, subscribe_resp()).await;
    mock.push(LOGIN, login_resp()).await;
    let account = controller.info().await.unwrap();
    assert!((account.balance - 12.5).abs() < f64::EPSILON);
    // 验证发生了一次重登（login 被调用）。
    let reqs = mock.requests().await;
    assert!(reqs.iter().any(|(p, _)| p == LOGIN));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn controller_relogin_quota_exhausted_returns_expired() {
    let mock = MockPanel::start().await;
    let auth = login_silent(&mock).await;
    let controller = PanelController::new_with_auth(auth);
    // info 连续 403：重登一次后重试仍 403 → 配额耗尽，回原 Expired 错误。
    mock.push(INFO, MockResp::err(403, "登录已过期")).await;
    mock.push(INFO, MockResp::err(403, "登录已过期")).await;
    mock.push(SUBSCRIBE, subscribe_resp()).await;
    mock.push(LOGIN, login_resp()).await;
    let err = controller.info().await.unwrap_err();
    assert_eq!(err.panel_category(), Some(PanelErrorCategory::Expired));
}
