//! 面板认证服务（g2a-login-plan §1/§3.2，与 C# AuthService 等价）。
//!
//! login / verify(=GET /user/info)；登出仅清本地（不调服务端 logout，避免全设备吊销）；
//! 静默重登单飞 + 会话配额 1 次。AuthSession 仅模块内部，对外只暴露脱敏 AccountView。
//!
//! G2b P1：完整 AccountView 需 info（balance）＋getSubscribe（plan_name/reset_day/alive_ip）
//! 合并（g2a 并发 info+getSubscribe 构造 DTO）；subscribe_url 经 A1 放行 Dart 仅用于
//! profile 操作（禁展示禁日志）；email 出 Rust 作订阅关联主键（登录名非凭据）。

use std::sync::atomic::{AtomicU64, Ordering};

use serde::Serialize;
use serde_json::{Value, json};
use tokio::sync::Mutex;

use crate::client::PanelClient;
use crate::error::{PanelError, PanelErrorCategory, Result};
use crate::secret;

/// 脱敏账户视图（白名单字段，禁出 uuid/token/auth_data/password）。
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AccountView {
    /// 掩码邮箱 a***@x.com。
    pub email_masked: String,
    /// 余额（元）。
    pub balance: f64,
    /// 套餐到期 Unix 秒（None=永不过期）。
    pub expired_at: Option<i64>,
    /// 已用上行字节。
    pub upload: i64,
    /// 已用下行字节。
    pub download: i64,
    /// 套餐总流量字节。
    pub transfer_enable: i64,
    /// 套餐名（取自 getSubscribe 的 plan.name；info 无此字段）。
    pub plan_name: Option<String>,
    /// 流量重置日（取自 getSubscribe）。
    pub reset_day: Option<i64>,
    /// 在线 IP 数（取自 getSubscribe）。
    pub alive_ip: i64,
}

/// 订阅视图（panel.getSubscribe 返回）。
///
/// subscribe_url 经 A1 放行到 Dart 仅用于 profile 操作（禁展示禁日志）；
/// email 为登录名（关联主键，非凭据）。
#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SubscribeView {
    /// 登录邮箱明文（订阅关联主键）。
    pub email: String,
    /// 订阅 URL（禁展示禁日志）。
    pub subscribe_url: String,
    /// 完整脱敏账户视图。
    pub account: AccountView,
}

/// 手写 `Debug`：`subscribe_url` 内含订阅 token，等价于账号凭据。
///
/// 派生 `Debug` 会让任何 `tracing::info!(?view)`、`anyhow` 上下文、panic
/// 消息把它原样打出去；这里只保留结构形状，值一律脱敏。
impl std::fmt::Debug for SubscribeView {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SubscribeView")
            .field("email", &self.email)
            .field("subscribe_url", &"<redacted>")
            .field("account", &self.account)
            .finish()
    }
}

/// 重置订阅结果（panel.resetSubscribe 返回；resetSecurity 裸字符串新 URL，Rust 不缓存）。
#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ResetSubscribeView {
    /// 新订阅 URL（旧 URL 与旧配置节点立即失效）。
    pub subscribe_url: String,
}

impl std::fmt::Debug for ResetSubscribeView {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ResetSubscribeView")
            .field("subscribe_url", &"<redacted>")
            .finish()
    }
}

/// 认证会话（模块内部，JWT/密码不外泄）。
struct AuthSession {
    auth_data: String,
    email: String,
    password: Option<String>,
}

/// 面板认证服务。
pub struct AuthService {
    client: PanelClient,
    session: Mutex<Option<AuthSession>>,
    relogin_lock: Mutex<()>,
    /// 会话代数：`auth_data` 每次变更（登录/重登/回滚/登出）都 +1。
    ///
    /// 单飞的判据不能用 `AtomicBool`：并发两条请求同时收到 403 时，后到者
    /// 只能看到一个「已用过」的布尔值，无法区分「别人刚重登成功」与
    /// 「本代配额已耗尽」，于是把已经修好的会话当成过期，把用户踢回登录页。
    session_gen: AtomicU64,
    /// 已消耗过静默重登配额的代数；等于 `session_gen` 表示本代不能再重登。
    relogin_for_gen: AtomicU64,
}

impl AuthService {
    /// 构造认证服务。
    pub fn new() -> Result<Self> {
        Self::with_proxy_port(None)
    }

    /// 构造认证服务并注入本地代理端口提供者（内核在 TUN 启用时注入）。
    pub fn with_proxy_port(proxy_port: Option<crate::client::ProxyPortFn>) -> Result<Self> {
        Ok(Self {
            client: PanelClient::with_proxy_port(proxy_port)?,
            session: Mutex::new(None),
            relogin_lock: Mutex::new(()),
            session_gen: AtomicU64::new(0),
            relogin_for_gen: AtomicU64::new(u64::MAX),
        })
    }

    /// 测试专用：注入 mock 客户端（生产 [`Self::new`] 不受影响）。
    #[cfg(test)]
    pub(crate) fn new_with_client(client: PanelClient) -> Self {
        Self {
            client,
            session: Mutex::new(None),
            relogin_lock: Mutex::new(()),
            session_gen: AtomicU64::new(0),
            relogin_for_gen: AtomicU64::new(u64::MAX),
        }
    }

    /// 当前是否已认证。
    pub async fn is_authenticated(&self) -> bool {
        self.session.lock().await.is_some()
    }

    /// 登录。成功返回脱敏账户视图；记住密码=开时写入凭据库，关时清除旧凭据。
    pub async fn login(
        &self,
        email: &str,
        password: &str,
        remember_me: bool,
    ) -> Result<AccountView> {
        let account = self.authenticate(email, password).await?;
        // 凭据持久化失败不能让「登录成功」变成「面板服务异常」：keyring 在部分
        // 企业策略 / 无凭据管理器的机器上会失败，但本次会话已经拿到 auth_data，
        // 可以正常使用；代价只是下次启动需要重新登录。
        if remember_me {
            if let Err(error) = secret::save(email, password) {
                tracing::warn!(%error, "panel: save credential failed; session continues");
            }
        } else if let Err(error) = secret::delete() {
            tracing::warn!(%error, "panel: clear credential failed");
        }
        Ok(account)
    }

    /// 静默登录（自动登录用）：验证凭据但**不触碰凭据存储**，
    /// 避免 keyring 偶发读取失败时自动登录误删已存凭据。
    pub async fn login_silent(&self, email: &str, password: &str) -> Result<AccountView> {
        self.authenticate(email, password).await
    }

    /// 内部认证：请求面板登录、建立会话、返回脱敏账户视图（不改凭据存储）。
    async fn authenticate(&self, email: &str, password: &str) -> Result<AccountView> {
        // 邮箱去首尾空白：从聊天工具/网页复制常带尾随空格，面板会当成不同的
        // 字符串而返回"邮箱或密码错误"——用户以为密码错了，反复重试再触发 429 锁定。
        // 密码不做 trim：合法密码可以包含空格。
        let email = email.trim();
        let body = json!({ "email": email, "password": password });
        let resp = self
            .client
            .request("POST", "/api/v1/passport/auth/login", Some(&body), None)
            .await?;
        let data = resp
            .get("data")
            .ok_or_else(|| PanelError::new(PanelErrorCategory::Server, "登录响应缺 data"))?;
        let auth_data = data
            .get("auth_data")
            .and_then(Value::as_str)
            .ok_or_else(|| PanelError::new(PanelErrorCategory::Server, "登录响应缺 auth_data"))?
            .to_string();
        // 先发布会话再拉账户：fetch_complete 依赖 session 里的 auth_data。
        // 但拉取失败必须回滚——否则 UI 停在登录页，内核却认为「已登录」，
        // 用户再点一次登录会再开一个服务端会话，白白消耗面板的登录限流配额。
        let previous = self.session.lock().await.replace(AuthSession {
            auth_data,
            email: email.to_string(),
            password: Some(password.to_string()),
        });
        self.session_gen.fetch_add(1, Ordering::AcqRel);
        match self.fetch_complete().await {
            Ok((account, _)) => Ok(account),
            Err(error) => {
                *self.session.lock().await = previous;
                self.session_gen.fetch_add(1, Ordering::AcqRel);
                Err(error)
            }
        }
    }

    /// 拉取完整账户视图（并发 info＋getSubscribe 合并）。
    pub async fn fetch_account(&self) -> Result<AccountView> {
        Ok(self.fetch_complete().await?.0)
    }

    /// 拉取订阅视图（getSubscribe → email＋subscribe_url＋完整账户视图）。
    pub async fn fetch_subscribe(&self) -> Result<SubscribeView> {
        let (account, sub_data) = self.fetch_complete().await?;
        let session_email = self
            .session
            .lock()
            .await
            .as_ref()
            .map(|s| s.email.clone())
            .unwrap_or_default();
        build_subscribe_view(&sub_data, &session_email, account)
    }

    /// 修改密码（POST /user/changePassword）。服务端清除全部会话→当前 JWT 立即失效。
    /// 成功后清内存会话；rememberMe 开（keyring 有凭据）→存新密码，关→不写；不自动重登。
    pub async fn change_password(&self, old_password: &str, new_password: &str) -> Result<()> {
        let auth = self.require_auth().await?;
        let email = self
            .session
            .lock()
            .await
            .as_ref()
            .map(|s| s.email.clone())
            .unwrap_or_default();
        let body = json!({ "old_password": old_password, "new_password": new_password });
        self.client
            .request(
                "POST",
                "/api/v1/user/changePassword",
                Some(&body),
                Some(&auth),
            )
            .await?;
        // 服务端已清全部会话，本地会话随之失效。
        *self.session.lock().await = None;
        // 按 rememberMe 更新 keyring：有已存凭据→存新密码；无→不写（邮箱预填由 Dart prefs）。
        if let Some((email, password)) =
            credential_after_change(secret::exists()?, &email, new_password)
        {
            secret::save(&email, &password)?;
        }
        Ok(())
    }

    /// 重置订阅链接（GET /user/resetSecurity）。返回裸字符串新 URL；Rust 不缓存。
    /// 服务端同时重置 uuid+token→旧 URL 与旧配置节点立即失效（重置＝断网）。
    /// resetSecurity 返回仅代表请求受理；中间件订阅数据异步生效，故随后轮询
    /// getSubscribe 直到明确返回新 URL（重置生效确认），才返回供调用方下载。
    pub async fn reset_subscribe(&self) -> Result<ResetSubscribeView> {
        let auth = self.require_auth().await?;
        let resp = self
            .client
            .request("GET", "/api/v1/user/resetSecurity", None, Some(&auth))
            .await?;
        let view = parse_reset_subscribe(&resp)?;
        self.confirm_reset_effective(&auth, &view.subscribe_url)
            .await;
        Ok(view)
    }

    /// 轮询 getSubscribe 确认重置已生效（subscribe_url 等于新 URL）。
    /// 尽力确认：超预算仍未生效也返回，由下载侧重试兜底，不阻断重置流程。
    ///
    /// 必须整体限时：轮询里的每次请求都会走 `request()` 的重试策略，故障态下
    /// 单次最长 4×30s，10 轮叠加可达 20 分钟——用户在「重置订阅」按钮上等到
    /// 超时，还会以为重置失败而反复点击。
    async fn confirm_reset_effective(&self, auth: &str, new_url: &str) {
        const BUDGET: std::time::Duration = std::time::Duration::from_secs(10);
        let deadline = tokio::time::Instant::now() + BUDGET;
        let mut gap = std::time::Duration::from_millis(500);
        loop {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                return;
            }
            let Ok(result) = tokio::time::timeout(
                remaining,
                self.client
                    .request("GET", "/api/v1/user/getSubscribe", None, Some(auth)),
            )
            .await
            else {
                return; // 超出总预算
            };
            if let Ok(resp) = result
                && resp
                    .get("data")
                    .and_then(|d| d.get("subscribe_url"))
                    .and_then(Value::as_str)
                    .is_some_and(|u| u == new_url)
            {
                return;
            }
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                return;
            }
            tokio::time::sleep(gap.min(remaining)).await;
            gap = (gap * 2).min(std::time::Duration::from_secs(2));
        }
    }

    /// 并发拉 info＋getSubscribe，合并完整账户视图；返回 (视图, getSubscribe data)。
    /// info 提供 balance；getSubscribe 提供 plan_name/reset_day/alive_ip。
    async fn fetch_complete(&self) -> Result<(AccountView, Value)> {
        let auth = self.require_auth().await?;
        let (info_resp, sub_resp) = tokio::join!(
            self.client
                .request("GET", "/api/v1/user/info", None, Some(&auth)),
            self.client
                .request("GET", "/api/v1/user/getSubscribe", None, Some(&auth)),
        );
        let info_value = info_resp?;
        let sub_value = sub_resp?;
        let info_data = info_value
            .get("data")
            .ok_or_else(|| PanelError::new(PanelErrorCategory::Server, "账户响应缺 data"))?;
        let sub_data = sub_value
            .get("data")
            .ok_or_else(|| PanelError::new(PanelErrorCategory::Server, "订阅响应缺 data"))?;
        let account = merge_account(parse_account(info_data), parse_account(sub_data));
        Ok((account, sub_data.clone()))
    }

    /// 静默重登（403 Expired 时调用）。单飞 + 每代会话配额 1 次。
    /// 返回 true=凭据已刷新（含「排队期间别人已刷新」），调用方重试即可；
    /// false=配额耗尽/无密码/重登失败（调用方应回登录页）。
    pub async fn try_silent_relogin(&self) -> Result<bool> {
        let entry_gen = self.session_gen.load(Ordering::Acquire);
        if self.relogin_for_gen.load(Ordering::Acquire) == entry_gen {
            return Ok(false);
        }
        let _guard = self.relogin_lock.lock().await;
        let current_gen = self.session_gen.load(Ordering::Acquire);
        if self.relogin_for_gen.load(Ordering::Acquire) == current_gen {
            // 排队期间这一代被处理过：
            // 代数变了 = 别人重登成功，凭据已可用 → true；
            // 代数没变 = 本代配额已耗尽 → false。
            return Ok(current_gen != entry_gen);
        }
        let (email, password) = {
            let guard = self.session.lock().await;
            match guard
                .as_ref()
                .and_then(|s| s.password.clone().map(|p| (s.email.clone(), p)))
            {
                Some(pair) => pair,
                None => return Ok(false),
            }
        };
        let body = json!({ "email": email, "password": password });
        match self
            .client
            .request("POST", "/api/v1/passport/auth/login", Some(&body), None)
            .await
        {
            Ok(resp) => {
                let auth_data = resp
                    .get("data")
                    .and_then(|d| d.get("auth_data"))
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                if auth_data.is_empty() {
                    self.relogin_for_gen.store(current_gen, Ordering::Release);
                    return Ok(false);
                }
                {
                    let mut guard = self.session.lock().await;
                    match guard.as_mut() {
                        Some(s) => s.auth_data = auth_data,
                        None => {
                            // 并发 logout 把会话清掉了：不能凭空恢复。
                            drop(guard);
                            self.relogin_for_gen.store(current_gen, Ordering::Release);
                            return Ok(false);
                        }
                    }
                }
                let new_gen = self.session_gen.fetch_add(1, Ordering::AcqRel) + 1;
                self.relogin_for_gen.store(new_gen, Ordering::Release);
                Ok(true)
            }
            Err(error) => {
                // 失败也消耗本代配额：面板登录限流很紧（5 次/60 min），
                // 每次 403 都重试会把用户彻底锁死。
                tracing::warn!(%error, "panel: silent relogin failed");
                self.relogin_for_gen.store(current_gen, Ordering::Release);
                Ok(false)
            }
        }
    }

    /// 登出：仅清本地会话与凭据，不调服务端 logout（避免全设备吊销）。
    pub async fn logout(&self) -> Result<()> {
        *self.session.lock().await = None;
        self.session_gen.fetch_add(1, Ordering::AcqRel);
        secret::delete()?;
        Ok(())
    }

    /// 清除已保存凭据（保留当前会话）。
    pub fn clear_saved_credential(&self) -> Result<()> {
        secret::delete()
    }

    /// 读取已保存凭据（自动登录用）。
    pub fn load_saved_credential(&self) -> Result<Option<(String, String)>> {
        secret::load()
    }

    async fn require_auth(&self) -> Result<String> {
        let guard = self.session.lock().await;
        guard
            .as_ref()
            .map(|s| s.auth_data.clone())
            .ok_or_else(|| PanelError::new(PanelErrorCategory::Expired, "未登录").into())
    }
}

/// 解析脱敏账户视图（流量字节、余额分→元、邮箱掩码）。
///
/// 适配 info 与 getSubscribe 两种 data：缺省字段取默认值；plan_name 优先取
/// getSubscribe 的 `plan.name` 嵌套对象（info 无此字段），兼容平铺 plan_name。
fn parse_account(data: &Value) -> AccountView {
    let get_i64 = |k: &str| data.get(k).and_then(Value::as_i64).unwrap_or(0);
    let email = data.get("email").and_then(Value::as_str).unwrap_or("");
    let plan_name = data
        .get("plan")
        .and_then(|p| p.get("name"))
        .and_then(Value::as_str)
        .or_else(|| data.get("plan_name").and_then(Value::as_str))
        .map(str::to_string);
    AccountView {
        email_masked: mask_email(email),
        balance: get_i64("balance") as f64 / 100.0,
        expired_at: data.get("expired_at").and_then(Value::as_i64),
        upload: get_i64("u"),
        download: get_i64("d"),
        transfer_enable: get_i64("transfer_enable"),
        plan_name,
        reset_day: data.get("reset_day").and_then(Value::as_i64),
        alive_ip: get_i64("alive_ip"),
    }
}

/// 合并 info（含 balance）与 getSubscribe（含 plan_name/reset_day/alive_ip）为完整视图。
fn merge_account(info: AccountView, sub: AccountView) -> AccountView {
    AccountView {
        email_masked: info.email_masked,
        balance: info.balance,
        expired_at: sub.expired_at.or(info.expired_at),
        upload: sub.upload,
        download: sub.download,
        transfer_enable: sub.transfer_enable,
        plan_name: sub.plan_name,
        reset_day: sub.reset_day,
        alive_ip: sub.alive_ip,
    }
}

/// 解析 resetSecurity 响应：`data` 为裸字符串新订阅 URL。
/// 缺失/非字符串/空串均报 Server 错误（重置失败＝断网持续，调用方须重试）。
fn parse_reset_subscribe(resp: &Value) -> Result<ResetSubscribeView> {
    let subscribe_url = resp
        .get("data")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| PanelError::new(PanelErrorCategory::Server, "重置响应缺订阅地址"))?
        .to_string();
    Ok(ResetSubscribeView { subscribe_url })
}

/// 从 getSubscribe data 构造订阅视图。
///
/// email 优先取 `data.email`（非空），回退会话邮箱（登录名＝关联主键，非凭据）；
/// subscribe_url 必须为非空字符串（经 A1 放行 Dart 仅用于 profile 操作，禁展示禁日志）。
fn build_subscribe_view(
    sub_data: &Value,
    session_email: &str,
    account: AccountView,
) -> Result<SubscribeView> {
    let email = sub_data
        .get("email")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| session_email.to_string());
    let subscribe_url = sub_data
        .get("subscribe_url")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| PanelError::new(PanelErrorCategory::Server, "订阅地址为空"))?
        .to_string();
    Ok(SubscribeView {
        email,
        subscribe_url,
        account,
    })
}

/// 改密成功后按 rememberMe 决定 keyring 更新：有已存凭据→存新密码（Some）；无→不写（None）。
/// 纯决策（不触碰 keyring），便于单测；实际 IO 由 [`AuthService::change_password`] 执行。
fn credential_after_change(
    exists: bool,
    email: &str,
    new_password: &str,
) -> Option<(String, String)> {
    if exists {
        Some((email.to_string(), new_password.to_string()))
    } else {
        None
    }
}

/// 邮箱掩码：a***@x.com。
fn mask_email(email: &str) -> String {
    match email.find('@') {
        Some(at) if at > 0 => format!("{}***{}", &email[..1], &email[at..]),
        _ => "***".to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mask_email_basic() {
        assert_eq!(mask_email("alice@example.com"), "a***@example.com");
        assert_eq!(mask_email("x@y.z"), "x***@y.z");
        assert_eq!(mask_email("no-at"), "***");
        assert_eq!(mask_email("@leading"), "***");
    }

    /// `Debug` 必须脱敏：订阅 URL 里的 token 等价于账号凭据，
    /// 任何 `?view` / panic / anyhow 上下文都不许把它打出来。
    #[test]
    fn view_debug_redacts_subscribe_url() {
        let account = AccountView {
            email_masked: "a***@b.com".to_owned(),
            balance: 0.0,
            expired_at: None,
            upload: 0,
            download: 0,
            transfer_enable: 0,
            plan_name: None,
            reset_day: None,
            alive_ip: 0,
        };
        let sub = SubscribeView {
            email: "a@b.com".to_owned(),
            subscribe_url: "https://panel.example/api/v1/client/subscribe?token=SECRET".to_owned(),
            account,
        };
        let text = format!("{sub:?}");
        assert!(!text.contains("SECRET"), "{text}");
        assert!(text.contains("<redacted>"), "{text}");

        let reset = ResetSubscribeView {
            subscribe_url: "https://panel.example/api/v1/client/subscribe?token=SECRET2".to_owned(),
        };
        let text = format!("{reset:?}");
        assert!(!text.contains("SECRET2"), "{text}");
        assert!(text.contains("<redacted>"), "{text}");
    }

    #[test]
    fn parse_account_info_fields() {
        // info 形状：有 balance，无 plan/reset_day/alive_ip。
        let data = json!({
            "email": "bob@test.com", "balance": 1250, "u": 100, "d": 200,
            "transfer_enable": 107374182400_i64, "expired_at": 1893456000_i64
        });
        let a = parse_account(&data);
        assert_eq!(a.email_masked, "b***@test.com");
        assert!((a.balance - 12.5).abs() < f64::EPSILON);
        assert_eq!(a.upload, 100);
        assert_eq!(a.download, 200);
        assert_eq!(a.transfer_enable, 107374182400_i64);
        assert_eq!(a.expired_at, Some(1893456000_i64));
        assert_eq!(a.plan_name, None);
        assert_eq!(a.reset_day, None);
        assert_eq!(a.alive_ip, 0);
    }

    #[test]
    fn parse_account_subscribe_nested_plan() {
        // getSubscribe 形状：plan.name 嵌套，有 reset_day/alive_ip，无 balance。
        let data = json!({
            "email": "bob@test.com", "u": 100, "d": 200,
            "transfer_enable": 107374182400_i64, "expired_at": 1893456000_i64,
            "plan": { "id": 3, "name": "高级版" }, "reset_day": 1, "alive_ip": 2,
            "subscribe_url": "https://example.com/sub?token=PLACEHOLDER"
        });
        let a = parse_account(&data);
        assert_eq!(a.plan_name.as_deref(), Some("高级版"));
        assert_eq!(a.reset_day, Some(1));
        assert_eq!(a.alive_ip, 2);
        assert!((a.balance - 0.0).abs() < f64::EPSILON);
    }

    #[test]
    fn parse_account_flat_plan_name_fallback() {
        let a = parse_account(&json!({ "plan_name": "平铺套餐" }));
        assert_eq!(a.plan_name.as_deref(), Some("平铺套餐"));
    }

    #[test]
    fn parse_account_missing_fields_default() {
        let a = parse_account(&json!({}));
        assert_eq!(a.email_masked, "***");
        assert_eq!(a.upload, 0);
        assert_eq!(a.expired_at, None);
        assert_eq!(a.plan_name, None);
    }

    #[test]
    fn merge_account_takes_balance_from_info_plan_from_subscribe() {
        let info = parse_account(&json!({
            "email": "bob@test.com", "balance": 1250, "u": 100, "d": 200,
            "transfer_enable": 1000, "expired_at": 1893456000_i64
        }));
        let sub = parse_account(&json!({
            "email": "bob@test.com", "u": 100, "d": 200, "transfer_enable": 1000,
            "expired_at": 1893456000_i64, "plan": { "name": "高级版" },
            "reset_day": 1, "alive_ip": 2
        }));
        let merged = merge_account(info, sub);
        assert!((merged.balance - 12.5).abs() < f64::EPSILON);
        assert_eq!(merged.plan_name.as_deref(), Some("高级版"));
        assert_eq!(merged.reset_day, Some(1));
        assert_eq!(merged.alive_ip, 2);
        assert_eq!(merged.email_masked, "b***@test.com");
    }

    #[test]
    fn account_view_serializes_camel_case() {
        let a = parse_account(&json!({
            "email": "bob@test.com", "balance": 1250, "expired_at": 1893456000_i64,
            "plan": { "name": "高级版" }, "reset_day": 1, "alive_ip": 2
        }));
        let v = serde_json::to_value(&a).unwrap();
        assert!(v.get("emailMasked").is_some());
        assert!(v.get("expiredAt").is_some());
        assert!(v.get("transferEnable").is_some());
        assert!(v.get("planName").is_some());
        assert!(v.get("resetDay").is_some());
        assert!(v.get("aliveIp").is_some());
        //  snake_case 键不应出现。
        assert!(v.get("email_masked").is_none());
        assert!(v.get("plan_name").is_none());
    }

    #[test]
    fn subscribe_view_serializes_camel_case() {
        let view = SubscribeView {
            email: "bob@test.com".to_string(),
            subscribe_url: "https://example.com/sub?token=PLACEHOLDER".to_string(),
            account: parse_account(&json!({ "email": "bob@test.com" })),
        };
        let v = serde_json::to_value(&view).unwrap();
        assert_eq!(v.get("email").and_then(Value::as_str), Some("bob@test.com"));
        assert!(v.get("subscribeUrl").is_some());
        assert!(v.get("subscribe_url").is_none());
        assert!(v.get("account").is_some());
    }

    #[test]
    fn reset_subscribe_view_serializes_camel_case() {
        let view = ResetSubscribeView {
            subscribe_url: "https://example.com/sub?token=PLACEHOLDER".to_string(),
        };
        let v = serde_json::to_value(&view).unwrap();
        assert!(v.get("subscribeUrl").is_some());
        assert!(v.get("subscribe_url").is_none());
    }

    #[test]
    fn parse_reset_subscribe_bare_string() {
        let resp = json!({ "data": "https://example.com/sub?token=NEW" });
        let view = parse_reset_subscribe(&resp).unwrap();
        assert_eq!(view.subscribe_url, "https://example.com/sub?token=NEW");
    }

    #[test]
    fn parse_reset_subscribe_rejects_missing_null_empty_non_string() {
        for resp in [
            json!({}),
            json!({ "data": null }),
            json!({ "data": "" }),
            json!({ "data": 123 }),
            json!({ "data": { "url": "x" } }),
        ] {
            let err = parse_reset_subscribe(&resp).unwrap_err();
            assert_eq!(err.panel_category(), Some(PanelErrorCategory::Server));
        }
    }

    #[test]
    fn build_subscribe_view_email_from_data() {
        let account = parse_account(&json!({ "email": "bob@test.com" }));
        let sub = json!({
            "email": "alice@test.com",
            "subscribe_url": "https://example.com/sub?token=PLACEHOLDER"
        });
        let view = build_subscribe_view(&sub, "session@test.com", account).unwrap();
        assert_eq!(view.email, "alice@test.com");
        assert_eq!(
            view.subscribe_url,
            "https://example.com/sub?token=PLACEHOLDER"
        );
        assert_eq!(view.account.email_masked, "b***@test.com");
    }

    #[test]
    fn build_subscribe_view_email_fallback_to_session() {
        let account = parse_account(&json!({}));
        // data.email 缺失或空串均回退会话邮箱。
        for sub in [
            json!({ "subscribe_url": "https://example.com/sub?token=X" }),
            json!({ "email": "", "subscribe_url": "https://example.com/sub?token=X" }),
        ] {
            let view = build_subscribe_view(&sub, "session@test.com", account.clone()).unwrap();
            assert_eq!(view.email, "session@test.com");
        }
    }

    #[test]
    fn build_subscribe_view_rejects_bad_url() {
        let account = parse_account(&json!({}));
        for sub in [
            json!({ "email": "a@b.com" }),
            json!({ "email": "a@b.com", "subscribe_url": "" }),
            json!({ "email": "a@b.com", "subscribe_url": 42 }),
            json!({ "email": "a@b.com", "subscribe_url": null }),
        ] {
            let err = build_subscribe_view(&sub, "s@b.com", account.clone()).unwrap_err();
            assert_eq!(err.panel_category(), Some(PanelErrorCategory::Server));
        }
    }

    #[test]
    fn credential_after_change_decision() {
        // rememberMe 开（有已存凭据）→ 存新密码；关（无）→ 不写。
        assert_eq!(
            credential_after_change(true, "a@b.com", "new-password"),
            Some(("a@b.com".to_string(), "new-password".to_string()))
        );
        assert_eq!(
            credential_after_change(false, "a@b.com", "new-password"),
            None
        );
    }
}
