//! 控制面门面（FlClash 兼容模式，auth-only）。
//!
//! G2b P1：暴露 panel.* 8 方法门面；JWT/密码仅在本 crate 内流转，对外只暴露
//! 脱敏视图（AccountView/SubscribeView/ResetSubscribeView）。订阅内容拉取/转换/注入
//! 由 FlClash Dart 原生承担，本门面只提供订阅 URL（A1 裁决分工）。
//! 旧 Slint 同步流（sync_subscription/converter/IpcApply）已随基线清理移除。

use std::future::Future;

use crate::auth::{AccountView, AuthService, ResetSubscribeView, SubscribeView};
use crate::error::{PanelErrorCategory, Result};
use crate::secret;

/// 控制面门面（auth-only，不注入内核 IPC）。
pub struct PanelController {
    auth: AuthService,
}

impl PanelController {
    /// FlClash 模式构造：仅认证服务，不走旧 sync_subscription（无 IpcApply/rules_dir）。
    pub fn new_auth_only() -> Result<Self> {
        Self::new_auth_only_with_proxy_port(None)
    }

    /// 同 [`Self::new_auth_only`]，但注入本地代理端口提供者。
    ///
    /// 内核在 TUN 启用时注入「混合端口」，面板请求于是走 loopback 进自家代理，
    /// 避免被自己的 TUN 再抓一遍；`None` 时直连并显式关闭环境变量代理。
    pub fn new_auth_only_with_proxy_port(
        proxy_port: Option<crate::client::ProxyPortFn>,
    ) -> Result<Self> {
        Ok(Self {
            auth: AuthService::with_proxy_port(proxy_port)?,
        })
    }

    /// 测试专用：注入 mock 认证服务（生产 [`Self::new_auth_only`] 不受影响）。
    #[cfg(test)]
    pub(crate) fn new_with_auth(auth: AuthService) -> Self {
        Self { auth }
    }

    /// 当前是否已认证。
    pub async fn is_authenticated(&self) -> bool {
        self.auth.is_authenticated().await
    }

    /// panel.login：密码仅入 Rust；rememberMe 开→写 keyring，关→清旧凭据。
    pub async fn login(
        &self,
        email: &str,
        password: &str,
        remember_me: bool,
    ) -> Result<AccountView> {
        self.auth.login(email, password, remember_me).await
    }

    /// panel.autoLogin：Rust 内部读 keyring→静默登录；无凭据返回 None（密码不出 Rust）。
    pub async fn auto_login(&self) -> Result<Option<AccountView>> {
        let Some((email, password)) = self.auth.load_saved_credential()? else {
            return Ok(None);
        };
        Ok(Some(self.auth.login_silent(&email, &password).await?))
    }

    /// panel.hasSavedCredential：是否有已存凭据（lastEmail 由 Dart prefs 提供，见 P2）。
    pub fn has_saved_credential(&self) -> Result<bool> {
        secret::exists()
    }

    /// panel.logout：仅清本地会话＋keyring（不调服务端 logout）。
    pub async fn logout(&self) -> Result<()> {
        self.auth.logout().await
    }

    /// panel.info：刷新完整账户视图（并发 info＋getSubscribe）。
    pub async fn info(&self) -> Result<AccountView> {
        self.with_relogin(|| async { self.auth.fetch_account().await })
            .await
    }

    /// panel.getSubscribe：email＋subscribe_url＋完整账户视图。
    pub async fn get_subscribe(&self) -> Result<SubscribeView> {
        self.with_relogin(|| async { self.auth.fetch_subscribe().await })
            .await
    }

    /// panel.changePassword：成功后清会话＋按 rememberMe 更新 keyring（不自动重登）。
    /// 不用 with_relogin：改密本身即清除全部会话，重登无意义。
    pub async fn change_password(&self, old_password: &str, new_password: &str) -> Result<()> {
        self.auth.change_password(old_password, new_password).await
    }

    /// panel.resetSubscribe：新订阅 URL（Rust 不缓存）。
    pub async fn reset_subscribe(&self) -> Result<ResetSubscribeView> {
        self.with_relogin(|| async { self.auth.reset_subscribe().await })
            .await
    }

    /// 遇 Expired（403）自动静默重登一次并重试；重登失败则回原错误（调用方应回登录页）。
    async fn with_relogin<T, F, Fut>(&self, op: F) -> Result<T>
    where
        F: Fn() -> Fut,
        Fut: Future<Output = Result<T>>,
    {
        match op().await {
            Err(e) if e.panel_category() == Some(PanelErrorCategory::Expired) => {
                if self.auth.try_silent_relogin().await? {
                    op().await
                } else {
                    Err(e)
                }
            }
            other => other,
        }
    }
}
