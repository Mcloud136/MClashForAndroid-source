//! 控制面错误类型。
//!
//! `PanelError` 复刻面板中间件的可恢复错误分类（对齐 C# PanelErrorCategory），
//! 供 UI 决定提示/重登/退避；`Error` 是 crate 顶层别名，兼容 IPC/IO/解析等。

use thiserror::Error;

/// 面板可恢复错误分类（状态码优先 + 双语关键词，见 g2a-login-plan §3.5）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PanelErrorCategory {
    /// 网络不可达/超时。
    Network,
    /// 凭据错误（HTTP 500 + 双语关键词）。
    BadCredentials,
    /// 登录态失效（HTTP 403），可静默重登。
    Expired,
    /// 密码错误超限锁定（HTTP 429）。
    Locked,
    /// 服务端错误（5xx/解析失败等）。
    Server,
    /// 网关超时（504/502）。
    Gateway,
}

/// 面板业务错误：分类 + 面向用户的原文消息。
#[derive(Debug, Error)]
#[error("{message}")]
pub struct PanelError {
    /// 错误分类。
    pub category: PanelErrorCategory,
    /// 面向用户的消息（服务端原文或本地兜底）。
    pub message: String,
    /// 失败发生在「连接尚未建立」阶段（一个请求字节都没发出去）。
    ///
    /// 这种失败重试是安全的——没有副作用。用来给 POST（登录/改密）开一个
    /// 受限的重试窗口：新机器首登常因 DNS 抖动/SYN 超时失败，而 POST 默认
    /// 不重试，用户看到的就是「面板服务异常」。
    pub pre_request: bool,
}

impl PanelError {
    /// 构造面板错误。
    pub fn new(category: PanelErrorCategory, message: impl Into<String>) -> Self {
        Self {
            category,
            message: message.into(),
            pre_request: false,
        }
    }

    /// 标记为「连接期失败」：请求未发出，重试无副作用。
    #[must_use]
    pub fn at_connect(mut self) -> Self {
        self.pre_request = true;
        self
    }
}

/// crate 顶层错误：面板业务错误 + 传输/IO/解析。
#[derive(Debug, Error)]
pub enum Error {
    /// 面板业务错误（可恢复分类）。
    #[error(transparent)]
    Panel(#[from] PanelError),
    /// HTTP 传输错误。
    #[error("HTTP: {0}")]
    Http(#[from] reqwest::Error),
    /// IO 错误。
    #[error("IO: {0}")]
    Io(#[from] std::io::Error),
    /// JSON 解析错误。
    #[error("JSON: {0}")]
    Json(#[from] serde_json::Error),
    /// 凭据库错误。
    #[error("凭据库: {0}")]
    Keyring(String),
}

impl Error {
    /// 若为面板业务错误返回其分类，否则 None。
    pub fn panel_category(&self) -> Option<PanelErrorCategory> {
        match self {
            Self::Panel(e) => Some(e.category),
            _ => None,
        }
    }
}

/// crate 结果别名。
pub type Result<T> = std::result::Result<T, Error>;
