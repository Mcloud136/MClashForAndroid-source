//! MClash 控制面 crate：面板登录 / 账户 / 订阅地址（FlClash 兼容模式）。
//!
//! 运行于 FlClashCore.exe（client-core）进程内，数据面由 client-core 承担。
//! 订阅内容拉取/转换/注入由 FlClash Dart 原生承担，本 crate 只提供订阅 URL。
//! 敏感字段（uuid/token/auth_data/password）仅在本 crate 内流转，
//! 对外只暴露脱敏视图（[`auth::AccountView`] 等）；subscribe_url 经 A1 放行
//! 到 Dart 仅用于 profile 操作（禁展示禁日志）。

pub mod auth;
pub mod client;
pub mod config;
pub mod controller;
pub mod crypto;
pub mod error;
pub mod secret;

#[cfg(test)]
mod mock_panel;

pub use error::{Error, PanelError, PanelErrorCategory, Result};
