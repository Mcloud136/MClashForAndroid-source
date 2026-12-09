//! 控制面常量（对齐 C# AppConfig，安全约束编译期固定）。

/// 面板 API 基址＝CF Worker（app）优选域名，透明转发到 origin 中间件。
/// 加密为客户端↔中间件端到端，Worker 不持有密钥/不解密；优选边缘国内可达。
/// 编译期固定，不可编辑（防凭据劫持，g2a-login-plan v4 审查 C2）。
pub const SITE_BASE_URL: &str = "https://app.wxmuma.cn";

/// 凭据库服务名（keyring entry 的 service 字段）。
pub const CREDENTIAL_SERVICE: &str = "MClash:Panel";

/// 面板客户端 User-Agent。
pub const USER_AGENT: &str = "MClash/0.1.0";
