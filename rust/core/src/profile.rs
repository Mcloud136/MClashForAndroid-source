//! Clash 风格 profile（JSON）模型。
//!
//! 订阅 YAML 可直接经 [`Profile::from_clash_yaml`] 解析；PC CLI 仍沿用
//! `script/clash2profile.py` 预转换（含 rule-provider 本地化）。

use std::{
    collections::{HashMap, HashSet},
    hash::{Hash, Hasher},
};

use serde::{Deserialize, Deserializer, Serialize};
use zeroize::{Zeroize, Zeroizing};

use crate::capability::{CapabilityError, CapabilitySecretInput};

/// 顶层 profile：代理、策略组、规则。
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub struct Profile {
    #[serde(default)]
    pub proxies: Vec<Proxy>,
    #[serde(rename = "proxy-groups", default)]
    pub proxy_groups: Vec<ProxyGroup>,
    #[serde(rename = "rule-providers", default)]
    pub rule_providers: HashMap<String, RuleProvider>,
    #[serde(default)]
    pub rules: Vec<String>,
}

/// 规则集（Clash `rule-providers` 的本地化形态）。
///
/// 上游的 `type: http` 由 `script/clash2profile.py` 预先下载并转换成
/// 纯文本规则文件，Rust 侧只读本地文件（构建环境无法稳定访问外网）。
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct RuleProvider {
    /// 规则集类型：`domain` / `ipcidr` / `classical`。
    pub behavior: String,
    /// 本地规则文件路径。
    pub path: String,
}

/// 能力令牌模式。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum CapabilityMode {
    /// 不附带能力令牌，保持旧行为。
    #[default]
    Off,
    /// 有已注入秘密时附带，否则保持旧客户端行为。
    Optional,
    /// 必须附带有效令牌；缺少秘密时失败关闭。
    Required,
}

/// 私有订阅中的 transient current/previous 密钥项。
#[derive(Clone, PartialEq, Eq, Deserialize)]
pub struct CapabilityKeyInput {
    pub kid: String,
    #[serde(default)]
    pub secret: String,
    #[serde(default)]
    pub created_at: Option<u64>,
}

impl std::fmt::Debug for CapabilityKeyInput {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("CapabilityKeyInput")
            .field("kid", &self.kid)
            .field("created_at", &self.created_at)
            .field("secret", &"[REDACTED]")
            .finish()
    }
}

impl Drop for CapabilityKeyInput {
    fn drop(&mut self) {
        self.secret.zeroize();
    }
}

/// 非秘密 capability 元数据；秘密通过独立 IPC 按 `secret_ref` 注入。
#[derive(Clone, PartialEq, Eq, Serialize)]
pub struct CapabilityMetadata {
    #[serde(default)]
    pub mode: CapabilityMode,
    #[serde(default = "default_capability_header")]
    pub header: String,
    #[serde(default)]
    pub node_id: u32,
    /// 指向 GUI 受保护存储中的秘密；本身不是秘密。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret_ref: Option<String>,
    #[serde(default = "default_capability_version")]
    pub version: u32,
    #[serde(default = "default_capability_ttl")]
    pub max_ttl_sec: u64,
    #[serde(default = "default_capability_skew")]
    pub clock_skew_sec: u64,
    #[serde(default)]
    pub kid: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_kid: Option<String>,
    /// 旧版私有订阅的直接秘密字段；仅在解析与提取期间存在。
    #[serde(skip_serializing)]
    pub secret: Option<String>,
    /// 当前密钥；仅在解析与提取期间存在。
    #[serde(skip_serializing)]
    pub current: Option<CapabilityKeyInput>,
    /// 轮换重叠期密钥；仅在解析与提取期间存在。
    #[serde(skip_serializing)]
    pub previous: Option<CapabilityKeyInput>,
}

#[derive(Deserialize)]
struct CapabilityMetadataWire {
    #[serde(default)]
    mode: CapabilityMode,
    #[serde(default = "default_capability_header")]
    header: String,
    #[serde(default)]
    node_id: u32,
    #[serde(default)]
    secret_ref: Option<String>,
    #[serde(default = "default_capability_version")]
    version: u32,
    #[serde(default = "default_capability_ttl", alias = "ttl_sec")]
    max_ttl_sec: u64,
    #[serde(default = "default_capability_skew", alias = "skew_sec")]
    clock_skew_sec: u64,
    #[serde(default)]
    kid: String,
    #[serde(default)]
    previous_kid: Option<String>,
    #[serde(default, deserialize_with = "deserialize_optional_zeroizing_string")]
    secret: Option<Zeroizing<String>>,
    #[serde(default)]
    current: Option<CapabilityKeyInput>,
    #[serde(default)]
    previous: Option<CapabilityKeyInput>,
}

fn deserialize_optional_zeroizing_string<'de, D>(
    deserializer: D,
) -> Result<Option<Zeroizing<String>>, D::Error>
where
    D: Deserializer<'de>,
{
    Option::<String>::deserialize(deserializer).map(|value| value.map(Zeroizing::new))
}

impl<'de> Deserialize<'de> for CapabilityMetadata {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let wire = CapabilityMetadataWire::deserialize(deserializer)?;
        let current_kid = wire.current.as_ref().map(|key| key.kid.clone());
        let previous_kid = wire.previous.as_ref().map(|key| key.kid.clone());
        let kid = if wire.kid.is_empty() {
            current_kid.unwrap_or_default()
        } else {
            wire.kid
        };
        let previous_kid = match (wire.previous_kid, previous_kid) {
            (Some(kid), _) => Some(kid),
            (None, kid) => kid,
        };
        Ok(Self {
            mode: wire.mode,
            header: wire.header,
            node_id: wire.node_id,
            secret_ref: wire.secret_ref,
            version: wire.version,
            max_ttl_sec: wire.max_ttl_sec,
            clock_skew_sec: wire.clock_skew_sec,
            kid,
            previous_kid,
            secret: wire.secret.map(|secret| secret.to_string()),
            current: wire.current,
            previous: wire.previous,
        })
    }
}

impl std::fmt::Debug for CapabilityMetadata {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("CapabilityMetadata")
            .field("mode", &self.mode)
            .field("header", &self.header)
            .field("node_id", &self.node_id)
            .field("secret_ref", &self.secret_ref)
            .field("version", &self.version)
            .field("max_ttl_sec", &self.max_ttl_sec)
            .field("clock_skew_sec", &self.clock_skew_sec)
            .field("kid", &self.kid)
            .field("previous_kid", &self.previous_kid)
            .field("secret", &self.secret.as_ref().map(|_| "[REDACTED]"))
            .field(
                "current_kid",
                &self.current.as_ref().map(|key| key.kid.as_str()),
            )
            .field(
                "previous_transient_kid",
                &self.previous.as_ref().map(|key| key.kid.as_str()),
            )
            .finish()
    }
}

impl Drop for CapabilityMetadata {
    fn drop(&mut self) {
        if let Some(secret) = &mut self.secret {
            secret.zeroize();
        }
    }
}

impl Default for CapabilityMetadata {
    fn default() -> Self {
        Self {
            mode: CapabilityMode::default(),
            header: default_capability_header(),
            node_id: 0,
            secret_ref: None,
            version: default_capability_version(),
            max_ttl_sec: default_capability_ttl(),
            clock_skew_sec: default_capability_skew(),
            kid: String::new(),
            previous_kid: None,
            secret: None,
            current: None,
            previous: None,
        }
    }
}

impl CapabilityMetadata {
    /// 校验非秘密元数据；header 不得覆盖 WebSocket 协议字段。
    ///
    /// # Errors
    ///
    /// 字段长度、header 语法或保留 header 名称非法时返回错误。
    pub fn validate(&self) -> Result<(), CapabilityError> {
        use crate::capability::{VERSION, validate_kid, validate_secret_ref};

        let needs_identity = self.mode == CapabilityMode::Required
            || (self.mode == CapabilityMode::Optional && self.secret_ref.is_some());
        if self.version != u32::from(VERSION)
            || self.max_ttl_sec == 0
            || self.max_ttl_sec > 3_600
            || self.clock_skew_sec > 3_600
            || (needs_identity && (self.kid.is_empty() || self.node_id == 0))
        {
            return Err(CapabilityError::InvalidMetadata);
        }
        if !self.kid.is_empty() {
            validate_kid(&self.kid)?;
        }
        if let Some(previous_kid) = &self.previous_kid {
            validate_kid(previous_kid)?;
            if !self.kid.is_empty() && previous_kid == &self.kid {
                return Err(CapabilityError::InvalidKid);
            }
        }
        if self.header.is_empty()
            || self.header.len() > 64
            || !self
                .header
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte))
            || [
                "host",
                "connection",
                "upgrade",
                "sec-websocket-key",
                "sec-websocket-accept",
                "sec-websocket-version",
                "sec-websocket-protocol",
                "content-length",
                "transfer-encoding",
            ]
            .iter()
            .any(|reserved| self.header.eq_ignore_ascii_case(reserved))
        {
            return Err(CapabilityError::InvalidHeader);
        }
        if let Some(secret_ref) = &self.secret_ref {
            validate_secret_ref(secret_ref)?;
        }
        if let Some(current) = &self.current {
            validate_kid(&current.kid)?;
            if !self.kid.is_empty() && self.kid != current.kid {
                return Err(CapabilityError::InvalidKid);
            }
        }
        if let Some(previous) = &self.previous {
            validate_kid(&previous.kid)?;
            if let Some(previous_kid) = &self.previous_kid
                && previous_kid != &previous.kid
            {
                return Err(CapabilityError::InvalidKid);
            }
        }
        Ok(())
    }

    /// 旧版 `ttl_sec` 字段的只读兼容访问器。
    #[must_use]
    pub fn ttl_sec(&self) -> u64 {
        self.max_ttl_sec
    }

    /// 旧版 `skew_sec` 字段的只读兼容访问器。
    #[must_use]
    pub fn skew_sec(&self) -> u64 {
        self.clock_skew_sec
    }

    /// 取出 transient 秘密并清空元数据中的秘密字段。
    ///
    /// # Errors
    ///
    /// 秘密存在但缺少 `secret_ref`，或 current/previous kid 与元数据冲突时返回错误。
    pub fn take_capability_secrets(
        &mut self,
    ) -> Result<Vec<CapabilitySecretInput>, CapabilityError> {
        let secret = self.secret.take().map(Zeroizing::new);
        let current = self.current.take();
        let previous = self.previous.take();
        let current_secret = current.as_ref().is_some_and(|key| !key.secret.is_empty());
        let previous_secret = previous.as_ref().is_some_and(|key| !key.secret.is_empty());
        if secret.is_none() && !current_secret && !previous_secret {
            // GUI 订阅只带 secret_ref/kid 元数据，实际秘密由 capability.injectSecrets
            // 注入；这里不能因为 current 存在就要求内联 secret。
            if let Some(key) = &current {
                if !self.kid.is_empty() && self.kid != key.kid {
                    return Err(CapabilityError::InvalidKid);
                }
                if self.kid.is_empty() {
                    self.kid = key.kid.clone();
                }
            }
            if let Some(key) = &previous {
                if let Some(previous_kid) = &self.previous_kid
                    && previous_kid != &key.kid
                {
                    return Err(CapabilityError::InvalidKid);
                }
                if self.previous_kid.is_none() {
                    self.previous_kid = Some(key.kid.clone());
                }
            }
            return Ok(Vec::new());
        }
        let secret_ref = self
            .secret_ref
            .clone()
            .ok_or(CapabilityError::InvalidSecretRef)?;
        let mut inputs = Vec::with_capacity(3);
        if let (Some(secret), Some(key)) = (&secret, &current)
            && current_secret
            && secret.as_str() != key.secret.as_str()
        {
            return Err(CapabilityError::InvalidSecret);
        }
        if let Some(key) = &current {
            if !self.kid.is_empty() && self.kid != key.kid {
                return Err(CapabilityError::InvalidKid);
            }
            if self.kid.is_empty() {
                self.kid = key.kid.clone();
            }
            if current_secret {
                inputs.push(CapabilitySecretInput {
                    secret_ref: secret_ref.clone(),
                    kid: key.kid.clone(),
                    secret: key.secret.clone(),
                });
            }
        }
        if let Some(key) = &previous {
            if let Some(previous_kid) = &self.previous_kid
                && previous_kid != &key.kid
            {
                return Err(CapabilityError::InvalidKid);
            }
            if self.previous_kid.is_none() {
                self.previous_kid = Some(key.kid.clone());
            }
            if previous_secret {
                inputs.push(CapabilitySecretInput {
                    secret_ref: secret_ref.clone(),
                    kid: key.kid.clone(),
                    secret: key.secret.clone(),
                });
            }
        }
        if let Some(secret) = secret {
            if self.kid.is_empty() {
                return Err(CapabilityError::InvalidKid);
            }
            if !current_secret {
                inputs.push(CapabilitySecretInput {
                    secret_ref,
                    kid: self.kid.clone(),
                    secret: secret.to_string(),
                });
            }
        }
        Ok(inputs)
    }
}

fn default_capability_header() -> String {
    "X-Wxmuma-Capability".to_owned()
}

fn default_capability_version() -> u32 {
    1
}

fn default_capability_ttl() -> u64 {
    300
}

fn default_capability_skew() -> u64 {
    120
}

/// 单个出站（当前仅支持 VLESS + WS + TLS）。
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct Proxy {
    pub name: String,
    #[serde(rename = "type")]
    pub kind: String,
    pub server: String,
    pub port: u16,
    #[serde(default)]
    pub uuid: String,
    #[serde(default)]
    pub network: String,
    #[serde(default)]
    pub tls: bool,
    #[serde(default)]
    pub servername: Option<String>,
    #[serde(default)]
    pub encryption: Option<String>,
    #[serde(rename = "ws-opts", default)]
    pub ws_opts: Option<WsOpts>,
    #[serde(rename = "xhttp-opts", default)]
    pub xhttp_opts: Option<XhttpOpts>,
    #[serde(rename = "ech-opts", default)]
    pub ech_opts: Option<EchOpts>,
    /// TLS ALPN；缺省仅协商 HTTP/1.1。
    #[serde(default)]
    pub alpn: Vec<String>,
    /// 无 ALPN 协商结果时是否拒绝连接。
    #[serde(rename = "require-alpn", default)]
    pub require_alpn: bool,
    /// RFC 8305 Happy Eyeballs 可调参数；缺省使用 RFC 起点。
    #[serde(rename = "happy-eyeballs", default)]
    pub happy_eyeballs: Option<HappyEyeballsOptions>,
    /// 非秘密 HTTP 头白名单策略。
    #[serde(rename = "http-headers", default)]
    pub http_headers: HttpHeaders,
    /// 自研客户端私有 capability 元数据；绝不包含秘密。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capability: Option<CapabilityMetadata>,
    #[serde(rename = "skip-cert-verify", default)]
    pub skip_cert_verify: bool,
}

/// ECH 策略。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum EchMode {
    #[default]
    Off,
    Auto,
    Strict,
}

/// ECH（Encrypted Client Hello）配置，防止 TLS SNI 明文泄露。
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub struct EchOpts {
    /// 兼容旧订阅；未提供 `mode` 时据此选择 auto/off。
    #[serde(default)]
    pub enable: bool,
    /// 显式策略，优先于 `enable`。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<EchMode>,
    /// DoH 查询目标（如 `cloudflare-ech.com`），缺省用 servername。
    #[serde(rename = "query-server-name", default)]
    pub query_server_name: Option<String>,
}

impl EchOpts {
    /// 返回实际生效的策略。
    #[must_use]
    pub fn effective_mode(&self) -> EchMode {
        self.mode.unwrap_or(if self.enable {
            EchMode::Auto
        } else {
            EchMode::Off
        })
    }
}

/// 允许的自定义 HTTP 头；`None` 表示省略。默认只发送真实产品 UA。
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct HttpHeaders {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_agent: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub accept_language: Option<String>,
}

impl Default for HttpHeaders {
    fn default() -> Self {
        Self {
            user_agent: Some(default_user_agent()),
            origin: None,
            accept_language: None,
        }
    }
}

fn default_user_agent() -> String {
    format!("MClash/{}", env!("CARGO_PKG_VERSION"))
}

/// Happy Eyeballs 覆盖值；单位均为毫秒。
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub struct HappyEyeballsOptions {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolution_delay_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attempt_delay_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub minimum_attempt_delay_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub maximum_attempt_delay_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub first_address_family_count: Option<usize>,
}

/// WebSocket 传输参数。
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub struct WsOpts {
    #[serde(default)]
    pub path: String,
    #[serde(default)]
    pub headers: HashMap<String, String>,
}

/// XHTTP 传输参数。
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub struct XhttpOpts {
    #[serde(default)]
    pub path: String,
    #[serde(default)]
    pub host: Option<String>,
    #[serde(default)]
    pub mode: String,
    /// stream-up 的 POST 是否省略 `Content-Type: application/grpc`。
    ///
    /// 官方 Xray 默认 false；当前生产 Cloudflare 链路实测只有 false 可用。
    #[serde(rename = "no-grpc-header", default)]
    pub no_grpc_header: bool,
    /// legacy padding 长度范围，例如 `100-1000`；缺省使用官方默认值。
    #[serde(rename = "x-padding-bytes", default)]
    pub x_padding_bytes: Option<String>,
    #[serde(default)]
    pub headers: HashMap<String, String>,
}

/// 策略组。
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct ProxyGroup {
    pub name: String,
    #[serde(rename = "type")]
    pub kind: String,
    #[serde(default)]
    pub proxies: Vec<String>,
    /// 健康检查地址（`url-test` / `fallback` 使用；支持 `http://` 与 `https://`）。
    pub url: Option<String>,
    /// 健康检查间隔（秒），缺省 300。
    pub interval: Option<u64>,
    /// `url-test` 的容差（毫秒）：新节点需优于当前最优值才切换，避免抖动。
    pub tolerance: Option<u64>,
}

/// 健康检查任务规格，由 profile 派生，交给 `health` 模块执行。
#[derive(Debug, Clone)]
pub struct HealthSpec {
    /// 策略组名。
    pub group: String,
    /// 策略组类型：`url-test` / `fallback`。
    pub kind: String,
    /// 探测地址。
    pub url: String,
    /// 探测间隔。
    pub interval: std::time::Duration,
    /// 容差（毫秒）。
    pub tolerance: u64,
    /// 组成员（已递归展开为真实代理）。
    pub members: Vec<Proxy>,
}

impl Profile {
    /// 解析 Clash/Mihomo 订阅 YAML（`proxies` / `proxy-groups` / `rules`）。
    ///
    /// 与 `script/clash2profile.py` 保持语义：未知字段忽略，代理上的
    /// `capability` 元数据一律剥离。`rule-providers` 仅接受已本地化的
    /// `behavior + path` 形态；HTTP provider 需调用方预先落地。
    ///
    /// # Errors
    ///
    /// YAML 语法错误或必填字段缺失时返回解析错误。
    pub fn from_clash_yaml(yaml: &str) -> Result<Self, serde_yaml_ng::Error> {
        let mut profile: Self = serde_yaml_ng::from_str(yaml)?;
        for proxy in &mut profile.proxies {
            proxy.capability = None;
        }
        Ok(profile)
    }

    /// 取出所有代理的 transient capability 秘密，并对共享节点去重。
    ///
    /// # Errors
    ///
    /// 任一代理的秘密元数据非法时返回错误；所有代理的 transient 字段仍会被清空。
    pub fn take_capability_secrets(
        &mut self,
    ) -> Result<Vec<CapabilitySecretInput>, CapabilityError> {
        let mut inputs = Vec::new();
        let mut first_error = None;
        for proxy in &mut self.proxies {
            match proxy.take_capability_secrets() {
                Ok(mut proxy_inputs) => inputs.append(&mut proxy_inputs),
                Err(error) => {
                    if first_error.is_none() {
                        first_error = Some(error);
                    }
                }
            }
        }
        if let Some(error) = first_error {
            return Err(error);
        }
        let mut seen = HashSet::new();
        inputs.retain(|input| seen.insert((input.secret_ref.clone(), input.kid.clone())));
        Ok(inputs)
    }
}

impl Proxy {
    /// 校验传输策略；白名单外、协议占用头和注入字符均在加载配置时拒绝。
    ///
    /// # Errors
    ///
    /// ALPN、HTTP 头、ECH 或 capability 元数据非法时返回错误。
    pub fn validate(&self) -> anyhow::Result<()> {
        if self.is_xhttp() {
            self.validate_xhttp_transport()?;
        }
        if self.alpn.is_empty() {
            // 缺省值由访问器提供：WS 为 http/1.1，XHTTP 为 h2。
        } else {
            let allowed = if self.is_xhttp() { "h2" } else { "http/1.1" };
            if !self.tls
                || self.alpn.iter().any(|protocol| protocol != allowed)
                || self.alpn.iter().collect::<HashSet<_>>().len() != self.alpn.len()
            {
                anyhow::bail!("proxy {} has unsupported ALPN policy", self.name);
            }
        }
        if self.require_alpn && !self.tls {
            anyhow::bail!("proxy {} requires ALPN without TLS", self.name);
        }
        let mut seen = HashSet::new();
        for (name, value) in self.ws_headers() {
            let lower = name.to_ascii_lowercase();
            if !seen.insert(lower.clone()) {
                anyhow::bail!("proxy {} has duplicate HTTP header", self.name);
            }
            if lower != "host"
                && !matches!(lower.as_str(), "user-agent" | "origin" | "accept-language")
            {
                anyhow::bail!("proxy {} has disallowed HTTP header", self.name);
            }
            validate_http_header(name, value)?;
        }
        for value in [
            &self.http_headers.user_agent,
            &self.http_headers.origin,
            &self.http_headers.accept_language,
        ]
        .into_iter()
        .flatten()
        {
            validate_http_header("value", value)?;
        }
        if let Some(opts) = &self.ech_opts
            && let Some(query) = &opts.query_server_name
        {
            validate_http_header("query-server-name", query)?;
        }
        if let Some(capability) = &self.capability {
            capability.validate()?;
        }
        self.happy_eyeballs_config()?;
        Ok(())
    }

    fn validate_xhttp_transport(&self) -> anyhow::Result<()> {
        if !self.tls {
            anyhow::bail!("proxy {} xhttp requires TLS", self.name);
        }
        let mode = self.xhttp_mode();
        if !matches!(mode, "packet-up" | "stream-up") {
            anyhow::bail!("proxy {} has unsupported xhttp mode: {mode}", self.name);
        }
        let raw_path = self
            .xhttp_opts
            .as_ref()
            .map(|opts| opts.path.as_str())
            .unwrap_or_default();
        validate_xhttp_path(&self.name, raw_path)?;
        validate_xhttp_authority(&self.name, &self.xhttp_host())?;
        self.xhttp_padding_range().map_err(|error| {
            anyhow::anyhow!("proxy {} has invalid xhttp padding: {error}", self.name)
        })?;
        validate_xhttp_headers(&self.name, self.xhttp_opts.as_ref())
    }

    /// 构造经验证的 Happy Eyeballs 参数。
    ///
    /// # Errors
    ///
    /// 延迟边界或地址族数量非法时返回错误。
    pub fn happy_eyeballs_config(&self) -> anyhow::Result<crate::network::HappyEyeballsConfig> {
        use std::time::Duration;
        let mut config = crate::network::HappyEyeballsConfig::default();
        if let Some(options) = &self.happy_eyeballs {
            if let Some(value) = options.resolution_delay_ms {
                config.resolution_delay = Duration::from_millis(value);
            }
            if let Some(value) = options.attempt_delay_ms {
                config.attempt_delay = Duration::from_millis(value);
            }
            if let Some(value) = options.minimum_attempt_delay_ms {
                config.minimum_attempt_delay = Duration::from_millis(value);
            }
            if let Some(value) = options.maximum_attempt_delay_ms {
                config.maximum_attempt_delay = Duration::from_millis(value);
            }
            if let Some(value) = options.first_address_family_count {
                config.first_address_family_count = value;
            }
        }
        if config.first_address_family_count == 0
            || config.first_address_family_count > 16
            || config.minimum_attempt_delay > config.maximum_attempt_delay
        {
            anyhow::bail!("proxy {} has invalid happy-eyeballs policy", self.name);
        }
        Ok(config)
    }

    /// 生效 ECH 策略。
    #[must_use]
    pub fn effective_mode(&self) -> EchMode {
        self.ech_opts
            .as_ref()
            .map(EchOpts::effective_mode)
            .unwrap_or_default()
    }

    /// 生效 ALPN；WS 只支持 HTTP/1.1，XHTTP 首版只支持 h2。
    #[must_use]
    pub fn alpn_protocols(&self) -> Vec<Vec<u8>> {
        if self.alpn.is_empty() {
            if self.is_xhttp() {
                vec![b"h2".to_vec()]
            } else {
                vec![b"http/1.1".to_vec()]
            }
        } else {
            self.alpn
                .iter()
                .map(|value| value.as_bytes().to_vec())
                .collect()
        }
    }

    /// WS 头迭代器；Host 用于协议构造，其余三类必须命中白名单。
    pub fn ws_headers(&self) -> impl Iterator<Item = (&String, &String)> {
        self.ws_opts.iter().flat_map(|opts| opts.headers.iter())
    }

    /// 稳定的内部节点 ID；仅由服务地址计算，不暴露域名或用户可读名称。
    #[must_use]
    pub fn node_key(&self) -> u64 {
        let mut hasher = std::collections::hash_map::DefaultHasher::new();
        self.server.to_ascii_lowercase().hash(&mut hasher);
        self.port.hash(&mut hasher);
        hasher.finish()
    }

    /// 返回生效的白名单头（真实 UA、可选 Origin、可选 Accept-Language）。
    #[must_use]
    pub fn effective_http_headers(&self) -> Vec<(&'static str, String)> {
        let mut headers = Vec::new();
        if let Some(value) = &self.http_headers.user_agent {
            headers.push(("user-agent", value.clone()));
        }
        if let Some(value) = &self.http_headers.origin {
            headers.push(("origin", value.clone()));
        }
        if let Some(value) = &self.http_headers.accept_language {
            headers.push(("accept-language", value.clone()));
        }
        headers
    }

    /// 取出并清空当前代理的 transient capability 秘密。
    ///
    /// # Errors
    ///
    /// 秘密存在但缺少 `secret_ref`，或 current/previous kid 与元数据冲突时返回错误。
    pub fn take_capability_secrets(
        &mut self,
    ) -> Result<Vec<CapabilitySecretInput>, CapabilityError> {
        self.capability
            .as_mut()
            .map(CapabilityMetadata::take_capability_secrets)
            .unwrap_or_else(|| Ok(Vec::new()))
    }

    /// WS 请求路径，缺省 `/`。
    #[must_use]
    pub fn ws_path(&self) -> &str {
        match &self.ws_opts {
            Some(opts) if !opts.path.is_empty() => &opts.path,
            _ => "/",
        }
    }

    /// WS Host 头：`ws-opts.headers.Host` 优先，其次 `servername`，最后 `server`。
    #[must_use]
    pub fn ws_host(&self) -> String {
        if let Some(opts) = &self.ws_opts
            && let Some(host) = opts
                .headers
                .get("Host")
                .or_else(|| opts.headers.get("host"))
        {
            return host.clone();
        }
        self.servername
            .clone()
            .unwrap_or_else(|| self.server.clone())
    }

    #[must_use]
    pub fn is_xhttp(&self) -> bool {
        self.network.eq_ignore_ascii_case("xhttp")
    }

    /// XHTTP 路径：保证以 `/` 开头并去掉尾部 `/`。
    #[must_use]
    pub fn xhttp_path(&self) -> String {
        let raw = self
            .xhttp_opts
            .as_ref()
            .map(|opts| opts.path.as_str())
            .unwrap_or_default();
        let trimmed = raw.trim();
        let path = if trimmed.is_empty() {
            "/xhttp".to_owned()
        } else if trimmed.starts_with('/') {
            trimmed.to_owned()
        } else {
            format!("/{trimmed}")
        };
        path.trim_end_matches('/').to_owned()
    }

    #[must_use]
    pub fn xhttp_host(&self) -> String {
        if let Some(opts) = &self.xhttp_opts {
            if let Some((_, host)) = opts
                .headers
                .iter()
                .find(|(name, _)| name.eq_ignore_ascii_case("host"))
                .filter(|(_, host)| !host.trim().is_empty())
            {
                return host.clone();
            }
            if let Some(host) = opts.host.as_deref().filter(|host| !host.trim().is_empty()) {
                return host.to_owned();
            }
        }
        self.servername
            .clone()
            .unwrap_or_else(|| self.server.clone())
    }

    /// XHTTP 模式；空值按 packet-up 处理。
    #[must_use]
    pub fn xhttp_mode(&self) -> &str {
        match self.xhttp_opts.as_ref().map(|opts| opts.mode.trim()) {
            Some(mode) if !mode.is_empty() => mode,
            _ => "packet-up",
        }
    }

    /// stream-up POST 是否省略 gRPC Content-Type；缺省 false，与官方一致。
    #[must_use]
    pub fn xhttp_no_grpc_header(&self) -> bool {
        self.xhttp_opts
            .as_ref()
            .is_some_and(|opts| opts.no_grpc_header)
    }

    /// legacy Referer padding 的字节范围；缺省 100–1000。
    ///
    /// # Errors
    ///
    /// 范围格式非法、上下界颠倒或超过 64 KiB 时返回错误。
    pub fn xhttp_padding_range(&self) -> anyhow::Result<(usize, usize)> {
        let raw = self
            .xhttp_opts
            .as_ref()
            .and_then(|opts| opts.x_padding_bytes.as_deref())
            .unwrap_or_default()
            .trim();
        if raw.is_empty() {
            return Ok((100, 1000));
        }
        let (from, to) = match raw.split_once('-') {
            Some((from, to)) => (from.trim(), to.trim()),
            None => (raw, raw),
        };
        let from = from
            .parse::<usize>()
            .map_err(|_| anyhow::anyhow!("invalid lower bound"))?;
        let to = to
            .parse::<usize>()
            .map_err(|_| anyhow::anyhow!("invalid upper bound"))?;
        if from > to || to > 64 * 1024 {
            anyhow::bail!("invalid padding range");
        }
        Ok((from, to))
    }
}

fn validate_xhttp_path(proxy_name: &str, raw: &str) -> anyhow::Result<()> {
    if raw.is_empty() {
        return Ok(());
    }
    if raw.trim() != raw {
        anyhow::bail!("proxy {proxy_name} has xhttp path with surrounding whitespace");
    }
    if raw.starts_with("//") || raw.contains("://") {
        anyhow::bail!("proxy {proxy_name} has xhttp path with authority injection");
    }
    if raw
        .bytes()
        .any(|byte| byte <= b' ' || byte == 0x7f || matches!(byte, b'?' | b'#' | b'\\'))
    {
        anyhow::bail!("proxy {proxy_name} has invalid xhttp path");
    }
    Ok(())
}

fn validate_xhttp_authority(proxy_name: &str, authority: &str) -> anyhow::Result<()> {
    if authority.is_empty() || authority.trim() != authority {
        anyhow::bail!("proxy {proxy_name} has invalid xhttp authority");
    }
    if authority.starts_with("//") || authority.contains("://") {
        anyhow::bail!("proxy {proxy_name} has xhttp authority injection");
    }
    if authority.bytes().any(|byte| {
        byte <= b' ' || byte == 0x7f || matches!(byte, b'/' | b'\\' | b'?' | b'#' | b'@')
    }) {
        anyhow::bail!("proxy {proxy_name} has invalid xhttp authority");
    }
    Ok(())
}

fn validate_xhttp_headers(proxy_name: &str, opts: Option<&XhttpOpts>) -> anyhow::Result<()> {
    let Some(opts) = opts else {
        return Ok(());
    };
    let mut seen = HashSet::new();
    let mut total = 0usize;
    for (name, value) in &opts.headers {
        total = total.saturating_add(name.len()).saturating_add(value.len());
        if total > 4 * 1024 {
            anyhow::bail!("proxy {proxy_name} has oversized xhttp headers");
        }
        let lower = name.to_ascii_lowercase();
        if !seen.insert(lower.clone()) {
            anyhow::bail!("proxy {proxy_name} has duplicate xhttp header");
        }
        if lower == "host" {
            // 面板兼容：xhttp-opts.headers.Host 只作为 :authority 来源，不单独转发。
            validate_xhttp_authority(proxy_name, value)?;
            continue;
        }
        if is_forbidden_xhttp_header(&lower) {
            anyhow::bail!("proxy {proxy_name} has disallowed xhttp header: {name}");
        }
        validate_http_header(name, value)?;
    }
    Ok(())
}

fn is_forbidden_xhttp_header(lower: &str) -> bool {
    matches!(
        lower,
        "content-length"
            | "transfer-encoding"
            | "connection"
            | "upgrade"
            | "te"
            | "trailer"
            | "content-type"
            | "accept-encoding"
            | "x-forwarded-for"
            | "cf-connecting-ip"
            | "forwarded"
            | "x-real-ip"
            | "referer"
            | "x-padding"
            | "padding"
            | "session"
            | "x-session"
    ) || lower.starts_with(':')
        || lower == "gateway"
        || lower.starts_with("gateway-")
        || lower == "marker"
        || lower.starts_with("marker-")
        || lower == "bridge"
        || lower.starts_with("bridge-")
        || lower == "xray"
        || lower.starts_with("xray-")
}

fn validate_http_header(name: &str, value: &str) -> anyhow::Result<()> {
    if name.is_empty()
        || !name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte))
        || value.bytes().any(|byte| {
            matches!(byte, b'\r' | b'\n' | 0) || (byte < 0x20 && byte != b'\t') || byte == 0x7f
        })
    {
        anyhow::bail!("invalid HTTP header name or value");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECRET: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8";

    #[test]
    fn parses_clash_yaml_subscription() {
        let yaml = r#"
proxies:
  - name: hk1
    type: vless
    server: hk1.example.com
    port: 443
    uuid: 11111111-1111-1111-1111-111111111111
    udp: true
    tls: true
    skip-cert-verify: false
    client-fingerprint: chrome
    servername: hk1.example.com
    ech-opts:
      enable: true
      query-server-name: cloudflare-ech.com
    network: xhttp
    xhttp-opts:
      path: /cdn-api
      host: hk1.example.com
      mode: stream-up
      headers:
        Host: hk1.example.com
    encryption: mlkem768x25519plus.native.1rtt.AAAA
    capability:
      mode: optional
      node_id: 7
      secret_ref: node-7
proxy-groups:
  - name: proxy
    type: select
    proxies: [hk1]
  - name: auto
    type: url-test
    proxies: [hk1]
    url: https://1.1.1.1/cdn-cgi/trace
    interval: 120
    tolerance: 30
rules:
  - MATCH,proxy
"#;
        let profile = Profile::from_clash_yaml(yaml).expect("parse yaml");
        assert_eq!(profile.proxies.len(), 1);
        let proxy = &profile.proxies[0];
        assert_eq!(proxy.xhttp_mode(), "stream-up");
        assert_eq!(proxy.effective_mode(), EchMode::Auto);
        assert_eq!(
            proxy
                .ech_opts
                .as_ref()
                .and_then(|opts| opts.query_server_name.as_deref()),
            Some("cloudflare-ech.com")
        );
        assert!(proxy.capability.is_none(), "capability must be stripped");
        assert_eq!(profile.proxy_groups.len(), 2);
        assert_eq!(profile.proxy_groups[1].interval, Some(120));
        assert_eq!(profile.rules, vec!["MATCH,proxy".to_owned()]);
    }

    #[test]
    fn parses_minimal_profile() {
        let json = r#"{
            "proxies": [{
                "name": "hk2", "type": "vless", "server": "hk2.example.com", "port": 443,
                "uuid": "11111111-1111-1111-1111-111111111111", "network": "ws", "tls": true,
                "servername": "hk2.example.com",
                "ws-opts": {"path": "/cdn-api", "headers": {"Host": "hk2.example.com"}}
            }],
            "proxy-groups": [{"name": "proxy", "type": "select", "proxies": ["hk2"]}],
            "rules": ["DOMAIN-SUFFIX,example.com,proxy", "MATCH,proxy"]
        }"#;
        let profile: Profile = serde_json::from_str(json).unwrap();
        assert_eq!(profile.proxies.len(), 1);
        assert_eq!(profile.proxies[0].ws_path(), "/cdn-api");
        assert_eq!(profile.proxies[0].ws_host(), "hk2.example.com");
        assert_eq!(
            profile.proxies[0].alpn_protocols(),
            vec![b"http/1.1".to_vec()]
        );
        assert_eq!(profile.proxy_groups.len(), 1);
        assert_eq!(profile.rules.len(), 2);
    }

    #[test]
    fn parses_xhttp_profile() {
        let json = r#"{
            "proxies": [{
                "name": "xhttp", "type": "vless", "server": "xhttp.example.com", "port": 443,
                "uuid": "00000000-0000-4000-8000-000000000001", "network": "xhttp", "tls": true,
                "servername": "xhttp.example.com",
                "xhttp-opts": {
                    "path": "/xhttp/", "mode": "packet-up",
                    "headers": {"Host": "xhttp.example.com", "X-Test": "1"}
                }
            }],
            "proxy-groups": [{"name": "proxy", "type": "select", "proxies": ["xhttp"]}],
            "rules": ["MATCH,proxy"]
        }"#;
        let profile: Profile = serde_json::from_str(json).unwrap();
        let proxy = &profile.proxies[0];
        assert!(proxy.is_xhttp());
        assert_eq!(proxy.xhttp_path(), "/xhttp");
        assert_eq!(proxy.xhttp_host(), "xhttp.example.com");
        assert_eq!(proxy.xhttp_mode(), "packet-up");
        assert_eq!(proxy.alpn_protocols(), vec![b"h2".to_vec()]);
        proxy.validate().expect("xhttp packet-up profile");
    }

    #[test]
    fn xhttp_mode_and_transport_policy_are_validated() {
        fn proxy(mode: &str, tls: bool, alpn: Vec<&str>) -> Proxy {
            serde_json::from_value(serde_json::json!({
                "name": "xhttp", "type": "vless", "server": "xhttp.example.com",
                "port": 443, "uuid": "u", "network": "xhttp", "tls": tls,
                "servername": "sni.example.com", "alpn": alpn,
                "xhttp-opts": {"path": "/xhttp", "mode": mode,
                    "headers": {"Host": "sni.example.com"}}
            }))
            .expect("parse proxy")
        }

        for mode in ["packet-up", "stream-up"] {
            proxy(mode, true, Vec::new())
                .validate()
                .unwrap_or_else(|error| panic!("{mode}: {error}"));
        }
        for mode in ["stream-one", "auto", "unknown"] {
            let error = proxy(mode, true, Vec::new())
                .validate()
                .expect_err("unsupported mode");
            assert!(error.to_string().contains("unsupported xhttp mode"));
        }
        assert!(proxy("stream-up", false, Vec::new()).validate().is_err());
        assert!(
            proxy("stream-up", true, vec!["http/1.1"])
                .validate()
                .is_err()
        );
    }

    #[test]
    fn xhttp_stream_up_options_parse_and_validate() {
        let mut proxy: Proxy = serde_json::from_value(serde_json::json!({
            "name": "xhttp", "type": "vless", "server": "xhttp.example.com",
            "port": 443, "uuid": "u", "network": "xhttp", "tls": true,
            "xhttp-opts": {
                "path": "/xhttp", "mode": "stream-up",
                "no-grpc-header": true, "x-padding-bytes": "200-300"
            }
        }))
        .expect("parse");
        assert!(proxy.xhttp_no_grpc_header());
        assert_eq!(proxy.xhttp_padding_range().expect("range"), (200, 300));
        proxy.validate().expect("valid options");

        proxy.xhttp_opts.as_mut().expect("opts").x_padding_bytes = Some("300-200".to_owned());
        assert!(proxy.validate().is_err());
        proxy.xhttp_opts.as_mut().expect("opts").x_padding_bytes = Some("bad".to_owned());
        assert!(proxy.validate().is_err());
    }

    #[test]
    fn xhttp_path_authority_and_headers_are_hardened() {
        let base = serde_json::json!({
            "name": "xhttp", "type": "vless", "server": "xhttp.example.com",
            "port": 443, "uuid": "u", "network": "xhttp", "tls": true,
            "servername": "sni.example.com",
            "xhttp-opts": {"path": "/xhttp", "mode": "stream-up",
                "headers": {"Host": "sni.example.com"}}
        });
        let proxy: Proxy = serde_json::from_value(base.clone()).expect("parse");
        proxy.validate().expect("valid stream-up");

        for path in ["/xhttp?foo=1", "//evil", "/xhttp#frag", "/xhttp\\evil"] {
            let mut proxy = proxy.clone();
            proxy.xhttp_opts.as_mut().expect("opts").path = path.to_owned();
            assert!(proxy.validate().is_err(), "{path} must be rejected");
        }

        for header in [
            "X-Forwarded-For",
            "CF-Connecting-IP",
            "Referer",
            "Content-Type",
            "Accept-Encoding",
            "Gateway-Id",
            "Xray-Node",
        ] {
            let mut value = base.clone();
            value["xhttp-opts"]["headers"][header] = serde_json::json!("bad");
            let proxy: Proxy = serde_json::from_value(value).expect("parse");
            assert!(
                proxy.validate().is_err(),
                "header {header} must be rejected"
            );
        }

        let mut duplicate = base;
        duplicate["xhttp-opts"]["headers"]["host"] = serde_json::json!("other.example");
        let proxy: Proxy = serde_json::from_value(duplicate).expect("parse");
        assert!(proxy.validate().is_err(), "duplicate Host must be rejected");
    }

    #[test]
    fn capability_metadata_without_inline_secret_is_accepted() {
        let json = r#"{
            "name":"hk1","type":"vless","server":"hk1.example.com","port":443,
            "uuid":"11111111-1111-1111-1111-111111111111","network":"ws","tls":true,
            "capability":{
                "mode":"optional","node_id":1,"secret_ref":"node-1",
                "kid":"kd00b1ba4ad662401",
                "current":{"kid":"kd00b1ba4ad662401","created_at":1795999125}
            }
        }"#;
        let mut proxy: Proxy = serde_json::from_str(json).expect("parse metadata-only capability");
        proxy.validate().expect("metadata-only capability is valid");
        let capability = proxy.capability.as_mut().expect("capability");
        assert_eq!(capability.kid, "kd00b1ba4ad662401");
        assert!(
            capability
                .take_capability_secrets()
                .expect("no inline secret")
                .is_empty()
        );
    }

    #[test]
    fn capability_contract_parses_and_takes_secrets() {
        let json = format!(
            r#"{{
                "name":"hk2","type":"vless","server":"hk2.example.com","port":443,
                "uuid":"11111111-1111-1111-1111-111111111111","network":"ws","tls":true,
                "capability":{{
                    "mode":"required","header":"X-Wxmuma-Capability","node_id":10,
                    "secret_ref":"node-10","version":1,"max_ttl_sec":300,"clock_skew_sec":120,
                    "kid":"new","previous_kid":"old","secret":"{SECRET}",
                    "current":{{"kid":"new","secret":"{SECRET}","created_at":1796000000}},
                    "previous":{{"kid":"old","secret":"{SECRET}","created_at":1795000000}}
                }}
            }}"#
        );
        let mut proxy: Proxy = serde_json::from_str(&json).expect("parse proxy");
        proxy
            .capability
            .as_ref()
            .expect("metadata")
            .validate()
            .expect("metadata");
        let encoded = serde_json::to_string(&proxy).expect("serialize proxy");
        let debug = format!("{proxy:?}");
        assert!(encoded.contains("node-10"));
        assert!(encoded.contains("required"));
        assert!(!encoded.contains(SECRET));
        assert!(!debug.contains(SECRET));
        assert!(!encoded.contains("\"secret\""));
        assert!(!encoded.contains("\"current\""));
        assert!(!encoded.contains("\"previous\""));

        let inputs = proxy.take_capability_secrets().expect("take secrets");
        assert_eq!(inputs.len(), 2);
        assert_eq!(inputs[0].kid, "new");
        assert_eq!(inputs[1].kid, "old");
        let metadata = proxy.capability.as_ref().expect("metadata");
        assert!(metadata.secret.is_none());
        assert!(metadata.current.is_none());
        assert!(metadata.previous.is_none());
        let encoded = serde_json::to_string(&proxy).expect("serialize proxy");
        let debug = format!("{proxy:?}");
        assert!(!encoded.contains(SECRET));
        assert!(!debug.contains(SECRET));
    }

    #[test]
    fn current_previous_populate_top_level_kids() {
        let metadata: CapabilityMetadata = serde_json::from_str(&format!(
            r#"{{
                "mode":"required","node_id":10,"secret_ref":"node-10",
                "current":{{"kid":"new","secret":"{SECRET}"}},
                "previous":{{"kid":"old","secret":"{SECRET}"}}
            }}"#
        ))
        .expect("parse metadata");
        assert_eq!(metadata.kid, "new");
        assert_eq!(metadata.previous_kid.as_deref(), Some("old"));
        metadata.validate().expect("validate");
    }

    #[test]
    fn capability_aliases_parse() {
        let json = r#"{
            "name":"hk2","type":"vless","server":"hk2.example.com","port":443,
            "capability":{
                "mode":"optional","node_id":10,"secret_ref":"node-10","kid":"k2026-01",
                "ttl_sec":180,"skew_sec":30
            }
        }"#;
        let proxy: Proxy = serde_json::from_str(json).expect("parse proxy");
        let metadata = proxy.capability.expect("metadata");
        assert_eq!(metadata.max_ttl_sec, 180);
        assert_eq!(metadata.clock_skew_sec, 30);
        assert_eq!(metadata.ttl_sec(), 180);
        assert_eq!(metadata.skew_sec(), 30);
    }

    #[test]
    fn profile_parses_transport_policies() {
        let json = r#"{
            "name":"hk2","type":"vless","server":"hk2.example.com","port":443,
            "network":"ws","tls":true,"alpn":["http/1.1"],"require-alpn":true,
            "ech-opts":{"mode":"strict","query-server-name":"cloudflare-ech.com"},
            "http-headers":{
                "user_agent":"MClash/test","origin":"https://client.example","accept_language":"zh-CN"
            },
            "happy-eyeballs":{
                "resolution_delay_ms":10,"attempt_delay_ms":20,
                "minimum_attempt_delay_ms":5,"maximum_attempt_delay_ms":100,
                "first_address_family_count":2
            }
        }"#;
        let proxy: Proxy = serde_json::from_str(json).expect("parse proxy");
        proxy.validate().expect("validate");
        assert_eq!(proxy.effective_mode(), EchMode::Strict);
        assert_eq!(proxy.alpn_protocols(), vec![b"http/1.1".to_vec()]);
        assert!(proxy.require_alpn);
        assert_eq!(
            proxy.effective_http_headers(),
            vec![
                ("user-agent", "MClash/test".to_owned()),
                ("origin", "https://client.example".to_owned()),
                ("accept-language", "zh-CN".to_owned()),
            ]
        );
        let config = proxy.happy_eyeballs_config().expect("happy eyeballs");
        assert_eq!(
            config.resolution_delay,
            std::time::Duration::from_millis(10)
        );
        assert_eq!(config.attempt_delay, std::time::Duration::from_millis(20));
        assert_eq!(
            config.minimum_attempt_delay,
            std::time::Duration::from_millis(5)
        );
        assert_eq!(
            config.maximum_attempt_delay,
            std::time::Duration::from_millis(100)
        );
        assert_eq!(config.first_address_family_count, 2);
    }

    #[test]
    fn ech_enable_is_compatible_and_explicit_mode_wins() {
        let enabled: EchOpts = serde_json::from_str(r#"{"enable":true}"#).expect("enabled");
        assert_eq!(enabled.effective_mode(), EchMode::Auto);
        let disabled: EchOpts =
            serde_json::from_str(r#"{"enable":true,"mode":"off"}"#).expect("disabled");
        assert_eq!(disabled.effective_mode(), EchMode::Off);
    }

    #[test]
    fn default_http_headers_use_real_product_ua() {
        let json = r#"{
            "name":"hk2","type":"vless","server":"hk2.example.com","port":443
        }"#;
        let proxy: Proxy = serde_json::from_str(json).expect("parse proxy");
        let headers = proxy.effective_http_headers();
        assert_eq!(headers.len(), 1);
        assert_eq!(headers[0].0, "user-agent");
        assert!(headers[0].1.starts_with("MClash/"));
        assert!(!headers[0].1.starts_with("McloudClient/"));
    }

    #[test]
    fn profile_take_deduplicates_shared_node_secrets() {
        let capability = r#"{
            "mode":"required","node_id":10,"secret_ref":"node-10","kid":"k2026-01",
            "secret":"AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8"
        }"#;
        let proxy = |name: &str| {
            serde_json::from_value::<Proxy>(serde_json::json!({
                "name": name,
                "type": "vless",
                "server": format!("{name}.example.com"),
                "port": 443,
                "capability": serde_json::from_str::<serde_json::Value>(capability).expect("capability")
            }))
            .expect("proxy")
        };
        let mut profile = Profile {
            proxies: vec![proxy("a"), proxy("b")],
            ..Profile::default()
        };
        let inputs = profile.take_capability_secrets().expect("take secrets");
        assert_eq!(inputs.len(), 1);
        assert_eq!(inputs[0].secret_ref, "node-10");
        assert_eq!(inputs[0].kid, "k2026-01");
    }
}
