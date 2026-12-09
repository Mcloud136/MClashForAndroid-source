//! WebSocket Upgrade capability token v1 的客户端生成与校验。
//!
//! 协议字段顺序与 `ADR-capability-token.md` 一致。秘密只存在于
//! [`Secrets`] 的原子内存快照中，不进入 [`crate::profile::Profile`]。

use std::{
    collections::HashMap,
    fmt,
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};

use arc_swap::ArcSwap;
use base64::{
    Engine as _, engine::general_purpose::STANDARD, engine::general_purpose::URL_SAFE_NO_PAD,
};
use ring::{
    hmac,
    rand::{SecureRandom, SystemRandom},
};
use serde::Deserialize;
use zeroize::{Zeroize, Zeroizing};

use crate::profile::{CapabilityMetadata, CapabilityMode};

pub use crate::profile::{CapabilityMetadata as Metadata, CapabilityMode as Mode};

/// 能力令牌协议版本。
pub const VERSION: u8 = 1;

const DOMAIN_SEPARATOR: &[u8] = b"wxmuma-capability/v1\0";
const SECRET_LEN: usize = 32;
const NONCE_LEN: usize = 16;
const MAX_TTL_SEC: i64 = 3_600;
const MAX_SECRETS: usize = 256;

/// 能力令牌生成/校验错误；消息不得包含秘密或完整令牌。
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    #[error("invalid capability metadata")]
    InvalidMetadata,
    #[error("invalid capability header name")]
    InvalidHeader,
    #[error("invalid capability kid")]
    InvalidKid,
    #[error("invalid capability secret")]
    InvalidSecret,
    #[error("invalid normalized host")]
    InvalidHost,
    #[error("invalid request target")]
    InvalidRequestTarget,
    #[error("invalid websocket key")]
    InvalidWebSocketKey,
    #[error("invalid token payload")]
    InvalidPayload,
    #[error("invalid token mac")]
    InvalidMac,
    #[error("capability token binding mismatch")]
    BindingMismatch,
    #[error("capability token outside time window")]
    OutsideTimeWindow,
    #[error("required capability secret is not injected")]
    MissingSecret,
    #[error("random generation failed")]
    Randomness,
    #[error("system clock is before unix epoch")]
    Clock,
    #[error("too many capability secrets")]
    TooManySecrets,
    #[error("duplicate capability secret_ref/kid")]
    DuplicateSecretRef,
    #[error("invalid secret_ref")]
    InvalidSecretRef,
}

/// 兼容参考实现的错误类型名称。
pub type CapabilityError = Error;

/// IPC 注入项。故意不实现 `Debug` / `Serialize`，避免意外输出秘密。
#[derive(Deserialize)]
pub struct SecretInput {
    pub secret_ref: String,
    pub kid: String,
    pub secret: String,
}

impl Drop for SecretInput {
    fn drop(&mut self) {
        self.secret_ref.zeroize();
        self.kid.zeroize();
        self.secret.zeroize();
    }
}

/// 兼容参考实现的秘密输入类型名称。
pub type CapabilitySecretInput = SecretInput;

/// 单节点 HMAC 秘密。Drop 时清零字节；调试输出只显示非秘密 `kid`。
pub struct Secret {
    kid: String,
    bytes: [u8; SECRET_LEN],
}

impl Drop for Secret {
    fn drop(&mut self) {
        self.kid.zeroize();
        self.bytes.zeroize();
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CapabilitySecret")
            .field("kid", &self.kid)
            .field("secret", &"[REDACTED]")
            .finish()
    }
}

impl Secret {
    /// 从 Base64URL 无填充编码的 32 字节秘密构造单节点密钥。
    ///
    /// # Errors
    ///
    /// `kid` 或秘密编码非法时返回错误。
    pub fn from_base64url(kid: &str, encoded: &str) -> Result<Self, Error> {
        validate_kid(kid)?;
        let decoded = Zeroizing::new(decode_base64url_no_pad(encoded).ok_or(Error::InvalidSecret)?);
        let bytes: [u8; SECRET_LEN] = decoded
            .as_slice()
            .try_into()
            .map_err(|_| Error::InvalidSecret)?;
        Ok(Self {
            kid: kid.to_owned(),
            bytes,
        })
    }

    /// 返回密钥标识。
    #[must_use]
    pub fn kid(&self) -> &str {
        &self.kid
    }
}

/// 兼容参考实现的秘密类型名称。
pub type CapabilitySecret = Secret;

type SecretSnapshot = HashMap<String, Vec<Arc<Secret>>>;

/// 按 `secret_ref` 索引的内存秘密快照；替换是原子操作。
#[derive(Clone, Default)]
pub struct Secrets {
    inner: Arc<ArcSwap<SecretSnapshot>>,
}

impl fmt::Debug for Secrets {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CapabilitySecrets")
            .field("len", &self.len())
            .finish()
    }
}

impl Secrets {
    /// 用一批 IPC 注入项完整替换当前快照；任一项非法时保留旧快照。
    ///
    /// 同一 `secret_ref` 可同时包含 current/previous 两个不同 `kid`。
    ///
    /// # Errors
    ///
    /// 数量、引用、kid 或秘密格式非法时返回错误。
    pub fn replace(&self, inputs: Vec<SecretInput>) -> Result<usize, Error> {
        if inputs.len() > MAX_SECRETS {
            return Err(Error::TooManySecrets);
        }
        let mut next: SecretSnapshot = HashMap::with_capacity(inputs.len());
        for input in inputs {
            validate_secret_ref(&input.secret_ref)?;
            let secret = Arc::new(Secret::from_base64url(&input.kid, &input.secret)?);
            let keys = next.entry(input.secret_ref.clone()).or_default();
            if keys.iter().any(|existing| existing.kid == secret.kid) {
                return Err(Error::DuplicateSecretRef);
            }
            if keys.len() >= 2 {
                return Err(Error::TooManySecrets);
            }
            keys.push(secret);
        }
        let count = next.values().map(Vec::len).sum();
        self.inner.store(Arc::new(next));
        Ok(count)
    }

    /// 查找秘密；同一引用存在多个 kid 时返回首个注入项。
    #[must_use]
    pub fn get(&self, secret_ref: &str) -> Option<Arc<Secret>> {
        self.inner
            .load()
            .get(secret_ref)
            .and_then(|keys| keys.first())
            .cloned()
    }

    /// 按 `secret_ref` 与 `kid` 查找秘密。
    #[must_use]
    pub fn get_by_kid(&self, secret_ref: &str, kid: &str) -> Option<Arc<Secret>> {
        self.inner
            .load()
            .get(secret_ref)
            .and_then(|keys| keys.iter().find(|secret| secret.kid == kid).cloned())
    }

    /// 当前快照中的秘密数量。
    #[must_use]
    pub fn len(&self) -> usize {
        self.inner.load().values().map(Vec::len).sum()
    }

    /// 当前快照是否为空。
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// 进程内 capability secret 快照；GUI 与核心 IPC 共用同一原子视图。
#[must_use]
pub fn global() -> &'static Secrets {
    static SECRETS: std::sync::LazyLock<Secrets> = std::sync::LazyLock::new(Secrets::default);
    &SECRETS
}

/// 兼容参考实现的秘密集合类型名称。
pub type CapabilitySecrets = Secrets;

/// 解析节点元数据并选择本次握手是否附带令牌。
///
/// - `off`：永远不附带；
/// - `optional`：有引用且已注入时附带，否则保持旧客户端行为；
/// - `required`：缺少元数据引用或秘密时失败关闭。
///
/// # Errors
///
/// `required` 模式缺少秘密时返回 [`Error::MissingSecret`]。
pub fn secret_for_proxy(
    metadata: Option<&CapabilityMetadata>,
    secrets: &Secrets,
) -> Result<Option<Arc<Secret>>, Error> {
    let Some(metadata) = metadata else {
        return Ok(None);
    };
    match metadata.mode {
        CapabilityMode::Off => Ok(None),
        CapabilityMode::Optional => Ok(select_secret(metadata, secrets)),
        CapabilityMode::Required => select_secret(metadata, secrets)
            .map(Some)
            .ok_or(Error::MissingSecret),
    }
}

fn select_secret(metadata: &CapabilityMetadata, secrets: &Secrets) -> Option<Arc<Secret>> {
    let secret_ref = metadata.secret_ref.as_deref()?;
    secrets.get_by_kid(secret_ref, &metadata.kid).or_else(|| {
        metadata
            .previous_kid
            .as_deref()
            .and_then(|kid| secrets.get_by_kid(secret_ref, kid))
    })
}

/// 生成 16 字节 CSPRNG 随机数的标准 Base64 WebSocket Key。
///
/// # Errors
///
/// 系统随机数生成失败时返回错误。
pub fn generate_websocket_key() -> Result<String, Error> {
    let mut bytes = [0u8; 16];
    SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| Error::Randomness)?;
    Ok(STANDARD.encode(bytes))
}

fn generate_nonce() -> Result<[u8; NONCE_LEN], Error> {
    let mut bytes = [0u8; NONCE_LEN];
    SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| Error::Randomness)?;
    Ok(bytes)
}

/// 返回当前 Unix 时间（秒）。
///
/// # Errors
///
/// 系统时钟早于 Unix epoch 或无法表示为 `i64` 时返回错误。
pub fn now_unix() -> Result<i64, Error> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| Error::Clock)?
        .as_secs()
        .try_into()
        .map_err(|_| Error::Clock)
}

/// 绑定到最终 WebSocket Request 的字段。
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct TokenRequest<'a> {
    pub method: &'a str,
    pub scheme: &'a str,
    pub host: &'a str,
    pub raw_request_target: &'a str,
    pub sec_websocket_key: &'a str,
}

/// 为最终 Request 生成 `v1.payload.mac` 令牌。
///
/// # Errors
///
/// 元数据、Host、path 或 WebSocket Key 非法时返回错误。
pub fn generate_token(
    secret: &Secret,
    metadata: &CapabilityMetadata,
    request: TokenRequest<'_>,
    now: i64,
) -> Result<String, Error> {
    let nonce = generate_nonce()?;
    generate_token_with_nonce(secret, metadata, request, now, nonce)
}

fn mac_input(signed: &str) -> Vec<u8> {
    let mut input = Vec::with_capacity(DOMAIN_SEPARATOR.len() + signed.len());
    input.extend_from_slice(DOMAIN_SEPARATOR);
    input.extend_from_slice(signed.as_bytes());
    input
}

fn generate_token_with_nonce(
    secret: &Secret,
    metadata: &CapabilityMetadata,
    request: TokenRequest<'_>,
    now: i64,
    nonce: [u8; NONCE_LEN],
) -> Result<String, Error> {
    metadata.validate()?;
    if !kid_allowed(secret, metadata) {
        return Err(Error::InvalidKid);
    }
    let normalized_host = normalize_host(request.host)?;
    validate_request_target(request.raw_request_target)?;
    let websocket_key = validate_websocket_key(request.sec_websocket_key)?;
    if request.method != "GET" || request.scheme != "wss" {
        return Err(Error::BindingMismatch);
    }
    let ttl = i64::try_from(metadata.max_ttl_sec).map_err(|_| Error::InvalidMetadata)?;
    let exp = now.checked_add(ttl).ok_or(Error::InvalidMetadata)?;
    if exp <= now || exp - now > MAX_TTL_SEC {
        return Err(Error::InvalidMetadata);
    }

    let mut payload = Vec::with_capacity(160);
    payload.push(VERSION);
    put_u8_bytes(&mut payload, secret.kid.as_bytes())?;
    payload.extend_from_slice(&metadata.node_id.to_be_bytes());
    put_u8_bytes(&mut payload, request.method.as_bytes())?;
    put_u8_bytes(&mut payload, request.scheme.as_bytes())?;
    put_u16_bytes(&mut payload, normalized_host.as_bytes())?;
    put_u16_bytes(&mut payload, request.raw_request_target.as_bytes())?;
    put_u8_bytes(&mut payload, &websocket_key)?;
    payload.extend_from_slice(&now.to_be_bytes());
    payload.extend_from_slice(&exp.to_be_bytes());
    put_u8_bytes(&mut payload, &nonce)?;

    let payload_b64 = URL_SAFE_NO_PAD.encode(payload);
    let signed = format!("v1.{payload_b64}");
    let key = hmac::Key::new(hmac::HMAC_SHA256, &secret.bytes);
    let tag = hmac::sign(&key, &mac_input(&signed));
    Ok(format!("{signed}.{}", URL_SAFE_NO_PAD.encode(tag.as_ref())))
}

/// 已解码的 capability token 声明。
#[derive(Clone, PartialEq, Eq)]
pub struct Claims {
    pub version: u8,
    pub kid: String,
    pub node_id: u32,
    pub method: String,
    pub scheme: String,
    pub normalized_host: String,
    pub raw_request_target: String,
    pub sec_websocket_key: [u8; 16],
    pub iat: i64,
    pub exp: i64,
    pub nonce: [u8; NONCE_LEN],
}

/// 兼容参考实现的声明类型名称。
pub type TokenClaims = Claims;

/// 校验令牌与最终 Request 的绑定、时间窗和 HMAC。
///
/// 该函数不实现服务端 nonce 原子消费，仅用于客户端自测与调用方校验。
///
/// # Errors
///
/// 编码、绑定、时间窗或 MAC 校验失败时返回错误。
pub fn verify_token_binding(
    token: &str,
    secret: &Secret,
    metadata: &CapabilityMetadata,
    request: TokenRequest<'_>,
    now: i64,
    skew: i64,
) -> Result<(), Error> {
    verify_token_binding_claims(token, secret, metadata, request, now, skew).map(|_| ())
}

/// 校验令牌并返回已解码声明。
///
/// # Errors
///
/// 编码、绑定、时间窗或 MAC 校验失败时返回错误。
pub fn verify_token_binding_claims(
    token: &str,
    secret: &Secret,
    metadata: &CapabilityMetadata,
    request: TokenRequest<'_>,
    now: i64,
    skew: i64,
) -> Result<Claims, Error> {
    metadata.validate()?;
    let mut parts = token.split('.');
    if parts.next() != Some("v1") {
        return Err(Error::InvalidPayload);
    }
    let payload_b64 = parts.next().ok_or(Error::InvalidPayload)?;
    let mac_b64 = parts.next().ok_or(Error::InvalidPayload)?;
    if parts.next().is_some() || payload_b64.is_empty() || mac_b64.is_empty() {
        return Err(Error::InvalidPayload);
    }
    let payload = decode_base64url_no_pad(payload_b64).ok_or(Error::InvalidPayload)?;
    let mac = decode_base64url_no_pad(mac_b64).ok_or(Error::InvalidMac)?;
    let claims = decode_payload(&payload)?;

    let normalized_host = normalize_host(request.host)?;
    validate_request_target(request.raw_request_target)?;
    let websocket_key = validate_websocket_key(request.sec_websocket_key)?;
    if request.method != "GET"
        || request.scheme != "wss"
        || !kid_allowed(secret, metadata)
        || claims.version != VERSION
        || claims.kid != secret.kid
        || claims.node_id != metadata.node_id
        || claims.method != request.method
        || claims.scheme != request.scheme
        || claims.normalized_host != normalized_host
        || claims.raw_request_target != request.raw_request_target
        || claims.sec_websocket_key != websocket_key
    {
        return Err(Error::BindingMismatch);
    }
    validate_request_target(&claims.raw_request_target)?;
    if normalize_host(&claims.normalized_host)? != claims.normalized_host {
        return Err(Error::BindingMismatch);
    }

    if !(0..=MAX_TTL_SEC).contains(&skew) {
        return Err(Error::OutsideTimeWindow);
    }
    let max_ttl = i64::try_from(metadata.max_ttl_sec).map_err(|_| Error::InvalidMetadata)?;
    let lifetime = claims
        .exp
        .checked_sub(claims.iat)
        .ok_or(Error::OutsideTimeWindow)?;
    let latest = now.checked_add(skew).ok_or(Error::OutsideTimeWindow)?;
    let earliest = now.checked_sub(skew).ok_or(Error::OutsideTimeWindow)?;
    if lifetime <= 0
        || lifetime > max_ttl
        || lifetime > MAX_TTL_SEC
        || claims.iat > latest
        || claims.exp < earliest
    {
        return Err(Error::OutsideTimeWindow);
    }

    let signed = format!("v1.{payload_b64}");
    let key = hmac::Key::new(hmac::HMAC_SHA256, &secret.bytes);
    hmac::verify(&key, &mac_input(&signed), &mac).map_err(|_| Error::InvalidMac)?;
    Ok(claims)
}

fn kid_allowed(secret: &Secret, metadata: &CapabilityMetadata) -> bool {
    secret.kid == metadata.kid
        || metadata
            .previous_kid
            .as_deref()
            .is_some_and(|kid| kid == secret.kid)
}

fn decode_payload(payload: &[u8]) -> Result<Claims, Error> {
    let mut reader = PayloadReader { bytes: payload };
    let version = reader.u8()?;
    let kid = reader.string(1)?;
    validate_kid(&kid).map_err(|_| Error::InvalidPayload)?;
    let node_id = reader.u32()?;
    let method = reader.string(1)?;
    let scheme = reader.string(1)?;
    let normalized_host = reader.string(2)?;
    let raw_request_target = reader.string(2)?;
    let sec_websocket_key = reader.bytes(1)?;
    let iat = reader.i64()?;
    let exp = reader.i64()?;
    let nonce = reader.bytes(1)?;
    if !reader.is_empty()
        || !valid_token_text(&method)
        || !valid_token_text(&scheme)
        || !valid_token_text(&normalized_host)
        || !valid_token_text(&raw_request_target)
    {
        return Err(Error::InvalidPayload);
    }
    let sec_websocket_key: [u8; 16] = sec_websocket_key
        .try_into()
        .map_err(|_| Error::InvalidPayload)?;
    let nonce: [u8; NONCE_LEN] = nonce.try_into().map_err(|_| Error::InvalidPayload)?;
    Ok(Claims {
        version,
        kid,
        node_id,
        method,
        scheme,
        normalized_host,
        raw_request_target,
        sec_websocket_key,
        iat,
        exp,
        nonce,
    })
}

struct PayloadReader<'a> {
    bytes: &'a [u8],
}

impl PayloadReader<'_> {
    fn take(&mut self, len: usize) -> Result<&[u8], Error> {
        if len > self.bytes.len() {
            return Err(Error::InvalidPayload);
        }
        let (head, tail) = self.bytes.split_at(len);
        self.bytes = tail;
        Ok(head)
    }

    fn u8(&mut self) -> Result<u8, Error> {
        Ok(self.take(1)?[0])
    }

    fn u32(&mut self) -> Result<u32, Error> {
        Ok(u32::from_be_bytes(
            self.take(4)?
                .try_into()
                .map_err(|_| Error::InvalidPayload)?,
        ))
    }

    fn i64(&mut self) -> Result<i64, Error> {
        Ok(i64::from_be_bytes(
            self.take(8)?
                .try_into()
                .map_err(|_| Error::InvalidPayload)?,
        ))
    }

    fn bytes(&mut self, prefix_len: usize) -> Result<Vec<u8>, Error> {
        let len = match prefix_len {
            1 => usize::from(self.u8()?),
            2 => usize::from(u16::from_be_bytes(
                self.take(2)?
                    .try_into()
                    .map_err(|_| Error::InvalidPayload)?,
            )),
            _ => return Err(Error::InvalidPayload),
        };
        Ok(self.take(len)?.to_vec())
    }

    fn string(&mut self, prefix_len: usize) -> Result<String, Error> {
        String::from_utf8(self.bytes(prefix_len)?).map_err(|_| Error::InvalidPayload)
    }

    fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }
}

/// 将 ASCII DNS 名规范化为 ADR v1 接受的形式。
///
/// # Errors
///
/// IP literal、用户信息、非 443 端口、空白或非法 DNS 标签时返回错误。
pub fn normalize_host(host: &str) -> Result<String, Error> {
    if host.is_empty()
        || host.len() > 253
        || !host.is_ascii()
        || host.chars().any(char::is_whitespace)
        || host.contains([',', '@', '/', '\\', '[', ']'])
    {
        return Err(Error::InvalidHost);
    }
    let host = if let Some(without_port) = host.strip_suffix(":443") {
        without_port
    } else if host.contains(':') {
        return Err(Error::InvalidHost);
    } else {
        host
    };
    let host = host.strip_suffix('.').unwrap_or(host);
    if host.is_empty() || host.parse::<std::net::IpAddr>().is_ok() {
        return Err(Error::InvalidHost);
    }
    for label in host.split('.') {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        {
            return Err(Error::InvalidHost);
        }
    }
    Ok(host.to_ascii_lowercase())
}

pub(crate) fn validate_kid(kid: &str) -> Result<(), Error> {
    if kid.is_empty() || kid.len() > 64 || kid.bytes().any(|byte| matches!(byte, b'\r' | b'\n' | 0))
    {
        return Err(Error::InvalidKid);
    }
    Ok(())
}

pub(crate) fn validate_secret_ref(secret_ref: &str) -> Result<(), Error> {
    if secret_ref.is_empty()
        || secret_ref.len() > 128
        || !secret_ref
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b':'))
    {
        return Err(Error::InvalidSecretRef);
    }
    Ok(())
}

fn valid_token_text(value: &str) -> bool {
    !value.is_empty() && !value.bytes().any(|byte| matches!(byte, b'\r' | b'\n' | 0))
}

fn validate_request_target(target: &str) -> Result<(), Error> {
    if !target.starts_with('/')
        || target.len() > u16::MAX as usize
        || target.bytes().any(|byte| {
            !byte.is_ascii() || byte <= 0x20 || byte == 0x7f || matches!(byte, b'#' | b'\\')
        })
    {
        return Err(Error::InvalidRequestTarget);
    }
    Ok(())
}

fn validate_websocket_key(key: &str) -> Result<[u8; 16], Error> {
    let decoded = STANDARD
        .decode(key)
        .map_err(|_| Error::InvalidWebSocketKey)?;
    if decoded.len() != 16 || STANDARD.encode(&decoded) != key {
        return Err(Error::InvalidWebSocketKey);
    }
    decoded.try_into().map_err(|_| Error::InvalidWebSocketKey)
}

fn put_u8_bytes(output: &mut Vec<u8>, bytes: &[u8]) -> Result<(), Error> {
    let len = u8::try_from(bytes.len()).map_err(|_| Error::InvalidPayload)?;
    output.push(len);
    output.extend_from_slice(bytes);
    Ok(())
}

fn put_u16_bytes(output: &mut Vec<u8>, bytes: &[u8]) -> Result<(), Error> {
    let len = u16::try_from(bytes.len()).map_err(|_| Error::InvalidPayload)?;
    output.extend_from_slice(&len.to_be_bytes());
    output.extend_from_slice(bytes);
    Ok(())
}

fn decode_base64url_no_pad(encoded: &str) -> Option<Vec<u8>> {
    let decoded = URL_SAFE_NO_PAD.decode(encoded).ok()?;
    (URL_SAFE_NO_PAD.encode(&decoded) == encoded).then_some(decoded)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profile::CapabilityMode;

    const SECRET: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8";
    const KEY: &str = "AAECAwQFBgcICQoLDA0ODw==";
    const PAYLOAD: &str = "AQhrMjAyNi0wMQAAAAoDR0VUA3dzcwAPaGsyLmV4YW1wbGUuY29tAAwvY2RuLWFwaT94PTEQAAECAwQFBgcICQoLDA0ODwAAAABrDMkAAAAAAGsMyiwQ8PHy8_T19vf4-fr7_P3-_w";
    const MAC: &str = "W0UBcECv5kBsONuFMxaNjBGcensSx1ydRsFUCrba578";

    fn metadata() -> CapabilityMetadata {
        CapabilityMetadata {
            mode: CapabilityMode::Required,
            header: "X-Wxmuma-Capability".to_owned(),
            node_id: 10,
            secret_ref: Some("node-10".to_owned()),
            version: 1,
            max_ttl_sec: 300,
            clock_skew_sec: 120,
            kid: "k2026-01".to_owned(),
            previous_kid: None,
            secret: None,
            current: None,
            previous: None,
        }
    }

    fn request() -> TokenRequest<'static> {
        TokenRequest {
            method: "GET",
            scheme: "wss",
            host: "hk2.example.com",
            raw_request_target: "/cdn-api?x=1",
            sec_websocket_key: KEY,
        }
    }

    fn fixed_token() -> String {
        format!("v1.{PAYLOAD}.{MAC}")
    }

    fn mutate_payload(token: &str, mutate: impl FnOnce(&mut [u8])) -> String {
        let mut parts = token.split('.');
        assert_eq!(parts.next(), Some("v1"));
        let payload = parts.next().expect("payload");
        let mac = parts.next().expect("mac");
        assert!(parts.next().is_none());
        let mut bytes = URL_SAFE_NO_PAD.decode(payload).expect("payload");
        mutate(&mut bytes);
        format!("v1.{}.{mac}", URL_SAFE_NO_PAD.encode(bytes))
    }

    fn resign(token: &str, secret: &Secret) -> String {
        let mut parts = token.split('.');
        assert_eq!(parts.next(), Some("v1"));
        let payload = parts.next().expect("payload");
        assert!(parts.next().is_some());
        let signed = format!("v1.{payload}");
        let key = hmac::Key::new(hmac::HMAC_SHA256, &secret.bytes);
        let tag = hmac::sign(&key, &mac_input(&signed));
        format!("{signed}.{}", URL_SAFE_NO_PAD.encode(tag.as_ref()))
    }

    #[test]
    fn adr_fixed_vector_matches_exactly() {
        let secret = Secret::from_base64url("k2026-01", SECRET).expect("secret");
        let token = generate_token_with_nonce(
            &secret,
            &metadata(),
            TokenRequest {
                host: "HK2.Example.COM.:443",
                ..request()
            },
            1_796_000_000,
            [
                0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8, 0xf9, 0xfa, 0xfb, 0xfc, 0xfd,
                0xfe, 0xff,
            ],
        )
        .expect("token");
        assert_eq!(token, fixed_token());
    }

    #[test]
    fn generated_requests_get_fresh_keys_and_nonces() {
        let secret = Secret::from_base64url("k2026-01", SECRET).expect("secret");
        let first_key = generate_websocket_key().expect("first key");
        let second_key = generate_websocket_key().expect("second key");
        assert_ne!(first_key, second_key);
        assert_eq!(STANDARD.decode(&first_key).expect("first key").len(), 16);
        assert_eq!(STANDARD.decode(&second_key).expect("second key").len(), 16);

        let first = generate_token(&secret, &metadata(), request(), 1_796_000_000).expect("first");
        let second =
            generate_token(&secret, &metadata(), request(), 1_796_000_000).expect("second");
        assert_ne!(first, second);
        verify_token_binding(&first, &secret, &metadata(), request(), 1_796_000_100, 120)
            .expect("first verify");
        verify_token_binding(&second, &secret, &metadata(), request(), 1_796_000_100, 120)
            .expect("second verify");
    }

    #[test]
    fn fixed_vector_decodes_all_bound_claims() {
        let secret = Secret::from_base64url("k2026-01", SECRET).expect("secret");
        let claims = verify_token_binding_claims(
            &fixed_token(),
            &secret,
            &metadata(),
            TokenRequest {
                host: "HK2.Example.COM.:443",
                ..request()
            },
            1_796_000_100,
            120,
        )
        .expect("verify");
        assert_eq!(claims.version, 1);
        assert_eq!(claims.kid, "k2026-01");
        assert_eq!(claims.node_id, 10);
        assert_eq!(claims.method, "GET");
        assert_eq!(claims.scheme, "wss");
        assert_eq!(claims.normalized_host, "hk2.example.com");
        assert_eq!(claims.raw_request_target, "/cdn-api?x=1");
        assert_eq!(
            claims.sec_websocket_key,
            [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15]
        );
        assert_eq!(claims.iat, 1_796_000_000);
        assert_eq!(claims.exp, 1_796_000_300);
        assert_eq!(
            claims.nonce,
            [
                0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8, 0xf9, 0xfa, 0xfb, 0xfc, 0xfd,
                0xfe, 0xff
            ]
        );
    }

    #[test]
    fn request_binding_rejects_host_path_query_and_key_tampering() {
        let secret = Secret::from_base64url("k2026-01", SECRET).expect("secret");
        for request in [
            TokenRequest {
                host: "evil.example.com",
                ..request()
            },
            TokenRequest {
                raw_request_target: "/other?x=1",
                ..request()
            },
            TokenRequest {
                raw_request_target: "/cdn-api?x=2",
                ..request()
            },
            TokenRequest {
                sec_websocket_key: "AAAAAAAAAAAAAAAAAAAAAA==",
                ..request()
            },
            TokenRequest {
                method: "POST",
                ..request()
            },
            TokenRequest {
                scheme: "ws",
                ..request()
            },
        ] {
            assert_eq!(
                verify_token_binding(
                    &fixed_token(),
                    &secret,
                    &metadata(),
                    request,
                    1_796_000_100,
                    120
                ),
                Err(Error::BindingMismatch)
            );
        }
    }

    #[test]
    fn payload_binding_rejects_node_time_and_nonce_tampering() {
        let secret = Secret::from_base64url("k2026-01", SECRET).expect("secret");
        let node = mutate_payload(&fixed_token(), |bytes| bytes[10] ^= 1);
        let node = resign(&node, &secret);
        assert_eq!(
            verify_token_binding(&node, &secret, &metadata(), request(), 1_796_000_100, 120),
            Err(Error::BindingMismatch)
        );

        let iat = mutate_payload(&fixed_token(), |bytes| {
            let offset = bytes.len() - 33;
            bytes[offset..offset + 8].copy_from_slice(&1_796_001_000_i64.to_be_bytes());
        });
        let iat = resign(&iat, &secret);
        assert_eq!(
            verify_token_binding(&iat, &secret, &metadata(), request(), 1_796_000_100, 120),
            Err(Error::OutsideTimeWindow)
        );

        let exp = mutate_payload(&fixed_token(), |bytes| {
            let offset = bytes.len() - 25;
            bytes[offset..offset + 8].copy_from_slice(&1_i64.to_be_bytes());
        });
        let exp = resign(&exp, &secret);
        assert_eq!(
            verify_token_binding(&exp, &secret, &metadata(), request(), 1_796_000_100, 120),
            Err(Error::OutsideTimeWindow)
        );

        let nonce = mutate_payload(&fixed_token(), |bytes| {
            let last = bytes.len() - 1;
            bytes[last] ^= 1;
        });
        assert_eq!(
            verify_token_binding(&nonce, &secret, &metadata(), request(), 1_796_000_100, 120),
            Err(Error::InvalidMac)
        );
    }

    #[test]
    fn normalizes_dns_host_and_rejects_ambiguous_hosts() {
        assert_eq!(
            normalize_host("HK2.Example.COM.:443").expect("normalize"),
            "hk2.example.com"
        );
        for host in [
            "127.0.0.1",
            "[::1]",
            "user@example.com",
            "example.com:444",
            "example.com,evil.test",
            "example.com ",
            "-bad.example",
            "bad-.example",
            "example..com",
            "example.com:443:443",
            "例子.example",
        ] {
            assert_eq!(normalize_host(host), Err(Error::InvalidHost), "{host}");
        }
    }

    #[test]
    fn secret_modes_are_off_optional_and_fail_closed_required() {
        let secrets = Secrets::default();
        let mut optional_without_identity = CapabilityMetadata::default();
        optional_without_identity.mode = CapabilityMode::Optional;
        assert!(
            secret_for_proxy(Some(&optional_without_identity), &secrets)
                .expect("optional without identity")
                .is_none()
        );
        let mut optional = metadata();
        optional.mode = CapabilityMode::Optional;
        assert!(
            secret_for_proxy(Some(&optional), &secrets)
                .expect("optional")
                .is_none()
        );

        secrets
            .replace(vec![SecretInput {
                secret_ref: "node-10".to_owned(),
                kid: "k2026-01".to_owned(),
                secret: SECRET.to_owned(),
            }])
            .expect("inject");
        assert!(
            secret_for_proxy(Some(&optional), &secrets)
                .expect("optional")
                .is_some()
        );

        let mut off = metadata();
        off.mode = CapabilityMode::Off;
        assert!(
            secret_for_proxy(Some(&off), &secrets)
                .expect("off")
                .is_none()
        );

        secrets.replace(Vec::new()).expect("clear");
        assert!(matches!(
            secret_for_proxy(Some(&metadata()), &secrets),
            Err(Error::MissingSecret)
        ));
    }

    #[test]
    fn current_and_previous_keys_share_a_secret_ref() {
        let secrets = Secrets::default();
        secrets
            .replace(vec![
                SecretInput {
                    secret_ref: "node-10".to_owned(),
                    kid: "new".to_owned(),
                    secret: SECRET.to_owned(),
                },
                SecretInput {
                    secret_ref: "node-10".to_owned(),
                    kid: "old".to_owned(),
                    secret: SECRET.to_owned(),
                },
            ])
            .expect("inject");
        assert_eq!(secrets.len(), 2);
        assert_eq!(
            secrets.get_by_kid("node-10", "new").expect("new").kid(),
            "new"
        );
        assert_eq!(
            secrets.get_by_kid("node-10", "old").expect("old").kid(),
            "old"
        );

        let mut metadata = metadata();
        metadata.kid = "new".to_owned();
        metadata.previous_kid = Some("old".to_owned());
        assert_eq!(
            secret_for_proxy(Some(&metadata), &secrets)
                .expect("current")
                .expect("secret")
                .kid(),
            "new"
        );

        secrets
            .replace(vec![SecretInput {
                secret_ref: "node-10".to_owned(),
                kid: "old".to_owned(),
                secret: SECRET.to_owned(),
            }])
            .expect("inject previous");
        assert_eq!(
            secret_for_proxy(Some(&metadata), &secrets)
                .expect("previous")
                .expect("secret")
                .kid(),
            "old"
        );
    }

    #[test]
    fn secret_debug_is_redacted_and_invalid_injection_keeps_old_snapshot() {
        let secrets = Secrets::default();
        secrets
            .replace(vec![SecretInput {
                secret_ref: "node-10".to_owned(),
                kid: "k2026-01".to_owned(),
                secret: SECRET.to_owned(),
            }])
            .expect("inject");
        let debug = format!("{:?}", secrets.get("node-10").expect("secret"));
        assert!(!debug.contains(SECRET));
        assert!(debug.contains("[REDACTED]"));
        assert!(!format!("{secrets:?}").contains(SECRET));
        assert_eq!(
            secrets.replace(vec![SecretInput {
                secret_ref: "bad ref".to_owned(),
                kid: "k2026-01".to_owned(),
                secret: SECRET.to_owned(),
            }]),
            Err(Error::InvalidSecretRef)
        );
        assert_eq!(secrets.len(), 1);
        assert!(secrets.get_by_kid("node-10", "k2026-01").is_some());
        assert_eq!(
            secrets.replace(vec![SecretInput {
                secret_ref: "node-10".to_owned(),
                kid: "k2026-01".to_owned(),
                secret: "not-base64url".to_owned(),
            }]),
            Err(Error::InvalidSecret)
        );
        assert_eq!(secrets.len(), 1);
        assert!(secrets.get_by_kid("node-10", "k2026-01").is_some());
    }
}
