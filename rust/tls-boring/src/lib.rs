//! 与 MCloud Browser（Chromium M158.0.8127.30）等价的出站 TLS 客户端。
//!
//! 配置调用与 Chromium `net/socket/ssl_client_socket_impl.cc` /
//! `net/ssl/ssl_config_service.cc` 对齐；BoringSSL 与浏览器同源（API 44）。
//! 证书链信任不在 BoringSSL 内评估：握手完成后、流交给调用方之前，
//! 由调用方提供的验证闭包（client-core 使用既有 rustls 验证器）完成。

mod stream;

use std::{fmt, io, net::IpAddr};

pub use stream::TlsStream;
use tls_boring_sys as sys;
pub use tls_boring_sys::brotli_decompression_count;

/// 与 Chromium 一致的密码套件串（禁用 aPSK、ECDSA-SHA1、3DES）。
const CIPHER_LIST: &str = "ALL:!aPSK:!ECDSA+SHA1:!3DES";

/// 支持组：X25519MLKEM768、X25519、P-256、P-384（Chromium kDefaultSSLSupportedGroups）。
const GROUPS: [u16; 4] = [
    sys::GROUP_X25519_MLKEM768,
    sys::GROUP_X25519,
    sys::GROUP_SECP256R1,
    sys::GROUP_SECP384R1,
];

/// 发送 key share 的组：X25519MLKEM768 与 X25519（其余仅声明）。
const KEY_SHARES: [u16; 2] = [sys::GROUP_X25519_MLKEM768, sys::GROUP_X25519];

/// Chromium kVerifyPrefs：ML-DSA 优先，禁用 SHA-1/Ed25519/P-521。
const VERIFY_PREFS: [u16; 11] = [
    sys::SIGN_ML_DSA_44,
    sys::SIGN_ML_DSA_65,
    sys::SIGN_ML_DSA_87,
    sys::SIGN_ECDSA_SECP256R1_SHA256,
    sys::SIGN_RSA_PSS_RSAE_SHA256,
    sys::SIGN_RSA_PKCS1_SHA256,
    sys::SIGN_ECDSA_SECP384R1_SHA384,
    sys::SIGN_RSA_PSS_RSAE_SHA384,
    sys::SIGN_RSA_PKCS1_SHA384,
    sys::SIGN_RSA_PSS_RSAE_SHA512,
    sys::SIGN_RSA_PKCS1_SHA512,
];

/// Chromium PKI 元数据组件下发的 CRS trust anchor ID 列表快照
/// （2026-12-04 抓包自 MCloud Browser M158）。这里是**不含外层 u16 长度**的
/// ID 列表（每项 1 字节长度前缀 + ID）；BoringSSL 在扩展编码时补上外层长度，
/// 线上扩展体与浏览器抓包一致。服务端仅将其作为提示使用。
/// 刷新方式：从新版本浏览器的网络组件数据提取后整体替换本常量。
const TRUST_ANCHOR_IDS: [u8; 184] = [
    0x05, 0x82, 0xdf, 0x13, 0x02, 0x01, 0x05, 0x82, 0xdf, 0x13, 0x02, 0x06, 0x05, 0x82, 0xdf, 0x13,
    0x02, 0x0d, 0x05, 0x82, 0xdf, 0x13, 0x02, 0x0e, 0x05, 0x82, 0xdf, 0x13, 0x02, 0x0f, 0x05, 0x82,
    0xdf, 0x13, 0x02, 0x12, 0x05, 0x82, 0xdf, 0x13, 0x02, 0x13, 0x05, 0x82, 0xdf, 0x13, 0x02, 0x14,
    0x08, 0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x07, 0x08, 0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d,
    0x01, 0x08, 0x08, 0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x09, 0x08, 0x83, 0x9a, 0x64, 0x8c,
    0x9b, 0x2d, 0x01, 0x0a, 0x08, 0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x0b, 0x08, 0x83, 0x9a,
    0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x0c, 0x08, 0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x0d, 0x08,
    0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x12, 0x08, 0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01,
    0x13, 0x04, 0xd6, 0x79, 0x09, 0x01, 0x04, 0xd6, 0x79, 0x09, 0x04, 0x04, 0xd6, 0x79, 0x09, 0x05,
    0x04, 0xd6, 0x79, 0x09, 0x06, 0x04, 0xd6, 0x79, 0x09, 0x07, 0x04, 0xd6, 0x79, 0x09, 0x08, 0x04,
    0xd6, 0x79, 0x09, 0x0a, 0x04, 0xd6, 0x79, 0x09, 0x0b, 0x04, 0xd6, 0x79, 0x09, 0x0c, 0x04, 0xd6,
    0x79, 0x09, 0x0d, 0x04, 0xd6, 0x79, 0x09, 0x0f,
];

/// ECH 设置（对应 Chromium ConfigureEch 的三种模式）。
#[derive(Clone, Debug)]
pub enum EchSettings {
    /// 不发送 ECH 相关扩展（对应 MClash `ech: off`）。
    Off,
    /// 无配置时发送 ECH GREASE（对应 Chromium opportunistic 无配置）。
    Grease,
    /// 使用真实 ECHConfigList；`strict` 拒绝不可用配置（对应 kStrict）。
    Config { list: Vec<u8>, strict: bool },
}

/// 连接级配置；可在多个连接间共享（`SSL_CTX` 配置后只读）。
pub struct ClientConfig {
    ctx: sys::SslCtx,
    ech: EchSettings,
    alpn_wire: Vec<u8>,
    alpn_has_h2: bool,
}

impl ClientConfig {
    /// `alpn` 为协议列表（MClash XHTTP 场景固定为 `h2`）。
    pub fn new(alpn: &[&[u8]], ech: EchSettings) -> io::Result<Self> {
        let mut ctx = sys::SslCtx::new()?;
        ctx.set_grease_enabled(true);
        ctx.add_brotli_cert_decompression()?;
        let mut alpn_wire = Vec::new();
        for proto in alpn {
            let len = u8::try_from(proto.len())
                .map_err(|_| io::Error::other("ALPN protocol too long"))?;
            alpn_wire.push(len);
            alpn_wire.extend_from_slice(proto);
        }
        Ok(Self {
            ctx,
            ech,
            alpn_has_h2: alpn.iter().any(|proto| *proto == b"h2"),
            alpn_wire,
        })
    }
}

/// 对端证书链与随附数据（BoringSSL 已确认握手签名，未评估链信任）。
pub struct PeerInfo {
    /// DER 编码，叶证书在前。
    pub certificates: Vec<Vec<u8>>,
    pub ocsp_response: Vec<u8>,
    pub sct_list: Vec<u8>,
}

/// 连接失败分类。
#[derive(Debug)]
pub enum ConnectError {
    /// 握手前/中的 IO 错误（TCP 读写、内存分配等）。
    Io(io::Error),
    /// TLS 协议错误（BoringSSL 错误文本）。
    Tls(String),
    /// 服务端拒绝 ECH（`SSL_R_ECH_REJECTED`）；`retry_configs` 为服务端提供的
    /// 已认证配置字节（可能为空）。调用方按策略处理：auto 下非空可降级缓存并
    /// 回退明文、空则直接明文；strict 直接报错。本层不自动刷新/重试，
    /// `retry_configs` 仅保留字节供策略与诊断使用。
    EchRejected {
        retry_configs: Vec<u8>,
        detail: String,
    },
    /// ECHConfigList 结构无效或没有可用配置（strict 模式会在此报错）。
    EchConfigUnusable { detail: String },
    /// 证书验证被调用方拒绝。
    Verify(io::Error),
}

impl fmt::Display for ConnectError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(f, "tls io error: {error}"),
            Self::Tls(message) => write!(f, "tls handshake failed: {message}"),
            Self::EchRejected { detail, .. } => write!(f, "ECH rejected: {detail}"),
            Self::EchConfigUnusable { detail } => write!(f, "ECH config unusable: {detail}"),
            Self::Verify(error) => write!(f, "certificate verification failed: {error}"),
        }
    }
}

impl std::error::Error for ConnectError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) | Self::Verify(error) => Some(error),
            Self::Tls(_) | Self::EchRejected { .. } | Self::EchConfigUnusable { .. } => None,
        }
    }
}

impl From<io::Error> for ConnectError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

/// 建立 TLS 连接并完成证书验证。
///
/// `verify` 在握手成功之后、返回流之前同步执行；返回错误即关闭连接，
/// 不会向调用方暴露任何可读写数据的流。
pub async fn connect<S>(
    config: &ClientConfig,
    server_name: &str,
    io: S,
    verify: impl FnOnce(&PeerInfo) -> io::Result<()>,
) -> Result<TlsStream<S>, ConnectError>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    // 清空上一次操作可能残留的错误，保证握手失败的 reason code 可归属本次连接。
    sys::clear_error_queue();
    let mut ssl = config.ctx.ssl_new()?;
    ssl.set_strict_cipher_list(CIPHER_LIST)?;
    ssl.set_legacy_server_connect();
    ssl.set_group_ids(&GROUPS)?;
    ssl.set_client_key_shares(&KEY_SHARES)?;
    ssl.set_verify_algorithm_prefs(&VERIFY_PREFS)?;
    ssl.set_alpn_protos(&config.alpn_wire)?;
    if config.alpn_has_h2 {
        // Chromium 的实测 ALPS ClientHello 值为 `0003026832`（协议列表 h2、无 settings）。
        ssl.add_application_settings(b"h2", &[])?;
    }
    ssl.set_alps_use_new_codepoint(true);
    ssl.enable_signed_cert_timestamps();
    ssl.enable_ocsp_stapling();
    ssl.set_renegotiate_explicit();
    ssl.set_permute_extensions(true);
    if server_name.parse::<IpAddr>().is_err() {
        ssl.set_sni(server_name)?;
    }
    match &config.ech {
        EchSettings::Off => {}
        EchSettings::Grease => ssl.set_enable_ech_grease(true),
        EchSettings::Config { list, strict } => {
            ssl.set_enable_ech_grease(true);
            if let Err(error) = ssl.set_ech_config_list(list) {
                return Err(ConnectError::EchConfigUnusable {
                    detail: error.to_string(),
                });
            }
            if *strict {
                ssl.set_reject_unusable_ech_config(true);
            }
        }
    }
    ssl.set_requested_trust_anchors(&TRUST_ANCHOR_IDS)?;

    ssl.set_connect_state();
    let read_bio = sys::Bio::new_mem()?;
    let write_bio = sys::Bio::new_mem()?;
    ssl.set_bio(read_bio, write_bio);
    let mut stream = TlsStream::new(ssl, io);
    stream.drive_handshake().await?;

    let info = PeerInfo {
        certificates: stream.peer_certificates(),
        ocsp_response: stream.ocsp_response(),
        sct_list: stream.sct_list(),
    };
    verify(&info).map_err(ConnectError::Verify)?;
    stream.capture_metadata();
    Ok(stream)
}

/// 单次写调用的上限；与握手无关，仅限制单次 `SSL_write` 拷贝量。
pub(crate) const MAX_WRITE_CHUNK: usize = 64 * 1024;

/// 出站密文缓冲高水位；超过后写路径先冲刷 socket。
pub(crate) const MAX_BUFFERED_OUT: usize = 256 * 1024;

/// 握手阶段单次刷写/读取的最大窗口。
pub(crate) const IO_CHUNK: usize = 16 * 1024;
