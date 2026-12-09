//! BoringSSL FFI（唯一 unsafe 边界）。
//!
//! 本 crate 是 MClash 中唯一允许 `unsafe` 的代码：它手写绑定
//! `chromium-src-158/src/third_party/boringssl`（API 44）的最小符号集，
//! 并以 RAII 类型包住所有裸指针。安全封装的 TLS 逻辑位于 `tls-boring`，
//! 本 crate 不暴露任何未封装的裸指针操作给上层（回调除外，见下）。
//!
//! 例外说明（与 workspace `unsafe_code = "deny"` 的关系）：
//! - 全部 `unsafe` 只出现在本 crate；
//! - 类型所有权规则：
//!   * [`Ssl`] 拥有 SSL 对象，`Drop` 调用 `SSL_free`（同时释放通过
//!     [`Ssl::set_bio`] 移交的 BIO）；BIO 指针只保存在 `Ssl` 内，读写只能通过
//!     `&mut Ssl` 方法，安全代码无法在 SSL 释放后继续使用或跨线程共享；
//!   * [`Bio`] 拥有 BIO；一旦交给 `set_bio` 便不再单独释放；
//!   * 从 SSL 拷贝出的字节（证书链、ALPN、ECH retry 配置等）都会立即复制，
//!     不保留 BoringSSL 内部指针。
//! - 证书压缩解压回调 [`brotli_decompress_cb`] 是 `extern "C"` 函数，
//!   只按约定读写参数，不跨线程共享状态。

#![allow(unsafe_code)]

use std::{
    ffi::{CStr, CString, c_char, c_int, c_uint},
    io,
    ptr::NonNull,
    sync::atomic::{AtomicUsize, Ordering},
};

/// 已成功解压的 brotli 压缩证书数量（只增；用于自测/诊断）。
static BROTLI_DECOMPRESSIONS: AtomicUsize = AtomicUsize::new(0);

/// 返回本进程成功解压的压缩证书数量。
#[must_use]
pub fn brotli_decompression_count() -> usize {
    BROTLI_DECOMPRESSIONS.load(Ordering::Relaxed)
}

/// `SSL_CTX_add_cert_compression_alg` 的压缩回调（服务端用；本端未实现）。
pub type CertCompressFn = Option<
    unsafe extern "C" fn(
        ssl: *mut SslOpaque,
        out: *mut CbbOpaque,
        input: *const u8,
        input_len: usize,
    ) -> c_int,
>;
/// `SSL_CTX_set_custom_verify` 的证书验证回调；返回 0 = ssl_verify_ok。
pub type CustomVerifyFn =
    Option<unsafe extern "C" fn(ssl: *mut SslOpaque, out_alert: *mut u8) -> c_int>;
/// `SSL_CTX_add_cert_compression_alg` 的解压回调（客户端用）。
pub type CertDecompressFn = Option<
    unsafe extern "C" fn(
        ssl: *mut SslOpaque,
        out: *mut *mut CryptoBufferOpaque,
        uncompressed_len: usize,
        input: *const u8,
        input_len: usize,
    ) -> c_int,
>;

pub const SSL_ERROR_NONE: c_int = 0;
pub const SSL_ERROR_SSL: c_int = 1;
pub const SSL_ERROR_WANT_READ: c_int = 2;
pub const SSL_ERROR_WANT_WRITE: c_int = 3;
pub const SSL_ERROR_SYSCALL: c_int = 5;
pub const SSL_ERROR_ZERO_RETURN: c_int = 6;

pub const SSL_OP_LEGACY_SERVER_CONNECT: c_uint = 0x0000_0004;

/// `SSL_VERIFY_PEER`（custom_verify 模式下必须显式启用验证流程）。
pub const SSL_VERIFY_PEER: c_int = 1;

/// `enum ssl_renegotiate_mode_t` 中 `ssl_renegotiate_explicit` 的值。
pub const SSL_RENEGOTIATE_EXPLICIT: c_int = 4;

pub const TLSEXT_CERT_COMPRESSION_BROTLI: u16 = 2;

/// ECH 相关的 BoringSSL reason code（`ERR_GET_REASON`，见 ssl.h）。
pub const SSL_R_INVALID_ECH_CONFIG_LIST: u32 = 318;
/// 服务端拒绝 ECH 且拒绝握手已认证（`SSL_get0_ech_retry_configs` 仅此时合法）。
pub const SSL_R_ECH_REJECTED: u32 = 319;
/// ECHConfigList 结构有效但没有可用的 ECHConfig（strict 模式报错）。
pub const SSL_R_UNUSABLE_ECH_CONFIG_LIST: u32 = 337;

pub const GROUP_X25519_MLKEM768: u16 = 0x11ec;
pub const GROUP_X25519: u16 = 0x001d;
pub const GROUP_SECP256R1: u16 = 0x0017;
pub const GROUP_SECP384R1: u16 = 0x0018;

pub const SIGN_ML_DSA_44: u16 = 0x0904;
pub const SIGN_ML_DSA_65: u16 = 0x0905;
pub const SIGN_ML_DSA_87: u16 = 0x0906;
pub const SIGN_ECDSA_SECP256R1_SHA256: u16 = 0x0403;
pub const SIGN_RSA_PSS_RSAE_SHA256: u16 = 0x0804;
pub const SIGN_RSA_PKCS1_SHA256: u16 = 0x0401;
pub const SIGN_ECDSA_SECP384R1_SHA384: u16 = 0x0503;
pub const SIGN_RSA_PSS_RSAE_SHA384: u16 = 0x0805;
pub const SIGN_RSA_PKCS1_SHA384: u16 = 0x0501;
pub const SIGN_RSA_PSS_RSAE_SHA512: u16 = 0x0806;
pub const SIGN_RSA_PKCS1_SHA512: u16 = 0x0601;

pub enum SslMethodOpaque {}
pub enum SslCtxOpaque {}
pub enum SslOpaque {}
pub enum BioOpaque {}
pub enum BioMethodOpaque {}
pub enum CryptoBufferOpaque {}
pub enum CryptoBufferPoolOpaque {}
pub enum StackOpaque {}
pub enum CbbOpaque {}

#[allow(dead_code)]
mod ffi {
    use super::{
        BioMethodOpaque, BioOpaque, CertCompressFn, CertDecompressFn, CryptoBufferOpaque,
        CryptoBufferPoolOpaque, CustomVerifyFn, SslCtxOpaque, SslMethodOpaque, SslOpaque,
        StackOpaque,
    };
    use std::ffi::{c_char, c_int, c_uint, c_void};

    unsafe extern "C" {
        pub fn TLS_with_buffers_method() -> *const SslMethodOpaque;
        pub fn SSL_CTX_new(method: *const SslMethodOpaque) -> *mut SslCtxOpaque;
        pub fn SSL_CTX_free(ctx: *mut SslCtxOpaque);
        pub fn SSL_CTX_set_grease_enabled(ctx: *mut SslCtxOpaque, enabled: c_int);
        pub fn SSL_CTX_set_custom_verify(
            ctx: *mut SslCtxOpaque,
            mode: c_int,
            callback: CustomVerifyFn,
        );
        pub fn SSL_CTX_add_cert_compression_alg(
            ctx: *mut SslCtxOpaque,
            alg_id: u16,
            compress: CertCompressFn,
            decompress: CertDecompressFn,
        ) -> c_int;

        pub fn SSL_new(ctx: *mut SslCtxOpaque) -> *mut SslOpaque;
        pub fn SSL_free(ssl: *mut SslOpaque);
        pub fn SSL_set_connect_state(ssl: *mut SslOpaque);
        pub fn SSL_set_bio(ssl: *mut SslOpaque, rbio: *mut BioOpaque, wbio: *mut BioOpaque);
        pub fn SSL_set_tlsext_host_name(ssl: *mut SslOpaque, name: *const c_char) -> c_int;
        pub fn SSL_set_strict_cipher_list(ssl: *mut SslOpaque, list: *const c_char) -> c_int;
        pub fn SSL_set_options(ssl: *mut SslOpaque, options: c_uint) -> c_uint;
        pub fn SSL_set_alpn_protos(
            ssl: *mut SslOpaque,
            protos: *const u8,
            protos_len: usize,
        ) -> c_int;
        pub fn SSL_add_application_settings(
            ssl: *mut SslOpaque,
            proto: *const u8,
            proto_len: usize,
            settings: *const u8,
            settings_len: usize,
        ) -> c_int;
        pub fn SSL_set_alps_use_new_codepoint(ssl: *mut SslOpaque, use_new: c_int);
        pub fn SSL_set1_group_ids(ssl: *mut SslOpaque, group_ids: *const u16, num: usize) -> c_int;
        pub fn SSL_set1_client_key_shares(
            ssl: *mut SslOpaque,
            key_shares: *const u16,
            num: usize,
        ) -> c_int;
        pub fn SSL_set_verify_algorithm_prefs(
            ssl: *mut SslOpaque,
            prefs: *const u16,
            num: usize,
        ) -> c_int;
        pub fn SSL_set_permute_extensions(ssl: *mut SslOpaque, enabled: c_int);
        pub fn SSL_set_renegotiate_mode(ssl: *mut SslOpaque, mode: c_int);
        pub fn SSL_enable_signed_cert_timestamps(ssl: *mut SslOpaque);
        pub fn SSL_enable_ocsp_stapling(ssl: *mut SslOpaque);
        pub fn SSL_set_enable_ech_grease(ssl: *mut SslOpaque, enable: c_int);
        pub fn SSL_set1_ech_config_list(
            ssl: *mut SslOpaque,
            ech_config_list: *const u8,
            ech_config_list_len: usize,
        ) -> c_int;
        pub fn SSL_set_reject_unusable_ech_config(ssl: *mut SslOpaque, enable: c_int);
        pub fn SSL_set1_requested_trust_anchors(
            ssl: *mut SslOpaque,
            ids: *const u8,
            ids_len: usize,
        ) -> c_int;

        pub fn SSL_do_handshake(ssl: *mut SslOpaque) -> c_int;
        pub fn SSL_get_error(ssl: *const SslOpaque, ret: c_int) -> c_int;
        pub fn SSL_read(ssl: *mut SslOpaque, buf: *mut c_void, num: c_int) -> c_int;
        pub fn SSL_write(ssl: *mut SslOpaque, buf: *const c_void, num: c_int) -> c_int;
        pub fn SSL_shutdown(ssl: *mut SslOpaque) -> c_int;
        pub fn SSL_get0_alpn_selected(
            ssl: *const SslOpaque,
            data: *mut *const u8,
            len: *mut c_uint,
        );
        pub fn SSL_ech_accepted(ssl: *const SslOpaque) -> c_int;
        pub fn SSL_get0_ech_retry_configs(
            ssl: *const SslOpaque,
            out_retry_configs: *mut *const u8,
            out_len: *mut usize,
        );
        pub fn SSL_get0_peer_certificates(ssl: *const SslOpaque) -> *const StackOpaque;
        pub fn SSL_get0_ocsp_response(
            ssl: *const SslOpaque,
            out: *mut *const u8,
            out_len: *mut usize,
        );
        pub fn SSL_get0_signed_cert_timestamp_list(
            ssl: *const SslOpaque,
            out: *mut *const u8,
            out_len: *mut usize,
        );

        pub fn BIO_s_mem() -> *const BioMethodOpaque;
        pub fn BIO_new(method: *const BioMethodOpaque) -> *mut BioOpaque;
        pub fn BIO_free(bio: *mut BioOpaque) -> c_int;
        pub fn BIO_write(bio: *mut BioOpaque, data: *const c_void, len: c_int) -> c_int;
        pub fn BIO_read(bio: *mut BioOpaque, data: *mut c_void, len: c_int) -> c_int;
        pub fn BIO_ctrl_pending(bio: *const BioOpaque) -> usize;

        pub fn CRYPTO_BUFFER_new(
            data: *const u8,
            len: usize,
            pool: *mut CryptoBufferPoolOpaque,
        ) -> *mut CryptoBufferOpaque;
        pub fn CRYPTO_BUFFER_free(buf: *mut CryptoBufferOpaque);
        pub fn CRYPTO_BUFFER_data(buf: *const CryptoBufferOpaque) -> *const u8;
        pub fn CRYPTO_BUFFER_len(buf: *const CryptoBufferOpaque) -> usize;

        pub fn OPENSSL_sk_num(stack: *const StackOpaque) -> usize;
        pub fn OPENSSL_sk_value(stack: *const StackOpaque, index: usize) -> *mut c_void;

        pub fn ERR_get_error() -> u32;
        pub fn ERR_error_string_n(packed_error: u32, buf: *mut c_char, len: usize) -> *mut c_char;
        pub fn ERR_clear_error();
    }
}

/// BoringSSL 线程本地错误队列中的一条记录。
pub struct ErrorEntry {
    packed: u32,
    text: String,
}

impl ErrorEntry {
    /// 库内 reason code；`ERR_GET_REASON` 定义为 packed 的低 12 位（err.h）。
    #[must_use]
    pub fn reason(&self) -> u32 {
        self.packed & 0x0fff
    }

    #[must_use]
    pub fn text(&self) -> &str {
        &self.text
    }
}

/// 清空当前线程的错误队列，避免上一次操作的残留错误干扰本次分类。
pub fn clear_error_queue() {
    // SAFETY: ERR_clear_error 无参数、线程安全。
    unsafe { ffi::ERR_clear_error() };
}

/// 取出并清空当前线程的 BoringSSL 错误队列（按入队顺序）。
pub fn drain_error_queue() -> Vec<ErrorEntry> {
    let mut entries = Vec::new();
    loop {
        // SAFETY: ERR_get_error 无参数、线程安全；返回 0 表示队列为空。
        let code = unsafe { ffi::ERR_get_error() };
        if code == 0 {
            break;
        }
        let mut buf = [0 as c_char; 256];
        // SAFETY: buf 长度匹配；ERR_error_string_n 按 NUL 截断写入。
        unsafe { ffi::ERR_error_string_n(code, buf.as_mut_ptr(), buf.len()) };
        // SAFETY: buf 以 NUL 结尾（ERR_error_string_n 保证）。
        let text = unsafe { CStr::from_ptr(buf.as_ptr()) }
            .to_string_lossy()
            .into_owned();
        entries.push(ErrorEntry { packed: code, text });
    }
    entries
}

/// 取出并清空错误队列，返回最后一条可读文本。
pub fn last_error_string() -> Option<String> {
    drain_error_queue().pop().map(|entry| entry.text)
}

fn ssl_error() -> io::Error {
    io::Error::other(last_error_string().unwrap_or_else(|| "BoringSSL error".to_owned()))
}

/// `SSL_CTX` 所有者。
pub struct SslCtx(NonNull<SslCtxOpaque>);

impl SslCtx {
    /// 创建 buffers 模式的客户端上下文（证书按 DER 缓冲处理，不做链验）。
    pub fn new() -> io::Result<Self> {
        // SAFETY: TLS_with_buffers_method 返回静态 method 指针。
        let method = unsafe { ffi::TLS_with_buffers_method() };
        // SAFETY: method 有效；返回 NULL 代表分配失败。
        let ctx = unsafe { ffi::SSL_CTX_new(method) };
        let ctx = NonNull::new(ctx).map(Self).ok_or_else(ssl_error)?;
        // buffers 模式禁用 X509 内部验证；链信任由调用方在握手后评估
        // （见 tls-boring connect 的 verify 闭包）。此回调仅确认“读取证书成功”。
        // SAFETY: 回调签名匹配；ctx 有效。
        unsafe {
            ffi::SSL_CTX_set_custom_verify(
                ctx.0.as_ptr(),
                SSL_VERIFY_PEER,
                Some(accept_all_verify_cb),
            );
        }
        Ok(ctx)
    }

    pub fn set_grease_enabled(&mut self, enabled: bool) {
        // SAFETY: self.0 有效；调用不失败。
        unsafe { ffi::SSL_CTX_set_grease_enabled(self.0.as_ptr(), c_int::from(enabled)) };
    }

    /// 注册 brotli 证书解压（对应 ClientHello `compress_certificate=[2]`）。
    pub fn add_brotli_cert_decompression(&mut self) -> io::Result<()> {
        // SAFETY: 回调签名匹配；ctx 有效。
        let ret = unsafe {
            ffi::SSL_CTX_add_cert_compression_alg(
                self.0.as_ptr(),
                TLSEXT_CERT_COMPRESSION_BROTLI,
                None,
                Some(brotli_decompress_cb),
            )
        };
        if ret == 1 { Ok(()) } else { Err(ssl_error()) }
    }

    /// 新建连接级 `SSL` 对象。
    pub fn ssl_new(&self) -> io::Result<Ssl> {
        // SAFETY: ctx 有效；返回 NULL 代表分配失败。
        let ssl = unsafe { ffi::SSL_new(self.0.as_ptr()) };
        NonNull::new(ssl)
            .map(|ptr| Ssl(ptr, None, None))
            .ok_or_else(ssl_error)
    }
}

impl Drop for SslCtx {
    fn drop(&mut self) {
        // SAFETY: 唯一所有者；SSL_CTX_free 之后不再使用。
        unsafe { ffi::SSL_CTX_free(self.0.as_ptr()) };
    }
}

// SAFETY: 所有会修改 SSL_CTX 的配置方法都要求 `&mut self`，因此共享引用
// `&SslCtx` 只可能用于 `ssl_new`。BoringSSL 允许已配置完成的 SSL_CTX 被
// 多线程并发 SSL_new（SSL_CTX 本身由调用方保证不再变更）。
unsafe impl Send for SslCtx {}
// SAFETY: 同上；配置阶段需独占，之后 &SslCtx 只读。
unsafe impl Sync for SslCtx {}

/// 连接级 `SSL` 所有者；Drop 时释放 SSL（含 set_bio 移交的 BIO）。
///
/// BIO 指针只在本对象内部使用：安全代码无法把 BIO 句柄取出后在 SSL 释放后
/// 继续使用，也无法跨线程共享（`Ssl` 非 `Sync`，BIO 操作要求 `&mut self`）。
pub struct Ssl(
    NonNull<SslOpaque>,
    Option<NonNull<BioOpaque>>,
    Option<NonNull<BioOpaque>>,
);

impl Ssl {
    /// 移交两个 memory BIO 给 SSL；之后通过本对象的方法读写 BIO。
    pub fn set_bio(&mut self, read_bio: Bio, write_bio: Bio) {
        let rbio = read_bio.into_ptr();
        let wbio = write_bio.into_ptr();
        // SAFETY: SSL 接管两个 BIO 的所有权；指针非空。
        unsafe { ffi::SSL_set_bio(self.0.as_ptr(), rbio.as_ptr(), wbio.as_ptr()) };
        self.1 = Some(rbio);
        self.2 = Some(wbio);
    }

    fn in_bio(&self) -> NonNull<BioOpaque> {
        self.1.expect("SSL read BIO not configured")
    }

    fn out_bio(&self) -> NonNull<BioOpaque> {
        self.2.expect("SSL write BIO not configured")
    }

    /// 向“SSL 读取侧”的 memory BIO 写入对端密文。
    pub fn write_in_bio(&mut self, data: &[u8]) -> io::Result<usize> {
        let len =
            c_int::try_from(data.len()).map_err(|_| io::Error::other("BIO write too large"))?;
        // SAFETY: BIO 由本 SSL 持有且存活；数据指针/长度匹配。
        let written = unsafe { ffi::BIO_write(self.in_bio().as_ptr(), data.as_ptr().cast(), len) };
        if written < 0 {
            Err(ssl_error())
        } else {
            Ok(written as usize)
        }
    }

    /// 从“SSL 写入侧”的 memory BIO 读取本端密文。
    pub fn read_out_bio(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let len = c_int::try_from(buf.len()).map_err(|_| io::Error::other("BIO read too large"))?;
        // SAFETY: BIO 由本 SSL 持有且存活；缓冲区匹配。
        let got = unsafe { ffi::BIO_read(self.out_bio().as_ptr(), buf.as_mut_ptr().cast(), len) };
        if got < 0 {
            Err(ssl_error())
        } else {
            Ok(got as usize)
        }
    }

    /// “SSL 写入侧” memory BIO 中待取出的密文字节数。
    pub fn pending_out_bio(&self) -> usize {
        // SAFETY: BIO 由本 SSL 持有且存活。
        unsafe { ffi::BIO_ctrl_pending(self.out_bio().as_ptr()) }
    }

    pub fn set_sni(&mut self, name: &str) -> io::Result<()> {
        let name = CString::new(name).map_err(|_| io::Error::other("SNI contains NUL"))?;
        // SAFETY: name 以 NUL 结尾且存活至调用结束。
        let ret = unsafe { ffi::SSL_set_tlsext_host_name(self.0.as_ptr(), name.as_ptr()) };
        if ret == 1 { Ok(()) } else { Err(ssl_error()) }
    }

    pub fn set_strict_cipher_list(&mut self, list: &str) -> io::Result<()> {
        let list = CString::new(list).map_err(|_| io::Error::other("cipher list contains NUL"))?;
        // SAFETY: list 以 NUL 结尾且存活至调用结束。
        let ret = unsafe { ffi::SSL_set_strict_cipher_list(self.0.as_ptr(), list.as_ptr()) };
        if ret == 1 { Ok(()) } else { Err(ssl_error()) }
    }

    pub fn set_legacy_server_connect(&mut self) {
        // SAFETY: self.0 有效；SSL_OP_LEGACY_SERVER_CONNECT 为合法选项位。
        unsafe { ffi::SSL_set_options(self.0.as_ptr(), SSL_OP_LEGACY_SERVER_CONNECT) };
    }

    /// 设置 ALPN（wire 格式：长度前缀协议列表）。
    pub fn set_alpn_protos(&mut self, wire: &[u8]) -> io::Result<()> {
        // SAFETY: wire 指针与长度（size_t）匹配。
        let ret = unsafe { ffi::SSL_set_alpn_protos(self.0.as_ptr(), wire.as_ptr(), wire.len()) };
        if ret == 0 { Ok(()) } else { Err(ssl_error()) }
    }

    /// 注册 ALPS 应用设置（协议与 settings 均按字节传递）。
    pub fn add_application_settings(&mut self, proto: &[u8], settings: &[u8]) -> io::Result<()> {
        // SAFETY: 指针/长度匹配；空 settings 时指针可为任意非空地址，这里用空切片指针。
        let ret = unsafe {
            ffi::SSL_add_application_settings(
                self.0.as_ptr(),
                proto.as_ptr(),
                proto.len(),
                settings.as_ptr(),
                settings.len(),
            )
        };
        if ret == 1 { Ok(()) } else { Err(ssl_error()) }
    }

    pub fn set_alps_use_new_codepoint(&mut self, use_new: bool) {
        // SAFETY: self.0 有效。
        unsafe { ffi::SSL_set_alps_use_new_codepoint(self.0.as_ptr(), c_int::from(use_new)) };
    }

    pub fn set_group_ids(&mut self, groups: &[u16]) -> io::Result<()> {
        // SAFETY: groups 指针/长度匹配。
        let ret =
            unsafe { ffi::SSL_set1_group_ids(self.0.as_ptr(), groups.as_ptr(), groups.len()) };
        if ret == 1 { Ok(()) } else { Err(ssl_error()) }
    }

    pub fn set_client_key_shares(&mut self, shares: &[u16]) -> io::Result<()> {
        // SAFETY: shares 指针/长度匹配。
        let ret = unsafe {
            ffi::SSL_set1_client_key_shares(self.0.as_ptr(), shares.as_ptr(), shares.len())
        };
        if ret == 1 { Ok(()) } else { Err(ssl_error()) }
    }

    pub fn set_verify_algorithm_prefs(&mut self, prefs: &[u16]) -> io::Result<()> {
        // SAFETY: prefs 指针/长度匹配。
        let ret = unsafe {
            ffi::SSL_set_verify_algorithm_prefs(self.0.as_ptr(), prefs.as_ptr(), prefs.len())
        };
        if ret == 1 { Ok(()) } else { Err(ssl_error()) }
    }

    pub fn set_permute_extensions(&mut self, enabled: bool) {
        // SAFETY: self.0 有效。
        unsafe { ffi::SSL_set_permute_extensions(self.0.as_ptr(), c_int::from(enabled)) };
    }

    pub fn set_renegotiate_explicit(&mut self) {
        // SAFETY: self.0 有效；枚举值语义见 BoringSSL ssl.h。
        unsafe { ffi::SSL_set_renegotiate_mode(self.0.as_ptr(), SSL_RENEGOTIATE_EXPLICIT) };
    }

    pub fn enable_signed_cert_timestamps(&mut self) {
        // SAFETY: self.0 有效。
        unsafe { ffi::SSL_enable_signed_cert_timestamps(self.0.as_ptr()) };
    }

    pub fn enable_ocsp_stapling(&mut self) {
        // SAFETY: self.0 有效。
        unsafe { ffi::SSL_enable_ocsp_stapling(self.0.as_ptr()) };
    }

    pub fn set_enable_ech_grease(&mut self, enable: bool) {
        // SAFETY: self.0 有效。
        unsafe { ffi::SSL_set_enable_ech_grease(self.0.as_ptr(), c_int::from(enable)) };
    }

    pub fn set_ech_config_list(&mut self, list: &[u8]) -> io::Result<()> {
        // SAFETY: list 指针/长度匹配。
        let ret =
            unsafe { ffi::SSL_set1_ech_config_list(self.0.as_ptr(), list.as_ptr(), list.len()) };
        if ret == 1 { Ok(()) } else { Err(ssl_error()) }
    }

    pub fn set_reject_unusable_ech_config(&mut self, enable: bool) {
        // SAFETY: self.0 有效。
        unsafe { ffi::SSL_set_reject_unusable_ech_config(self.0.as_ptr(), c_int::from(enable)) };
    }

    pub fn set_requested_trust_anchors(&mut self, ids: &[u8]) -> io::Result<()> {
        // SAFETY: ids 指针/长度匹配。
        let ret = unsafe {
            ffi::SSL_set1_requested_trust_anchors(self.0.as_ptr(), ids.as_ptr(), ids.len())
        };
        if ret == 1 { Ok(()) } else { Err(ssl_error()) }
    }

    /// 标记为客户端并进入握手状态（必须在第一个 SSL_do_handshake 前调用）。
    pub fn set_connect_state(&mut self) {
        // SAFETY: self.0 有效；BoringSSL 约定客户端调用。
        unsafe { ffi::SSL_set_connect_state(self.0.as_ptr()) };
    }

    /// 推进握手；返回 SSL_do_handshake 原始返回值（1 表示完成）。
    pub fn do_handshake(&mut self) -> c_int {
        // SAFETY: self.0 有效。
        unsafe { ffi::SSL_do_handshake(self.0.as_ptr()) }
    }

    pub fn get_error(&self, ret: c_int) -> c_int {
        // SAFETY: 必须紧跟在失败的 SSL_* 调用之后调用。
        unsafe { ffi::SSL_get_error(self.0.as_ptr(), ret) }
    }

    pub fn read(&mut self, buf: &mut [u8]) -> c_int {
        let len = c_int::try_from(buf.len()).unwrap_or(c_int::MAX);
        // SAFETY: buf 指针/长度匹配。
        unsafe { ffi::SSL_read(self.0.as_ptr(), buf.as_mut_ptr().cast(), len) }
    }

    pub fn write(&mut self, buf: &[u8]) -> c_int {
        let len = c_int::try_from(buf.len()).unwrap_or(c_int::MAX);
        // SAFETY: buf 指针/长度匹配。
        unsafe { ffi::SSL_write(self.0.as_ptr(), buf.as_ptr().cast(), len) }
    }

    pub fn shutdown(&mut self) -> c_int {
        // SAFETY: self.0 有效。
        unsafe { ffi::SSL_shutdown(self.0.as_ptr()) }
    }

    pub fn alpn_selected(&self) -> Option<Vec<u8>> {
        let mut data = std::ptr::null();
        let mut len: c_uint = 0;
        // SAFETY: 输出指针有效；返回的 data 指向 SSL 内部，需立即复制。
        unsafe { ffi::SSL_get0_alpn_selected(self.0.as_ptr(), &mut data, &mut len) };
        if data.is_null() || len == 0 {
            return None;
        }
        // SAFETY: BoringSSL 保证 data/len 描述有效切片，生命周期至下次调用。
        Some(unsafe { std::slice::from_raw_parts(data, len as usize) }.to_vec())
    }

    pub fn ech_accepted(&self) -> bool {
        // SAFETY: self.0 有效。
        unsafe { ffi::SSL_ech_accepted(self.0.as_ptr()) == 1 }
    }

    /// 服务端 ECH 拒绝后的重试配置列表。
    ///
    /// 只能在握手以 `SSL_R_ECH_REJECTED` 失败后调用；其他时机 BoringSSL
    /// 会返回不可解析的占位值（见 ssl.h `SSL_get0_ech_retry_configs`）。
    pub fn ech_retry_configs(&self) -> Vec<u8> {
        let mut data = std::ptr::null();
        let mut len = 0usize;
        // SAFETY: 输出指针有效；内部缓冲立即复制。
        unsafe { ffi::SSL_get0_ech_retry_configs(self.0.as_ptr(), &mut data, &mut len) };
        copy_borrowed(data, len)
    }

    pub fn ocsp_response(&self) -> Vec<u8> {
        let mut data = std::ptr::null();
        let mut len = 0usize;
        // SAFETY: 同上。
        unsafe { ffi::SSL_get0_ocsp_response(self.0.as_ptr(), &mut data, &mut len) };
        copy_borrowed(data, len)
    }

    pub fn signed_cert_timestamp_list(&self) -> Vec<u8> {
        let mut data = std::ptr::null();
        let mut len = 0usize;
        // SAFETY: 同上。
        unsafe { ffi::SSL_get0_signed_cert_timestamp_list(self.0.as_ptr(), &mut data, &mut len) };
        copy_borrowed(data, len)
    }

    /// 对端证书链（DER，叶证书在前）；未验证、按发送顺序。
    pub fn peer_certificates(&self) -> Vec<Vec<u8>> {
        // SAFETY: self.0 有效。
        let stack = unsafe { ffi::SSL_get0_peer_certificates(self.0.as_ptr()) };
        if stack.is_null() {
            return Vec::new();
        }
        // SAFETY: stack 为 BoringSSL 所有的 STACK_OF(CRYPTO_BUFFER)。
        let count = unsafe { ffi::OPENSSL_sk_num(stack) };
        let mut certs = Vec::with_capacity(count);
        for index in 0..count {
            // SAFETY: index < count；返回 CRYPTO_BUFFER 指针。
            let buffer =
                unsafe { ffi::OPENSSL_sk_value(stack, index) } as *const CryptoBufferOpaque;
            if buffer.is_null() {
                continue;
            }
            // SAFETY: buffer 有效。
            let (data, len) = unsafe {
                (
                    ffi::CRYPTO_BUFFER_data(buffer),
                    ffi::CRYPTO_BUFFER_len(buffer),
                )
            };
            let bytes = copy_borrowed(data, len);
            if !bytes.is_empty() {
                certs.push(bytes);
            }
        }
        certs
    }
}

impl Drop for Ssl {
    fn drop(&mut self) {
        // SAFETY: 唯一所有者；SSL_free 同时释放 set_bio 移交的 BIO。
        unsafe { ffi::SSL_free(self.0.as_ptr()) };
    }
}

// SAFETY: SSL 对象按所有权在单线程/单任务上使用，Send 表示可迁移所有权；
// 不实现 Sync（禁止并发访问同一 SSL）。
unsafe impl Send for Ssl {}

fn copy_borrowed(data: *const u8, len: usize) -> Vec<u8> {
    if data.is_null() || len == 0 {
        return Vec::new();
    }
    // SAFETY: BoringSSL 保证 data/len 描述有效切片，调用方立即复制。
    unsafe { std::slice::from_raw_parts(data, len) }.to_vec()
}

/// 拥有的 memory BIO。
pub struct Bio(NonNull<BioOpaque>);

impl Bio {
    pub fn new_mem() -> io::Result<Self> {
        // SAFETY: BIO_s_mem 返回静态 method。
        let method = unsafe { ffi::BIO_s_mem() };
        // SAFETY: method 有效；返回 NULL 代表分配失败。
        let bio = unsafe { ffi::BIO_new(method) };
        NonNull::new(bio).map(Self).ok_or_else(ssl_error)
    }

    fn into_ptr(self) -> NonNull<BioOpaque> {
        let this = std::mem::ManuallyDrop::new(self);
        this.0
    }
}

impl Drop for Bio {
    fn drop(&mut self) {
        // SAFETY: 唯一所有者。
        unsafe { ffi::BIO_free(self.0.as_ptr()) };
    }
}

/// 始终返回 ok 的证书验证回调；真正的链+主机名验证由上层在握手后完成。
///
/// # Safety
/// 由 BoringSSL 调用；参数按约定有效，函数不解引用指针。
unsafe extern "C" fn accept_all_verify_cb(_ssl: *mut SslOpaque, _out_alert: *mut u8) -> c_int {
    0
}

/// BoringSSL 压缩证书解压后的默认上限：`SSL_MAX_CERT_LIST_DEFAULT`（100 KiB，
/// 见 ssl.h:5407-5423）。BoringSSL 在调用解压回调前也会拒绝
/// `uncompressed_len > ssl->max_cert_list`；本回调再以该默认值兜底，
/// 保证即使被直接调用也不会按对端声明的超大长度分配/解压。
const MAX_CERT_UNCOMPRESSED_LEN: usize = 100 * 1024;

// 编译期断言：与 BoringSSL `SSL_MAX_CERT_LIST_DEFAULT`（ssl.h:5407）保持一致。
const _: () = assert!(MAX_CERT_UNCOMPRESSED_LEN == 100 * 1024);

/// 有界输出：任何超出对端声明长度的解压输出立即失败。
struct BoundedWriter {
    buffer: Vec<u8>,
    limit: usize,
}

impl std::io::Write for BoundedWriter {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if self.buffer.len().saturating_add(data.len()) > self.limit {
            return Err(io::Error::other(
                "brotli output exceeds declared uncompressed_len",
            ));
        }
        self.buffer.extend_from_slice(data);
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// brotli 证书解压回调；解压结果必须恰好为 `uncompressed_len` 字节。
///
/// 与 Chromium `net/ssl/cert_compression.cc` 的“精确长度输出缓冲”等价：
/// 先检查声明长度上限，再用有界写入器解压；解压器写出超过声明长度的数据
/// 会得到 `io::Error` 并立即中止，不会产生无界内存分配。
///
/// # Safety
/// 由 BoringSSL 调用：`out` 必须写出新的 CRYPTO_BUFFER 所有权；
/// `input`/`input_len` 由 BoringSSL 保证有效。
unsafe extern "C" fn brotli_decompress_cb(
    _ssl: *mut SslOpaque,
    out: *mut *mut CryptoBufferOpaque,
    uncompressed_len: usize,
    input: *const u8,
    input_len: usize,
) -> c_int {
    if out.is_null() || input.is_null() || uncompressed_len > MAX_CERT_UNCOMPRESSED_LEN {
        return 0;
    }
    // SAFETY: 调用约定保证 input/input_len 有效。
    let input = unsafe { std::slice::from_raw_parts(input, input_len) };
    let mut writer = BoundedWriter {
        buffer: Vec::with_capacity(uncompressed_len),
        limit: uncompressed_len,
    };
    if brotli_decompressor::BrotliDecompress(&mut std::io::Cursor::new(input), &mut writer).is_err()
        || writer.buffer.len() != uncompressed_len
    {
        return 0;
    }
    // SAFETY: CRYPTO_BUFFER_new 复制输入数据；pool 为 NULL 表示独立分配。
    let buffer = unsafe {
        ffi::CRYPTO_BUFFER_new(
            writer.buffer.as_ptr(),
            writer.buffer.len(),
            std::ptr::null_mut(),
        )
    };
    if buffer.is_null() {
        return 0;
    }
    // SAFETY: out 非空；写出所有权。
    unsafe { *out = buffer };
    BROTLI_DECOMPRESSIONS.fetch_add(1, Ordering::Relaxed);
    1
}

#[cfg(test)]
mod tests {
    use super::*;

    /// brotli("phase2 compressed certificate test payload")，由 Python brotli 生成。
    const COMPRESSED: &[u8] = &[
        0x1b, 0x29, 0x00, 0xf8, 0x1d, 0xa9, 0x53, 0x9f, 0xbb, 0x71, 0x0d, 0x52, 0x06, 0x47, 0xa7,
        0x65, 0xc8, 0xe6, 0xf2, 0x54, 0x58, 0x59, 0x42, 0xa3, 0xcb, 0x20, 0xcd, 0x09, 0x2f, 0xef,
        0x74, 0x24, 0x45, 0x18, 0x74, 0x35, 0xcb, 0xde, 0x64, 0x00,
    ];
    const PLAINTEXT: &[u8] = b"phase2 compressed certificate test payload";

    /// brotli(1 MiB of zeros) = 14 字节，用于压缩炸弹负例。
    const COMPRESSED_BOMB: &[u8] = &[
        0x5b, 0xff, 0xff, 0x8f, 0x7f, 0x02, 0x20, 0x1e, 0x0b, 0x04, 0x72, 0xef, 0x1f, 0x00,
    ];

    #[test]
    fn brotli_decompression_callback_round_trips() {
        let before = brotli_decompression_count();
        let mut out = std::ptr::null_mut();
        // SAFETY: 参数由测试构造且有效；out 指向本栈变量。
        let ret = unsafe {
            brotli_decompress_cb(
                std::ptr::null_mut(),
                &mut out,
                PLAINTEXT.len(),
                COMPRESSED.as_ptr(),
                COMPRESSED.len(),
            )
        };
        assert_eq!(ret, 1, "callback must accept valid brotli");
        assert!(!out.is_null());
        assert_eq!(brotli_decompression_count(), before + 1);
        // SAFETY: 回调成功时 out 为新的 CRYPTO_BUFFER 所有权。
        let decoded = unsafe {
            std::slice::from_raw_parts(ffi::CRYPTO_BUFFER_data(out), ffi::CRYPTO_BUFFER_len(out))
        };
        assert_eq!(decoded, PLAINTEXT);
        // SAFETY: 所有权交回 BoringSSL 释放。
        unsafe { ffi::CRYPTO_BUFFER_free(out) };
    }

    #[test]
    fn brotli_decompression_callback_rejects_bad_input() {
        let garbage = [0u8; 8];
        let mut out = std::ptr::null_mut();
        // SAFETY: 同上；输入为垃圾数据。
        let ret = unsafe {
            brotli_decompress_cb(
                std::ptr::null_mut(),
                &mut out,
                16,
                garbage.as_ptr(),
                garbage.len(),
            )
        };
        assert_eq!(ret, 0, "garbage input must be rejected");
        assert!(out.is_null());

        // 有效压缩流但长度不符也必须拒绝。
        // SAFETY: 同上；uncompressed_len 故意错误。
        let ret = unsafe {
            brotli_decompress_cb(
                std::ptr::null_mut(),
                &mut out,
                PLAINTEXT.len() + 1,
                COMPRESSED.as_ptr(),
                COMPRESSED.len(),
            )
        };
        assert_eq!(ret, 0, "length mismatch must be rejected");
        assert!(out.is_null());
    }

    #[test]
    fn brotli_decompression_callback_rejects_output_bomb() {
        let mut out = std::ptr::null_mut();
        // 14 字节输入可解出 1 MiB；声明仅 1 KiB，有界写入器必须立即失败。
        // SAFETY: 参数由测试构造且有效；out 指向本栈变量。
        let ret = unsafe {
            brotli_decompress_cb(
                std::ptr::null_mut(),
                &mut out,
                1024,
                COMPRESSED_BOMB.as_ptr(),
                COMPRESSED_BOMB.len(),
            )
        };
        assert_eq!(ret, 0, "output beyond declared length must be rejected");
        assert!(out.is_null());

        // 声明长度超过 BoringSSL 默认证书上限时必须不启动解压。
        // SAFETY: 同上。
        let ret = unsafe {
            brotli_decompress_cb(
                std::ptr::null_mut(),
                &mut out,
                MAX_CERT_UNCOMPRESSED_LEN + 1,
                COMPRESSED_BOMB.as_ptr(),
                COMPRESSED_BOMB.len(),
            )
        };
        assert_eq!(ret, 0, "declared length above cap must be rejected");
        assert!(out.is_null());
    }
}
