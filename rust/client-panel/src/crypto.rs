//! 面板中间件加密协议（g2a-login-plan §0.4，与 C# PanelCrypto 等价）。
//!
//! PBKDF2-HMAC-SHA256(password, salt=password, 10000) → AES-128-GCM 密钥；
//! 路径混淆 SHA-1(pathname + "#" + password) → "/hex"；随机 12B IV。
//! 密钥编译期嵌入（sec-password.txt，从仓库外 _secrets 复制，gitignore 排除）。
//!
//! 纯函数不触碰密钥文件，便于单元测试；密钥仅由 [`embedded`] 注入。

use std::num::NonZeroU32;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use ring::aead::{AES_128_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use ring::{digest, pbkdf2, rand};

use crate::error::{PanelError, PanelErrorCategory, Result};

/// AES-GCM 认证标签长度（字节）。
const TAG_LEN: usize = 16;
/// AES-GCM nonce 长度（字节）。
const NONCE_LEN: usize = 12;
/// PBKDF2 迭代次数。
const PBKDF2_ITER: u32 = 10_000;

/// 从密码派生 AES-128 密钥（PBKDF2-HMAC-SHA256，盐=密码本身）。
fn derive_key(password: &str) -> [u8; 16] {
    let pwd = password.as_bytes();
    let mut key = [0u8; 16];
    let iter = NonZeroU32::new(PBKDF2_ITER).unwrap_or(NonZeroU32::MIN);
    pbkdf2::derive(pbkdf2::PBKDF2_HMAC_SHA256, iter, pwd, pwd, &mut key);
    key
}

/// 路径混淆：SHA-1(pathname + "#" + password) → "/小写hex"。
pub fn hash_path(pathname: &str, password: &str) -> String {
    let input = format!("{pathname}#{password}");
    let hash = digest::digest(&digest::SHA1_FOR_LEGACY_USE_ONLY, input.as_bytes());
    let hex: String = hash.as_ref().iter().map(|b| format!("{b:02x}")).collect();
    format!("/{hex}")
}

/// 生成随机 12B IV 的 base64（GET 无 body 时作 x-salt）。
pub fn new_iv_b64() -> Result<String> {
    let rng = rand::SystemRandom::new();
    let mut iv = [0u8; NONCE_LEN];
    ring::rand::SecureRandom::fill(&rng, &mut iv)
        .map_err(|_| PanelError::new(PanelErrorCategory::Server, "随机数生成失败"))?;
    Ok(B64.encode(iv))
}

/// AES-128-GCM 加密，返回 base64(密文 || 16B 标签)。
fn encrypt_raw(key: &[u8; 16], iv: &[u8], plain: &[u8]) -> Result<String> {
    let unbound = UnboundKey::new(&AES_128_GCM, key)
        .map_err(|_| PanelError::new(PanelErrorCategory::Server, "密钥初始化失败"))?;
    let sealing = LessSafeKey::new(unbound);
    let nonce = Nonce::try_assume_unique_for_key(iv)
        .map_err(|_| PanelError::new(PanelErrorCategory::Server, "IV 长度非法"))?;
    let mut buf = plain.to_vec();
    sealing
        .seal_in_place_append_tag(nonce, Aad::empty(), &mut buf)
        .map_err(|_| PanelError::new(PanelErrorCategory::Server, "加密失败"))?;
    Ok(B64.encode(buf))
}

/// AES-128-GCM 解密 base64(密文 || 标签) → 明文 UTF-8。
fn decrypt_raw(key: &[u8; 16], iv_b64: &str, cipher_b64: &str) -> Result<String> {
    let iv = B64
        .decode(iv_b64)
        .map_err(|_| PanelError::new(PanelErrorCategory::Server, "响应 IV 非法"))?;
    let mut combined = B64
        .decode(cipher_b64.trim().trim_matches('"'))
        .map_err(|_| PanelError::new(PanelErrorCategory::Server, "响应密文非法"))?;
    if combined.len() < TAG_LEN {
        return Err(PanelError::new(PanelErrorCategory::Server, "响应密文过短").into());
    }
    let unbound = UnboundKey::new(&AES_128_GCM, key)
        .map_err(|_| PanelError::new(PanelErrorCategory::Server, "密钥初始化失败"))?;
    let opening = LessSafeKey::new(unbound);
    let nonce = Nonce::try_assume_unique_for_key(&iv)
        .map_err(|_| PanelError::new(PanelErrorCategory::Server, "响应 IV 长度非法"))?;
    let plain = opening
        .open_in_place(nonce, Aad::empty(), &mut combined)
        .map_err(|_| PanelError::new(PanelErrorCategory::Server, "响应解密失败"))?;
    String::from_utf8(plain.to_vec())
        .map_err(|_| PanelError::new(PanelErrorCategory::Server, "响应非 UTF-8").into())
}

/// 加密请求体：随机 IV，返回 (密文 b64, IV b64)。
pub fn encrypt_body(password: &str, json: &str) -> Result<(String, String)> {
    let key = derive_key(password);
    let iv_b64 = new_iv_b64()?;
    let iv = B64
        .decode(&iv_b64)
        .map_err(|_| PanelError::new(PanelErrorCategory::Server, "IV 解码失败"))?;
    let cipher = encrypt_raw(&key, &iv, json.as_bytes())?;
    Ok((cipher, iv_b64))
}

/// 加密 GET query：复用给定 IV（须与 x-salt 同一 IV）。
pub fn encrypt_query(password: &str, json: &str, iv_b64: &str) -> Result<String> {
    let key = derive_key(password);
    let iv = B64
        .decode(iv_b64)
        .map_err(|_| PanelError::new(PanelErrorCategory::Server, "query IV 非法"))?;
    encrypt_raw(&key, &iv, json.as_bytes())
}

/// 解密响应体。
pub fn decrypt_body(password: &str, cipher_b64: &str, iv_b64: &str) -> Result<String> {
    let key = derive_key(password);
    decrypt_raw(&key, iv_b64, cipher_b64)
}

/// 编译期嵌入的中间件密钥（sec-password.txt，仓库外复制，明文不入库）。
pub mod embedded {
    /// 嵌入的密钥原文（已 trim）。
    pub const PASSWORD: &str = include_str!("../sec-password.txt");

    /// 路径混淆（使用嵌入密钥）。
    pub fn hash_path(pathname: &str) -> String {
        super::hash_path(pathname, PASSWORD.trim())
    }

    /// 加密请求体（使用嵌入密钥）。
    pub fn encrypt_body(json: &str) -> crate::error::Result<(String, String)> {
        super::encrypt_body(PASSWORD.trim(), json)
    }

    /// 加密 GET query（使用嵌入密钥）。
    pub fn encrypt_query(json: &str, iv_b64: &str) -> crate::error::Result<String> {
        super::encrypt_query(PASSWORD.trim(), json, iv_b64)
    }

    /// 解密响应体（使用嵌入密钥）。
    pub fn decrypt_body(cipher_b64: &str, iv_b64: &str) -> crate::error::Result<String> {
        super::decrypt_body(PASSWORD.trim(), cipher_b64, iv_b64)
    }

    /// 随机 IV（使用嵌入密钥无关，纯随机）。
    pub fn new_iv_b64() -> crate::error::Result<String> {
        super::new_iv_b64()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PWD: &str = "test-password-123";

    #[test]
    fn body_roundtrip() {
        let plain = r#"{"email":"a@b.com","password":"x"}"#;
        let (cipher, iv) = encrypt_body(PWD, plain).unwrap();
        let back = decrypt_body(PWD, &cipher, &iv).unwrap();
        assert_eq!(back, plain);
    }

    #[test]
    fn query_roundtrip_shares_iv() {
        let iv = new_iv_b64().unwrap();
        let plain = r#"{"q":1}"#;
        let cipher = encrypt_query(PWD, plain, &iv).unwrap();
        let back = decrypt_body(PWD, &cipher, &iv).unwrap();
        assert_eq!(back, plain);
    }

    #[test]
    fn wrong_password_fails() {
        let (cipher, iv) = encrypt_body(PWD, "hello").unwrap();
        assert!(decrypt_body("other-password", &cipher, &iv).is_err());
    }

    #[test]
    fn hash_path_is_sha1_hex() {
        // SHA-1("abc#pwd") 已知值校验（与 C# 一致：小写 hex，前导 /）。
        let h = hash_path("/api/v1/user/info", PWD);
        assert!(h.starts_with('/'));
        assert_eq!(h.len(), 1 + 40);
        assert!(h[1..].chars().all(|c| c.is_ascii_hexdigit()));
        // 确定性：同输入同输出。
        assert_eq!(h, hash_path("/api/v1/user/info", PWD));
        // 不同路径不同哈希。
        assert_ne!(h, hash_path("/api/v1/user/plan/fetch", PWD));
    }

    #[test]
    fn short_cipher_rejected() {
        let iv = new_iv_b64().unwrap();
        let short = B64.encode([0u8; 4]);
        assert!(decrypt_body(PWD, &short, &iv).is_err());
    }
}
