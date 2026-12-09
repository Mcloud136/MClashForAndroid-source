//! Android update manifest v2: canonicalization + Ed25519 verification.
//!
//! Canonical form (design §2, length-prefixed fields):
//! `mclash-android-update-v2\n`
//! + u32be(schema=2)
//! + lp32(package) + lp32(version) + lp32(abi_csv)
//! + u64be(versionCode) + u64be(minSdk) + u64be(size) + u64be(rollbackGuard)
//! + u32be(2) + lp32(url1) + lp32(url2)
//! + lp32(sha256) + lp32(keyId) + lp32(notes)
//!
//! All integers big-endian; lp32 = 4-byte big-endian length + UTF-8 bytes.
//! `signature` is excluded. `notes` has CR/LF removed. `abi_csv` is the subset
//! of [arm64-v8a, x86_64] in that fixed order, lower-case, comma separated.

use jni::JNIEnv;
use jni::objects::{JObject, JByteArray, JString};
use jni::sys::jstring;
use ring::signature::{ED25519, UnparsedPublicKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fmt;
use url::Url;

pub const DOMAIN: &[u8] = b"mclash-android-update-v2\n";
pub const EXPECTED_PACKAGE: &str = "cn.mcloud.mclash";
pub const SUPPORTED_SCHEMA: u32 = 2;
pub const MAX_MANIFEST_BYTES: usize = 64 * 1024;
pub const MAX_APK_BYTES: u64 = 200 * 1024 * 1024;
const ABI_ORDER: [&str; 2] = ["arm64-v8a", "x86_64"];

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Manifest {
    pub schema: u32,
    #[serde(rename = "package")]
    pub package: String,
    pub version: String,
    #[serde(rename = "versionCode")]
    pub version_code: u64,
    #[serde(rename = "minSdk")]
    pub min_sdk: u32,
    pub abi: Vec<String>,
    pub sha256: String,
    pub size: u64,
    pub urls: Vec<String>,
    pub notes: String,
    #[serde(rename = "rollbackGuard")]
    pub rollback_guard: u64,
    #[serde(rename = "keyId")]
    pub key_id: String,
    pub signature: String,
}

#[derive(Debug, Clone)]
pub struct VerifyError {
    pub code: &'static str,
    pub message: String,
}

impl VerifyError {
    fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self { code, message: message.into() }
    }
}

impl fmt::Display for VerifyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

impl std::error::Error for VerifyError {}

pub fn canonical_bytes(manifest: &Manifest) -> Result<Vec<u8>, VerifyError> {
    let abi = canonical_abi_csv(&manifest.abi)?;
    let notes = strip_notes(&manifest.notes);
    let mut out = Vec::with_capacity(512);
    out.extend_from_slice(DOMAIN);
    out.extend_from_slice(&manifest.schema.to_be_bytes());
    push_lp(&mut out, manifest.package.as_bytes());
    push_lp(&mut out, manifest.version.as_bytes());
    push_lp(&mut out, abi.as_bytes());
    out.extend_from_slice(&manifest.version_code.to_be_bytes());
    out.extend_from_slice(&(manifest.min_sdk as u64).to_be_bytes());
    out.extend_from_slice(&manifest.size.to_be_bytes());
    out.extend_from_slice(&manifest.rollback_guard.to_be_bytes());
    out.extend_from_slice(&(manifest.urls.len() as u32).to_be_bytes());
    for url in &manifest.urls {
        push_lp(&mut out, url.as_bytes());
    }
    push_lp(&mut out, manifest.sha256.as_bytes());
    push_lp(&mut out, manifest.key_id.as_bytes());
    push_lp(&mut out, notes.as_bytes());
    Ok(out)
}

fn push_lp(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
    out.extend_from_slice(bytes);
}

pub fn strip_notes(notes: &str) -> String {
    notes.chars().filter(|c| *c != '\r' && *c != '\n').collect()
}

fn canonical_abi_csv(abi: &[String]) -> Result<String, VerifyError> {
    if abi.is_empty() || abi.len() > ABI_ORDER.len() {
        return Err(VerifyError::new("abi", "abi 数量必须为 1 或 2"));
    }
    for item in abi {
        if !ABI_ORDER.contains(&item.as_str()) {
            return Err(VerifyError::new("abi", "不支持的 ABI"));
        }
    }
    let mut unique: Vec<&str> = abi.iter().map(String::as_str).collect();
    unique.sort_unstable();
    unique.dedup();
    if unique.len() != abi.len() {
        return Err(VerifyError::new("abi", "ABI 重复"));
    }
    let mut seen: Vec<&str> = Vec::new();
    for want in ABI_ORDER {
        if abi.iter().any(|item| item == want) {
            seen.push(want);
        }
    }
    Ok(seen.join(","))
}

fn is_lower_hex(value: &str, len: usize) -> bool {
    value.len() == len
        && value.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn hex_decode(value: &str) -> Option<Vec<u8>> {
    if value.len() % 2 != 0 || !value.is_ascii() {
        return None;
    }
    let mut out = Vec::with_capacity(value.len() / 2);
    let bytes = value.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let hi = hex_val(bytes[i])?;
        let lo = hex_val(bytes[i + 1])?;
        out.push((hi << 4) | lo);
        i += 2;
    }
    Some(out)
}

fn hex_val(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

fn validate_url(url: &str, first_source: bool) -> Result<(), VerifyError> {
    let parsed = Url::parse(url).map_err(|_| VerifyError::new("url", "URL 无法解析"))?;
    if parsed.scheme() != "https" {
        return Err(VerifyError::new("url", "URL 必须为 HTTPS"));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(VerifyError::new("url", "URL 不允许携带凭据"));
    }
    if parsed.fragment().is_some() {
        return Err(VerifyError::new("url", "URL 不允许 fragment"));
    }
    let host = parsed
        .host_str()
        .map(str::to_ascii_lowercase)
        .ok_or_else(|| VerifyError::new("url", "URL 缺少 host"))?;
    let allowed = if first_source {
        host == "gitee.com"
    } else {
        is_github_family_host(&host)
    };
    if !allowed {
        return Err(VerifyError::new("url", "URL host 不在白名单"));
    }
    Ok(())
}

pub fn is_github_family_host(host: &str) -> bool {
    matches!(
        host,
        "github.com" | "objects.githubusercontent.com" | "release-assets.githubusercontent.com"
    ) || (host.ends_with(".githubusercontent.com") && host.len() > ".githubusercontent.com".len())
}

pub fn verify_manifest(bytes: &[u8], pubkey_hex: &str) -> Result<Manifest, VerifyError> {
    if bytes.len() > MAX_MANIFEST_BYTES {
        return Err(VerifyError::new("too_large", "清单超过 64KB"));
    }
    let pubkey = hex_decode(pubkey_hex.trim())
        .filter(|value| value.len() == 32)
        .ok_or_else(|| VerifyError::new("bad_pubkey", "公钥必须是 32 字节 hex"))?;
    let manifest: Manifest =
        serde_json::from_slice(bytes).map_err(|_| VerifyError::new("bad_json", "清单 JSON 无效"))?;

    if manifest.schema != SUPPORTED_SCHEMA {
        return Err(VerifyError::new("schema", "不支持的清单 schema"));
    }
    if manifest.package != EXPECTED_PACKAGE {
        return Err(VerifyError::new("package", "清单 package 不符"));
    }
    if manifest.version.is_empty() || manifest.version.len() > 64 {
        return Err(VerifyError::new("field", "version 长度无效"));
    }
    if manifest.version_code == 0 {
        return Err(VerifyError::new("field", "versionCode 必须大于 0"));
    }
    if manifest.min_sdk == 0 || manifest.min_sdk > 1000 {
        return Err(VerifyError::new("field", "minSdk 无效"));
    }
    if manifest.size == 0 || manifest.size > MAX_APK_BYTES {
        return Err(VerifyError::new("field", "APK size 无效"));
    }
    if manifest.rollback_guard != manifest.version_code {
        return Err(VerifyError::new("field", "rollbackGuard 必须等于 versionCode (v1)"));
    }
    if !is_lower_hex(&manifest.sha256, 64) {
        return Err(VerifyError::new("field", "sha256 必须是 64 位小写 hex"));
    }
    let key_id = hex_encode(Sha256::digest(&pubkey).as_slice());
    if manifest.key_id != key_id {
        return Err(VerifyError::new("key_id", "keyId 与公钥不匹配"));
    }
    if manifest.urls.len() != 2 {
        return Err(VerifyError::new("url", "清单必须包含 2 个 URL"));
    }
    validate_url(&manifest.urls[0], true)?;
    validate_url(&manifest.urls[1], false)?;
    canonical_abi_csv(&manifest.abi)?;
    if strip_notes(&manifest.notes).chars().count() > 200 {
        return Err(VerifyError::new("notes", "notes 超过 200 字符"));
    }
    let signature = hex_decode(&manifest.signature)
        .filter(|value| value.len() == 64)
        .ok_or_else(|| VerifyError::new("bad_signature", "签名必须是 64 字节 hex"))?;
    let canonical = canonical_bytes(&manifest)?;
    UnparsedPublicKey::new(&ED25519, pubkey.as_slice())
        .verify(canonical.as_slice(), signature.as_slice())
        .map_err(|_| VerifyError::new("signature", "Ed25519 验签失败"))?;
    Ok(manifest)
}

pub fn verify_json(bytes: &[u8], pubkey_hex: &str) -> String {
    match verify_manifest(bytes, pubkey_hex) {
        Ok(manifest) => serde_json::json!({"ok": true, "manifest": manifest}).to_string(),
        Err(error) => serde_json::json!({
            "ok": false,
            "code": error.code,
            "message": error.message,
        })
        .to_string(),
    }
}

fn read_bytes(env: &mut JNIEnv, value: &JByteArray) -> Result<Vec<u8>, String> {
    let len = env.get_array_length(value).map_err(|e| e.to_string())? as usize;
    let mut buf = vec![0i8; len];
    env.get_byte_array_region(value, 0, &mut buf)
        .map_err(|e| e.to_string())?;
    Ok(buf.into_iter().map(|b| b as u8).collect())
}

fn read_string(env: &mut JNIEnv, value: &JString) -> Option<String> {
    env.get_string(value).ok().map(Into::into)
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_cn_mcloud_mclash_update_UpdateNative_nativeVerifyUpdateManifest(
    mut env: JNIEnv,
    _this: JObject,
    bytes: JByteArray,
    pubkey: JString,
) -> jstring {
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let data = match read_bytes(&mut env, &bytes) {
            Ok(data) => data,
            Err(_) => return "{\"ok\":false,\"code\":\"bad_input\",\"message\":\"读取清单失败\"}".to_owned(),
        };
        let pubkey = read_string(&mut env, &pubkey).unwrap_or_default();
        verify_json(&data, &pubkey)
    }))
    .unwrap_or_else(|_| "{\"ok\":false,\"code\":\"panic\",\"message\":\"验签内部错误\"}".to_owned());
    match env.new_string(result) {
        Ok(value) => value.into_raw(),
        Err(_) => std::ptr::null_mut(),
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_cn_mcloud_mclash_update_UpdateNative_nativeVersion(
    env: JNIEnv,
    _this: JObject,
) -> jstring {
    match env.new_string("0.1.0") {
        Ok(value) => value.into_raw(),
        Err(_) => std::ptr::null_mut(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::signature::KeyPair;

    // Fixed test-only vector (generated 2026-12-07 with Node WebCrypto Ed25519;
    // never used in shipping builds).
    const TEST_PUBKEY_HEX: &str = "95e7df1358ae2db45094884e8f8683f62fe7b9290d6811d683b289c5cf583f24";
    const TEST_KEY_ID: &str = "3adc29e12c4c52cd798a9e32252855c3f43ccc28351f78c8865955f32c561aa7";
    const TEST_CANONICAL_HEX: &str = "6d636c6173682d616e64726f69642d7570646174652d76320a0000000200000010636e2e6d636c6f75642e6d636c61736800000005312e302e300000001061726d36342d7638612c7838365f36340000000000002710000000000000001f0000000000bc614e0000000000002710000000020000005268747470733a2f2f67697465652e636f6d2f7778626e732f4d436c617368466f72416e64726f69642f72656c65617365732f646f776e6c6f61642f76312e302e302f4d436c6173682d312e302e302e61706b0000005768747470733a2f2f6769746875622e636f6d2f4d636c6f75643133362f4d436c617368466f72416e64726f69642f72656c65617365732f646f776e6c6f61642f76312e302e302f4d436c6173682d312e302e302e61706b00000040616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161610000004033616463323965313263346335326364373938613965333232353238353563336634336363633238333531663738633838363539353566333263353631616137000000225731206669786564207465737420766563746f72e7acace4ba8ce8a18c656e642020";
    const TEST_CANONICAL_SHA256: &str =
        "4f3afa1f96579cd49fa15fe942bbda3a34e7f932a9aa6fc1c06983ea02281e92";
    const TEST_MANIFEST_JSON: &str = r#"{"schema":2,"package":"cn.mcloud.mclash","version":"1.0.0","versionCode":10000,"minSdk":31,"abi":["arm64-v8a","x86_64"],"sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","size":12345678,"urls":["https://gitee.com/wxbns/MClashForAndroid/releases/download/v1.0.0/MClash-1.0.0.apk","https://github.com/Mcloud136/MClashForAndroid/releases/download/v1.0.0/MClash-1.0.0.apk"],"notes":"W1 fixed test vector\n第二行\r\nend  ","rollbackGuard":10000,"keyId":"3adc29e12c4c52cd798a9e32252855c3f43ccc28351f78c8865955f32c561aa7","signature":"762045af2de197cdc6156ffb8d8b4ce0869bb7b918042afe49854597c284b98258d16bac810e783731fc365361db2d5bfd977df489770c4b5992395ad37c8004"}"#;

    fn base_manifest() -> Manifest {
        verify_manifest(TEST_MANIFEST_JSON.as_bytes(), TEST_PUBKEY_HEX).expect("fixed vector")
    }

    /// Runtime test-only Ed25519 key (ring-generated; never leaves tests).
    struct TestSigner {
        key: ring::signature::Ed25519KeyPair,
        pubkey_hex: String,
        key_id: String,
    }

    fn test_signer() -> &'static TestSigner {
        static SIGNER: std::sync::OnceLock<TestSigner> = std::sync::OnceLock::new();
        SIGNER.get_or_init(|| {
            let rng = ring::rand::SystemRandom::new();
            let pkcs8 = ring::signature::Ed25519KeyPair::generate_pkcs8(&rng)
                .expect("generate test key");
            let key = ring::signature::Ed25519KeyPair::from_pkcs8(pkcs8.as_ref())
                .expect("test key");
            let pubkey_hex = hex_encode(key.public_key().as_ref());
            let key_id = hex_encode(Sha256::digest(key.public_key().as_ref()).as_slice());
            TestSigner { key, pubkey_hex, key_id }
        })
    }

    fn mutated(mutate: impl FnOnce(&mut Manifest)) -> Manifest {
        let mut manifest = base_manifest();
        manifest.signature.clear();
        mutate(&mut manifest);
        manifest
    }

    fn sign_manifest(mut manifest: Manifest) -> String {
        let signer = test_signer();
        manifest.key_id = signer.key_id.clone();
        let canonical = canonical_bytes(&manifest).expect("canonical");
        manifest.signature = hex_encode(signer.key.sign(canonical.as_slice()).as_ref());
        serde_json::to_string(&manifest).expect("json")
    }

    fn unsigned_manifest(mut manifest: Manifest) -> String {
        manifest.key_id = test_signer().key_id.clone();
        manifest.signature = "00".repeat(64);
        serde_json::to_string(&manifest).expect("json")
    }

    fn reparse_after(mutate: impl FnOnce(&mut Manifest)) -> String {
        sign_manifest(mutated(mutate))
    }

    fn unsigned_after(mutate: impl FnOnce(&mut Manifest)) -> String {
        unsigned_manifest(mutated(mutate))
    }

    fn expect_code(json: &str, code: &str) {
        let error = verify_manifest(json.as_bytes(), &test_signer().pubkey_hex)
            .expect_err("must fail");
        assert_eq!(error.code, code, "unexpected code: {}", error);
    }

    #[test]
    fn fixed_vector_verifies_and_matches_canonical() {
        let manifest = base_manifest();
        assert_eq!(manifest.key_id, TEST_KEY_ID);
        assert_eq!(manifest.notes, "W1 fixed test vector\n第二行\r\nend  ");
        let canonical = canonical_bytes(&manifest).expect("canonical");
        assert_eq!(hex_encode(&canonical), TEST_CANONICAL_HEX);
        assert_eq!(
            hex_encode(Sha256::digest(canonical.as_slice()).as_slice()),
            TEST_CANONICAL_SHA256
        );
    }

    #[test]
    fn wrong_key_is_rejected_by_key_id() {
        let other = "de8f9f3f26aec4a3e06b549d0be8b137bf28f351a61e7ff10c1a1333f2ddf733";
        let error = verify_manifest(TEST_MANIFEST_JSON.as_bytes(), other).expect_err("key id");
        assert_eq!(error.code, "key_id");
    }

    #[test]
    fn signature_mutation_is_rejected() {
        let mut manifest = base_manifest();
        manifest.signature = "00".repeat(64);
        let json = serde_json::to_string(&manifest).unwrap();
        let error = verify_manifest(json.as_bytes(), TEST_PUBKEY_HEX).expect_err("signature");
        assert_eq!(error.code, "signature");
    }

    #[test]
    fn schema_is_enforced() {
        let json = reparse_after(|m| m.schema = 3);
        expect_code(&json, "schema");
    }

    #[test]
    fn package_is_enforced() {
        let json = reparse_after(|m| m.package = "evil.package".into());
        expect_code(&json, "package");
    }

    #[test]
    fn urls_must_be_https_gitee_then_github() {
        let json = reparse_after(|m| {
            m.urls[0] = "http://gitee.com/x.apk".into();
        });
        expect_code(&json, "url");
        let json = reparse_after(|m| {
            m.urls[1] = "https://evil.example/x.apk".into();
        });
        expect_code(&json, "url");
        let json = reparse_after(|m| {
            m.urls.swap(0, 1);
        });
        expect_code(&json, "url");
        let json = reparse_after(|m| {
            m.urls.pop();
        });
        expect_code(&json, "url");
    }

    #[test]
    fn github_redirect_hosts_are_allowed() {
        let json = reparse_after(|m| {
            m.urls[1] = "https://release-assets.githubusercontent.com/x.apk".into();
        });
        verify_manifest(json.as_bytes(), &test_signer().pubkey_hex).expect("release-assets allowed");
        let json = reparse_after(|m| {
            m.urls[1] = "https://objects.githubusercontent.com/x.apk".into();
        });
        verify_manifest(json.as_bytes(), &test_signer().pubkey_hex).expect("objects allowed");
        let json = reparse_after(|m| {
            m.urls[1] = "https://sub.githubusercontent.com/x.apk".into();
        });
        verify_manifest(json.as_bytes(), &test_signer().pubkey_hex).expect("suffix allowed");
        let json = reparse_after(|m| {
            m.urls[1] = "https://githubusercontent.com.evil/x.apk".into();
        });
        expect_code(&json, "url");
    }

    #[test]
    fn abi_and_limits_are_enforced() {
        let json = unsigned_after(|m| m.abi = vec!["riscv64".into()]);
        expect_code(&json, "abi");
        let json = unsigned_after(|m| m.abi = vec!["arm64-v8a".into(), "arm64-v8a".into()]);
        expect_code(&json, "abi");
        let json = unsigned_after(|m| m.abi.clear());
        expect_code(&json, "abi");
        let json = reparse_after(|m| m.version_code = 0);
        expect_code(&json, "field");
        let json = reparse_after(|m| m.rollback_guard = 1);
        expect_code(&json, "field");
        let json = reparse_after(|m| m.size = 0);
        expect_code(&json, "field");
        let json = reparse_after(|m| m.sha256 = "A".repeat(64));
        expect_code(&json, "field");
        let json = reparse_after(|m| m.notes = "x".repeat(201));
        expect_code(&json, "notes");
    }

    #[test]
    fn invalid_json_and_garbage_pubkey_are_rejected() {
        expect_code("{not json", "bad_json");
        let error = verify_manifest(TEST_MANIFEST_JSON.as_bytes(), "zz").expect_err("pubkey");
        assert_eq!(error.code, "bad_pubkey");
    }

    #[test]
    fn oversized_manifest_is_rejected() {
        let big = vec![b' '; MAX_MANIFEST_BYTES + 1];
        let error = verify_manifest(big.as_slice(), TEST_PUBKEY_HEX).expect_err("too large");
        assert_eq!(error.code, "too_large");
    }

    #[test]
    fn notes_crlf_is_stripped_in_canonical() {
        let manifest = base_manifest();
        let canonical = canonical_bytes(&manifest).unwrap();
        let needle = "W1 fixed test vector第二行end  ".as_bytes();
        assert!(canonical.windows(needle.len()).any(|w| w == needle));
        assert!(!canonical.contains(&b'\r'));
        assert_eq!(canonical.iter().filter(|b| **b == b'\n').count(), 1);
    }

    #[test]
    fn canonical_abi_order_is_fixed() {
        let mut manifest = base_manifest();
        manifest.abi = vec!["x86_64".into(), "arm64-v8a".into()];
        let canonical = canonical_bytes(&manifest).unwrap();
        assert!(canonical.windows("arm64-v8a,x86_64".len())
            .any(|w| w == b"arm64-v8a,x86_64"));
    }

    #[test]
    fn verify_json_shape() {
        let ok = verify_json(TEST_MANIFEST_JSON.as_bytes(), TEST_PUBKEY_HEX);
        let json: serde_json::Value = serde_json::from_str(&ok).unwrap();
        assert_eq!(json["ok"], true);
        assert_eq!(json["manifest"]["versionCode"], 10000);
        let bad = verify_json(b"{", TEST_PUBKEY_HEX);
        let json: serde_json::Value = serde_json::from_str(&bad).unwrap();
        assert_eq!(json["ok"], false);
        assert_eq!(json["code"], "bad_json");
    }
}
