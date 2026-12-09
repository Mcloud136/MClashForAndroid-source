//! CI 清单签名/验签 CLI（复用 `mclash-update-verify` 的 canonical 与校验实现）。
//!
//! - canonical/字段校验唯一事实源：`rust/update-verify/src/lib.rs::canonical_bytes`；
//! - `UPDATE_SIGNING_KEY`（环境变量，不落参数）：32 字节 Ed25519 seed hex（64 hex）
//!   或 PKCS#8 DER hex（v1/v2 均可）；私钥必须与 `UPDATE_PUBLIC_KEY_HEX` 匹配；
//! - keyId = SHA-256(32B 原始公钥) 全小写 hex；签名 64 字节小写 hex；
//! - 签名后立即用同一公钥走 `verify_manifest` 自检，失败即非零退出；
//! - 不打印私钥；输出仅路径/版本/SHA-256/keyId 等公开字段。
//!
//! 用法：
//!   UPDATE_SIGNING_KEY=<hex> mclash-update-sign sign \
//!     --out updater/android/latest.json \
//!     --version 0.2.0 --version-code 200 --min-sdk 31 \
//!     --size <apk-bytes> --sha256 <apk-sha256> \
//!     --url-gitee <https://gitee.com/...apk> --url-github <https://github.com/...apk> \
//!     --notes "MClash Android 0.2.0" \
//!     --public-key-hex <UPDATE_PUBLIC_KEY_HEX> [--abi arm64-v8a,x86_64]
//!   mclash-update-sign verify --manifest updater/android/latest.json \
//!     --public-key-hex <hex> [--expect-version 0.2.0] [--expect-version-code 200] \
//!     [--expect-sha256 <hex>] [--expect-size <n>]
//!
//! 退出码：0 通过；2 用法；3 缺少/非法密钥；4 验签/字段/期望值不符。

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use mclash_update::{
    EXPECTED_PACKAGE, Manifest, SUPPORTED_SCHEMA, canonical_bytes, strip_notes, verify_manifest,
};
use ring::signature::{Ed25519KeyPair, KeyPair};
use sha2::{Digest, Sha256};

const DEFAULT_ABI_CSV: &str = "arm64-v8a,x86_64";
const DEFAULT_MANIFEST_PATH: &str = "updater/android/latest.json";
const SIGNING_KEY_ENV: &str = "UPDATE_SIGNING_KEY";
const PUBLIC_KEY_ENV: &str = "UPDATE_PUBLIC_KEY_HEX";

type CliError = (u8, String);

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err((code, message)) => {
            eprintln!("mclash-update-sign: FAIL: {message}");
            ExitCode::from(code)
        }
    }
}

fn run() -> Result<(), CliError> {
    let mut args = env::args().skip(1);
    let command = match args.next() {
        Some(value) => value,
        None => {
            print_usage();
            return Err((2, "缺少子命令".into()));
        }
    };
    let rest: Vec<String> = args.collect();
    match command.as_str() {
        "sign" => command_sign(&rest),
        "verify" => command_verify(&rest),
        "-h" | "--help" | "help" => {
            print_usage();
            Ok(())
        }
        other => Err((2, format!("未知子命令: {other}"))),
    }
}

fn print_usage() {
    eprintln!(
        "usage:\n  {SIGNING_KEY_ENV}=<hex> mclash-update-sign sign [--out PATH] --version V \\\n    --version-code N --min-sdk N --size N --sha256 HEX --url-gitee URL \\\n    --url-github URL --notes TEXT --public-key-hex HEX [--abi CSV]\n    (default --out = updater/android/latest.json)\n  mclash-update-sign verify --manifest PATH --public-key-hex HEX \\\n    [--expect-version V] [--expect-version-code N] [--expect-sha256 HEX] [--expect-size N]"
    );
}

fn take_options(args: &[String]) -> Result<Vec<(String, String)>, CliError> {
    let mut options = Vec::with_capacity(args.len() / 2);
    let mut index = 0;
    while index < args.len() {
        let key = &args[index];
        if !key.starts_with("--") {
            return Err((2, format!("无法识别的参数: {key}")));
        }
        let value = args
            .get(index + 1)
            .ok_or_else(|| (2, format!("缺少参数值: {key}")))?;
        options.push((key.clone(), value.clone()));
        index += 2;
    }
    Ok(options)
}

fn option<'a>(options: &'a [(String, String)], name: &str) -> Option<&'a str> {
    options
        .iter()
        .rev()
        .find(|(key, _)| key == name)
        .map(|(_, value)| value.as_str())
}

fn required<'a>(options: &'a [(String, String)], name: &str) -> Result<&'a str, CliError> {
    option(options, name).ok_or_else(|| (2, format!("缺少参数: {name}")))
}

fn parse_u64(options: &[(String, String)], name: &str) -> Result<u64, CliError> {
    let raw = required(options, name)?;
    raw.parse::<u64>()
        .map_err(|_| (2, format!("{name} 必须是整数")))
}

fn parse_u32(options: &[(String, String)], name: &str) -> Result<u32, CliError> {
    let raw = required(options, name)?;
    raw.parse::<u32>()
        .map_err(|_| (2, format!("{name} 必须是整数")))
}

struct SignRequest {
    out: PathBuf,
    version: String,
    version_code: u64,
    min_sdk: u32,
    size: u64,
    sha256: String,
    url_gitee: String,
    url_github: String,
    notes: String,
    abi: Vec<String>,
    public_key_hex: String,
}

fn command_sign(args: &[String]) -> Result<(), CliError> {
    let options = take_options(args)?;
    let signing_key = env::var(SIGNING_KEY_ENV).unwrap_or_default();
    if signing_key.trim().is_empty() {
        return Err((3, format!("{SIGNING_KEY_ENV} 未设置（值不会被打印）")));
    }
    let public_key_hex = option(&options, "--public-key-hex")
        .map(str::to_owned)
        .or_else(|| env::var(PUBLIC_KEY_ENV).ok())
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty())
        .ok_or_else(|| (3, format!("缺少 --public-key-hex / {PUBLIC_KEY_ENV}")))?;

    let abi_csv = option(&options, "--abi").unwrap_or(DEFAULT_ABI_CSV);
    let abi: Vec<String> = abi_csv
        .split(',')
        .map(str::trim)
        .filter(|item| !item.is_empty())
        .map(str::to_owned)
        .collect();

    let request = SignRequest {
        out: PathBuf::from(option(&options, "--out").unwrap_or(DEFAULT_MANIFEST_PATH)),
        version: required(&options, "--version")?.to_owned(),
        version_code: parse_u64(&options, "--version-code")?,
        min_sdk: parse_u32(&options, "--min-sdk")?,
        size: parse_u64(&options, "--size")?,
        sha256: required(&options, "--sha256")?.trim().to_ascii_lowercase(),
        url_gitee: required(&options, "--url-gitee")?.to_owned(),
        url_github: required(&options, "--url-github")?.to_owned(),
        notes: required(&options, "--notes")?.to_owned(),
        abi,
        public_key_hex,
    };

    let (manifest, json) = sign_manifest(&request, &signing_key)?;
    write_atomic(&request.out, &json)?;
    println!(
        "sign: OK out={} version={} versionCode={} minSdk={} abi={} sha256={} size={} keyId={} signature_len={}",
        request.out.display(),
        manifest.version,
        manifest.version_code,
        manifest.min_sdk,
        manifest.abi.join(","),
        manifest.sha256,
        manifest.size,
        manifest.key_id,
        manifest.signature.len() / 2
    );
    Ok(())
}

fn sign_manifest(
    request: &SignRequest,
    signing_key: &str,
) -> Result<(Manifest, Vec<u8>), CliError> {
    let public_key = decode_hex(&request.public_key_hex)
        .filter(|bytes| bytes.len() == 32)
        .ok_or_else(|| (3, "UPDATE_PUBLIC_KEY_HEX 必须是 32 字节 hex".to_owned()))?;
    let key_pair = keypair_from_secret(signing_key, &public_key)?;
    let key_id = hex_encode(Sha256::digest(public_key.as_slice()).as_slice());

    let unsigned = Manifest {
        schema: SUPPORTED_SCHEMA,
        package: EXPECTED_PACKAGE.to_owned(),
        version: request.version.clone(),
        version_code: request.version_code,
        min_sdk: request.min_sdk,
        abi: request.abi.clone(),
        sha256: request.sha256.clone(),
        size: request.size,
        urls: vec![request.url_gitee.clone(), request.url_github.clone()],
        notes: strip_notes(&request.notes),
        rollback_guard: request.version_code,
        key_id,
        signature: String::new(),
    };
    let canonical =
        canonical_bytes(&unsigned).map_err(|error| (4, format!("canonical: {error}")))?;
    let signature = hex_encode(key_pair.sign(canonical.as_slice()).as_ref());
    let manifest = Manifest {
        signature,
        ..unsigned
    };

    let mut json = serde_json::to_vec_pretty(&manifest)
        .map_err(|error| (4, format!("serialize manifest: {error}")))?;
    json.push(b'\n');
    // 自检：schema/package/URL 白名单/keyId/Ed25519 全部通过才落盘。
    verify_manifest(&json, &request.public_key_hex)
        .map_err(|error| (4, format!("signed manifest 自检失败: {error}")))?;
    Ok((manifest, json))
}

fn keypair_from_secret(
    secret: &str,
    expected_public_key: &[u8],
) -> Result<Ed25519KeyPair, CliError> {
    let trimmed = secret.trim();
    if trimmed.is_empty() {
        return Err((3, format!("{SIGNING_KEY_ENV} 为空")));
    }
    let compact: String = trimmed.chars().filter(|c| !c.is_whitespace()).collect();
    let bytes = decode_hex(&compact).ok_or_else(|| {
        (
            3,
            format!("{SIGNING_KEY_ENV} 必须是 hex（32B seed 或 PKCS#8 DER）"),
        )
    })?;
    let key_pair = if bytes.len() == 32 {
        Ed25519KeyPair::from_seed_and_public_key(&bytes, expected_public_key)
            .map_err(|_| (3, "seed 与 UPDATE_PUBLIC_KEY_HEX 不一致".to_owned()))?
    } else {
        Ed25519KeyPair::from_pkcs8_maybe_unchecked(&bytes)
            .map_err(|_| (3, "PKCS#8 私钥解析失败".to_owned()))?
    };
    if key_pair.public_key().as_ref() != expected_public_key {
        return Err((3, "签名私钥与 UPDATE_PUBLIC_KEY_HEX 不匹配".to_owned()));
    }
    Ok(key_pair)
}

fn command_verify(args: &[String]) -> Result<(), CliError> {
    let options = take_options(args)?;
    let manifest_path = required(&options, "--manifest")?;
    let public_key_hex = option(&options, "--public-key-hex")
        .map(str::to_owned)
        .or_else(|| env::var(PUBLIC_KEY_ENV).ok())
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty())
        .ok_or_else(|| (3, format!("缺少 --public-key-hex / {PUBLIC_KEY_ENV}")))?;

    let bytes = fs::read(manifest_path)
        .map_err(|error| (3, format!("读取清单失败 {manifest_path}: {error}")))?;
    let manifest = verify_manifest(&bytes, &public_key_hex)
        .map_err(|error| (4, format!("验签失败: {error}")))?;

    if let Some(expected) = option(&options, "--expect-version") {
        if manifest.version != expected {
            return Err((
                4,
                format!("version 不符: {} != {expected}", manifest.version),
            ));
        }
    }
    if let Some(expected) = option(&options, "--expect-version-code") {
        let expected: u64 = expected
            .parse()
            .map_err(|_| (2, "--expect-version-code 必须是整数".to_owned()))?;
        if manifest.version_code != expected {
            return Err((
                4,
                format!("versionCode 不符: {} != {expected}", manifest.version_code),
            ));
        }
    }
    if let Some(expected) = option(&options, "--expect-sha256") {
        if manifest.sha256 != expected.trim().to_ascii_lowercase() {
            return Err((4, format!("sha256 不符: {} != {expected}", manifest.sha256)));
        }
    }
    if let Some(expected) = option(&options, "--expect-size") {
        let expected: u64 = expected
            .parse()
            .map_err(|_| (2, "--expect-size 必须是整数".to_owned()))?;
        if manifest.size != expected {
            return Err((4, format!("size 不符: {} != {expected}", manifest.size)));
        }
    }

    println!(
        "verify: OK version={} versionCode={} minSdk={} abi={} sha256={} size={} rollbackGuard={} keyId={}",
        manifest.version,
        manifest.version_code,
        manifest.min_sdk,
        manifest.abi.join(","),
        manifest.sha256,
        manifest.size,
        manifest.rollback_guard,
        manifest.key_id
    );
    Ok(())
}

fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), CliError> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)
                .map_err(|error| (3, format!("创建目录失败 {}: {error}", parent.display())))?;
        }
    }
    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| (2, format!("非法输出路径: {}", path.display())))?;
    let temp = path.with_file_name(format!(".{file_name}.tmp-{}", std::process::id()));
    fs::write(&temp, bytes)
        .map_err(|error| (3, format!("写入临时清单失败 {}: {error}", temp.display())))?;
    if path.exists() {
        fs::remove_file(path)
            .map_err(|error| (3, format!("替换旧清单失败 {}: {error}", path.display())))?;
    }
    fs::rename(&temp, path).map_err(|error| {
        let _ = fs::remove_file(&temp);
        (3, format!("重命名清单失败 {}: {error}", path.display()))
    })
}

fn decode_hex(value: &str) -> Option<Vec<u8>> {
    if value.len() % 2 != 0 || !value.is_ascii() {
        return None;
    }
    let mut out = Vec::with_capacity(value.len() / 2);
    let bytes = value.as_bytes();
    let mut index = 0;
    while index < bytes.len() {
        let high = hex_value(bytes[index])?;
        let low = hex_value(bytes[index + 1])?;
        out.push((high << 4) | low);
        index += 2;
    }
    Some(out)
}

fn hex_value(byte: u8) -> Option<u8> {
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

#[cfg(test)]
mod tests {
    use super::*;
    use ring::rand::{SecureRandom, SystemRandom};

    fn ephemeral_seed() -> (String, String) {
        let rng = SystemRandom::new();
        let mut seed = [0u8; 32];
        rng.fill(&mut seed).expect("seed");
        let pair = Ed25519KeyPair::from_seed_unchecked(&seed).expect("key pair");
        (hex_encode(&seed), hex_encode(pair.public_key().as_ref()))
    }

    fn sample_request(public_key_hex: String) -> SignRequest {
        SignRequest {
            out: PathBuf::from("unused.json"),
            version: "0.2.0".to_owned(),
            version_code: 200,
            min_sdk: 31,
            size: 51_306_813,
            sha256: "2dfe10ad4f92b97d6d64eb9daf3e2015d3488fe7ec302a8a30f5c3b8530b76b0".to_owned(),
            url_gitee:
                "https://gitee.com/wxbns/MClashForAndroid/releases/download/v0.2.0/MClash-0.2.0.apk"
                    .to_owned(),
            url_github:
                "https://github.com/Mcloud136/MClashForAndroid/releases/download/v0.2.0/MClash-0.2.0.apk"
                    .to_owned(),
            notes: "MClash Android 0.2.0\r\n第二行".to_owned(),
            abi: vec!["arm64-v8a".to_owned(), "x86_64".to_owned()],
            public_key_hex,
        }
    }

    #[test]
    fn seed_sign_verify_roundtrip() {
        let (seed_hex, public_key_hex) = ephemeral_seed();
        let request = sample_request(public_key_hex.clone());
        let (manifest, json) = sign_manifest(&request, &seed_hex).expect("sign");
        assert_eq!(manifest.rollback_guard, 200);
        assert_eq!(manifest.notes, "MClash Android 0.2.0第二行");
        verify_manifest(&json, &public_key_hex).expect("verify");
    }

    #[test]
    fn pkcs8_sign_verify_roundtrip() {
        let rng = SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).expect("pkcs8");
        let public_key_hex = hex_encode(
            Ed25519KeyPair::from_pkcs8(pkcs8.as_ref())
                .expect("parse")
                .public_key()
                .as_ref(),
        );
        let request = sample_request(public_key_hex.clone());
        let (_, json) = sign_manifest(&request, &hex_encode(pkcs8.as_ref())).expect("sign");
        verify_manifest(&json, &public_key_hex).expect("verify");
    }

    #[test]
    fn mismatched_public_key_is_rejected() {
        let (seed_hex, _) = ephemeral_seed();
        let (_, other_public) = ephemeral_seed();
        let request = sample_request(other_public);
        assert!(sign_manifest(&request, &seed_hex).is_err());
    }

    #[test]
    fn tampered_manifest_is_rejected() {
        let (seed_hex, public_key_hex) = ephemeral_seed();
        let request = sample_request(public_key_hex.clone());
        let (_, json) = sign_manifest(&request, &seed_hex).expect("sign");
        let mut tampered: Manifest = serde_json::from_slice(&json).expect("parse");
        tampered.version_code = 201;
        tampered.rollback_guard = 201;
        let tampered = serde_json::to_vec(&tampered).expect("serialize");
        assert!(verify_manifest(&tampered, &public_key_hex).is_err());
    }

    #[test]
    fn hex_helpers_roundtrip() {
        let bytes = [0x00u8, 0x0f, 0xa5, 0xff];
        assert_eq!(decode_hex(&hex_encode(&bytes)).expect("decode"), bytes);
        assert!(decode_hex("abc").is_none());
        assert!(decode_hex("zz").is_none());
    }
}
