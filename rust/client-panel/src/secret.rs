//! 凭据存储（keyring-rs 跨平台，对齐 C# SecretStore 语义）。
//!
//! 存 email+password（不存 JWT）；Windows 凭据管理器 / Linux Secret Service /
//! macOS·iOS Keychain 各走原生后端。Android 需后续启用 android-native feature。
//! 同用户进程等价信任是平台边界；系统级凭据库提供静态加密。

use keyring::Entry;
use serde::{Deserialize, Serialize};

use crate::config::CREDENTIAL_SERVICE;
use crate::error::{Error, Result};

/// keyring entry 的固定用户名（凭据以 JSON blob 存于 password 字段）。
const ENTRY_USER: &str = "panel-credential";

/// 凭据 blob（仅 email+password）。
#[derive(Debug, Serialize, Deserialize)]
struct CredentialBlob {
    email: String,
    password: String,
}

/// 打开凭据条目；系统没有可用凭据后端时返回 `None`（这是环境缺失，不是错误）。
///
/// 企业镜像/精简系统上常见：`Entry::new` 直接返回 `NoDefaultStore`。若当成
/// 真实错误抛出，用户会看到「凭据库: ...」，而实际上只是「这台机器没有
/// 凭据管理器，记住密码不可用」——登录本身完全不受影响。
fn entry() -> Result<Option<Entry>> {
    match Entry::new(CREDENTIAL_SERVICE, ENTRY_USER) {
        Ok(entry) => Ok(Some(entry)),
        Err(keyring::Error::NoDefaultStore) => Ok(None),
        Err(err) => Err(Error::Keyring(err.to_string())),
    }
}

/// 保存凭据（记住密码=开时调用）。
pub fn save(email: &str, password: &str) -> Result<()> {
    let blob = serde_json::to_string(&CredentialBlob {
        email: email.to_string(),
        password: password.to_string(),
    })?;
    let Some(entry) = entry()? else {
        return Err(Error::Keyring("no credential store available".into()));
    };
    entry
        .set_password(&blob)
        .map_err(|e| Error::Keyring(e.to_string()))
}

/// 读取凭据；不存在、无凭据后端或解密失败返回 None。
pub fn load() -> Result<Option<(String, String)>> {
    let Some(entry) = entry()? else {
        return Ok(None);
    };
    let blob = match entry.get_password() {
        Ok(s) => s,
        Err(err) if is_no_entry(&err) => return Ok(None),
        Err(err) => return Err(Error::Keyring(err.to_string())),
    };
    match serde_json::from_str::<CredentialBlob>(&blob) {
        Ok(c) if !c.email.is_empty() => Ok(Some((c.email, c.password))),
        _ => Ok(None),
    }
}

/// 删除凭据（登出/清除时调用）；不存在或没有凭据后端都视为成功。
pub fn delete() -> Result<()> {
    let Some(entry) = entry()? else {
        return Ok(());
    };
    match entry.delete_credential() {
        Ok(()) => Ok(()),
        Err(err) if is_no_entry(&err) => Ok(()),
        Err(err) => Err(Error::Keyring(err.to_string())),
    }
}

/// 是否存在已保存凭据。
pub fn exists() -> Result<bool> {
    Ok(load()?.is_some())
}

/// 判断 keyring 错误是否为「条目不存在」。
///
/// 直接匹配枚举变体，不匹配 `Debug` 字符串：keyring 升级改了 Debug 格式时，
/// 字符串匹配会静默失效——`load()` 把「没存过」当成真实错误抛给登录页，
/// 用户看到「凭据库: ...」却不知道这条本来可以忽略。
fn is_no_entry(err: &keyring::Error) -> bool {
    matches!(err, keyring::Error::NoEntry)
}
