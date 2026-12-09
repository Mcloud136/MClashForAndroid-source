//! 订阅拉取与配置热重载。
//!
//! 设计原则：
//! - **先构建、后替换**：新配置解析/校验失败时保留现有路由器，绝不因一次
//!   网络抖动或格式错误导致断网；
//! - **内容哈希去重**：订阅内容没变就不重建（大规则集重建约 95 ms）；
//! - **原子替换**：通过 [`AppContext`] 的 `ArcSwap` 无锁切换，读路径无锁；
//! - **支持本地文件与 HTTP(S)**：HTTP 实现位于 `crate::fetch`，
//!   与 sidecar 共用一份；Rust 侧不引入 YAML 依赖，订阅需为
//!   `script/clash2profile.py` 产出的 JSON profile。

use std::{
    collections::hash_map::DefaultHasher,
    hash::{Hash, Hasher},
    path::PathBuf,
    sync::Arc,
    time::Duration,
};

use anyhow::{Context, Result};
use tokio::time::interval;

use crate::{
    capability::SecretInput, context::AppContext, geo::GeoData, profile::Profile, router::Router,
};

/// 配置来源。
#[derive(Debug, Clone)]
pub enum Source {
    /// 本地 JSON profile 文件。
    File(PathBuf),
    /// 远程订阅地址（返回 JSON profile）。
    Url(String),
}

/// 定时重载规格。
#[derive(Debug, Clone)]
pub struct ReloadSpec {
    pub source: Source,
    pub interval: Duration,
}

/// 计算内容哈希，用于判断订阅是否发生变化。
#[must_use]
pub fn hash_bytes(bytes: &[u8]) -> u64 {
    let mut hasher = DefaultHasher::new();
    bytes.hash(&mut hasher);
    hasher.finish()
}

/// 读取一次配置内容。
///
/// # Errors
///
/// 本地文件读取失败、URL 非法、网络/TLS 失败或 HTTP 非 200 时返回错误。
pub async fn fetch(source: &Source) -> Result<Vec<u8>> {
    match source {
        Source::File(path) => {
            std::fs::read(path).with_context(|| format!("read profile {}", path.display()))
        }
        Source::Url(url) => {
            crate::fetch::fetch_url_with_policy(url, crate::fetch::FetchPolicy::SUBSCRIPTION).await
        }
    }
}

/// 提取 capability secret，并返回不含 secret 的托管 profile JSON。
///
/// # Errors
///
/// JSON 解析、秘密元数据校验或序列化失败时返回错误。
pub fn sanitize_profile_bytes(bytes: &[u8]) -> Result<(Vec<u8>, Vec<SecretInput>)> {
    let mut profile: Profile = serde_json::from_slice(bytes)
        .context("parse profile JSON (YAML needs clash2profile.py)")?;
    let secrets = profile.take_capability_secrets()?;
    let sanitized = serde_json::to_vec(&profile).context("serialize sanitized profile")?;
    Ok((sanitized, secrets))
}

/// 由配置字节构建路由器，并提取需要注入内存的 capability secret。
///
/// # Errors
///
/// JSON 解析或 profile 校验失败时返回错误。
pub fn build_router_with_secrets(
    bytes: &[u8],
    geo: Arc<GeoData>,
) -> Result<(Router, Vec<SecretInput>)> {
    let mut profile: Profile = serde_json::from_slice(bytes)
        .context("parse profile JSON (YAML needs clash2profile.py)")?;
    let secrets = profile.take_capability_secrets()?;
    let router = Router::from_profile(profile, geo)?;
    Ok((router, secrets))
}

/// 由配置字节构建路由器；秘密被提取后丢弃，不进入路由器。
///
/// # Errors
///
/// JSON 解析或 profile 校验失败时返回错误。
pub fn build_router(bytes: &[u8], geo: Arc<GeoData>) -> Result<Router> {
    Ok(build_router_with_secrets(bytes, geo)?.0)
}

/// 启动定时重载任务。
pub fn spawn(context: Arc<AppContext>, spec: ReloadSpec, geo: Arc<GeoData>, initial_hash: u64) {
    tracing::info!(
        interval_secs = spec.interval.as_secs(),
        source = ?spec.source,
        "profile auto-reload enabled"
    );
    drop(tokio::spawn(async move {
        let mut ticker = interval(spec.interval);
        ticker.tick().await; // 跳过立即触发的第一次
        let mut last_hash = initial_hash;
        loop {
            ticker.tick().await;
            match reload_once(&context, &spec, &geo, last_hash).await {
                Ok(Some(hash)) => last_hash = hash,
                Ok(None) => {}
                Err(error) => {
                    // 关键：失败时保留当前配置，不打断在线连接。
                    tracing::warn!(%error, "profile reload failed, keeping current config");
                }
            }
        }
    }));
}

async fn reload_once(
    context: &Arc<AppContext>,
    spec: &ReloadSpec,
    geo: &Arc<GeoData>,
    last_hash: u64,
) -> Result<Option<u64>> {
    let _config_change = context.lock_config_change().await;
    let bytes = fetch(&spec.source).await?;
    let hash = hash_bytes(&bytes);
    if hash == last_hash {
        return Ok(None);
    }
    // 先完整构建（含 rule-set 读取与校验），成功后再替换。
    let (router, secrets) = build_router_with_secrets(&bytes, Arc::clone(geo))?;
    context.capability_secrets.replace(secrets)?;
    context.replace_router(router);
    Ok(Some(hash))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hash_changes_with_content() {
        assert_ne!(hash_bytes(b"a"), hash_bytes(b"b"));
        assert_eq!(hash_bytes(b"a"), hash_bytes(b"a"));
    }

    #[test]
    fn rejects_yaml_as_profile() {
        let err = build_router(b"proxies: []\nrules: []\n", Arc::new(GeoData::default()));
        assert!(err.is_err());
    }

    #[test]
    fn sanitizes_capability_secret_from_managed_profile() {
        const SECRET: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8";
        let value = serde_json::json!({
            "proxies": [{
                "name": "hk2",
                "type": "vless",
                "server": "hk2.example.com",
                "port": 443,
                "uuid": "11111111-1111-1111-1111-111111111111",
                "network": "ws",
                "tls": true,
                "capability": {
                    "mode": "required",
                    "node_id": 10,
                    "secret_ref": "node-10",
                    "kid": "k1",
                    "secret": SECRET
                }
            }],
            "rules": ["MATCH,hk2"]
        });
        let raw = serde_json::to_vec(&value).expect("serialize");
        let (sanitized, secrets) = sanitize_profile_bytes(&raw).expect("sanitize");
        assert_eq!(secrets.len(), 1);
        assert!(!String::from_utf8_lossy(&sanitized).contains(SECRET));
        assert!(String::from_utf8_lossy(&sanitized).contains("secret_ref"));
    }
}
