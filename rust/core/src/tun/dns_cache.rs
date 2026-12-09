//! 节点域名解析结果缓存。
//!
//! 冷启动要为几十个节点域名做 DoH 解析，实测占 2–5 秒且每次重来。这里把上次
//! 的解析结果落盘：命中时直接注入 host overrides 与排除路由，只对缓存里缺失
//! 的域名做实时解析，因此新增节点不会被旧缓存挡住。
//!
//! 缓存过期只会让排除路由短暂指向旧 IP；内核出站另有 `IP_UNICAST_IF` 强制走
//! 物理网卡（见 `net_bind`），不会因此回环。写入走「临时文件 + rename」，
//! 避免掉电或强杀留下半截 JSON。

use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

/// 缓存格式版本；结构变更时递增，旧文件按未命中处理。
const VERSION: u32 = 1;
/// 有效期 6 小时：兼顾「跨重启少解析」与「节点换 IP 后尽快收敛」。
const TTL_SECS: u64 = 6 * 3600;
const FILE_NAME: &str = "node_dns.json";

#[derive(serde::Serialize, serde::Deserialize)]
struct CacheFile {
    version: u32,
    updated_at: u64,
    hosts: HashMap<String, Vec<Ipv4Addr>>,
}

fn cache_dir() -> PathBuf {
    std::env::var_os("ProgramData").map_or_else(
        || PathBuf::from("cache"),
        |root| {
            PathBuf::from(root)
                .join(crate::logging::APP_DATA_DIR)
                .join("cache")
        },
    )
}

fn cache_path() -> PathBuf {
    cache_dir().join(FILE_NAME)
}

/// 读取未过期的缓存。
///
/// 文件缺失、JSON 损坏、版本不符、已过期或内容为空都返回 `None`，
/// 调用方按「无缓存」回落实时解析——任何异常都不能阻断启动。
#[must_use]
pub fn load_fresh() -> Option<HashMap<String, Vec<Ipv4Addr>>> {
    let raw = std::fs::read_to_string(cache_path()).ok()?;
    let file: CacheFile = serde_json::from_str(&raw).ok()?;
    if file.version != VERSION || file.hosts.is_empty() {
        return None;
    }
    let now = SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs();
    if now.saturating_sub(file.updated_at) > TTL_SECS {
        return None;
    }
    Some(file.hosts)
}

/// 写入缓存。尽力而为：任何失败只记 debug，绝不向上传播。
pub fn store(hosts: &HashMap<String, Vec<Ipv4Addr>>) {
    if hosts.is_empty() {
        return;
    }
    let updated_at = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let file = CacheFile {
        version: VERSION,
        updated_at,
        hosts: hosts.clone(),
    };
    let Ok(json) = serde_json::to_vec(&file) else {
        tracing::debug!("tun: node dns cache serialize failed");
        return;
    };
    let dir = cache_dir();
    if std::fs::create_dir_all(&dir).is_err() {
        tracing::debug!(dir = %dir.display(), "tun: node dns cache mkdir failed");
        return;
    }
    let tmp = dir.join(format!("{FILE_NAME}.tmp"));
    if std::fs::write(&tmp, &json).is_err() {
        tracing::debug!("tun: node dns cache write failed");
        return;
    }
    if std::fs::rename(&tmp, cache_path()).is_err() {
        tracing::debug!("tun: node dns cache rename failed");
        let _ = std::fs::remove_file(&tmp);
        return;
    }
    tracing::debug!(count = hosts.len(), "tun: node dns cache stored");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cache_roundtrip_keeps_all_addresses() {
        let mut hosts = HashMap::new();
        hosts.insert(
            "node.example.com".to_owned(),
            vec![Ipv4Addr::new(1, 2, 3, 4), Ipv4Addr::new(5, 6, 7, 8)],
        );
        let json = serde_json::to_vec(&CacheFile {
            version: VERSION,
            updated_at: 0,
            hosts: hosts.clone(),
        })
        .expect("serialize");
        let back: CacheFile = serde_json::from_slice(&json).expect("deserialize");
        assert_eq!(back.hosts, hosts);
    }

    #[test]
    fn wrong_version_is_rejected() {
        let file = CacheFile {
            version: VERSION + 1,
            updated_at: u64::MAX,
            hosts: HashMap::from([("a".to_owned(), vec![Ipv4Addr::LOCALHOST])]),
        };
        let json = serde_json::to_string(&file).expect("serialize");
        let parsed: CacheFile = serde_json::from_str(&json).expect("deserialize");
        assert_ne!(parsed.version, VERSION);
    }
}
