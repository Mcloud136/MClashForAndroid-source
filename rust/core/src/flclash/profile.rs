//! FlClash YAML 订阅解析与 profile.base 构造。
//!
//! FlClash 宿主把订阅 YAML 存盘，`config.setup` 传 `base.path`（YAML 文件）+
//! `base.overlay`（宿主生成的覆写 YAML）。本模块：
//! - 解析 YAML 为 client-core [`Profile`]（仅 vless+ws，其余节点跳过并计数）；
//! - 构造 `profile.base` 响应（顶层配置去 proxies/proxy-groups/rules/sub-rules + digest + counts）。
//!
//! 协议精简是刻意设计：自家订阅全为 vless+ws+tls，非 vless+ws 节点静默跳过
//! （与 client-panel converter 语义一致），不报错。

use std::collections::HashMap;
use std::path::Path;

use anyhow::{Context, Result};
use serde_json::{Value, json};

use crate::profile::{Profile, Proxy, ProxyGroup, RuleProvider};

/// 解析结果：可用 profile + 跳过的非 vless+ws 节点数。
pub struct ParsedProfile {
    pub profile: Profile,
    pub skipped: usize,
}

/// 从 YAML 字节解析订阅。
///
/// # Errors
///
/// YAML 语法错误时返回错误；非 vless+ws 节点跳过不报错。
pub fn parse_yaml(bytes: &[u8]) -> Result<ParsedProfile> {
    let root: serde_yaml_ng::Value =
        serde_yaml_ng::from_slice(bytes).context("parse subscription YAML")?;
    let map = root
        .as_mapping()
        .context("subscription YAML root is not a mapping")?;

    let mut proxies = Vec::new();
    let mut skipped = 0usize;
    if let Some(list) = map.get("proxies").and_then(|v| v.as_sequence()) {
        for item in list {
            let Some(obj) = item.as_mapping() else {
                skipped += 1;
                continue;
            };
            let kind = obj.get("type").and_then(|v| v.as_str()).unwrap_or("");
            let network = obj.get("network").and_then(|v| v.as_str()).unwrap_or("");
            let supported_network =
                network.eq_ignore_ascii_case("ws") || network.eq_ignore_ascii_case("xhttp");
            if !kind.eq_ignore_ascii_case("vless") || !supported_network {
                skipped += 1;
                continue;
            }
            match yaml_to_proxy(obj) {
                Some(proxy) => proxies.push(proxy),
                None => skipped += 1,
            }
        }
    }

    let mut proxy_groups = Vec::new();
    if let Some(list) = map.get("proxy-groups").and_then(|v| v.as_sequence()) {
        for item in list {
            let Some(obj) = item.as_mapping() else {
                continue;
            };
            if let Some(group) = yaml_to_group(obj) {
                proxy_groups.push(group);
            }
        }
    }

    let mut rules = Vec::new();
    if let Some(list) = map.get("rules").and_then(|v| v.as_sequence()) {
        for item in list {
            if let Some(line) = item.as_str() {
                rules.push(line.to_owned());
            }
        }
    }

    // rule-providers：仅保留本地 path 形态（自家订阅无远程 provider）。
    let mut rule_providers = HashMap::new();
    if let Some(providers) = map.get("rule-providers").and_then(|v| v.as_mapping()) {
        for (name, def) in providers {
            let (Some(name), Some(obj)) = (name.as_str(), def.as_mapping()) else {
                continue;
            };
            let behavior = obj
                .get("behavior")
                .and_then(|v| v.as_str())
                .unwrap_or("classical")
                .to_owned();
            if let Some(path) = obj.get("path").and_then(|v| v.as_str()) {
                rule_providers.insert(
                    name.to_owned(),
                    RuleProvider {
                        behavior,
                        path: path.to_owned(),
                    },
                );
            }
        }
    }

    Ok(ParsedProfile {
        profile: Profile {
            proxies,
            proxy_groups,
            rule_providers,
            rules,
        },
        skipped,
    })
}

/// YAML mapping → client-core Proxy（仅 vless+ws 字段）。
fn yaml_to_proxy(obj: &serde_yaml_ng::Mapping) -> Option<Proxy> {
    let name = obj.get("name").and_then(|v| v.as_str())?.to_owned();
    let raw_port = obj.get("port").and_then(serde_yaml_ng::Value::as_u64)?;
    if u16::try_from(raw_port)
        .ok()
        .filter(|port| *port != 0)
        .is_none()
    {
        tracing::warn!(node = %name, port = raw_port, "node port invalid, skipped");
        return None;
    }
    let value = serde_json::to_value(serde_yaml_ng::Value::Mapping(obj.clone())).ok()?;
    let mut proxy = serde_json::from_value::<Proxy>(value).ok()?;
    if proxy.network.is_empty() {
        proxy.network = "ws".to_owned();
    }
    Some(proxy)
}

/// YAML mapping → client-core ProxyGroup。
fn yaml_to_group(obj: &serde_yaml_ng::Mapping) -> Option<ProxyGroup> {
    let name = obj.get("name").and_then(|v| v.as_str())?.to_owned();
    let kind = obj.get("type").and_then(|v| v.as_str())?.to_owned();
    let proxies = obj
        .get("proxies")
        .and_then(|v| v.as_sequence())
        .map(|seq| {
            seq.iter()
                .filter_map(|v| v.as_str().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default();
    let url = obj.get("url").and_then(|v| v.as_str()).map(str::to_owned);
    let interval = obj.get("interval").and_then(|v| v.as_u64());
    let tolerance = obj.get("tolerance").and_then(|v| v.as_u64());
    Some(ProxyGroup {
        name,
        kind,
        proxies,
        url,
        interval,
        tolerance,
    })
}

/// 构造 `profile.base` 响应。
///
/// 返回 FlClash `ProfileBase` JSON：`config`（顶层配置去 proxies/proxy-groups/rule/sub-rules）、
/// `digest`（SHA-256 十六进制）、`match-rules`、`proxies`/`proxy-groups`/`rules` 计数。
///
/// # Errors
///
/// 文件读取或 YAML 解析失败时返回错误。
pub fn profile_base(path: &Path) -> Result<Value> {
    let bytes = std::fs::read(path).with_context(|| format!("read {}", path.display()))?;
    let digest = sha256_hex(&bytes);
    let root: serde_yaml_ng::Value =
        serde_yaml_ng::from_slice(&bytes).context("parse subscription YAML")?;
    let map = root
        .as_mapping()
        .context("subscription YAML root is not a mapping")?;

    let proxies_count = map
        .get("proxies")
        .and_then(|v| v.as_sequence())
        .map_or(0, |s| s.len());
    let groups_count = map
        .get("proxy-groups")
        .and_then(|v| v.as_sequence())
        .map_or(0, |s| s.len());
    let rules: Vec<String> = map
        .get("rules")
        .and_then(|v| v.as_sequence())
        .map(|s| {
            s.iter()
                .filter_map(|v| v.as_str().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default();
    let match_rules: Vec<String> = rules
        .iter()
        .filter(|r| r.trim_start().to_ascii_uppercase().starts_with("MATCH"))
        .cloned()
        .collect();

    // config：顶层 map 去 4 段，转 JSON（保留 dns/mux/hosts 等供宿主覆写）。
    let mut config = serde_json::Map::new();
    for (k, v) in map {
        let Some(key) = k.as_str() else { continue };
        if matches!(key, "proxies" | "proxy-groups" | "rules" | "sub-rules") {
            continue;
        }
        if let Ok(json_val) = yaml_to_json(v) {
            config.insert(key.to_owned(), json_val);
        }
    }

    Ok(json!({
        "config": Value::Object(config),
        "digest": digest,
        "match-rules": match_rules,
        "proxies": proxies_count,
        "proxy-groups": groups_count,
        "rules": rules.len(),
    }))
}

/// 构造 `profile.outbounds` 响应（proxies/proxy-groups 的 name+type 列表）。
pub fn profile_outbounds(path: &Path) -> Result<Value> {
    let bytes = std::fs::read(path).with_context(|| format!("read {}", path.display()))?;
    let root: serde_yaml_ng::Value =
        serde_yaml_ng::from_slice(bytes.as_slice()).context("parse subscription YAML")?;
    let map = root
        .as_mapping()
        .context("subscription YAML root is not a mapping")?;
    let outbounds_of = |key: &str| -> Vec<Value> {
        map.get(key)
            .and_then(|v| v.as_sequence())
            .map(|seq| {
                seq.iter()
                    .filter_map(|item| {
                        let obj = item.as_mapping()?;
                        let name = obj.get("name").and_then(|v| v.as_str())?;
                        let kind = obj.get("type").and_then(|v| v.as_str())?;
                        Some(json!({"name": name, "type": kind}))
                    })
                    .collect()
            })
            .unwrap_or_default()
    };
    Ok(json!({
        "proxies": outbounds_of("proxies"),
        "proxy-groups": outbounds_of("proxy-groups"),
    }))
}

/// serde_yaml_ng::Value → serde_json::Value（递归）。
fn yaml_to_json(value: &serde_yaml_ng::Value) -> Result<Value> {
    Ok(match value {
        serde_yaml_ng::Value::Null => Value::Null,
        serde_yaml_ng::Value::Bool(b) => Value::Bool(*b),
        serde_yaml_ng::Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                json!(i)
            } else if let Some(u) = n.as_u64() {
                json!(u)
            } else {
                json!(n.as_f64().unwrap_or(0.0))
            }
        }
        serde_yaml_ng::Value::String(s) => Value::String(s.clone()),
        serde_yaml_ng::Value::Sequence(seq) => {
            let arr: Vec<Value> = seq.iter().map(yaml_to_json).collect::<Result<_>>()?;
            Value::Array(arr)
        }
        serde_yaml_ng::Value::Mapping(map) => {
            let mut obj = serde_json::Map::new();
            for (k, v) in map {
                if let Some(key) = k.as_str() {
                    obj.insert(key.to_owned(), yaml_to_json(v)?);
                }
            }
            Value::Object(obj)
        }
        serde_yaml_ng::Value::Tagged(tagged) => yaml_to_json(&tagged.value)?,
    })
}

/// SHA-256 十六进制（用 ring，与 client-core 既有依赖一致）。
fn sha256_hex(bytes: &[u8]) -> String {
    use ring::digest;
    let d = digest::digest(&digest::SHA256, bytes);
    let mut out = String::with_capacity(64);
    for byte in d.as_ref() {
        use std::fmt::Write;
        let _ = write!(out, "{byte:02x}");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = r#"
mixed-port: 7890
mode: rule
dns:
  enable: true
  nameserver: [223.5.5.5]
proxies:
  - {name: hk1, type: vless, server: a.com, port: 443, uuid: u1, network: ws, tls: true, ws-opts: {path: /x}}
  - {name: us1, type: vmess, server: b.com, port: 443, uuid: u2, network: ws}
  - {name: jp1, type: vless, server: c.com, port: 443, uuid: u3, network: tcp}
proxy-groups:
  - {name: proxy, type: select, proxies: [hk1]}
rules:
  - DOMAIN-SUFFIX,a.com,proxy
  - MATCH,proxy
"#;

    #[test]
    fn parses_vless_ws_and_skips_others() {
        let parsed = parse_yaml(SAMPLE.as_bytes()).expect("parse");
        assert_eq!(parsed.profile.proxies.len(), 1);
        assert_eq!(parsed.profile.proxies[0].name, "hk1");
        assert_eq!(parsed.skipped, 2);
        assert_eq!(parsed.profile.proxy_groups.len(), 1);
        assert_eq!(parsed.profile.rules.len(), 2);
    }

    #[test]
    fn parses_vless_xhttp_and_keeps_fields() {
        let yaml = r#"
proxies:
  - name: xhttp
    type: vless
    server: xhttp.example.com
    port: 443
    uuid: 00000000-0000-4000-8000-000000000001
    network: xhttp
    tls: true
    servername: xhttp.example.com
    encryption: mlkem768x25519plus.native.0rtt.PUBLIC
    xhttp-opts:
      path: /xhttp/
      mode: packet-up
      headers:
        Host: xhttp.example.com
  - {name: tcp, type: vless, server: c.com, port: 443, uuid: u3, network: tcp}
proxy-groups:
  - {name: proxy, type: select, proxies: [xhttp]}
rules: [MATCH,proxy]
"#;
        let parsed = parse_yaml(yaml.as_bytes()).expect("parse");
        assert_eq!(parsed.profile.proxies.len(), 1);
        assert_eq!(parsed.skipped, 1);
        let proxy = &parsed.profile.proxies[0];
        assert!(proxy.is_xhttp());
        assert_eq!(proxy.xhttp_path(), "/xhttp");
        assert_eq!(proxy.xhttp_host(), "xhttp.example.com");
        assert_eq!(proxy.xhttp_mode(), "packet-up");
        assert_eq!(proxy.alpn_protocols(), vec![b"h2".to_vec()]);
        assert_eq!(
            proxy.encryption.as_deref(),
            Some("mlkem768x25519plus.native.0rtt.PUBLIC")
        );
    }

    #[test]
    fn parses_vless_xhttp_stream_up_and_validates() {
        let yaml = r#"
proxies:
  - name: xhttp-stream
    type: vless
    server: xhttp.example.com
    port: 443
    uuid: 00000000-0000-4000-8000-000000000001
    network: xhttp
    tls: true
    servername: xhttp.example.com
    xhttp-opts:
      path: /xhttp
      mode: stream-up
      headers:
        Host: xhttp.example.com
rules: [MATCH,DIRECT]
"#;
        let parsed = parse_yaml(yaml.as_bytes()).expect("parse");
        assert_eq!(parsed.profile.proxies.len(), 1);
        let proxy = &parsed.profile.proxies[0];
        assert!(proxy.is_xhttp());
        assert_eq!(proxy.xhttp_mode(), "stream-up");
        proxy.validate().expect("stream-up profile");
    }

    /// 端口非法的节点必须被跳过，不能 `as u16` 截断：65536 会变成 0，
    /// 拨号必然失败且错误落在 outbound 层，与「节点不可用」无法区分。
    #[test]
    fn skips_node_with_invalid_port() {
        let yaml = r#"
proxies:
  - {name: overflow, type: vless, server: a.com, port: 65536, uuid: u1}
  - {name: zero, type: vless, server: b.com, port: 0, uuid: u2}
  - {name: ok, type: vless, server: c.com, port: 443, uuid: u3, network: ws, tls: true, ws-opts: {path: /x}}
rules:
  - MATCH,DIRECT
"#;
        let parsed = parse_yaml(yaml.as_bytes()).expect("parse");
        assert_eq!(parsed.profile.proxies.len(), 1);
        assert_eq!(parsed.profile.proxies[0].name, "ok");
        assert_eq!(parsed.skipped, 2);
    }

    #[test]
    fn profile_base_excludes_four_sections() {
        let dir = std::env::temp_dir().join("flclash-base-test.yaml");
        std::fs::write(&dir, SAMPLE).expect("write");
        let base = profile_base(&dir).expect("base");
        let config = base
            .get("config")
            .and_then(Value::as_object)
            .expect("config");
        assert!(!config.contains_key("proxies"));
        assert!(!config.contains_key("proxy-groups"));
        assert!(!config.contains_key("rules"));
        assert!(config.contains_key("dns"));
        assert_eq!(base.get("proxies").and_then(Value::as_u64), Some(3));
        assert_eq!(base.get("proxy-groups").and_then(Value::as_u64), Some(1));
        assert_eq!(base.get("rules").and_then(Value::as_u64), Some(2));
        let match_rules = base
            .get("match-rules")
            .and_then(Value::as_array)
            .expect("match");
        assert_eq!(match_rules.len(), 1);
        let digest = base.get("digest").and_then(Value::as_str).expect("digest");
        assert_eq!(digest.len(), 64);
        let _ = std::fs::remove_file(&dir);
    }

    #[test]
    fn parses_capability_alpn_and_extracts_secret() {
        const SECRET: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8";
        let yaml = format!(
            r#"
proxies:
  - name: hk2
    type: vless
    server: hk2.example.com
    port: 443
    uuid: 11111111-1111-1111-1111-111111111111
    network: ws
    tls: true
    servername: hk2.example.com
    alpn: [http/1.1]
    require-alpn: true
    capability:
      mode: required
      node_id: 10
      secret_ref: node-10
      kid: k1
      secret: {SECRET}
rules:
  - MATCH,GLOBAL
"#
        );
        let mut parsed = parse_yaml(yaml.as_bytes()).expect("parse");
        let proxy = &parsed.profile.proxies[0];
        assert_eq!(proxy.alpn, vec!["http/1.1"]);
        assert!(proxy.require_alpn);
        assert_eq!(
            proxy.capability.as_ref().map(|capability| capability.mode),
            Some(crate::profile::CapabilityMode::Required)
        );
        let secrets = parsed.profile.take_capability_secrets().expect("secrets");
        assert_eq!(secrets.len(), 1);
        let encoded = serde_json::to_string(&parsed.profile).expect("serialize");
        assert!(!encoded.contains(SECRET));
        assert!(encoded.contains("secret_ref"));
    }

    #[test]
    fn outbounds_lists_name_and_type() {
        let dir = std::env::temp_dir().join("flclash-outbounds-test.yaml");
        std::fs::write(&dir, SAMPLE).expect("write");
        let out = profile_outbounds(&dir).expect("outbounds");
        let proxies = out
            .get("proxies")
            .and_then(Value::as_array)
            .expect("proxies");
        assert_eq!(proxies.len(), 3);
        assert_eq!(proxies[0].get("name").and_then(Value::as_str), Some("hk1"));
        let _ = std::fs::remove_file(&dir);
    }
}
