//! 可配置 DNS 解析器：分流上游 + DoH + TTL 缓存。
//!
//! 对齐 mihomo `dns` 段语义（FlClash DNS 设置页写入 overlay，本模块消费）：
//!
//! - `nameserver`：国内上游列表，按序尝试直到成功；
//! - `fallback`：国外上游列表；`fallback-filter.geoip` 为真时，国内上游
//!   答案含非 CN IP 即改用 fallback 答案（防污染）；`fallback-filter.domain`
//!   命中的域名直接走 fallback；
//! - `nameserver-policy`：域名匹配（精确 / `+.` 后缀 / `*.` 单层通配 /
//!   `geosite:cn`）→ 专属上游，命中后不再走分流判定；
//! - 上游格式：`ip[:port]` / `udp://ip[:port]`（UDP 53）、`https://…`
//!   （DoH，RFC 8484 GET `?dns=` base64url）与 `tls://host[:853]`（DoT，
//!   RFC 7858，2 字节长度前缀帧）。DoH/DoT 服务器域名经纯 IP 上游
//!   **引导解析**后固定拨号，避免 TUN fake-ip 圈套；连接失败自动回退列表
//!   中的纯 IP 上游。
//!
//! TTL 缓存按 (域名, qtype) 存完整应答报文，命中时回填查询 ID 并把答案
//! TTL 改写为剩余秒数；`dns.clearCache` / `network.changed` 真清缓存。
//! fake-ip 池不在本模块（须跨重载保留），清缓存不影响已分配映射。

use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::{Arc, LazyLock, Mutex},
    time::{Duration, Instant},
};

use rustls::pki_types::ServerName;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::{
    dns::{self, MAX_DNS_PACKET, TYPE_A, UPSTREAM_TIMEOUT},
    fetch,
    geo::GeoData,
};

/// 空答案（NXDOMAIN 等）的负缓存 TTL。
const NEGATIVE_TTL: u32 = 30;
/// 缓存 TTL 上限，防止上游给出超长 TTL 导致记录长期不更新。
const MAX_TTL: u32 = 3600;

/// 一个上游 DNS 服务器。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Upstream {
    /// 传统 UDP 53（DoH/DoT 失败时的回退）。
    Udp(SocketAddr),
    /// DoH（RFC 8484），URL 形如 `https://doh.pub/dns-query`。
    Doh(String),
    /// DoT（RFC 7858），`tls://host[:853]`。
    Dot(String),
}

impl Upstream {
    /// 解析上游字符串；不支持的协议（`tls://` 等）返回 `None`。
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        let text = text.trim();
        if let Some(rest) = text.strip_prefix("tls://") {
            return Some(Self::Dot(rest.trim_start_matches("//").to_owned()));
        }
        if text.starts_with("https://") || text.starts_with("http://") {
            return Some(Self::Doh(text.to_owned()));
        }
        if text.contains("://") && !text.starts_with("udp://") {
            return None;
        }
        let bare = text.strip_prefix("udp://").unwrap_or(text);
        let addr: SocketAddr = if bare.contains(':') {
            bare.parse().ok()?
        } else {
            format!("{bare}:53").parse().ok()?
        };
        Some(Self::Udp(addr))
    }

    /// 展示用标签（FlClash DNS 查询页 upstream 字段）。
    #[must_use]
    pub fn label(&self) -> String {
        match self {
            Self::Udp(addr) => addr.to_string(),
            Self::Doh(url) => url.clone(),
            Self::Dot(host) => format!("tls://{host}"),
        }
    }

    /// 发送 DNS 报文并取回应答。
    async fn exchange(&self, packet: &[u8]) -> Result<Vec<u8>, String> {
        match self {
            Self::Udp(addr) => udp_exchange(*addr, packet).await,
            Self::Doh(url) => {
                let host = fetch::url_host(url).map_err(|e| e.to_string())?;
                let pinned = bootstrap_ip(&host)
                    .await
                    .ok_or("doh bootstrap resolve failed".to_owned())?;
                let response = tokio::time::timeout(
                    UPSTREAM_TIMEOUT,
                    fetch::dns_query_via(url, packet, Some(pinned)),
                )
                .await
                .map_err(|_| "doh upstream timeout".to_owned())?
                .map_err(|e| e.to_string())?;
                Ok(response)
            }
            Self::Dot(host_port) => dot_exchange(host_port, packet).await,
        }
    }
}

/// 解析器配置（overlay `dns` 段）。
#[derive(Debug, Clone)]
pub struct Config {
    /// 总开关；关闭时直连域名回退系统 DNS（同 mihomo dns.enable=false）。
    pub enable: bool,
    /// 国内上游。
    pub nameserver: Vec<Upstream>,
    /// 国外上游（防污染）。
    pub fallback: Vec<Upstream>,
    /// 答案含非 CN IP 时改用 fallback。
    pub fallback_filter_geoip: bool,
    /// 直接走 fallback 的域名匹配式。
    pub fallback_filter_domains: Vec<String>,
    /// 域名匹配式 → 专属上游（保序，先命中先生效）。
    pub policy: Vec<(String, Vec<Upstream>)>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            enable: true,
            // 默认统一使用 AliDNS DoH；纯 IP UDP 仅作 DoH 不可达时的回退。
            nameserver: vec![
                Upstream::Doh(String::from("https://dns.alidns.com/dns-query")),
                Upstream::Udp(SocketAddr::from(([223, 5, 5, 5], 53))),
                Upstream::Udp(SocketAddr::from(([119, 29, 29, 29], 53))),
            ],
            fallback: vec![
                Upstream::Doh(String::from("https://dns.alidns.com/dns-query")),
                Upstream::Udp(SocketAddr::from(([1, 1, 1, 1], 53))),
            ],
            fallback_filter_geoip: true,
            fallback_filter_domains: Vec::new(),
            policy: Vec::new(),
        }
    }
}

impl Config {
    /// 从 overlay YAML 的 `dns` 段解析；缺省字段用默认值。
    #[must_use]
    pub fn from_yaml(value: &serde_yaml_ng::Value) -> Self {
        let mut config = Self::default();
        let Some(map) = value.as_mapping() else {
            return config;
        };
        if let Some(enable) = map.get("enable").and_then(serde_yaml_ng::Value::as_bool) {
            config.enable = enable;
        }
        if let Some(list) = parse_upstreams(map.get("nameserver")) {
            config.nameserver = list;
        }
        if let Some(list) = parse_upstreams(map.get("fallback")) {
            config.fallback = list;
        }
        if let Some(filter) = map.get("fallback-filter").and_then(|v| v.as_mapping()) {
            if let Some(geoip) = filter.get("geoip").and_then(serde_yaml_ng::Value::as_bool) {
                config.fallback_filter_geoip = geoip;
            }
            // mihomo 的 geoip-code 缺省为 CN，空值沿用缺省；本内核仅 CN 离线
            // geo，其他码无法判定，按关闭处理。
            if let Some(code) = filter.get("geoip-code").and_then(|v| v.as_str())
                && !code.is_empty()
                && !code.eq_ignore_ascii_case("CN")
            {
                tracing::warn!(code, "dns fallback-filter geoip-code unsupported; disabled");
                config.fallback_filter_geoip = false;
            }
            if let Some(domains) = filter.get("domain").and_then(|v| v.as_sequence()) {
                config.fallback_filter_domains = domains
                    .iter()
                    .filter_map(|d| d.as_str().map(str::to_owned))
                    .collect();
            }
        }
        if let Some(policies) = map.get("nameserver-policy").and_then(|v| v.as_mapping()) {
            for (pattern, upstreams) in policies {
                if let Some(pattern) = pattern.as_str()
                    && let Some(list) = parse_upstreams(Some(upstreams))
                    && !list.is_empty()
                {
                    config.policy.push((pattern.to_owned(), list));
                }
            }
        }
        config
    }
}

/// 解析上游列表（字符串或字符串数组）；不支持的协议跳过并告警。
fn parse_upstreams(value: Option<&serde_yaml_ng::Value>) -> Option<Vec<Upstream>> {
    let value = value?;
    let texts: Vec<&str> = match value {
        serde_yaml_ng::Value::String(s) => vec![s.as_str()],
        serde_yaml_ng::Value::Sequence(seq) => seq.iter().filter_map(|v| v.as_str()).collect(),
        _ => return None,
    };
    let mut upstreams = Vec::new();
    for text in texts {
        match Upstream::parse(text) {
            Some(upstream) => upstreams.push(upstream),
            None => tracing::warn!(
                upstream = text,
                "dns upstream protocol unsupported; skipped"
            ),
        }
    }
    Some(upstreams)
}

/// 缓存条目上限：防止长时间运行（域名枚举/随机子域）导致内存单调增长。
const CACHE_MAX: usize = 4096;

/// 缓存条目：完整应答 + 过期时刻 + 来源上游标签。
struct CacheEntry {
    packet: Vec<u8>,
    upstream: String,
    expires: Instant,
}

/// 一次 A 解析的结果（供 DNS 查询页事件与出口复核使用）。
pub struct Resolution {
    pub answers: Vec<String>,
    pub rcode: &'static str,
    pub upstream: String,
    pub cached: bool,
    pub error: String,
}

/// 可配置解析器：上游选择 + TTL 缓存。锁只在同步缓存操作内持有，不跨 await。
pub struct Resolver {
    config: Config,
    geo: Arc<GeoData>,
    cache: Mutex<HashMap<(String, u16), CacheEntry>>,
}

impl Resolver {
    /// 构造解析器。
    #[must_use]
    pub fn new(config: Config, geo: Arc<GeoData>) -> Self {
        Self {
            config,
            geo,
            cache: Mutex::new(HashMap::new()),
        }
    }

    /// dns.enable 开关。
    #[must_use]
    pub fn is_enabled(&self) -> bool {
        self.config.enable
    }

    /// 清空 TTL 缓存（dns.clearCache / network.changed）。
    pub fn clear_cache(&self) {
        if let Ok(mut cache) = self.cache.lock() {
            cache.clear();
        }
    }

    /// 当前缓存条目数。
    #[must_use]
    pub fn cache_len(&self) -> usize {
        self.cache.lock().map(|c| c.len()).unwrap_or(0)
    }

    /// 解析 A 记录；全部上游失败时 rcode=SERVFAIL 且 error 非空。
    pub async fn resolve_a(&self, domain: &str) -> Resolution {
        let name = domain.to_ascii_lowercase();
        let packet = dns::query_packet(&name, TYPE_A);
        match self.lookup(&name, TYPE_A, &packet).await {
            Some((response, upstream, cached)) => {
                let (answers, rcode) = dns::parse_a_answers(&response);
                Resolution {
                    answers,
                    rcode,
                    upstream,
                    cached,
                    error: String::new(),
                }
            }
            None => Resolution {
                answers: Vec::new(),
                rcode: "SERVFAIL",
                upstream: String::new(),
                cached: false,
                error: "all dns upstreams failed".to_owned(),
            },
        }
    }

    /// 转发一条客户端查询（fake-ip DNS 的 DIRECT 路径）。
    /// 返回 (应答, 上游标签, 是否缓存命中)；失败返回 None。
    pub async fn forward(
        &self,
        query: &[u8],
        name: &str,
        qtype: u16,
    ) -> (Option<Vec<u8>>, String, bool) {
        let name = name.to_ascii_lowercase();
        match self.lookup(&name, qtype, query).await {
            Some((mut response, upstream, cached)) => {
                // 回填客户端查询 ID（上游应答 ID 与客户端无关）。
                if response.len() >= 2 && query.len() >= 2 {
                    response[..2].copy_from_slice(&query[..2]);
                }
                (Some(response), upstream, cached)
            }
            None => (None, String::new(), false),
        }
    }

    /// 缓存 → 选上游 → 查询 → 写缓存。
    async fn lookup(
        &self,
        name: &str,
        qtype: u16,
        packet: &[u8],
    ) -> Option<(Vec<u8>, String, bool)> {
        if let Some(hit) = self.cache_get(name, qtype) {
            return Some(hit);
        }
        let (primary, secondary) = self.select_upstreams(name);
        let (mut response, mut upstream) = query_first(primary, packet).await?;
        // 分流判定：国内答案含非 CN IP → 改用 fallback 答案。
        if let Some(fallback) = secondary
            && self.answer_polluted(&response)
            && let Some((fb_response, fb_upstream)) = query_first(fallback, packet).await
        {
            response = fb_response;
            upstream = fb_upstream;
        }
        self.cache_put(name, qtype, &response, &upstream);
        Some((response, upstream, false))
    }

    /// 选上游：policy 命中 → 专属；filter.domain 命中 → fallback；
    /// 否则 nameserver（geoip 过滤开启时附带 fallback 复核）。
    fn select_upstreams(&self, name: &str) -> (&[Upstream], Option<&[Upstream]>) {
        for (pattern, upstreams) in &self.config.policy {
            if matches_pattern(pattern, name, &self.geo) {
                return (upstreams, None);
            }
        }
        if !self.config.fallback.is_empty() {
            if self
                .config
                .fallback_filter_domains
                .iter()
                .any(|pattern| matches_pattern(pattern, name, &self.geo))
            {
                return (&self.config.fallback, None);
            }
            if self.config.fallback_filter_geoip {
                return (&self.config.nameserver, Some(&self.config.fallback));
            }
        }
        (&self.config.nameserver, None)
    }

    /// 答案是否含非 CN IP（无 CN 数据时无法判定，视为未污染）。
    fn answer_polluted(&self, packet: &[u8]) -> bool {
        let Some(geoip) = &self.geo.geoip_cn else {
            return false;
        };
        let (answers, _) = dns::parse_a_answers(packet);
        answers
            .iter()
            .any(|text| text.parse::<IpAddr>().is_ok_and(|ip| !geoip.contains(ip)))
    }

    /// 取缓存；过期条目顺手删除。命中时把答案 TTL 改写为剩余秒数。
    fn cache_get(&self, name: &str, qtype: u16) -> Option<(Vec<u8>, String, bool)> {
        let mut cache = self.cache.lock().ok()?;
        let entry = cache.get(&(name.to_owned(), qtype))?;
        let remaining = entry.expires.checked_duration_since(Instant::now());
        let Some(remaining) = remaining else {
            cache.remove(&(name.to_owned(), qtype));
            return None;
        };
        let mut packet = entry.packet.clone();
        let upstream = entry.upstream.clone();
        let ttl = u32::try_from(remaining.as_secs()).unwrap_or(1).max(1);
        dns::rewrite_answer_ttls(&mut packet, ttl);
        Some((packet, upstream, true))
    }

    /// 写缓存：TTL 取答案最小值（空答案用负缓存 TTL），上限 1 小时。
    fn cache_put(&self, name: &str, qtype: u16, packet: &[u8], upstream: &str) {
        let ttl = dns::min_answer_ttl(packet).unwrap_or(NEGATIVE_TTL);
        let ttl = ttl.clamp(1, MAX_TTL);
        if let Ok(mut cache) = self.cache.lock() {
            let key = (name.to_owned(), qtype);
            if !cache.contains_key(&key) && cache.len() >= CACHE_MAX {
                let now = Instant::now();
                cache.retain(|_, e| e.expires > now);
                if cache.len() >= CACHE_MAX
                    && let Some(victim) = cache.keys().next().cloned()
                {
                    cache.remove(&victim);
                }
            }
            cache.insert(
                key,
                CacheEntry {
                    packet: packet.to_vec(),
                    upstream: upstream.to_owned(),
                    expires: Instant::now() + Duration::from_secs(u64::from(ttl)),
                },
            );
        }
    }
}

/// 按序尝试上游，返回第一个可用应答（rcode 为 NOERROR/NXDOMAIN）。
async fn query_first(upstreams: &[Upstream], packet: &[u8]) -> Option<(Vec<u8>, String)> {
    for upstream in upstreams {
        match upstream.exchange(packet).await {
            Ok(response) if usable_response(&response) => {
                return Some((response, upstream.label()));
            }
            Ok(_) => {
                tracing::debug!(upstream = %upstream.label(), "dns upstream unusable response");
            }
            Err(error) => {
                tracing::debug!(upstream = %upstream.label(), %error, "dns upstream failed");
            }
        }
    }
    None
}

/// 应答是否可用：长度足够且 rcode 为 NOERROR(0)/NXDOMAIN(3)。
fn usable_response(packet: &[u8]) -> bool {
    packet.len() >= 12 && matches!(packet[3] & 0x0F, 0 | 3)
}

/// 域名匹配式：精确 / `+.` 后缀（含自身）/ `*.` 单层通配 / `geosite:cn`。
fn matches_pattern(pattern: &str, name: &str, geo: &GeoData) -> bool {
    let pattern = pattern.to_ascii_lowercase();
    if let Some(tag) = pattern.strip_prefix("geosite:") {
        return tag == "cn"
            && geo
                .geosite_cn
                .as_ref()
                .is_some_and(|site| site.contains(name));
    }
    if let Some(suffix) = pattern.strip_prefix("+.") {
        return name == suffix || name.ends_with(&format!(".{suffix}"));
    }
    if let Some(suffix) = pattern.strip_prefix("*.") {
        return name
            .strip_suffix(&format!(".{suffix}"))
            .is_some_and(|label| !label.is_empty() && !label.contains('.'));
    }
    pattern == name
}

// ===== DoH/DoT 引导解析（R14：默认 DoH 化的配套） =====

/// 纯 UDP 上游交换（Upstream::Udp 与引导解析共用，避免 async 递归）。
async fn udp_exchange(addr: SocketAddr, packet: &[u8]) -> Result<Vec<u8>, String> {
    let sock = crate::net_bind::bind_udp().map_err(|e| e.to_string())?;
    sock.connect(addr).await.map_err(|e| e.to_string())?;
    sock.send(packet).await.map_err(|e| e.to_string())?;
    let mut buf = vec![0u8; MAX_DNS_PACKET];
    let n = tokio::time::timeout(UPSTREAM_TIMEOUT, sock.recv(&mut buf))
        .await
        .map_err(|_| "dns upstream timeout".to_owned())?
        .map_err(|e| e.to_string())?;
    buf.truncate(n);
    Ok(buf)
}

/// DoH/DoT 服务器域名 → 真实 IP 的引导解析缓存。
///
/// TUN 内 OS 解析会得到 fake-ip，DoH/DoT 服务器域名必须先用纯 IP 上游
/// （223.5.5.5）解析出真实地址再固定拨号；结果跨查询缓存。
static BOOTSTRAP: LazyLock<tokio::sync::Mutex<HashMap<String, Vec<Ipv4Addr>>>> =
    LazyLock::new(|| tokio::sync::Mutex::new(HashMap::new()));

/// 引导解析 DoH/DoT 服务器地址；host 为字面量 IP 时直接返回。
async fn bootstrap_ip(host: &str) -> Option<Ipv4Addr> {
    if let Ok(ip) = host.parse::<Ipv4Addr>() {
        return Some(ip);
    }
    {
        let cache = BOOTSTRAP.lock().await;
        if let Some(ips) = cache.get(host)
            && let Some(first) = ips.first()
        {
            return Some(*first);
        }
    }
    let query = build_a_query(host);
    let response = udp_exchange(SocketAddr::from(([223, 5, 5, 5], 53)), &query)
        .await
        .ok()?;
    let (answers, _) = dns::parse_a_answers(&response);
    let ips: Vec<Ipv4Addr> = answers
        .iter()
        .filter_map(|text| text.parse::<Ipv4Addr>().ok())
        .filter(|ip| !crate::dns::FakeIpPool::is_fake(*ip))
        .collect();
    let first = *ips.first()?;
    BOOTSTRAP.lock().await.insert(host.to_owned(), ips);
    Some(first)
}

/// 构造标准 A 查询报文（RD 置位，id=0，单问题）。
fn build_a_query(name: &str) -> Vec<u8> {
    let mut query = vec![0u8, 0, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
    for label in name.trim_end_matches('.').split('.') {
        if label.is_empty() || label.len() > 63 {
            return Vec::new();
        }
        query.push(label.len() as u8);
        query.extend_from_slice(label.as_bytes());
    }
    query.push(0);
    query.extend_from_slice(&[0, 1, 0, 1]);
    query
}

/// DoT 交换：固定 IP 拨号 → TLS → 2 字节长度前缀帧（每次查询独立连接）。
async fn dot_exchange(host_port: &str, packet: &[u8]) -> Result<Vec<u8>, String> {
    let (host, port) = match host_port.rsplit_once(':') {
        Some((host, port)) => (
            host.to_owned(),
            port.parse::<u16>()
                .map_err(|_| "invalid dot port".to_owned())?,
        ),
        None => (host_port.to_owned(), 853u16),
    };
    let ip = bootstrap_ip(&host)
        .await
        .ok_or("dot bootstrap resolve failed".to_owned())?;
    let stream = crate::net_bind::connect(SocketAddr::new(IpAddr::V4(ip), port))
        .await
        .map_err(|e| e.to_string())?;
    let connector = fetch::tls_connector().map_err(|e| e.to_string())?;
    let server_name =
        ServerName::try_from(host.clone()).map_err(|_| "invalid dot server name".to_owned())?;
    let mut tls = connector
        .connect(server_name, stream)
        .await
        .map_err(|e| format!("dot TLS connect: {e}"))?;
    tls.write_all(&(packet.len() as u16).to_be_bytes())
        .await
        .map_err(|e| e.to_string())?;
    tls.write_all(packet).await.map_err(|e| e.to_string())?;
    tls.flush().await.map_err(|e| e.to_string())?;
    let mut len_buf = [0u8; 2];
    tokio::time::timeout(UPSTREAM_TIMEOUT, tls.read_exact(&mut len_buf))
        .await
        .map_err(|_| "dot upstream timeout".to_owned())?
        .map_err(|e| e.to_string())?;
    let size = usize::from(u16::from_be_bytes(len_buf));
    if size == 0 || size > MAX_DNS_PACKET {
        return Err("dot bad frame size".to_owned());
    }
    let mut buf = vec![0u8; size];
    tokio::time::timeout(UPSTREAM_TIMEOUT, tls.read_exact(&mut buf))
        .await
        .map_err(|_| "dot upstream timeout".to_owned())?
        .map_err(|e| e.to_string())?;
    Ok(buf)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::geo::{GeoIp, GeoSite};
    use base64::Engine as _;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::UdpSocket;

    fn yaml(text: &str) -> serde_yaml_ng::Value {
        serde_yaml_ng::from_str(text).expect("yaml")
    }

    fn test_geo() -> Arc<GeoData> {
        Arc::new(GeoData {
            geoip_cn: Some(GeoIp::parse("1.2.3.0/24\n")),
            geosite_cn: Some(GeoSite::parse("domain:baidu.com\n")),
        })
    }

    /// 本地 UDP DNS 应答器：返回固定 A 记录，统计查询次数。
    /// baidu.com 及其子域固定回 CN IP（1.2.3.4），其余回 `ip`。
    async fn udp_responder(
        ip: [u8; 4],
        ttl: u32,
    ) -> (SocketAddr, Arc<std::sync::atomic::AtomicUsize>) {
        let socket = UdpSocket::bind("127.0.0.1:0").await.expect("bind");
        let addr = socket.local_addr().expect("addr");
        let count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counter = Arc::clone(&count);
        tokio::spawn(async move {
            let mut buf = vec![0u8; MAX_DNS_PACKET];
            loop {
                let Ok((n, peer)) = socket.recv_from(&mut buf).await else {
                    return;
                };
                counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let query = &buf[..n];
                let Some(question) = dns::parse_question(query) else {
                    continue;
                };
                let answer_ip =
                    if question.name == "baidu.com" || question.name.ends_with(".baidu.com") {
                        [1, 2, 3, 4]
                    } else {
                        ip
                    };
                let mut response = Vec::new();
                response.extend_from_slice(&query[..2]);
                response.extend_from_slice(&[0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0, 0, 0, 0]);
                response.extend_from_slice(&query[12..question.end]);
                response.extend_from_slice(&[0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01]);
                response.extend_from_slice(&ttl.to_be_bytes());
                response.extend_from_slice(&[0x00, 0x04]);
                response.extend_from_slice(&answer_ip);
                let _ = socket.send_to(&response, peer).await;
            }
        });
        (addr, count)
    }

    #[test]
    fn parses_upstream_formats() {
        assert_eq!(
            Upstream::parse("223.5.5.5"),
            Some(Upstream::Udp(SocketAddr::from(([223, 5, 5, 5], 53))))
        );
        assert_eq!(
            Upstream::parse("udp://8.8.8.8:5353"),
            Some(Upstream::Udp(SocketAddr::from(([8, 8, 8, 8], 5353))))
        );
        assert_eq!(
            Upstream::parse("https://cloudflare-dns.com/dns-query"),
            Some(Upstream::Doh(
                "https://cloudflare-dns.com/dns-query".to_owned()
            ))
        );
        assert_eq!(
            Upstream::parse("tls://dns.google"),
            Some(Upstream::Dot("dns.google".to_owned()))
        );
        assert_eq!(Upstream::parse("not-an-ip"), None);
    }

    #[test]
    fn config_from_yaml_full() {
        let config = Config::from_yaml(&yaml(
            "enable: true\n\
             nameserver:\n  - 223.5.5.5\n  - https://dns.alidns.com/dns-query\n\
             fallback:\n  - https://cloudflare-dns.com/dns-query\n  - tls://dns.google\n\
             fallback-filter:\n  geoip: true\n  geoip-code: CN\n  domain:\n    - '+.google.com'\n\
             nameserver-policy:\n  'geosite:cn': 119.29.29.29\n  '+.internal.test':\n    - 10.0.0.1\n",
        ));
        assert!(config.enable);
        assert_eq!(config.nameserver.len(), 2);
        assert_eq!(config.fallback.len(), 2);
        assert!(config.fallback_filter_geoip);
        assert_eq!(config.fallback_filter_domains, vec!["+.google.com"]);
        assert_eq!(config.policy.len(), 2);
        assert_eq!(config.policy[0].0, "geosite:cn");
    }

    #[test]
    fn config_defaults_and_disable() {
        let config = Config::from_yaml(&yaml("enable: false\n"));
        assert!(!config.enable);
        // 默认上游：AliDNS DoH + 纯 IP UDP 回退；国内外默认 DoH 保持一致。
        assert_eq!(config.nameserver.len(), 3);
        assert_eq!(config.fallback.len(), 2);
        assert_eq!(
            config.nameserver[0],
            Upstream::Doh(String::from("https://dns.alidns.com/dns-query"))
        );
        assert_eq!(
            config.fallback[0],
            Upstream::Doh(String::from("https://dns.alidns.com/dns-query"))
        );
        let empty = Config::from_yaml(&yaml("other: 1\n"));
        assert!(empty.enable);
    }

    #[test]
    fn unsupported_geoip_code_disables_filter() {
        let config =
            Config::from_yaml(&yaml("fallback-filter:\n  geoip: true\n  geoip-code: US\n"));
        assert!(!config.fallback_filter_geoip);
    }

    #[test]
    fn empty_or_missing_geoip_code_keeps_filter() {
        let empty = Config::from_yaml(&yaml("fallback-filter:\n  geoip: true\n  geoip-code: ''\n"));
        assert!(empty.fallback_filter_geoip);
        let missing = Config::from_yaml(&yaml("fallback-filter:\n  geoip: true\n"));
        assert!(missing.fallback_filter_geoip);
        let lower = Config::from_yaml(&yaml("fallback-filter:\n  geoip: true\n  geoip-code: cn\n"));
        assert!(lower.fallback_filter_geoip);
    }

    #[test]
    fn pattern_matching() {
        let geo = test_geo();
        assert!(matches_pattern("www.baidu.com", "www.baidu.com", &geo));
        assert!(!matches_pattern("www.baidu.com", "baidu.com", &geo));
        assert!(matches_pattern("+.baidu.com", "baidu.com", &geo));
        assert!(matches_pattern("+.baidu.com", "a.b.baidu.com", &geo));
        assert!(!matches_pattern("+.baidu.com", "xbaidu.com", &geo));
        assert!(matches_pattern("*.baidu.com", "a.baidu.com", &geo));
        assert!(!matches_pattern("*.baidu.com", "a.b.baidu.com", &geo));
        assert!(!matches_pattern("*.baidu.com", "baidu.com", &geo));
        assert!(matches_pattern("geosite:cn", "www.baidu.com", &geo));
        assert!(!matches_pattern("geosite:cn", "www.google.com", &geo));
    }

    /// 缓存有上限：大量唯一域名不会让条目数无限增长。
    #[test]
    fn cache_capacity_is_bounded() {
        let resolver = Resolver::new(Config::default(), test_geo());
        for i in 0..(CACHE_MAX * 2) {
            resolver.cache_put(&format!("d{i}.example"), TYPE_A, &[], "test");
        }
        assert!(
            resolver.cache_len() <= CACHE_MAX,
            "len={}",
            resolver.cache_len()
        );
    }

    #[tokio::test]
    async fn ttl_cache_hit_and_clear() {
        let (addr, count) = udp_responder([1, 2, 3, 4], 300).await;
        let resolver = Resolver::new(
            Config {
                nameserver: vec![Upstream::Udp(addr)],
                ..Config::default()
            },
            test_geo(),
        );
        let first = resolver.resolve_a("www.baidu.com").await;
        assert_eq!(first.answers, vec!["1.2.3.4"]);
        assert_eq!(first.rcode, "NOERROR");
        assert!(!first.cached);
        assert_eq!(count.load(std::sync::atomic::Ordering::SeqCst), 1);

        let second = resolver.resolve_a("www.baidu.com").await;
        assert!(second.cached);
        assert_eq!(second.answers, vec!["1.2.3.4"]);
        assert_eq!(count.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert_eq!(resolver.cache_len(), 1);

        resolver.clear_cache();
        assert_eq!(resolver.cache_len(), 0);
        let third = resolver.resolve_a("www.baidu.com").await;
        assert!(!third.cached);
        assert_eq!(count.load(std::sync::atomic::Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn forward_rewrites_id_and_ttl() {
        let (addr, _) = udp_responder([1, 2, 3, 4], 300).await;
        let resolver = Resolver::new(
            Config {
                nameserver: vec![Upstream::Udp(addr)],
                ..Config::default()
            },
            test_geo(),
        );
        let mut query = dns::query_packet("www.baidu.com", TYPE_A);
        query[..2].copy_from_slice(&[0x12, 0x34]);
        let (response, upstream, cached) = resolver.forward(&query, "www.baidu.com", TYPE_A).await;
        let response = response.expect("response");
        assert!(!cached);
        assert_eq!(upstream, addr.to_string());
        assert_eq!(&response[..2], &[0x12, 0x34]);

        // 第二次命中缓存：ID 回填、TTL 不超过原始值。
        query[..2].copy_from_slice(&[0x56, 0x78]);
        let (response, _, cached) = resolver.forward(&query, "www.baidu.com", TYPE_A).await;
        let response = response.expect("cached response");
        assert!(cached);
        assert_eq!(&response[..2], &[0x56, 0x78]);
        let ttl = dns::min_answer_ttl(&response).expect("ttl");
        assert!((1..=300).contains(&ttl));
    }

    #[tokio::test]
    async fn fallback_filter_geoip_switches_upstream() {
        // 国内上游返回非 CN IP（污染）→ 改用 fallback 的 CN IP。
        let (domestic, domestic_count) = udp_responder([8, 8, 8, 8], 300).await;
        let (foreign, foreign_count) = udp_responder([1, 2, 3, 4], 300).await;
        let resolver = Resolver::new(
            Config {
                nameserver: vec![Upstream::Udp(domestic)],
                fallback: vec![Upstream::Udp(foreign)],
                fallback_filter_geoip: true,
                ..Config::default()
            },
            test_geo(),
        );
        let result = resolver.resolve_a("www.google.com").await;
        assert_eq!(result.answers, vec!["1.2.3.4"]);
        assert_eq!(result.upstream, foreign.to_string());
        assert_eq!(domestic_count.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert_eq!(foreign_count.load(std::sync::atomic::Ordering::SeqCst), 1);

        // CN 答案不触发 fallback（应答器对 baidu 回 CN IP）。
        let result = resolver.resolve_a("www.baidu.com").await;
        assert_eq!(result.answers, vec!["1.2.3.4"]);
        assert_eq!(result.upstream, domestic.to_string());
        assert_eq!(foreign_count.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn filter_domain_and_policy_bypass_domestic() {
        let (domestic, domestic_count) = udp_responder([8, 8, 8, 8], 300).await;
        let (foreign, _) = udp_responder([1, 2, 3, 4], 300).await;
        let (policy, _) = udp_responder([1, 2, 3, 9], 300).await;
        let resolver = Resolver::new(
            Config {
                nameserver: vec![Upstream::Udp(domestic)],
                fallback: vec![Upstream::Udp(foreign)],
                fallback_filter_domains: vec!["+.google.com".to_owned()],
                policy: vec![("+.internal.test".to_owned(), vec![Upstream::Udp(policy)])],
                ..Config::default()
            },
            test_geo(),
        );
        let result = resolver.resolve_a("www.google.com").await;
        assert_eq!(result.upstream, foreign.to_string());
        let result = resolver.resolve_a("a.internal.test").await;
        assert_eq!(result.upstream, policy.to_string());
        assert_eq!(result.answers, vec!["1.2.3.9"]);
        // 两条都未经过国内上游。
        assert_eq!(domestic_count.load(std::sync::atomic::Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn doh_upstream_roundtrip() {
        // 本地 HTTP 服务模拟 DoH：校验 ?dns= 报文并回 A 应答。
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.expect("accept");
            let mut buf = Vec::new();
            let mut tmp = [0u8; 4096];
            loop {
                let n = socket.read(&mut tmp).await.expect("read");
                if n == 0 {
                    break;
                }
                buf.extend_from_slice(&tmp[..n]);
                if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    break;
                }
            }
            let head = String::from_utf8_lossy(&buf).to_string();
            assert!(head.starts_with("GET /dns-query?dns="));
            assert!(head.contains("Accept: application/dns-message"));
            let encoded = head
                .split("dns=")
                .nth(1)
                .and_then(|rest| rest.split(' ').next())
                .expect("dns param");
            let query = base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(encoded)
                .expect("base64url");
            let question = dns::parse_question(&query).expect("question");
            assert_eq!(question.name, "www.baidu.com");
            let mut response = Vec::new();
            response.extend_from_slice(&query[..2]);
            response.extend_from_slice(&[0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0, 0, 0, 0]);
            response.extend_from_slice(&query[12..question.end]);
            response.extend_from_slice(&[0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01]);
            response.extend_from_slice(&300u32.to_be_bytes());
            response.extend_from_slice(&[0x00, 0x04, 1, 2, 3, 4]);
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: {}\r\n\r\n",
                response.len()
            );
            socket.write_all(head.as_bytes()).await.expect("write head");
            socket.write_all(&response).await.expect("write body");
        });
        let resolver = Resolver::new(
            Config {
                nameserver: vec![Upstream::Doh(format!("http://{addr}/dns-query"))],
                ..Config::default()
            },
            test_geo(),
        );
        let result = resolver.resolve_a("www.baidu.com").await;
        assert_eq!(result.answers, vec!["1.2.3.4"]);
        assert_eq!(result.rcode, "NOERROR");
        assert!(result.error.is_empty());
    }

    #[tokio::test]
    async fn all_upstreams_fail_reports_servfail() {
        let resolver = Resolver::new(
            Config {
                // 保留端口 1：本机无服务，立即连接失败。
                nameserver: vec![Upstream::Udp(SocketAddr::from(([127, 0, 0, 1], 1)))],
                ..Config::default()
            },
            test_geo(),
        );
        let result = resolver.resolve_a("www.baidu.com").await;
        assert_eq!(result.rcode, "SERVFAIL");
        assert!(!result.error.is_empty());
        assert_eq!(resolver.cache_len(), 0);
    }
}
