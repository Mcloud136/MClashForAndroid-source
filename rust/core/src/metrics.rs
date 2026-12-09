//! 内核计数器与有界连接分段指标；只暴露固定枚举，不记录地址或域名。

use std::{
    collections::{BTreeMap, VecDeque},
    sync::atomic::{AtomicU64, Ordering},
    sync::{Arc, Mutex, MutexGuard, PoisonError},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use serde::{Deserialize, Serialize};

/// ECH 协商状态编码（供旧 IPC 字段兼容）。
pub const ECH_UNKNOWN: u8 = 0;
pub const ECH_ACCEPTED: u8 = 1;
pub const ECH_REJECTED: u8 = 2;
pub const ECH_NOT_OFFERED: u8 = 3;

const RECENT_CAPACITY: usize = 256;

/// ECH 最终状态；按节点独立记录。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EchState {
    Accepted,
    Rejected,
    NotOffered,
    Grease,
    Offered,
    Degraded,
    FetchFailed,
    NoConfig,
}

impl EchState {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Accepted => "accepted",
            Self::Rejected => "rejected",
            Self::NotOffered => "not_offered",
            Self::Grease => "grease",
            Self::Offered => "offered",
            Self::Degraded => "degraded",
            Self::FetchFailed => "fetch_failed",
            Self::NoConfig => "no_config",
        }
    }
}

/// 粗粒度网络标签；不包含 SSID、BSSID、IMSI、位置或运营商精确信息。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkContext {
    pub access_network: String,
    pub radio: String,
    pub carrier: String,
}

impl Default for NetworkContext {
    fn default() -> Self {
        Self {
            access_network: "unknown".to_owned(),
            radio: "unknown".to_owned(),
            carrier: "unknown".to_owned(),
        }
    }
}

impl NetworkContext {
    /// 校验固定枚举，非法值一律归为 unknown。
    #[must_use]
    pub fn normalized(mut self) -> Self {
        self.access_network = match self.access_network.as_str() {
            "wifi" | "cellular" | "ethernet" => self.access_network,
            _ => "unknown".to_owned(),
        };
        self.radio = match self.radio.as_str() {
            "4g" | "5g" => self.radio,
            _ => "unknown".to_owned(),
        };
        self.carrier = match self.carrier.as_str() {
            "mobile" | "unicom" | "telecom" => self.carrier,
            _ => "unknown".to_owned(),
        };
        self
    }
}

/// 固定连接结果/错误分类。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnectionError {
    Success,
    DnsTimeout,
    DnsFailed,
    TcpTimeout,
    TlsTimeout,
    TlsFailed,
    EchFetchFailed,
    NoEchConfig,
    WsRejected,
    CapabilityRejected,
    VlessFailed,
    AlpnRejected,
    EchRejected,
    H2Timeout,
    H2Failed,
    XhttpGetRejected,
    XhttpPostRejected,
    XhttpTimeout,
    XhttpStall,
    XhttpLiveness,
    XhttpUploadLimit,
    XhttpFailed,
    ConnectFailed,
    Cancelled,
    Unknown,
}

impl ConnectionError {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Success => "success",
            Self::DnsTimeout => "dns_timeout",
            Self::DnsFailed => "dns_failed",
            Self::TcpTimeout => "tcp_timeout",
            Self::TlsTimeout => "tls_timeout",
            Self::TlsFailed => "tls_failed",
            Self::EchFetchFailed => "ech_fetch_failed",
            Self::NoEchConfig => "ech_no_config",
            Self::WsRejected => "ws_rejected",
            Self::CapabilityRejected => "capability_rejected",
            Self::VlessFailed => "vless_failed",
            Self::AlpnRejected => "alpn_rejected",
            Self::EchRejected => "ech_rejected",
            Self::H2Timeout => "h2_timeout",
            Self::H2Failed => "h2_failed",
            Self::XhttpGetRejected => "xhttp_get_rejected",
            Self::XhttpPostRejected => "xhttp_post_rejected",
            Self::XhttpTimeout => "xhttp_timeout",
            Self::XhttpStall => "xhttp_stall",
            Self::XhttpLiveness => "xhttp_liveness",
            Self::XhttpUploadLimit => "xhttp_upload_limit",
            Self::XhttpFailed => "xhttp_failed",
            Self::ConnectFailed => "connect_failed",
            Self::Cancelled => "cancelled",
            Self::Unknown => "unknown",
        }
    }
}

/// 单次连接的可观测快照。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ConnectionRecord {
    pub timestamp_ms: i64,
    pub client_version: String,
    pub access_network: String,
    pub radio: String,
    pub carrier: String,
    pub node_id: Option<u64>,
    pub route_kind: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dns_duration_ms: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tcp_connect_duration_ms: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tls_handshake_duration_ms: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ws_upgrade_duration_ms: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vless_auth_duration_ms: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub first_byte_duration_ms: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub address_family: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub alpn: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ech_status: Option<EchState>,
    pub connect_result: String,
}

/// 最近窗口内某阶段的分位数摘要。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct StageSummary {
    pub count: u64,
    pub p50_ms: f64,
    pub p95_ms: f64,
    pub p99_ms: f64,
}

/// 有界连接指标快照。
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct ConnectionMetricsSnapshot {
    pub total: u64,
    pub succeeded: u64,
    pub failed: u64,
    pub results: BTreeMap<String, u64>,
    pub stages: BTreeMap<String, StageSummary>,
    pub node_ech_status: BTreeMap<String, String>,
    pub recent: Vec<ConnectionRecord>,
}

#[derive(Debug, Default)]
struct ConnectionStore {
    total: u64,
    succeeded: u64,
    failed: u64,
    results: BTreeMap<String, u64>,
    recent: VecDeque<ConnectionRecord>,
    node_ech: BTreeMap<u64, EchState>,
}

/// 进程内计数器与连接指标存储。
#[derive(Debug, Default)]
pub struct KernelMetrics {
    connections_total: AtomicU64,
    connections_active: AtomicU64,
    bytes_up: AtomicU64,
    bytes_down: AtomicU64,
    connections: Mutex<ConnectionStore>,
    network_context: Mutex<NetworkContext>,
}

impl KernelMetrics {
    /// 累加两个方向的观测字节数。
    pub fn add_bytes(&self, up: u64, down: u64) {
        if up > 0 {
            self.bytes_up.fetch_add(up, Ordering::Relaxed);
        }
        if down > 0 {
            self.bytes_down.fetch_add(down, Ordering::Relaxed);
        }
    }

    /// 返回 `(total, active, bytes_up, bytes_down)`。
    #[must_use]
    pub fn snapshot(&self) -> (u64, u64, u64, u64) {
        (
            self.connections_total.load(Ordering::Relaxed),
            self.connections_active.load(Ordering::Relaxed),
            self.bytes_up.load(Ordering::Relaxed),
            self.bytes_down.load(Ordering::Relaxed),
        )
    }

    /// 更新粗粒度网络标签；新连接记录会捕获当前值。
    pub fn set_network_context(&self, context: NetworkContext) {
        *self
            .network_context
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = context.normalized();
    }

    /// 当前粗粒度网络标签。
    #[must_use]
    pub fn network_context(&self) -> NetworkContext {
        self.network_context
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// 记录一次出站连接；ECH 状态按稳定节点 ID 独立更新。
    pub fn record_connection(&self, record: ConnectionRecord) {
        let mut store = lock_connections(&self.connections);
        store.total += 1;
        if record.connect_result == ConnectionError::Success.as_str() {
            store.succeeded += 1;
        } else {
            store.failed += 1;
        }
        *store
            .results
            .entry(record.connect_result.to_owned())
            .or_default() += 1;
        if let (Some(node_id), Some(status)) = (record.node_id, record.ech_status) {
            store.node_ech.insert(node_id, status);
        }
        if store.recent.len() == RECENT_CAPACITY {
            store.recent.pop_front();
        }
        store.recent.push_back(record);
    }

    /// 有界环形快照与固定枚举聚合。
    #[must_use]
    pub fn connection_snapshot(&self) -> ConnectionMetricsSnapshot {
        let store = lock_connections(&self.connections);
        ConnectionMetricsSnapshot {
            total: store.total,
            succeeded: store.succeeded,
            failed: store.failed,
            results: store.results.clone(),
            stages: stage_summaries(&store.recent),
            node_ech_status: store
                .node_ech
                .iter()
                .map(|(node_id, status)| (node_id.to_string(), status.as_str().to_owned()))
                .collect(),
            recent: store.recent.iter().cloned().collect(),
        }
    }
}

fn lock_connections(store: &Mutex<ConnectionStore>) -> MutexGuard<'_, ConnectionStore> {
    store.lock().unwrap_or_else(PoisonError::into_inner)
}

type StageSelector = (&'static str, fn(&ConnectionRecord) -> Option<f64>);

fn stage_summaries(records: &VecDeque<ConnectionRecord>) -> BTreeMap<String, StageSummary> {
    let selectors: [StageSelector; 6] = [
        ("dns_duration_ms", |record| record.dns_duration_ms),
        ("tcp_connect_duration_ms", |record| {
            record.tcp_connect_duration_ms
        }),
        ("tls_handshake_duration_ms", |record| {
            record.tls_handshake_duration_ms
        }),
        ("ws_upgrade_duration_ms", |record| {
            record.ws_upgrade_duration_ms
        }),
        ("vless_auth_duration_ms", |record| {
            record.vless_auth_duration_ms
        }),
        ("first_byte_duration_ms", |record| {
            record.first_byte_duration_ms
        }),
    ];
    selectors
        .into_iter()
        .map(|(name, select)| {
            let mut values = records.iter().filter_map(select).collect::<Vec<_>>();
            values.sort_by(f64::total_cmp);
            (
                name.to_owned(),
                StageSummary {
                    count: values.len() as u64,
                    p50_ms: percentile(&values, 0.50),
                    p95_ms: percentile(&values, 0.95),
                    p99_ms: percentile(&values, 0.99),
                },
            )
        })
        .collect()
}

fn percentile(sorted: &[f64], quantile: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let index = ((sorted.len() - 1) as f64 * quantile).round() as usize;
    sorted[index.min(sorted.len() - 1)]
}

/// 连接阶段记录器；未显式完成时 Drop 记为 unknown，避免提前返回丢失失败样本。
#[derive(Debug)]
pub struct ConnectionRecorder {
    metrics: Arc<KernelMetrics>,
    node_id: Option<u64>,
    route_kind: &'static str,
    network: NetworkContext,
    started: Instant,
    dns: Option<Duration>,
    tcp: Option<Duration>,
    tls: Duration,
    ws: Option<Duration>,
    vless: Option<Duration>,
    first_byte: Option<Duration>,
    address_family: Option<&'static str>,
    alpn: Option<&'static str>,
    ech_status: Option<EchState>,
    finished: bool,
}

impl ConnectionRecorder {
    /// 为代理节点或 DIRECT 创建记录器。
    #[must_use]
    pub fn new(
        metrics: Arc<KernelMetrics>,
        node_id: Option<u64>,
        route_kind: &'static str,
    ) -> Self {
        Self {
            network: metrics.network_context(),
            metrics,
            node_id,
            route_kind,
            started: Instant::now(),
            dns: None,
            tcp: None,
            tls: Duration::ZERO,
            ws: None,
            vless: None,
            first_byte: None,
            address_family: None,
            alpn: None,
            ech_status: None,
            finished: false,
        }
    }

    pub fn set_dns(&mut self, duration: Duration) {
        self.dns = Some(duration);
    }

    pub fn set_tcp(&mut self, duration: Duration) {
        self.tcp = Some(duration);
    }

    /// 累加 TLS 阶段（包含 ECH 重试）。
    pub fn add_tls(&mut self, duration: Duration) {
        self.tls += duration;
    }

    pub fn set_ws(&mut self, duration: Duration) {
        self.ws = Some(duration);
    }

    pub fn set_vless(&mut self, duration: Duration) {
        self.vless = Some(duration);
    }

    pub fn set_first_byte(&mut self, duration: Duration) {
        self.first_byte = Some(duration);
    }

    pub fn set_address_family(&mut self, family: crate::network::AddressFamily) {
        self.address_family = Some(match family {
            crate::network::AddressFamily::V4 => "ipv4",
            crate::network::AddressFamily::V6 => "ipv6",
        });
    }

    /// 记录最终 ALPN；只允许固定协议名。
    pub fn set_alpn(&mut self, alpn: &'static str) {
        self.alpn = Some(alpn);
    }

    pub fn set_ech(&mut self, status: EchState) {
        self.ech_status = Some(status);
    }

    /// 完成记录并写入环形指标。
    pub fn finish(&mut self, result: Result<(), ConnectionError>) {
        if self.finished {
            return;
        }
        self.finished = true;
        let result = result.err().unwrap_or(ConnectionError::Success);
        let elapsed = self.started.elapsed();
        let record = ConnectionRecord {
            timestamp_ms: unix_ms(),
            client_version: env!("CARGO_PKG_VERSION").to_owned(),
            access_network: self.network.access_network.clone(),
            radio: self.network.radio.clone(),
            carrier: self.network.carrier.clone(),
            node_id: self.node_id,
            route_kind: self.route_kind.to_owned(),
            dns_duration_ms: self.dns.map(duration_ms),
            tcp_connect_duration_ms: self.tcp.map(duration_ms),
            tls_handshake_duration_ms: (result == ConnectionError::Success
                || self.tls > Duration::ZERO)
                .then(|| duration_ms(self.tls)),
            ws_upgrade_duration_ms: self.ws.map(duration_ms),
            vless_auth_duration_ms: self.vless.map(duration_ms),
            first_byte_duration_ms: self
                .first_byte
                .or_else(|| (result == ConnectionError::Success).then_some(elapsed))
                .map(duration_ms),
            address_family: self.address_family.map(str::to_owned),
            alpn: self.alpn.map(str::to_owned),
            ech_status: self.ech_status,
            connect_result: result.as_str().to_owned(),
        };
        self.metrics.record_connection(record);
    }
}

impl Drop for ConnectionRecorder {
    fn drop(&mut self) {
        self.finish(Err(ConnectionError::Unknown));
    }
}

fn unix_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| i64::try_from(elapsed.as_millis()).unwrap_or(i64::MAX))
        .unwrap_or_default()
}

fn duration_ms(duration: Duration) -> f64 {
    duration.as_secs_f64() * 1_000.0
}

/// 连接关闭时自动减少活跃计数，覆盖所有提前返回路径。
#[derive(Debug)]
pub struct ActiveGuard {
    metrics: Arc<KernelMetrics>,
}

impl Drop for ActiveGuard {
    fn drop(&mut self) {
        self.metrics
            .connections_active
            .fetch_sub(1, Ordering::Relaxed);
    }
}

/// 记录一次新接受的 SOCKS5 连接，返回 RAII guard。
#[must_use]
pub fn on_accept(metrics: &Arc<KernelMetrics>) -> ActiveGuard {
    metrics.connections_total.fetch_add(1, Ordering::Relaxed);
    metrics.connections_active.fetch_add(1, Ordering::Relaxed);
    ActiveGuard {
        metrics: Arc::clone(metrics),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn active_count_returns_to_zero_on_drop() {
        let metrics = Arc::new(KernelMetrics::default());
        let guard = on_accept(&metrics);
        assert_eq!(metrics.snapshot(), (1, 1, 0, 0));
        drop(guard);
        assert_eq!(metrics.snapshot(), (1, 0, 0, 0));
    }

    #[test]
    fn byte_counters_accumulate() {
        let metrics = KernelMetrics::default();
        metrics.add_bytes(100, 0);
        metrics.add_bytes(0, 2048);
        metrics.add_bytes(0, 0);
        assert_eq!(metrics.snapshot(), (0, 0, 100, 2048));
    }

    #[test]
    fn connection_window_is_bounded_and_summarizes_stages() {
        let metrics = KernelMetrics::default();
        for index in 0..300 {
            metrics.record_connection(ConnectionRecord {
                timestamp_ms: 1,
                client_version: "test".to_owned(),
                access_network: "wifi".to_owned(),
                radio: "unknown".to_owned(),
                carrier: "unknown".to_owned(),
                node_id: Some(10),
                route_kind: "proxy".to_owned(),
                dns_duration_ms: Some(index as f64),
                tcp_connect_duration_ms: Some(index as f64 * 2.0),
                tls_handshake_duration_ms: None,
                ws_upgrade_duration_ms: None,
                vless_auth_duration_ms: None,
                first_byte_duration_ms: None,
                address_family: Some("ipv4".to_owned()),
                alpn: Some("http/1.1".to_owned()),
                ech_status: Some(EchState::Accepted),
                connect_result: ConnectionError::Success.as_str().to_owned(),
            });
        }
        let snapshot = metrics.connection_snapshot();
        assert_eq!(snapshot.total, 300);
        assert_eq!(snapshot.recent.len(), RECENT_CAPACITY);
        assert_eq!(snapshot.stages["dns_duration_ms"].count, 256);
        assert_eq!(snapshot.node_ech_status["10"], "accepted");
    }

    #[test]
    fn network_context_is_coarse_and_captured_per_connection() {
        let metrics = Arc::new(KernelMetrics::default());
        metrics.set_network_context(NetworkContext {
            access_network: "ssid".to_owned(),
            radio: "5g".to_owned(),
            carrier: "telecom".to_owned(),
        });
        {
            let mut recorder = ConnectionRecorder::new(Arc::clone(&metrics), None, "direct");
            recorder.finish(Ok(()));
        }
        metrics.set_network_context(NetworkContext {
            access_network: "wifi".to_owned(),
            radio: "unknown".to_owned(),
            carrier: "unknown".to_owned(),
        });
        {
            let mut recorder = ConnectionRecorder::new(Arc::clone(&metrics), None, "direct");
            recorder.finish(Ok(()));
        }
        let snapshot = metrics.connection_snapshot();
        assert_eq!(snapshot.recent[0].access_network, "unknown");
        assert_eq!(snapshot.recent[0].radio, "5g");
        assert_eq!(snapshot.recent[0].carrier, "telecom");
        assert_eq!(snapshot.recent[1].access_network, "wifi");
        assert!(!snapshot.recent[0].client_version.is_empty());
        assert!(snapshot.recent[0].timestamp_ms > 0);
    }

    #[test]
    fn recorder_drop_records_unknown_failure() {
        let metrics = Arc::new(KernelMetrics::default());
        {
            let _recorder = ConnectionRecorder::new(Arc::clone(&metrics), Some(10), "proxy");
        }
        let snapshot = metrics.connection_snapshot();
        assert_eq!(snapshot.total, 1);
        assert_eq!(snapshot.failed, 1);
        assert_eq!(snapshot.results["unknown"], 1);
    }
}
