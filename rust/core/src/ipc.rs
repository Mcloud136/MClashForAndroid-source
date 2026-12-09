//! 内核侧 IPC 方法处理。
//!
//! 提供 `status` / `reload` / `metrics` / `node_probe` / `nodes` /
//! `probe_nodes` / `select_node` / `log_tail` / `diagnostics`。
//! `reload` 复用与定时重载相同的「先构建、后替换」路径，失败时保留现有路由器。

use std::collections::HashMap;
use std::io::{Read, Seek, SeekFrom};
use std::net::{IpAddr, Ipv4Addr};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

#[cfg(windows)]
use crate::contract::{METHOD_GET_SYSTEM_PROXY, METHOD_SET_SYSTEM_PROXY};
use crate::{
    EventSink, Handler, IpcError,
    contract::{
        DEFAULT_LOG_TAIL_LINES, ERR_FORBIDDEN_TARGET, ERR_INVALID_PARAMS, ERR_UNKNOWN_GROUP,
        ERR_UNKNOWN_METHOD, ERR_UNKNOWN_NODE, LogTailParams, LogTailResult, MAX_LOG_TAIL_LINES,
        MAX_PROBE_TIMEOUT_MS, METHOD_APPLY_PROFILE, METHOD_CONNECTIONS, METHOD_DIAGNOSTICS,
        METHOD_GET_OUTBOUND_MODE, METHOD_GET_RULES, METHOD_LOG_TAIL, METHOD_METRICS,
        METHOD_NODE_PROBE, METHOD_NODES, METHOD_PROBE_NODES, METHOD_RELOAD, METHOD_SELECT_NODE,
        METHOD_SET_OUTBOUND_MODE, METHOD_STATUS, NodeProbeOutcome, NodeProbeParams,
        NodeProbeResult, OutboundModeView, ProbeNodesParams, ProbeNodesResult, RulesView,
        SelectNodeParams, SelectNodeResult, SetOutboundModeParams, is_loopback_target,
    },
};
use arc_swap::ArcSwap;
use async_trait::async_trait;
use futures::future::join_all;
use serde_json::{Value, json};
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;

use crate::{
    context::AppContext,
    geo::GeoData,
    redact, reload,
    router::{Route, SelectionError},
    rules::Target,
};

/// 内核运行环境信息，供 `log_tail` / `diagnostics` 使用。
pub struct KernelEnv {
    /// 内核日志文件路径；缺省时 `log_tail` 返回空。
    pub log_path: Option<PathBuf>,
    /// fake-ip DNS 服务是否启用。
    pub dns_enabled: bool,
    /// SOCKS5 监听端口（系统代理指向用）。
    pub listen_port: u16,
}

pub struct KernelHandler {
    context: Arc<AppContext>,
    source: ArcSwap<reload::Source>,
    geo: Arc<GeoData>,
    env: KernelEnv,
    version: AtomicU64,
    started: Instant,
    /// 最近一次 `probe_nodes` 的结果，按节点名索引；不写健康表，避免污染 `url-test`。
    probe_cache: Mutex<HashMap<String, NodeProbeOutcome>>,
    /// apply_profile 写入的托管文件路径。
    managed_path: PathBuf,
    /// 速率采样：(时刻, 累计上行, 累计下行)，用于计算实时 B/s。
    rate_sample: Mutex<(Instant, u64, u64)>,
}

impl KernelHandler {
    #[must_use]
    pub fn new(
        context: Arc<AppContext>,
        source: reload::Source,
        geo: Arc<GeoData>,
        env: KernelEnv,
    ) -> Self {
        let managed_path = crate::logging::default_dir().join("managed-profile.json");
        Self {
            context,
            source: ArcSwap::from_pointee(source),
            geo,
            env,
            version: AtomicU64::new(0),
            started: Instant::now(),
            probe_cache: Mutex::new(HashMap::new()),
            managed_path,
            rate_sample: Mutex::new((Instant::now(), 0, 0)),
        }
    }

    #[cfg(windows)]
    fn get_system_proxy(&self) -> Value {
        json!({ "enabled": crate::sysproxy::is_enabled() })
    }

    #[cfg(windows)]
    fn set_system_proxy(&self, params: Value) -> Result<Value, IpcError> {
        let enable = params
            .get("enable")
            .and_then(Value::as_bool)
            .ok_or_else(|| IpcError::Remote {
                code: ERR_INVALID_PARAMS.to_owned(),
                message: "missing 'enable'".to_owned(),
            })?;
        let port = self.env.listen_port;
        crate::sysproxy::set_enabled(enable, port).map_err(|e| IpcError::Remote {
            code: "sysproxy_failed".to_owned(),
            message: e,
        })?;
        Ok(json!({ "enabled": enable }))
    }

    /// 计算实时速率（B/s）：与上次采样的字节差除以时间差。
    fn sample_rate(&self, up: u64, down: u64) -> (u64, u64) {
        let Ok(mut sample) = self.rate_sample.lock() else {
            return (0, 0);
        };
        let now = Instant::now();
        let dt = now.duration_since(sample.0).as_secs_f64();
        let (ur, dr) = if dt > 0.05 {
            (
                up.saturating_sub(sample.1) as f64 / dt,
                down.saturating_sub(sample.2) as f64 / dt,
            )
        } else {
            (0.0, 0.0)
        };
        *sample = (now, up, down);
        (ur as u64, dr as u64)
    }

    async fn reload(&self) -> Result<Value, IpcError> {
        let _config_change = self.context.lock_config_change().await;
        let source = self.source.load();
        let bytes = reload::fetch(&source)
            .await
            .map_err(|error| IpcError::Remote {
                code: "fetch_failed".to_owned(),
                message: error.to_string(),
            })?;
        let (router, secrets) = reload::build_router_with_secrets(&bytes, Arc::clone(&self.geo))
            .map_err(|error| IpcError::Remote {
                code: "validate_failed".to_owned(),
                message: error.to_string(),
            })?;
        self.context
            .capability_secrets
            .replace(secrets)
            .map_err(|_| IpcError::Remote {
                code: "invalid_capability_secrets".to_owned(),
                message: "invalid capability secret snapshot".to_owned(),
            })?;
        let rules = router.rule_count();
        self.context.replace_router(router);
        let version = self.version.fetch_add(1, Ordering::Relaxed) + 1;
        Ok(json!({ "version": version, "rules": rules }))
    }

    async fn apply_profile(&self, params: Value) -> Result<Value, IpcError> {
        let _config_change = self.context.lock_config_change().await;
        let profile_value = params.get("profile").ok_or_else(|| IpcError::Remote {
            code: ERR_INVALID_PARAMS.to_owned(),
            message: "missing 'profile' field".to_owned(),
        })?;
        let raw_bytes = serde_json::to_vec(profile_value).map_err(|error| IpcError::Remote {
            code: ERR_INVALID_PARAMS.to_owned(),
            message: format!("serialize profile: {error}"),
        })?;
        let (bytes, secrets) =
            reload::sanitize_profile_bytes(&raw_bytes).map_err(|error| IpcError::Remote {
                code: "validate_failed".to_owned(),
                message: error.to_string(),
            })?;
        let router = reload::build_router(&bytes, Arc::clone(&self.geo)).map_err(|error| {
            IpcError::Remote {
                code: "validate_failed".to_owned(),
                message: error.to_string(),
            }
        })?;
        let rules = router.rule_count();
        // 先写临时文件并落盘，再替换路由器，最后原子发布托管文件与 source。
        // 避免进程在写文件中途退出时，定时 reload 读到半份 JSON。
        if let Some(parent) = self.managed_path.parent() {
            tokio::fs::create_dir_all(parent)
                .await
                .map_err(|error| IpcError::Remote {
                    code: "write_failed".to_owned(),
                    message: format!("create profile directory: {error}"),
                })?;
        }
        let temp_path = self.managed_path.with_extension("json.tmp");
        // Windows 的 FlushFileBuffers 要求写权限：必须以写句柄打开后 sync_all。
        let mut file =
            tokio::fs::File::create(&temp_path)
                .await
                .map_err(|error| IpcError::Remote {
                    code: "write_failed".to_owned(),
                    message: format!("create temporary profile: {error}"),
                })?;
        file.write_all(&bytes)
            .await
            .map_err(|error| IpcError::Remote {
                code: "write_failed".to_owned(),
                message: format!("write temporary profile: {error}"),
            })?;
        file.sync_all().await.map_err(|error| IpcError::Remote {
            code: "write_failed".to_owned(),
            message: format!("sync temporary profile: {error}"),
        })?;
        drop(file);
        tokio::fs::rename(&temp_path, &self.managed_path)
            .await
            .map_err(|error| IpcError::Remote {
                code: "write_failed".to_owned(),
                message: format!("publish managed profile: {error}"),
            })?;
        self.context
            .capability_secrets
            .replace(secrets)
            .map_err(|_| IpcError::Remote {
                code: "invalid_capability_secrets".to_owned(),
                message: "invalid capability secret snapshot".to_owned(),
            })?;
        self.context.replace_router(router);
        self.source
            .store(Arc::new(reload::Source::File(self.managed_path.clone())));
        let version = self.version.fetch_add(1, Ordering::Relaxed) + 1;
        Ok(json!({ "version": version, "rules": rules }))
    }

    fn status_body(&self, detail: bool) -> Value {
        let mut body = json!({
            "rules": self.context.router().rule_count(),
            "version": self.version.load(Ordering::Relaxed),
            "uptime_s": self.started.elapsed().as_secs(),
        });
        if detail {
            body["fakeip_entries"] = json!(self.context.fakeip.len());
            body["source"] = json!(match &**self.source.load() {
                reload::Source::File(path) => format!("file:{}", path.display()),
                reload::Source::Url(_) => "url".to_owned(),
            });
        }
        body
    }

    /// 内核内部状态；不回显订阅地址与 token。
    fn inject_capability_secrets(&self, params: Value) -> Result<Value, IpcError> {
        let inputs = serde_json::from_value::<Vec<crate::capability::SecretInput>>(
            params
                .get("secrets")
                .cloned()
                .ok_or_else(|| IpcError::Remote {
                    code: ERR_INVALID_PARAMS.to_owned(),
                    message: "missing 'secrets' field".to_owned(),
                })?,
        )
        .map_err(|_| IpcError::Remote {
            code: ERR_INVALID_PARAMS.to_owned(),
            message: "invalid capability secret snapshot".to_owned(),
        })?;
        let count = self
            .context
            .capability_secrets
            .replace(inputs)
            .map_err(|_| IpcError::Remote {
                code: "invalid_capability_secrets".to_owned(),
                message: "invalid capability secret snapshot".to_owned(),
            })?;
        Ok(json!({ "count": count }))
    }

    fn set_network_context(&self, params: Value) -> Result<Value, IpcError> {
        let context =
            serde_json::from_value::<crate::metrics::NetworkContext>(params).map_err(|_| {
                IpcError::Remote {
                    code: ERR_INVALID_PARAMS.to_owned(),
                    message: "invalid network context".to_owned(),
                }
            })?;
        self.context.metrics.set_network_context(context);
        Ok(json!({ "updated": true }))
    }

    fn metrics_body(&self) -> Value {
        let (total, active, up, down) = self.context.metrics.snapshot();
        let (up_rate, down_rate) = self.sample_rate(up, down);
        json!({
            "uptime_s": self.started.elapsed().as_secs(),
            "rules": self.context.router().rule_count(),
            "version": self.version.load(Ordering::Relaxed),
            "fakeip_entries": self.context.fakeip.len(),
            "connections_total": total,
            "connections_active": active,
            "bytes_up": up,
            "bytes_down": down,
            "up_rate": up_rate,
            "down_rate": down_rate,
            "source_kind": match &**self.source.load() {
                reload::Source::File(_) => "file",
                reload::Source::Url(_) => "url",
            },
            "ech_status": match crate::ech::last_status() {
                crate::metrics::ECH_ACCEPTED => "accepted",
                crate::metrics::ECH_REJECTED => "rejected",
                crate::metrics::ECH_NOT_OFFERED => "not_offered",
                _ => "unknown",
            },
            "mode": self.context.router().outbound_mode().as_str(),
            "kernel_rss_bytes": crate::procinfo::rss_bytes(),
            "listen_port": self.env.listen_port,
            "system_memory_bytes": crate::procinfo::total_memory_bytes(),
            "connection_metrics": self.context.metrics.connection_snapshot(),
        })
    }

    /// 活跃连接快照（脱敏：host/链路/规则/字节/时间）。
    fn connections(&self) -> Value {
        let views = self.context.tracker.snapshot();
        let conns: Vec<Value> = views
            .iter()
            .map(|c| {
                json!({
                    "host": c.host,
                    "chain": c.chain,
                    "rule": c.rule,
                    "up": c.up,
                    "down": c.down,
                    "start": c.start,
                })
            })
            .collect();
        json!({ "connections": conns })
    }

    /// 当前出站模式。
    fn get_outbound_mode(&self) -> Value {
        json!(OutboundModeView {
            mode: self.context.router().outbound_mode(),
        })
    }

    /// 切换出站模式（rule / global / direct）。
    fn set_outbound_mode(&self, params: Value) -> Result<Value, IpcError> {
        let params: SetOutboundModeParams =
            serde_json::from_value(object_params(params)).map_err(|error| IpcError::Remote {
                code: ERR_INVALID_PARAMS.to_owned(),
                message: error.to_string(),
            })?;
        self.context.router().set_outbound_mode(params.mode);
        Ok(json!(OutboundModeView { mode: params.mode }))
    }

    /// 环形日志尾部读取；下发前逐行脱敏（契约 §6 第 3 条）。
    fn log_tail(&self, params: Value) -> Result<Value, IpcError> {
        let params: LogTailParams =
            serde_json::from_value(object_params(params)).map_err(|error| IpcError::Remote {
                code: ERR_INVALID_PARAMS.to_owned(),
                message: error.to_string(),
            })?;
        let requested = params.lines.unwrap_or(DEFAULT_LOG_TAIL_LINES);
        if requested == 0 || requested > MAX_LOG_TAIL_LINES {
            return Err(IpcError::Remote {
                code: ERR_INVALID_PARAMS.to_owned(),
                message: format!("lines must be 1..={MAX_LOG_TAIL_LINES}"),
            });
        }
        let redactor = redact::from_router(&self.context.router());
        let lines: Vec<String> = self
            .read_log_tail(requested)
            .iter()
            .map(|line| redactor.redact(line))
            .collect();
        let returned = lines.len();
        serde_json::to_value(LogTailResult {
            requested,
            returned,
            lines,
        })
        .map_err(|error| IpcError::Remote {
            code: "serialize_failed".to_owned(),
            message: error.to_string(),
        })
    }

    /// 读取日志文件尾部 N 行（最多回看 256 KiB，避免整文件加载）。
    fn read_log_tail(&self, count: usize) -> Vec<String> {
        let Some(path) = &self.env.log_path else {
            return Vec::new();
        };
        let Ok(mut file) = std::fs::File::open(path) else {
            return Vec::new();
        };
        let len = file.metadata().map(|m| m.len()).unwrap_or(0);
        let start = len.saturating_sub(256 * 1024);
        if file.seek(SeekFrom::Start(start)).is_err() {
            return Vec::new();
        }
        let mut buf = Vec::new();
        if file.read_to_end(&mut buf).is_err() {
            return Vec::new();
        }
        let text = String::from_utf8_lossy(&buf);
        let mut lines: Vec<&str> = text.lines().collect();
        if start > 0 && !lines.is_empty() {
            lines.remove(0); // 丢弃可能被截断的首行
        }
        let skip = lines.len().saturating_sub(count);
        lines[skip..].iter().map(|s| (*s).to_owned()).collect()
    }

    /// 连接统计 + DNS 泄漏自检 + 崩溃取证（日志内容脱敏后下发）。
    fn diagnostics(&self) -> Value {
        let mut body = self.metrics_body();
        let router = self.context.router();
        // DNS 自检：知名解析器 IP 的路由判定；direct 意味着 DNS 流量可能绕过代理。
        let resolver_route = match router.route(&Target::Ip(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))))
        {
            Ok(Route::Proxy(_)) => "proxy",
            Ok(Route::Direct) => "direct",
            Ok(Route::Reject) => "reject",
            Err(_) => "unknown",
        };
        body["dns"] = json!({
            "server_enabled": self.env.dns_enabled,
            "resolver_route": resolver_route,
            "fakeip_entries": self.context.fakeip.len(),
        });
        let redactor = redact::from_router(&router);
        let tail = self.read_log_tail(MAX_LOG_TAIL_LINES);
        let panics: Vec<String> = tail
            .iter()
            .filter(|line| line.contains("thread panicked"))
            .map(|line| redactor.redact(line))
            .collect();
        body["crash"] = json!({
            "panic_count": panics.len(),
            "last_panic": panics.last(),
        });
        body["log"] = json!({
            "file": self.env.log_path.as_ref().map(|p| p.display().to_string()),
            "size_bytes": self
                .env
                .log_path
                .as_ref()
                .and_then(|p| std::fs::metadata(p).ok())
                .map(|m| m.len()),
        });
        body
    }

    /// 当前生效的原始规则行（只读）；规则行不含节点地址与凭据（契约 §6）。
    fn get_rules(&self) -> Result<Value, IpcError> {
        let view = RulesView {
            rules: self.context.router().rule_lines().to_vec(),
            version: self.version.load(Ordering::Relaxed),
        };
        serde_json::to_value(view).map_err(|error| IpcError::Remote {
            code: "serialize_failed".to_owned(),
            message: error.to_string(),
        })
    }

    /// 策略组与节点的可观测快照（不含节点地址与凭据）。
    fn nodes_body(&self) -> Result<Value, IpcError> {
        let mut snapshot = self.context.router().node_snapshot();
        if let Ok(cache) = self.probe_cache.lock() {
            for node in &mut snapshot.nodes {
                if let Some(outcome) = cache.get(&node.name) {
                    node.tcp_ok = Some(outcome.reachable);
                    node.tcp_rtt_ms = outcome.rtt_ms;
                    node.tcp_error = outcome.error_code.clone();
                }
            }
        }
        serde_json::to_value(snapshot).map_err(|error| IpcError::Remote {
            code: "serialize_failed".to_owned(),
            message: error.to_string(),
        })
    }

    /// 对所有**配置中已登记**的节点并发做 TCP 连接探测。
    ///
    /// 与 `node_probe` 的回环白名单不同：这里的目标来自 profile 本身，属于
    /// 显式调用触发的主动外连；响应只回显节点名，地址绝不离开内核。
    /// 结果仅作观测，不写入健康表（`url-test` 仍由经代理的 HTTP 探测驱动）。
    async fn probe_nodes(&self, params: Value) -> Result<Value, IpcError> {
        let params: ProbeNodesParams =
            serde_json::from_value(object_params(params)).map_err(|error| IpcError::Remote {
                code: ERR_INVALID_PARAMS.to_owned(),
                message: error.to_string(),
            })?;
        if params.timeout_ms == 0 || params.timeout_ms > MAX_PROBE_TIMEOUT_MS {
            return Err(IpcError::Remote {
                code: ERR_INVALID_PARAMS.to_owned(),
                message: format!("timeout_ms must be 1..={MAX_PROBE_TIMEOUT_MS}"),
            });
        }

        let deadline = Duration::from_millis(params.timeout_ms);
        let mut results: Vec<NodeProbeOutcome> =
            join_all(self.context.router().probe_targets().into_iter().map(
                |(name, address)| async move {
                    let started = Instant::now();
                    let outcome =
                        tokio::time::timeout(deadline, TcpStream::connect(address.as_str())).await;
                    let (reachable, rtt_ms, error_code) = match outcome {
                        Ok(Ok(stream)) => {
                            drop(stream);
                            (true, Some(started.elapsed().as_secs_f64() * 1000.0), None)
                        }
                        Ok(Err(_)) => (false, None, Some("connect_failed".to_owned())),
                        Err(_) => (false, None, Some("timeout".to_owned())),
                    };
                    tracing::info!(
                        node = %name,
                        reachable,
                        rtt_ms = ?rtt_ms,
                        error_code = ?error_code,
                        "node tcp probe"
                    );
                    NodeProbeOutcome {
                        name,
                        reachable,
                        rtt_ms,
                        error_code,
                    }
                },
            ))
            .await;
        results.sort_by(|left, right| left.name.cmp(&right.name));

        match self.probe_cache.lock() {
            Ok(mut cache) => {
                cache.clear();
                cache.extend(
                    results
                        .iter()
                        .map(|outcome| (outcome.name.clone(), outcome.clone())),
                );
            }
            Err(error) => tracing::warn!(%error, "probe cache poisoned"),
        }
        serde_json::to_value(ProbeNodesResult { results }).map_err(|error| IpcError::Remote {
            code: "serialize_failed".to_owned(),
            message: error.to_string(),
        })
    }

    /// 手动锁定策略组成员，或恢复自动策略。
    fn select_node(&self, params: Value) -> Result<Value, IpcError> {
        let params: SelectNodeParams =
            serde_json::from_value(params).map_err(|error| IpcError::Remote {
                code: ERR_INVALID_PARAMS.to_owned(),
                message: error.to_string(),
            })?;
        let router = self.context.router();
        if let Err(error) = router.set_selection(&params.group, params.node.as_deref()) {
            let code = match error {
                SelectionError::UnknownGroup => ERR_UNKNOWN_GROUP,
                SelectionError::UnknownNode => ERR_UNKNOWN_NODE,
                SelectionError::Poisoned => "handler_error",
            };
            return Err(IpcError::Remote {
                code: code.to_owned(),
                message: format!("select_node rejected: {error:?}"),
            });
        }
        let view = router
            .node_snapshot()
            .groups
            .into_iter()
            .find(|group| group.name == params.group)
            .ok_or_else(|| IpcError::Remote {
                code: ERR_UNKNOWN_GROUP.to_owned(),
                message: "group vanished after selection".to_owned(),
            })?;
        tracing::info!(
            group = %params.group,
            mode = ?view.mode,
            selected = %view.selected,
            "node selection changed"
        );
        serde_json::to_value(SelectNodeResult {
            group: params.group,
            mode: view.mode,
            selected: view.selected,
        })
        .map_err(|error| IpcError::Remote {
            code: "serialize_failed".to_owned(),
            message: error.to_string(),
        })
    }

    /// 对指定 `host:port` 做 TCP 连接延迟探测。
    ///
    /// 当前仅允许回环目标，避免 IPC 成为任意内网探测入口；C1 后续里程碑会
    /// 扩展到配置中已登记的节点。探测失败是正常结果，不作为 IPC 错误返回。
    async fn node_probe(&self, params: Value) -> Result<Value, IpcError> {
        let params: NodeProbeParams =
            serde_json::from_value(params).map_err(|error| IpcError::Remote {
                code: ERR_INVALID_PARAMS.to_owned(),
                message: error.to_string(),
            })?;
        if params.timeout_ms == 0 || params.timeout_ms > MAX_PROBE_TIMEOUT_MS {
            return Err(IpcError::Remote {
                code: ERR_INVALID_PARAMS.to_owned(),
                message: format!("timeout_ms must be 1..={MAX_PROBE_TIMEOUT_MS}"),
            });
        }
        if !is_loopback_target(&params.address) {
            return Err(IpcError::Remote {
                code: ERR_FORBIDDEN_TARGET.to_owned(),
                message: "node_probe currently allows loopback targets only".to_owned(),
            });
        }

        let address = params.address;
        let started = Instant::now();
        let outcome = tokio::time::timeout(
            Duration::from_millis(params.timeout_ms),
            TcpStream::connect(address.as_str()),
        )
        .await;
        let result = match outcome {
            Ok(Ok(stream)) => {
                drop(stream);
                NodeProbeResult {
                    address,
                    reachable: true,
                    rtt_ms: Some(started.elapsed().as_secs_f64() * 1000.0),
                    error_code: None,
                }
            }
            Ok(Err(_)) => NodeProbeResult::unreachable(address, "connect_failed"),
            Err(_) => NodeProbeResult::unreachable(address, "timeout"),
        };
        serde_json::to_value(result).map_err(|error| IpcError::Remote {
            code: "serialize_failed".to_owned(),
            message: error.to_string(),
        })
    }
}

/// 无参方法允许调用方省略 `params`（`Value::Null`）。
fn object_params(params: Value) -> Value {
    if params.is_null() { json!({}) } else { params }
}

/// 事件发出时刻（Unix 微秒），供控制面测量端到端延迟。
fn now_us() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |value| value.as_micros() as u64)
}

/// 把处理器错误拆成事件载荷需要的 `code` / `message`。
fn error_parts(error: &IpcError) -> (String, String) {
    match error {
        IpcError::Remote { code, message } => (code.clone(), message.clone()),
        other => ("handler_error".to_owned(), other.to_string()),
    }
}

#[async_trait]
impl Handler for KernelHandler {
    async fn handle(&self, method: &str, params: Value) -> Result<Value, IpcError> {
        match method {
            METHOD_STATUS => {
                let detail = params
                    .get("detail")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                Ok(self.status_body(detail))
            }
            METHOD_RELOAD => self.reload().await,
            METHOD_METRICS => Ok(self.metrics_body()),
            "metrics.setNetworkContext" => self.set_network_context(params),
            METHOD_NODE_PROBE => self.node_probe(params).await,
            METHOD_NODES => self.nodes_body(),
            METHOD_PROBE_NODES => self.probe_nodes(params).await,
            METHOD_SELECT_NODE => self.select_node(params),
            METHOD_LOG_TAIL => self.log_tail(params),
            METHOD_DIAGNOSTICS => Ok(self.diagnostics()),
            METHOD_GET_RULES => self.get_rules(),
            METHOD_APPLY_PROFILE => self.apply_profile(params).await,
            "inject_capability_secrets" => self.inject_capability_secrets(params),
            #[cfg(windows)]
            METHOD_GET_SYSTEM_PROXY => Ok(self.get_system_proxy()),
            #[cfg(windows)]
            METHOD_SET_SYSTEM_PROXY => self.set_system_proxy(params),
            METHOD_GET_OUTBOUND_MODE => Ok(self.get_outbound_mode()),
            METHOD_SET_OUTBOUND_MODE => self.set_outbound_mode(params),
            METHOD_CONNECTIONS => Ok(self.connections()),
            other => Err(IpcError::Remote {
                code: ERR_UNKNOWN_METHOD.to_owned(),
                message: format!("unknown method: {other}"),
            }),
        }
    }

    /// `reload` 的结果以事件形式推送后，再返回同一份响应。
    ///
    /// 事件先入队、响应后入队，由单一 writer 串行写出，因此客户端总是先看到事件；
    /// 事件推送失败（队列满/连接关闭）不影响请求本身的成败。
    async fn handle_with(
        &self,
        method: &str,
        params: Value,
        events: &EventSink,
    ) -> Result<Value, IpcError> {
        if method != METHOD_RELOAD {
            return self.handle(method, params).await;
        }

        match self.reload().await {
            Ok(value) => {
                events.send(
                    "reload",
                    json!({
                        "state": "applied",
                        "version": value.get("version").cloned().unwrap_or(Value::Null),
                        "rules": value.get("rules").cloned().unwrap_or(Value::Null),
                        "ts_us": now_us(),
                    }),
                );
                Ok(value)
            }
            Err(error) => {
                let (code, message) = error_parts(&error);
                events.send(
                    "reload",
                    json!({
                        "state": "rejected",
                        "code": code,
                        "message": message,
                        "ts_us": now_us(),
                    }),
                );
                Err(error)
            }
        }
    }
}

/// 启动 IPC 服务。仅 Windows 实现；其他平台记录告警并忽略。
#[cfg(windows)]
pub fn spawn(
    pipe: String,
    context: Arc<AppContext>,
    source: reload::Source,
    geo: Arc<GeoData>,
    env: KernelEnv,
) {
    let handler = Arc::new(KernelHandler::new(context, source, geo, env));
    tracing::info!(pipe = %pipe, "ipc server listening");
    drop(tokio::spawn(async move {
        if let Err(error) = crate::ipc_transport::pipe::serve(&pipe, handler).await {
            tracing::error!(%error, "ipc server stopped");
        }
    }));
}

#[cfg(not(windows))]
pub fn spawn(
    _pipe: String,
    _context: Arc<AppContext>,
    _source: reload::Source,
    _geo: Arc<GeoData>,
    _env: KernelEnv,
) {
    tracing::warn!("--ipc-pipe is only supported on Windows");
}
