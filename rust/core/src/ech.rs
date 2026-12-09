//! ECH（Encrypted Client Hello）配置获取：DoH HTTPS 记录 + 按域名单飞 + 有界负缓存。
//!
//! 目标：避免 TLS SNI 明文泄露，同时保证慢 DoH 不阻塞其他域名、重复失败不制造请求风暴。
//! 网络不可用时的明文回退由 outbound 按显式 policy 决定，本模块不把它伪装成安全拒绝。

use std::{
    collections::HashMap,
    future::Future,
    path::{Path, PathBuf},
    sync::{Arc, LazyLock, Mutex, MutexGuard, PoisonError},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use anyhow::Result;
use base64::Engine as _;
use rustls::{
    client::EchConfig,
    crypto::aws_lc_rs::hpke::ALL_SUPPORTED_SUITES,
    pki_types::{DnsName, EchConfigListBytes},
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::time::Instant;

/// 最近一次 ECH 协商状态（全局，供 IPC metrics 暴露）。
static LAST_ECH_STATUS: std::sync::atomic::AtomicU8 =
    std::sync::atomic::AtomicU8::new(crate::metrics::ECH_UNKNOWN);

/// 记录最近一次 ECH 协商状态。
pub fn set_last_status(status: u8) {
    LAST_ECH_STATUS.store(status, std::sync::atomic::Ordering::Relaxed);
}

/// 最近一次 ECH 协商状态编码。
#[must_use]
pub fn last_status() -> u8 {
    LAST_ECH_STATUS.load(std::sync::atomic::Ordering::Relaxed)
}

const DEFAULT_TTL_SECS: u64 = 300;
const NOT_FOUND_TTL_SECS: u64 = 60;
const MIN_BACKOFF_SECS: u64 = 5;
const MAX_BACKOFF_SECS: u64 = 300;
const REFETCH_COOLDOWN_SECS: u64 = 10;
const DEGRADED_SECS: u64 = 300;
const MAX_NAME_BYTES: usize = 253;
const MAX_GENERATION_RETRIES: usize = 3;
const DOH_ENDPOINT: &str = "https://dns.alidns.com/resolve";

/// 磁盘快照文件名（位于缓存目录下）。
const DISK_FILE: &str = "ech-cache.json";
/// 快照格式版本；不匹配则整体丢弃。
const DISK_VERSION: u32 = 1;
/// 磁盘条目上限，防止异常输入膨胀。
const MAX_DISK_ENTRIES: usize = 64;

/// 最近一次查询结果。调用方据此区分“无配置、临时失败、降级窗口”。
#[derive(Clone)]
pub(crate) enum Lookup {
    Ready(EchConfigHandle),
    NotFound,
    Transient,
    Degraded,
}

/// 已就绪的 ECH 配置及其 generation。
#[derive(Clone)]
pub(crate) struct EchConfigHandle {
    /// rustls 解析后的配置（WS 等非指纹路径使用）。
    pub(crate) config: EchConfig,
    /// 原始 ECHConfigList（BoringSSL `SSL_set1_ech_config_list` 使用）。
    pub(crate) raw: Vec<u8>,
    pub(crate) generation: u64,
}

/// 缓存查询模式。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Refresh {
    Auto,
    /// 拒绝后刷新；`stale_generation` 是刚被拒绝的配置代次。
    ///
    /// 计划 §5 方案 2 落地后，本变体不再由出站 ECH 策略构造（拒绝直接按策略
    /// degrade/明文回退）；保留给缓存单测与显式失效场景。
    #[cfg_attr(not(test), allow(dead_code))]
    Force {
        stale_generation: u64,
    },
}

#[derive(Clone)]
struct CacheEntry {
    config: EchConfig,
    /// 原始 ECHConfigList 字节（BoringSSL 路径直接使用）。
    raw: Vec<u8>,
    /// 原始 ECHConfigList（base64），用于落盘快照。
    encoded: String,
    expires_at: Instant,
    generation: u64,
}

#[derive(Default)]
struct Inner {
    cache: Option<CacheEntry>,
    degraded_until: Option<Instant>,
    next_fetch_at: Option<Instant>,
    not_found_until: Option<Instant>,
    last_refetch: Option<Instant>,
    failures: u32,
    generation: u64,
    refresh_credit: bool,
    fetching: bool,
}

struct DomainState {
    fetch_lock: tokio::sync::Mutex<()>,
    inner: Mutex<Inner>,
}

impl Default for DomainState {
    fn default() -> Self {
        Self {
            fetch_lock: tokio::sync::Mutex::new(()),
            inner: Mutex::new(Inner::default()),
        }
    }
}

struct FetchingGuard<'a> {
    state: &'a DomainState,
    armed: bool,
}

impl<'a> FetchingGuard<'a> {
    fn new(state: &'a DomainState) -> Self {
        Self { state, armed: true }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for FetchingGuard<'_> {
    fn drop(&mut self) {
        if self.armed {
            lock_inner(self.state).fetching = false;
        }
    }
}

static ECH_STATE: LazyLock<Mutex<HashMap<String, Arc<DomainState>>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

fn lock_table() -> MutexGuard<'static, HashMap<String, Arc<DomainState>>> {
    ECH_STATE.lock().unwrap_or_else(PoisonError::into_inner)
}

fn lock_inner(state: &DomainState) -> MutexGuard<'_, Inner> {
    state.inner.lock().unwrap_or_else(PoisonError::into_inner)
}

fn state_for(key: &str) -> Arc<DomainState> {
    let mut table = lock_table();
    table
        .entry(key.to_owned())
        .or_insert_with(|| Arc::new(DomainState::default()))
        .clone()
}

fn existing_state(key: &str) -> Option<Arc<DomainState>> {
    lock_table().get(key).cloned()
}

/// 磁盘快照（版本 + 条目）。
#[derive(Debug, Serialize, Deserialize)]
struct DiskSnapshot {
    version: u32,
    entries: Vec<DiskEntry>,
}

/// 单条落盘缓存：查询名 + 原始 ECHConfigList(base64) + 绝对过期时间（Unix 秒）。
#[derive(Debug, Clone, Serialize, Deserialize)]
struct DiskEntry {
    name: String,
    config: String,
    expires_at: u64,
}

/// 磁盘缓存目录；未设置时不落盘（如非 FlClash 模式）。
static CACHE_DIR: LazyLock<Mutex<Option<PathBuf>>> = LazyLock::new(|| Mutex::new(None));
/// 串行化磁盘读写，避免并发覆盖。
static DISK_IO: LazyLock<Mutex<()>> = LazyLock::new(|| Mutex::new(()));

fn cache_dir() -> Option<PathBuf> {
    CACHE_DIR
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone()
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0)
}

/// 设置磁盘缓存目录；随后可调用 [`load_disk_cache`] 载入快照。
pub fn set_cache_dir(dir: PathBuf) {
    *CACHE_DIR.lock().unwrap_or_else(PoisonError::into_inner) = Some(dir);
}

fn snapshot_path(dir: &Path) -> PathBuf {
    dir.join(DISK_FILE)
}

fn snapshot_from_memory() -> Vec<DiskEntry> {
    let now = Instant::now();
    let now_wall = unix_now();
    let table = lock_table();
    let mut entries = Vec::new();
    for (name, state) in table.iter() {
        let inner = lock_inner(state);
        let Some(cache) = &inner.cache else { continue };
        if cache.expires_at <= now || cache.encoded.is_empty() {
            continue;
        }
        let remaining = cache.expires_at.duration_since(now);
        entries.push(DiskEntry {
            name: name.clone(),
            config: cache.encoded.clone(),
            expires_at: now_wall.saturating_add(remaining.as_secs().min(3_600)),
        });
        if entries.len() >= MAX_DISK_ENTRIES {
            break;
        }
    }
    entries
}

fn write_snapshot(path: &Path, entries: &[DiskEntry]) {
    let Ok(bytes) = serde_json::to_vec(&DiskSnapshot {
        version: DISK_VERSION,
        entries: entries.to_vec(),
    }) else {
        return;
    };
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let tmp = path.with_extension("json.tmp");
    let written = (|| -> std::io::Result<()> {
        use std::io::Write;
        let mut file = std::fs::File::create(&tmp)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
        }
        file.write_all(&bytes)?;
        file.sync_all()?;
        drop(file);
        if std::fs::rename(&tmp, path).is_err() {
            let _ = std::fs::remove_file(path);
            std::fs::rename(&tmp, path)?;
        }
        Ok(())
    })();
    if let Err(error) = written {
        tracing::warn!(
            path = %path.display(),
            error = %error,
            "ECH disk cache write failed"
        );
        let _ = std::fs::remove_file(&tmp);
    }
}

fn read_snapshot(path: &Path) -> Option<Vec<DiskEntry>> {
    let bytes = std::fs::read(path).ok()?;
    let snapshot: DiskSnapshot = serde_json::from_slice(&bytes).ok()?;
    if snapshot.version != DISK_VERSION {
        return None;
    }
    Some(snapshot.entries)
}

/// 把磁盘条目并入内存缓存；仅填充空位，返回载入条数。
fn apply_disk_entries(entries: Vec<DiskEntry>, now: Instant, now_wall: u64) -> usize {
    let mut loaded = 0;
    for entry in entries.into_iter().take(MAX_DISK_ENTRIES) {
        let Some(key) = normalize_name(&entry.name) else {
            continue;
        };
        let remaining = entry.expires_at.saturating_sub(now_wall);
        if remaining == 0 {
            continue;
        }
        let Ok(bytes) = base64::engine::general_purpose::STANDARD.decode(&entry.config) else {
            continue;
        };
        let Ok(config) = EchConfig::new(
            EchConfigListBytes::from(bytes.clone()),
            ALL_SUPPORTED_SUITES,
        ) else {
            continue;
        };
        let ttl = Duration::from_secs(remaining.min(3_600));
        let expires_at = now.checked_add(ttl).unwrap_or(now);
        let state = state_for(&key);
        let mut inner = lock_inner(&state);
        if inner.cache.is_some() {
            continue;
        }
        inner.cache = Some(CacheEntry {
            config,
            raw: bytes,
            encoded: entry.config,
            expires_at,
            generation: inner.generation,
        });
        inner.next_fetch_at = Some(expires_at);
        loaded += 1;
    }
    loaded
}

/// 载入磁盘快照（启动时调用）；过期/非法条目直接丢弃。
pub fn load_disk_cache() {
    let Some(dir) = cache_dir() else {
        return;
    };
    let _io = DISK_IO.lock().unwrap_or_else(PoisonError::into_inner);
    let Some(entries) = read_snapshot(&snapshot_path(&dir)) else {
        return;
    };
    let loaded = apply_disk_entries(entries, Instant::now(), unix_now());
    if loaded > 0 {
        tracing::info!(loaded, "ECH disk cache loaded");
    }
}

/// 将当前内存缓存写回磁盘（过期条目自动剔除）。
fn persist_snapshot() {
    let Some(dir) = cache_dir() else {
        return;
    };
    let _io = DISK_IO.lock().unwrap_or_else(PoisonError::into_inner);
    let entries = snapshot_from_memory();
    write_snapshot(&snapshot_path(&dir), &entries);
}

fn normalize_name(query_name: &str) -> Option<String> {
    let trimmed = query_name.trim().trim_end_matches('.');
    if trimmed.is_empty() || trimmed.len() > MAX_NAME_BYTES {
        return None;
    }
    DnsName::try_from_str(trimmed).ok()?;
    Some(trimmed.to_ascii_lowercase())
}

fn deadline(now: Instant, duration: Duration) -> Option<Instant> {
    now.checked_add(duration)
}

fn backoff(failures: u32) -> Duration {
    let shift = failures.saturating_sub(1).min(6);
    let secs = MIN_BACKOFF_SECS
        .saturating_mul(1u64 << shift)
        .min(MAX_BACKOFF_SECS);
    Duration::from_secs(secs)
}

fn clamp_ttl(secs: u64) -> Duration {
    Duration::from_secs(secs.min(3_600))
}

enum Action {
    Return(Lookup),
    Fetch { generation: u64 },
}

fn ready(inner: &Inner, cache: &CacheEntry) -> Lookup {
    Lookup::Ready(EchConfigHandle {
        config: cache.config.clone(),
        raw: cache.raw.clone(),
        generation: inner.generation,
    })
}

fn inspect(state: &DomainState, now: Instant, mode: Refresh, reserve: bool) -> Action {
    let mut inner = lock_inner(state);
    if inner.degraded_until.is_some_and(|until| now < until) {
        return Action::Return(Lookup::Degraded);
    }
    if mode == Refresh::Auto
        && let Some(cache) = &inner.cache
        && now < cache.expires_at
    {
        return Action::Return(ready(&inner, cache));
    }
    if !reserve && inner.fetching {
        return Action::Fetch {
            generation: inner.generation,
        };
    }
    if let Refresh::Force { stale_generation } = mode
        && let Some(cache) = &inner.cache
        && now < cache.expires_at
        && cache.generation > stale_generation
    {
        return Action::Return(ready(&inner, cache));
    }
    if mode == Refresh::Auto && inner.not_found_until.is_some_and(|at| now < at) {
        return Action::Return(Lookup::NotFound);
    }
    if mode == Refresh::Auto && inner.next_fetch_at.is_some_and(|at| now < at) {
        return Action::Return(Lookup::Transient);
    }
    if matches!(mode, Refresh::Force { .. })
        && !inner.refresh_credit
        && inner.last_refetch.is_some_and(|last| {
            now < deadline(last, Duration::from_secs(REFETCH_COOLDOWN_SECS)).unwrap_or(last)
        })
    {
        return Action::Return(Lookup::Transient);
    }

    let generation = inner.generation;
    if reserve {
        if inner.refresh_credit {
            inner.refresh_credit = false;
        }
        inner.last_refetch = Some(now);
        inner.next_fetch_at = deadline(now, Duration::from_secs(MIN_BACKOFF_SECS));
        inner.not_found_until = None;
        inner.fetching = true;
    }
    Action::Fetch { generation }
}

/// 获取 ECH 配置。`Force` 用于精确 Rejected 后的清缓存重拉。
pub(crate) async fn lookup(query_name: &str, mode: Refresh) -> Lookup {
    lookup_with(query_name, mode, fetch_ech_config).await
}

async fn lookup_with<F, Fut>(query_name: &str, mode: Refresh, fetch: F) -> Lookup
where
    F: Fn(String) -> Fut,
    Fut: Future<Output = Result<FetchedEch, FetchFailure>>,
{
    let Some(key) = normalize_name(query_name) else {
        return Lookup::NotFound;
    };
    let state = state_for(&key);

    for _ in 0..MAX_GENERATION_RETRIES {
        let now = Instant::now();
        if let Action::Return(result) = inspect(&state, now, mode, false) {
            return result;
        }

        let _fetch_guard = state.fetch_lock.lock().await;
        let now = Instant::now();
        let generation = match inspect(&state, now, mode, true) {
            Action::Return(result) => return result,
            Action::Fetch { generation } => generation,
        };
        let mut fetching_guard = FetchingGuard::new(&state);

        let result = fetch(key.clone()).await;
        let now = Instant::now();
        let mut inner = lock_inner(&state);
        if inner.generation != generation {
            inner.fetching = false;
            fetching_guard.disarm();
            drop(inner);
            continue;
        }

        match result {
            Ok(fetched) => {
                let ttl = clamp_ttl(fetched.ttl.as_secs());
                let cache = CacheEntry {
                    config: fetched.config.clone(),
                    raw: fetched.raw.clone(),
                    encoded: fetched.encoded.clone(),
                    expires_at: deadline(now, ttl).unwrap_or(now),
                    generation: inner.generation,
                };
                inner.cache = Some(cache.clone());
                inner.failures = 0;
                inner.next_fetch_at = deadline(now, ttl);
                inner.not_found_until = None;
                inner.last_refetch = Some(now);
                inner.refresh_credit = false;
                inner.degraded_until = None;
                inner.fetching = false;
                fetching_guard.disarm();
                tracing::info!(
                    query_name = %key,
                    ttl_secs = ttl.as_secs(),
                    "ECH config fetched"
                );
                let result = ready(&inner, &cache);
                drop(inner);
                persist_snapshot();
                return result;
            }
            Err(FetchFailure::NotFound) => {
                inner.cache = None;
                inner.failures = 0;
                inner.next_fetch_at = None;
                inner.not_found_until = deadline(now, Duration::from_secs(NOT_FOUND_TTL_SECS));
                inner.refresh_credit = false;
                inner.fetching = false;
                fetching_guard.disarm();
                tracing::debug!(query_name = %key, "no ECH config in HTTPS record");
                drop(inner);
                persist_snapshot();
                return Lookup::NotFound;
            }
            Err(FetchFailure::Transient) => {
                inner.failures = inner.failures.saturating_add(1);
                let delay = backoff(inner.failures);
                inner.next_fetch_at = deadline(now, delay);
                inner.not_found_until = None;
                inner.refresh_credit = false;
                inner.fetching = false;
                fetching_guard.disarm();
                tracing::warn!(
                    query_name = %key,
                    failures = inner.failures,
                    backoff_secs = delay.as_secs(),
                    "ECH config fetch transient failure"
                );
                return Lookup::Transient;
            }
        }
    }
    Lookup::Transient
}

/// 使指定 generation 的缓存失效，并授予一次立即重拉额度。
///
/// 计划 §5 方案 2 后不再由出站 ECH 拒绝路径调用；保留给缓存单测/显式失效。
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn invalidate(query_name: &str, generation: u64) -> bool {
    let Some(key) = normalize_name(query_name) else {
        return false;
    };
    let Some(state) = existing_state(&key) else {
        return false;
    };
    let mut inner = lock_inner(&state);
    if inner.generation != generation {
        return false;
    }
    inner.cache = None;
    inner.generation = inner.generation.wrapping_add(1);
    inner.refresh_credit = true;
    inner.next_fetch_at = None;
    inner.not_found_until = None;
    inner.last_refetch = None;
    inner.degraded_until = None;
    tracing::debug!(query_name = %key, generation, "ECH cache invalidated");
    drop(inner);
    persist_snapshot();
    true
}

/// 进入有界降级窗口；仅当前 generation 生效。
pub(crate) fn degrade(query_name: &str, generation: u64) -> bool {
    let Some(key) = normalize_name(query_name) else {
        return false;
    };
    let Some(state) = existing_state(&key) else {
        return false;
    };
    let mut inner = lock_inner(&state);
    if inner.generation != generation {
        return false;
    }
    let now = Instant::now();
    inner.degraded_until = deadline(now, Duration::from_secs(DEGRADED_SECS));
    inner.cache = None;
    inner.next_fetch_at = None;
    inner.not_found_until = None;
    inner.refresh_credit = false;
    inner.generation = inner.generation.wrapping_add(1);
    tracing::warn!(
        query_name = %key,
        generation,
        "ECH generation degraded to plain TLS for bounded window"
    );
    drop(inner);
    persist_snapshot();
    true
}

struct FetchedEch {
    config: EchConfig,
    /// 原始 ECHConfigList 字节（BoringSSL 路径直接使用）。
    raw: Vec<u8>,
    /// 原始 ECHConfigList（base64）。
    encoded: String,
    ttl: Duration,
}

#[derive(Debug)]
enum FetchFailure {
    NotFound,
    Transient,
}

async fn fetch_ech_config(query_name: String) -> Result<FetchedEch, FetchFailure> {
    let url = format!("{DOH_ENDPOINT}?name={query_name}&type=HTTPS");
    let response = crate::fetch::fetch_url_with_policy(&url, crate::fetch::FetchPolicy::ECH)
        .await
        .map_err(|error| {
            tracing::debug!(error = %format!("{error:#}"), "ECH config fetch failed");
            FetchFailure::Transient
        })?;
    parse_doh_response(&response)
}

fn parse_doh_response(body: &[u8]) -> Result<FetchedEch, FetchFailure> {
    let value: Value = serde_json::from_slice(body).map_err(|_| FetchFailure::Transient)?;
    let status = value
        .get("Status")
        .and_then(Value::as_u64)
        .ok_or(FetchFailure::Transient)?;
    match status {
        0 | 3 => {}
        _ => return Err(FetchFailure::Transient),
    }
    let Some(answers) = value.get("Answer").and_then(Value::as_array) else {
        return Err(FetchFailure::NotFound);
    };

    let mut config = None;
    let mut config_raw = None;
    let mut config_encoded = None;
    let mut min_ttl = None;
    let mut saw_ech = false;
    for answer in answers {
        if answer.get("type").and_then(Value::as_u64) != Some(65) {
            continue;
        }
        let Some(data) = answer.get("data").and_then(Value::as_str) else {
            continue;
        };
        let Some(encoded) = extract_ech_param(data) else {
            continue;
        };
        saw_ech = true;
        let ttl = answer
            .get("TTL")
            .and_then(Value::as_u64)
            .unwrap_or(DEFAULT_TTL_SECS);
        min_ttl = Some(min_ttl.map_or(ttl, |current: u64| current.min(ttl)));
        if config.is_some() {
            continue;
        }
        let Ok(bytes) = base64::engine::general_purpose::STANDARD.decode(encoded) else {
            continue;
        };
        let Ok(parsed) = EchConfig::new(
            EchConfigListBytes::from(bytes.clone()),
            ALL_SUPPORTED_SUITES,
        ) else {
            continue;
        };
        config = Some(parsed);
        config_raw = Some(bytes);
        config_encoded = Some(encoded.to_owned());
    }

    match config {
        Some(config) => Ok(FetchedEch {
            config,
            raw: config_raw.unwrap_or_default(),
            encoded: config_encoded.unwrap_or_default(),
            ttl: clamp_ttl(min_ttl.unwrap_or(DEFAULT_TTL_SECS)),
        }),
        None if saw_ech => Err(FetchFailure::Transient),
        None => Err(FetchFailure::NotFound),
    }
}

fn extract_ech_param(data: &str) -> Option<&str> {
    let bytes = data.as_bytes();
    let mut offset = 0usize;
    while let Some(relative) = data[offset..].find("ech=") {
        let start = offset + relative;
        let boundary = start == 0 || bytes[start - 1].is_ascii_whitespace();
        if boundary {
            let rest = &data[start + 4..];
            let quoted = rest.strip_prefix('"')?;
            let end = quoted.find('"')?;
            return Some(&quoted[..end]);
        }
        offset = start + 4;
    }
    None
}

#[cfg(test)]
pub(crate) mod tests {
    use std::sync::{
        Arc,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    };

    use super::{
        DiskEntry, EchConfigHandle, FetchFailure, FetchedEch, Lookup, Refresh, apply_disk_entries,
        clamp_ttl, extract_ech_param, invalidate, lookup_with, parse_doh_response, read_snapshot,
        write_snapshot,
    };
    use rustls::client::EchConfig;
    use rustls::crypto::aws_lc_rs::hpke::ALL_SUPPORTED_SUITES;
    use rustls::pki_types::EchConfigListBytes;

    const ECH_B64: &str = "AEn+DQBFKwAgACABWIHUGj4u+PIggYXcR5JF0gYk3dCRioBW8uJq9H4mKAAIAAEAAQABAANAEnB1YmxpYy50bHMtZWNoLmRldgAA";

    fn unique(prefix: &str) -> String {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        format!(
            "{prefix}-{}.example.com",
            SEQ.fetch_add(1, Ordering::Relaxed)
        )
    }

    fn config() -> EchConfig {
        let bytes = base64::Engine::decode(&base64::engine::general_purpose::STANDARD, ECH_B64)
            .expect("base64");
        EchConfig::new(EchConfigListBytes::from(bytes), ALL_SUPPORTED_SUITES).expect("ech config")
    }

    fn fetched(ttl_secs: u64) -> FetchedEch {
        let raw = base64::Engine::decode(&base64::engine::general_purpose::STANDARD, ECH_B64)
            .expect("base64");
        FetchedEch {
            config: config(),
            raw,
            encoded: ECH_B64.to_owned(),
            ttl: std::time::Duration::from_secs(ttl_secs),
        }
    }

    fn ready_generation(result: Lookup) -> Option<u64> {
        match result {
            Lookup::Ready(EchConfigHandle { generation, .. }) => Some(generation),
            _ => None,
        }
    }

    /// 出站策略测试用：真实填充 ECH 缓存并返回 generation（无需网络）。
    pub(crate) async fn seed_ready_for_test(query_name: &str) -> Option<u64> {
        let ready = lookup_with(query_name, Refresh::Auto, |_| async { Ok(fetched(300)) }).await;
        ready_generation(ready)
    }

    /// 出站策略测试用：检查 degrade 生效后下一次 lookup 为 Degraded（不触发 fetch）。
    pub(crate) async fn lookup_after_degrade_for_test(query_name: &str) -> Lookup {
        lookup_with(query_name, Refresh::Auto, |_| async {
            Err(FetchFailure::Transient)
        })
        .await
    }

    #[test]
    fn extracts_svcb_ech_parameter() {
        let data = r#"1 . alpn="h2" ipv4hint="192.0.2.1" ech="ABC=" ipv6hint="2001:db8::1""#;
        assert_eq!(extract_ech_param(data), Some("ABC="));
        assert_eq!(extract_ech_param(r#"1 . xech="no" ech="yes""#), Some("yes"));
        assert_eq!(extract_ech_param("1 . alpn=h2"), None);
    }

    #[test]
    fn parses_doh_ech_and_ttl() {
        let body = format!(
            r#"{{"Status":0,"Answer":[{{"type":65,"TTL":42,"data":"1 . alpn=\"h2\" ech=\"{ECH_B64}\""}}]}}"#
        );
        let parsed = parse_doh_response(body.as_bytes()).expect("parse");
        assert_eq!(clamp_ttl(parsed.ttl.as_secs()).as_secs(), 42);
        let expected_raw =
            base64::Engine::decode(&base64::engine::general_purpose::STANDARD, ECH_B64)
                .expect("decode ECH_B64");
        assert_eq!(
            parsed.raw, expected_raw,
            "raw must be the decoded ECHConfigList for BoringSSL"
        );

        let none = br#"{"Status":0,"Answer":[{"type":65,"TTL":300,"data":"1 . alpn=h2"}]}"#;
        assert!(matches!(
            parse_doh_response(none),
            Err(FetchFailure::NotFound)
        ));

        let malformed =
            br#"{"Status":0,"Answer":[{"type":65,"TTL":300,"data":"1 . ech=\"%%%\""}]}"#;
        assert!(matches!(
            parse_doh_response(malformed),
            Err(FetchFailure::Transient)
        ));
    }

    #[tokio::test]
    async fn concurrent_lookups_share_one_fetch() {
        let name = unique("singleflight");
        let calls = Arc::new(AtomicUsize::new(0));
        let mut futures = Vec::new();
        for _ in 0..100 {
            let calls = Arc::clone(&calls);
            futures.push(lookup_with(&name, Refresh::Auto, move |_| {
                let calls = Arc::clone(&calls);
                async move {
                    calls.fetch_add(1, Ordering::Relaxed);
                    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
                    Ok(fetched(300))
                }
            }));
        }
        let results = futures::future::join_all(futures).await;
        assert_eq!(calls.load(Ordering::Relaxed), 1);
        assert!(
            results
                .into_iter()
                .all(|result| ready_generation(result).is_some())
        );
    }

    #[tokio::test(start_paused = true)]
    async fn negative_cache_and_backoff_advance_with_fake_clock() {
        let not_found = unique("notfound");
        let calls = Arc::new(AtomicUsize::new(0));
        for expected in [1, 1] {
            let calls_for_fetch = Arc::clone(&calls);
            let result = lookup_with(&not_found, Refresh::Auto, move |_| {
                let calls_for_fetch = Arc::clone(&calls_for_fetch);
                async move {
                    calls_for_fetch.fetch_add(1, Ordering::Relaxed);
                    Err(FetchFailure::NotFound)
                }
            })
            .await;
            assert!(matches!(result, Lookup::NotFound));
            assert_eq!(calls.load(Ordering::Relaxed), expected);
        }
        tokio::time::advance(std::time::Duration::from_secs(61)).await;
        let calls_for_fetch = Arc::clone(&calls);
        let result = lookup_with(&not_found, Refresh::Auto, move |_| {
            let calls_for_fetch = Arc::clone(&calls_for_fetch);
            async move {
                calls_for_fetch.fetch_add(1, Ordering::Relaxed);
                Err(FetchFailure::NotFound)
            }
        })
        .await;
        assert!(matches!(result, Lookup::NotFound));
        assert_eq!(calls.load(Ordering::Relaxed), 2);

        let transient = unique("transient");
        let calls = Arc::new(AtomicUsize::new(0));
        let calls2 = Arc::clone(&calls);
        let result = lookup_with(&transient, Refresh::Auto, move |_| {
            let calls2 = Arc::clone(&calls2);
            async move {
                calls2.fetch_add(1, Ordering::Relaxed);
                Err(FetchFailure::Transient)
            }
        })
        .await;
        assert!(matches!(result, Lookup::Transient));
        assert_eq!(calls.load(Ordering::Relaxed), 1);
        let calls3 = Arc::clone(&calls);
        let result = lookup_with(&transient, Refresh::Auto, move |_| {
            let calls3 = Arc::clone(&calls3);
            async move {
                calls3.fetch_add(1, Ordering::Relaxed);
                Err(FetchFailure::Transient)
            }
        })
        .await;
        assert!(matches!(result, Lookup::Transient));
        assert_eq!(calls.load(Ordering::Relaxed), 1);
        tokio::time::advance(std::time::Duration::from_secs(6)).await;
        let calls4 = Arc::clone(&calls);
        let _ = lookup_with(&transient, Refresh::Auto, move |_| {
            let calls4 = Arc::clone(&calls4);
            async move {
                calls4.fetch_add(1, Ordering::Relaxed);
                Err(FetchFailure::Transient)
            }
        })
        .await;
        assert_eq!(calls.load(Ordering::Relaxed), 2);
    }

    #[tokio::test]
    async fn force_credit_and_generation_guard() {
        let name = unique("generation");
        let first = lookup_with(&name, Refresh::Auto, |_| async { Ok(fetched(300)) }).await;
        let generation = ready_generation(first).expect("ready");
        assert!(invalidate(&name, generation));
        let second = lookup_with(
            &name,
            Refresh::Force {
                stale_generation: generation,
            },
            |_| async { Ok(fetched(300)) },
        )
        .await;
        let newer = ready_generation(second).expect("ready after force");
        assert_eq!(newer, generation.wrapping_add(1));

        assert!(!super::degrade(&name, generation));
        let still_ready = lookup_with(&name, Refresh::Auto, |_| async { Ok(fetched(300)) }).await;
        assert_eq!(ready_generation(still_ready), Some(newer));

        let blocked = lookup_with(
            &name,
            Refresh::Force {
                stale_generation: newer,
            },
            |_| async { Ok(fetched(300)) },
        )
        .await;
        assert!(matches!(blocked, Lookup::Transient));
    }

    #[tokio::test]
    async fn stale_force_uses_newer_cache() {
        let name = unique("stale-force");
        let first = lookup_with(&name, Refresh::Auto, |_| async { Ok(fetched(300)) }).await;
        let stale = ready_generation(first).expect("ready");
        assert!(invalidate(&name, stale));
        let refreshed = lookup_with(
            &name,
            Refresh::Force {
                stale_generation: stale,
            },
            |_| async { Ok(fetched(300)) },
        )
        .await;
        assert!(ready_generation(refreshed).is_some());

        let second = lookup_with(
            &name,
            Refresh::Force {
                stale_generation: stale,
            },
            |_| async { Err(FetchFailure::Transient) },
        )
        .await;
        assert!(ready_generation(second).is_some());
    }

    #[tokio::test]
    async fn cancellation_clears_fetching_and_keeps_backoff() {
        use std::future::pending;
        use tokio::sync::Notify;

        let name = unique("cancel");
        let notify = Arc::new(Notify::new());
        let notify_task = Arc::clone(&notify);
        let task_name = name.clone();
        let task = tokio::spawn(async move {
            lookup_with(&task_name, Refresh::Auto, move |_| {
                let notify = Arc::clone(&notify_task);
                async move {
                    notify.notify_one();
                    pending::<Result<FetchedEch, FetchFailure>>().await
                }
            })
            .await
        });
        notify.notified().await;
        task.abort();
        let _ = task.await;
        tokio::task::yield_now().await;

        let calls = Arc::new(AtomicUsize::new(0));
        let calls1 = Arc::clone(&calls);
        let result = lookup_with(&name, Refresh::Auto, move |_| {
            let calls1 = Arc::clone(&calls1);
            async move {
                calls1.fetch_add(1, Ordering::Relaxed);
                Ok(fetched(300))
            }
        })
        .await;
        assert!(matches!(result, Lookup::Transient));
        assert_eq!(calls.load(Ordering::Relaxed), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn degrade_window_recovers_and_blocks_fetch() {
        let name = unique("degrade");
        let ready = lookup_with(&name, Refresh::Auto, |_| async { Ok(fetched(300)) }).await;
        let generation = ready_generation(ready).expect("ready");
        assert!(super::degrade(&name, generation));

        let calls = Arc::new(AtomicUsize::new(0));
        let calls1 = Arc::clone(&calls);
        let degraded = lookup_with(&name, Refresh::Auto, move |_| {
            let calls1 = Arc::clone(&calls1);
            async move {
                calls1.fetch_add(1, Ordering::Relaxed);
                Ok(fetched(300))
            }
        })
        .await;
        assert!(matches!(degraded, Lookup::Degraded));
        assert_eq!(calls.load(Ordering::Relaxed), 0);

        tokio::time::advance(std::time::Duration::from_secs(301)).await;
        let calls2 = Arc::clone(&calls);
        let recovered = lookup_with(&name, Refresh::Auto, move |_| {
            let calls2 = Arc::clone(&calls2);
            async move {
                calls2.fetch_add(1, Ordering::Relaxed);
                Ok(fetched(300))
            }
        })
        .await;
        assert!(ready_generation(recovered).is_some());
        assert_eq!(calls.load(Ordering::Relaxed), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn ttl_expiry_refetches_and_transient_never_returns_stale() {
        let name = unique("ttl");
        let calls = Arc::new(AtomicUsize::new(0));
        let calls1 = Arc::clone(&calls);
        let ready = lookup_with(&name, Refresh::Auto, move |_| {
            let calls1 = Arc::clone(&calls1);
            async move {
                calls1.fetch_add(1, Ordering::Relaxed);
                Ok(fetched(300))
            }
        })
        .await;
        assert!(ready_generation(ready).is_some());
        assert_eq!(calls.load(Ordering::Relaxed), 1);

        tokio::time::advance(std::time::Duration::from_secs(301)).await;
        let calls2 = Arc::clone(&calls);
        let transient = lookup_with(&name, Refresh::Auto, move |_| {
            let calls2 = Arc::clone(&calls2);
            async move {
                calls2.fetch_add(1, Ordering::Relaxed);
                Err(FetchFailure::Transient)
            }
        })
        .await;
        assert!(matches!(transient, Lookup::Transient));
        assert_eq!(calls.load(Ordering::Relaxed), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn disk_snapshot_roundtrip_seeds_cache() {
        let name = unique("disk");
        let dir = std::env::temp_dir().join(unique("ech-cache-dir"));
        let path = dir.join("ech-cache.json");
        let now_wall = 1_700_000_000u64;
        let entries = vec![DiskEntry {
            name: name.clone(),
            config: ECH_B64.to_owned(),
            expires_at: now_wall + 120,
        }];
        write_snapshot(&path, &entries);
        let loaded = read_snapshot(&path).expect("snapshot readable");
        let applied = apply_disk_entries(loaded, tokio::time::Instant::now(), now_wall);
        assert_eq!(applied, 1);

        let calls = Arc::new(AtomicUsize::new(0));
        let calls1 = Arc::clone(&calls);
        let result = lookup_with(&name, Refresh::Auto, move |_| {
            let calls1 = Arc::clone(&calls1);
            async move {
                calls1.fetch_add(1, Ordering::Relaxed);
                Ok(fetched(300))
            }
        })
        .await;
        assert!(ready_generation(result).is_some());
        assert_eq!(calls.load(Ordering::Relaxed), 0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test(start_paused = true)]
    async fn expired_disk_entry_is_ignored() {
        let name = unique("disk-expired");
        let now_wall = 1_700_000_000u64;
        let entries = vec![DiskEntry {
            name: name.clone(),
            config: ECH_B64.to_owned(),
            expires_at: now_wall - 1,
        }];
        let applied = apply_disk_entries(entries, tokio::time::Instant::now(), now_wall);
        assert_eq!(applied, 0);

        let calls = Arc::new(AtomicUsize::new(0));
        let calls1 = Arc::clone(&calls);
        let result = lookup_with(&name, Refresh::Auto, move |_| {
            let calls1 = Arc::clone(&calls1);
            async move {
                calls1.fetch_add(1, Ordering::Relaxed);
                Ok(fetched(300))
            }
        })
        .await;
        assert!(ready_generation(result).is_some());
        assert_eq!(calls.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn invalid_disk_snapshot_is_ignored() {
        let dir = std::env::temp_dir().join(unique("ech-cache-bad"));
        let path = dir.join("ech-cache.json");
        std::fs::create_dir_all(&dir).expect("mkdir");
        std::fs::write(&path, b"not-json").expect("write");
        assert!(read_snapshot(&path).is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
