//! wintun 适配器生命周期：加载 DLL、清理残留、创建/销毁、收发泵。
//!
//! documented unsafe 豁免（本项目 zero-unsafe 纪律）：`load_wintun`（wintun 的
//! 加载入口均为 unsafe fn）与 `ensure_admin`（只查询本进程令牌的 elevation，
//! 不写任何状态）。两处都用最小 unsafe 块 + `// SAFETY:` 说明，其余 FFI 全部
//! 留在 wintun / windows-sys 内部。

use std::path::PathBuf;
use std::sync::Arc;

use anyhow::{Context, Result, bail};
use std::sync::mpsc as std_mpsc;
use wintun::{Adapter, Session, Wintun};

use super::device::TxQueue;
use super::stack::Incoming;

/// 适配器基名：MCLASH_TUN_NAME 净化后返回。
///
/// 只保留 `[A-Za-z0-9_-]`：这个名字会直接拼进 PowerShell 脚本（`cleanup_leftover`
/// / `system_alias`），含引号或分号既能注入命令、也会让 WintunCreateAdapter 因
/// 非法设备名失败。净化只做一次，两处脚本都从这里取 base。
pub fn adapter_name() -> String {
    let raw = std::env::var("MCLASH_TUN_NAME").unwrap_or_else(|_| "MClash".to_owned());
    sanitize_name(&raw)
}

/// 名字净化：`[A-Za-z0-9_-]` 原样保留，其余一律换成 `_`；全空回落默认名。
fn sanitize_name(raw: &str) -> String {
    let clean: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
                c
            } else {
                '_'
            }
        })
        .collect();
    if clean.is_empty() {
        "MClash".to_owned()
    } else {
        clean
    }
}
const TUN_TYPE: &str = "MClash";
const RING_CAPACITY: u32 = 0x400000;

pub struct TunAdapter {
    pub adapter: Arc<Adapter>,
    pub session: Arc<Session>,
    pub tx_queue: Arc<TxQueue>,
    name: String,
    /// 接收泵线程句柄：stop() 必须 join 它之后再关适配器（见 stop）。
    rx_thread: Option<std::thread::JoinHandle<()>>,
}

/// 预创建适配器的长期句柄。
///
/// Wintun 官方语义（README）：`WintunCloseAdapter` 对「由 `WintunCreateAdapter`
/// 得到的句柄」会**同时删除适配器**。所以设备能否存活，取决于是否还有一个
/// create 句柄没关——这正是服务常驻能利用的地方：
/// 服务启动时预创建并持有，TUN 启停只开关 session（open 句柄关闭不删设备）。
///
/// 反过来也解释了一个曾经踩过的坑：只在 stop 时「跳过 delete」并不能留住设备，
/// 因为唯一那个 create 句柄随进程退出被关，设备跟着消失。
static PREWARMED: std::sync::Mutex<Option<Arc<Adapter>>> = std::sync::Mutex::new(None);

/// 预创建适配器（幂等、后台调用）。失败只记日志：无管理员权限时留给 TUN 启动路径。
pub fn prewarm() {
    let started = std::time::Instant::now();
    let mut guard = PREWARMED
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if guard.is_some() {
        return;
    }
    let Ok(w) = load_wintun() else {
        tracing::warn!("tun: prewarm skipped (wintun dll unavailable)");
        return;
    };
    let name = adapter_name();
    let dur = |t: &std::time::Instant| t.elapsed().as_millis() as u64;
    match Adapter::open(&w, &name) {
        Ok(a) => {
            *guard = Some(a);
            tracing::info!(dur_ms = dur(&started), "tun: adapter prewarmed (reused)");
        }
        Err(_) => match Adapter::create(&w, &name, TUN_TYPE, None) {
            Ok(a) => {
                *guard = Some(a);
                tracing::info!(dur_ms = dur(&started), "tun: adapter prewarmed (created)");
            }
            Err(e) => tracing::warn!(error = %e, "tun: adapter prewarm failed"),
        },
    }
}

/// 释放预创建句柄。若该适配器由我们创建，关闭句柄会一并删除设备，
/// 所以服务停止/卸载时必须调用；不调用会留下一个惰性网卡。
pub fn release_prewarm() {
    let mut guard = PREWARMED
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if guard.take().is_some() {
        tracing::info!("tun: prewarmed adapter released");
    }
}

impl TunAdapter {
    /// 实际适配器名（系统可能因残留追加 " 1" 等后缀）。
    pub fn name(&self) -> &str {
        &self.name
    }

    /// 系统接口索引（netsh / IP Helper / 路由表都用它定位本适配器）。
    /// wintun 在 open/create 时已用 `ConvertInterfaceLuidToIndex` 算好，这里
    /// 只是把它暴露出来，供后续批次改路由写入时免掉 PowerShell 查询。
    // 第二批（路由写入 API 化）接入后即可去掉 allow。
    #[allow(dead_code)]
    #[must_use]
    pub fn index(&self) -> u32 {
        self.adapter.get_adapter_index().unwrap_or(0)
    }
}

/// DLL 搜索序：exe 旁 → 显式环境变量 → 系统搜索路径。
///
/// 零 unsafe 纪律的单点豁免（tun-plan §七-1）：wintun crate 的加载入口均为
/// unsafe fn，此处仅加载官方签名 DLL（路径可控、SHA2-256 锁定），FFI 其余
/// unsafe 全部隔离在 wintun crate 内部。
#[allow(unsafe_code)]
fn load_wintun() -> Result<Wintun> {
    let mut candidates: Vec<PathBuf> = Vec::new();
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        candidates.push(dir.join("wintun.dll"));
    }
    if let Ok(p) = std::env::var("MCLOUD_WINTUN_DLL") {
        candidates.push(PathBuf::from(p));
    }
    for path in candidates {
        if path.exists() {
            let w = unsafe { wintun::load_from_path(&path) }
                .with_context(|| format!("load {}", path.display()))?;
            return Ok(w);
        }
    }
    let w = unsafe { wintun::load() }.context("load wintun.dll from system search path")?;
    Ok(w)
}

impl TunAdapter {
    /// 打开同名适配器（优先复用），必要时清理残留后创建，再启动 session。
    pub fn start() -> Result<Self> {
        let w = load_wintun()?;
        let name = adapter_name();
        // 同名适配器优先复用：崩溃残留就是上次自己的设备，直接打开即可。
        // 每次 start 都先 pnputil /remove-device 会触发 PnP veto / needs-reboot
        // （QA 在 setupapi.dev.log 抓到 PNP_VetoAlreadyRemoved），并多付一次
        // 设备创建/销毁的代价。
        let t_path = std::time::Instant::now();
        let adapter = match Adapter::open(&w, &name) {
            Ok(a) => {
                tracing::info!(
                    adapter = %name,
                    dur_ms = t_path.elapsed().as_millis() as u64,
                    "reusing existing wintun adapter"
                );
                a
            }
            Err(e) => {
                // open 未命中同名设备是冷启动常态：wintun.dll 会按 WINTUN_LOG_ERR
                // 打一条 "Failed to find matching adapter name"，已在 logging.rs
                // 按 target 关掉。这里在 debug 级补回产品侧可观测线索。
                tracing::debug!(error = %e, "no reusable wintun adapter; creating");
                // 先直接建：无残留是常态，能省掉一次全量 PnP 枚举（实测 1754ms）。
                // 只有真的建不出来（幽灵节点/驱动重载滞后）才走清理 + 重试。
                match Adapter::create(&w, &name, TUN_TYPE, None) {
                    Ok(a) => {
                        tracing::info!(
                            adapter = %name,
                            dur_ms = t_path.elapsed().as_millis() as u64,
                            "created wintun adapter (cold)"
                        );
                        a
                    }
                    Err(first) => {
                        // crate 只给 anyhow 错误（不透出 GetLastError），first 仅用于
                        // 日志，不要据此伪造 Win32 错误码。
                        tracing::warn!(
                            error = %first,
                            "wintun adapter create failed; cleanup then retry"
                        );
                        cleanup_leftover(&w);
                        std::thread::sleep(std::time::Duration::from_millis(500));
                        Adapter::create(&w, &name, TUN_TYPE, None).context(
                            "create wintun adapter (admin required, retry after cleanup)",
                        )?
                    }
                }
            }
        };
        let alias_hint = adapter.get_name().unwrap_or_else(|_| name.clone());
        let actual = system_alias(&adapter, &alias_hint);
        let session = Arc::new(
            adapter
                .start_session(RING_CAPACITY)
                // 复用路径下同名设备可能正被别的进程（另一个客户端/陈旧会话）占用，
                // 这是最可能的失败原因；不能因为拿不到 session 就去删别人的设备。
                .context("start wintun session (adapter may be in use by another process)")?,
        );
        let tx_queue = TxQueue::start(Arc::clone(&session));
        Ok(Self {
            adapter,
            session,
            tx_queue,
            name: actual,
            rx_thread: None,
        })
    }

    /// 速率门控自旋补批的参数，取自 wireguard-go `tun/tun_windows.go` 的
    /// rateJuggler：每 500 ms 评估一次吞吐，超过 800 Mbps 才认为「值得为合并
    /// 批次多花几次 try_receive」，单批自旋上限 ~12.5 µs。
    ///
    /// 低速率（交互流量）下不 spin：`receive_blocking` 立即阻塞，零额外延迟；
    /// 高速率（大文件/测速）下才用 12 µs 换更少的跨线程唤醒。
    const RX_BATCH_MAX: usize = 32;
    const RX_RATE_WINDOW: std::time::Duration = std::time::Duration::from_millis(500);
    /// 800 Mbps = 100 MiB/s（wireguard-go 的 `maxRate`）。
    const RX_RATE_SPIN_THRESHOLD_BPS: u64 = 100 * 1024 * 1024;
    /// wireguard-go 的 `spinBudget`（12.5 µs），这里取整 12 µs。
    const RX_SPIN_BUDGET: std::time::Duration = std::time::Duration::from_micros(12);

    /// 接收泵：blocking receive → channel（独立线程，退出由 shutdown 触发）。
    /// 句柄由适配器自己持有：线程存活期必须短于 session，否则关 session 时
    /// 线程可能仍卡在 WintunReceivePacket 上，形成竞态。
    pub fn spawn_rx(&mut self, tx: std_mpsc::Sender<Incoming>) {
        let session = self.session.clone();
        self.rx_thread = Some(std::thread::spawn(move || {
            // 批大小分布：批处理一旦失效（每批只有 1 个包），每个包都要付一次
            // 线程交接 + 一次唤醒，吞吐会塌一个数量级。用 MCLASH_TUN_DEBUG 打印。
            // 到达间隔直方图：判断发送端是「匀速节流」还是「成串到达」。
            // 匀速 → 限速在发送端（Windows cwnd/应用写速）；
            // 成串且有大间隙 → 是我们的唤醒/处理节奏。
            let mut gap_buckets = [0u64; 5];
            let mut last_at: Option<std::time::Instant> = None;
            let mut stat_batches: u64 = 0;
            let mut stat_pkts: u64 = 0;
            let mut stat_singles: u64 = 0;
            let mut stat_max: usize = 0;
            let mut last_report = std::time::Instant::now();
            // 速率窗口：线程局部，无原子量、无锁。
            let mut window_start = std::time::Instant::now();
            let mut window_bytes: u64 = 0;
            let mut spin_enabled = false;
            while let Ok(first) = session.receive_blocking() {
                // 零拷贝：直接搬运 `wintun::Packet`，不再 `to_vec()`。
                // 环槽在 smoltcp 消费完（Packet Drop）后才归还，在飞上限
                // = 批大小 × MTU，远小于 4 MiB 环。
                let mut batch = Vec::with_capacity(Self::RX_BATCH_MAX);
                batch.push(first);
                while batch.len() < Self::RX_BATCH_MAX {
                    match session.try_receive() {
                        Ok(Some(p)) => batch.push(p),
                        _ => break,
                    }
                }
                // 门控自旋：只有确认这是高速率流量时才等下一包。低速率下一个
                // 包都不等（与改动前完全一致），避免交互流量多付 12 µs。
                if spin_enabled && batch.len() < Self::RX_BATCH_MAX {
                    let deadline = std::time::Instant::now() + Self::RX_SPIN_BUDGET;
                    while batch.len() < Self::RX_BATCH_MAX {
                        if let Ok(Some(p)) = session.try_receive() {
                            batch.push(p);
                            continue;
                        }
                        if std::time::Instant::now() >= deadline {
                            break;
                        }
                        std::hint::spin_loop();
                    }
                }
                // 速率窗口统计：每投递一批累加字节，跨过 500 ms 边界时重算。
                window_bytes += batch.iter().map(|p| p.bytes().len() as u64).sum::<u64>();
                if window_start.elapsed() >= Self::RX_RATE_WINDOW {
                    let secs = window_start.elapsed().as_secs_f64().max(f64::EPSILON);
                    let bytes_per_sec = window_bytes as f64 / secs;
                    let enabled = bytes_per_sec > Self::RX_RATE_SPIN_THRESHOLD_BPS as f64;
                    if enabled != spin_enabled && crate::tun::debug_on() {
                        eprintln!(
                            "[tun] rx spin: {} ({:.1} MiB/s)",
                            if enabled { "on" } else { "off" },
                            bytes_per_sec / (1024.0 * 1024.0)
                        );
                    }
                    spin_enabled = enabled;
                    window_start = std::time::Instant::now();
                    window_bytes = 0;
                }
                if let Some(prev) = last_at {
                    let us = prev.elapsed().as_micros();
                    let idx = if us < 20 {
                        0
                    } else if us < 100 {
                        1
                    } else if us < 500 {
                        2
                    } else if us < 2000 {
                        3
                    } else {
                        4
                    };
                    gap_buckets[idx] += 1;
                }
                last_at = Some(std::time::Instant::now());
                stat_batches += 1;
                stat_pkts += batch.len() as u64;
                if batch.len() == 1 {
                    stat_singles += 1;
                }
                stat_max = stat_max.max(batch.len());
                if crate::tun::debug_on() && last_report.elapsed().as_secs() >= 5 {
                    last_report = std::time::Instant::now();
                    eprintln!(
                        "[tun] rx batch: batches={stat_batches} pkts={stat_pkts} single={stat_singles} avg={:.2} max={stat_max}",
                        stat_pkts as f64 / stat_batches.max(1) as f64
                    );
                    eprintln!(
                        "[tun] rx gap(us): <20={} <100={} <500={} <2000={} >=2000={}",
                        gap_buckets[0],
                        gap_buckets[1],
                        gap_buckets[2],
                        gap_buckets[3],
                        gap_buckets[4]
                    );
                }
                if tx.send(Incoming::Batch(batch)).is_err() {
                    break;
                }
            }
        }));
    }

    /// 已交给 wintun 的字节数（下行对账用）。
    #[must_use]
    pub fn tx_bytes(&self) -> u64 {
        self.tx_queue.tx_bytes()
    }

    pub fn stop(mut self) {
        let _ = self.session.shutdown();
        // 必须先 join 接收线程再关适配器：接收线程还在 WintunReceivePacket 时
        // 关句柄属于竞态，失败会静默留下适配器/内核对象。
        if let Some(t) = self.rx_thread.take() {
            let _ = t.join();
        }
        drop(self.session);
        let refs = Arc::strong_count(&self.adapter);
        match Arc::try_unwrap(self.adapter) {
            Ok(a) => {
                if let Err(e) = a.delete() {
                    tracing::warn!("delete wintun adapter: {e}");
                }
            }
            Err(_) => {
                // 正常停止时 Session 仍被 Stack/Injector 或 TxQueue 持有，其内部
                // Arc<Adapter> 让引用计数 >1。最后一个 Session 掉落时会触发
                // Adapter::drop → WintunCloseAdapter，句柄不会泄漏；这里只记
                // debug，避免把正常路径写成 ERROR 误导排障。
                tracing::debug!(
                    refs,
                    "wintun adapter still referenced; closing on last session drop"
                );
            }
        }
    }
}

/// 崩溃残留清理：同名适配器存在则打开并删除（尽力而为）。
fn cleanup_leftover(w: &Wintun) {
    // 崩溃残留的网络连接名可能被系统追加 " 1" 等后缀，WintunOpenAdapter
    // 按别名无法命中；改用 PnP 按前缀移除（此时尚未创建新适配器，安全）。
    //
    // pnputil 的 /remove-device 是异步的：设备节点（含 CM_PROB_PHANTOM 幽灵态）
    // 在命令返回后仍会存在一段时间，此时 WintunCreateAdapter 必失败且 crate
    // 吞掉了 GetLastError，外部只能看到 "Failed to create adapter"。所以移除
    // 之后必须轮询到节点真正消失再返回——整个「移除 + 等空」压在一次
    // PowerShell 调用里，避免多次起进程（每次约 200ms 且会短暂抬高句柄数）。
    let base = adapter_name();
    let _ = w;
    let script = format!(
        "$n='{base}*'; \
         Get-PnpDevice -Class Net -ErrorAction SilentlyContinue | \
         Where-Object {{ $_.FriendlyName -like $n }} | \
         ForEach-Object {{ Start-Process -FilePath pnputil.exe -ArgumentList @('/remove-device', $_.InstanceId) -Wait -WindowStyle Hidden }}; \
         $deadline=(Get-Date).AddSeconds(3); \
         do {{ \
           $left=@(Get-PnpDevice -Class Net -ErrorAction SilentlyContinue | Where-Object {{ $_.FriendlyName -like $n }}); \
           if($left.Count -eq 0){{ break }}; \
           Start-Sleep -Milliseconds 100 \
         }} while((Get-Date) -lt $deadline)"
    );
    let _ = std::process::Command::new("powershell")
        .args(["-NoProfile", "-Command", &script])
        .status();
}

/// 查询本适配器的 Windows 连接名（NLA 可能给别名加后缀）。
///
/// 走 wintun 的 `get_name()`：它内部就是 `ConvertInterfaceLuidToAlias`
/// （wintun-0.5.1 `ffi::luid_to_alias`），不启子进程——旧实现起
/// `powershell -Command Get-NetAdapter` 实测 2380ms。只有该 API 失败
/// （例如设备刚创建、IP Helper 里还查不到 LUID）才回落 PowerShell。
fn system_alias(adapter: &Adapter, fallback: &str) -> String {
    let started = std::time::Instant::now();
    if let Ok(alias) = adapter.get_name() {
        let alias = alias.trim().to_owned();
        if !alias.is_empty() {
            // 语义约定：`ms=` 只给 mod.rs 的 stage 行（累计）；这里的阶段耗时
            // 一律 `dur_ms=`，避免解析器把两种语义混算。
            tracing::info!(
                dur_ms = started.elapsed().as_millis() as u64,
                "tun: adapter alias via luid"
            );
            return alias;
        }
    }
    tracing::warn!("tun: luid->alias failed; falling back to powershell");
    system_alias_via_powershell(fallback)
}

/// 回落路径：按前缀查系统连接名（唯一会起子进程的地方）。
fn system_alias_via_powershell(base: &str) -> String {
    let script = format!(
        "(Get-NetAdapter -IncludeHidden -ErrorAction SilentlyContinue | Where-Object {{ $_.Name -like '{base}*' }} | Select-Object -First 1).Name"
    );
    std::process::Command::new("powershell")
        .args(["-NoProfile", "-Command", &script])
        .output()
        .ok()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| base.to_owned())
}

/// 校验运行环境（管理员权限），失败给出可诊断错误。
///
/// 用 `GetTokenInformation(TokenElevation)` 查本进程令牌：`net session`
/// 子进程实测 ~150ms，且受系统语言/策略影响。错误文案保持原样（测试与
/// 启用日志都在匹配这句）。
#[allow(unsafe_code)]
pub fn ensure_admin() -> Result<()> {
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
    use windows_sys::Win32::Security::{
        GetTokenInformation, TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    let mut token: HANDLE = std::ptr::null_mut();
    // SAFETY: GetCurrentProcess 返回内核维护的伪句柄（不可关闭、始终有效）；
    // token 指向本栈帧变量，OpenProcessToken 成功时写入新建句柄。
    let opened = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) };
    if opened == 0 {
        bail!("TUN requires administrator privileges");
    }
    let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
    let mut ret_len = 0u32;
    // SAFETY: token 由上面的 OpenProcessToken 产出且尚未关闭；缓冲区指向本栈帧
    // 的 TOKEN_ELEVATION，长度与之严格相等，系统只会写入该范围。
    let ok = unsafe {
        GetTokenInformation(
            token,
            TokenElevation,
            std::ptr::addr_of_mut!(elevation).cast(),
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut ret_len,
        )
    };
    // SAFETY: token 是本函数独占的有效句柄，此处关闭且只关一次（下方不再使用）。
    let _ = unsafe { CloseHandle(token) };
    if ok == 0 || elevation.TokenIsElevated == 0 {
        bail!("TUN requires administrator privileges");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::sanitize_name;

    #[test]
    fn sanitize_keeps_safe_chars_only() {
        assert_eq!(sanitize_name("SmokeTun"), "SmokeTun");
        assert_eq!(sanitize_name("MClash_Tun-2"), "MClash_Tun-2");
        // 空格/引号/分号都会破坏 PowerShell 参数与设备名，统一替换为下划线。
        assert_eq!(sanitize_name("a b';rm"), "a_b__rm");
        assert_eq!(sanitize_name("Mt'Clash\";rm"), "Mt_Clash__rm");
    }

    #[test]
    fn sanitize_falls_back_when_nothing_left() {
        assert_eq!(sanitize_name(""), "MClash");
        // 全非法字符留下等长下划线，不会退化成空串（空名会让 create 必败）。
        assert_eq!(sanitize_name("中文名"), "___");
    }
}
