//! 内核日志：按大小轮转的文件输出（ADR 0002 §3）。
//!
//! - 路径：`%ProgramData%\McloudClient\logs\core.log`（可用 `--log-dir` 覆盖）；
//! - 滚动：单文件 10 MB，保留 5 个，上限 50 MB；
//! - 写入：`tracing-appender` 非阻塞，`WorkerGuard` 在退出时 flush。
//!
//! 命名从 ADR 的 `core.YYYY-MM-DD.log` 调整为 `core.log` / `core.1.log`：
//! 按大小滚动时序号比日期更直观，且日期命名无法约束单日体积上限。

use std::fs::{self, File, OpenOptions};
use std::io::{self, IsTerminal, Write};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
pub use tracing_appender::non_blocking::WorkerGuard;
use tracing_subscriber::EnvFilter;
use tracing_subscriber::fmt::writer::MakeWriterExt;

/// 单文件上限 10 MB。
pub const MAX_BYTES: u64 = 10 * 1024 * 1024;
/// 保留文件数（含当前文件）。
pub const KEEP: usize = 5;

/// 按大小轮转的文件写入器。
pub struct RollingWriter {
    dir: PathBuf,
    stem: String,
    max_bytes: u64,
    keep: usize,
    file: Option<File>,
    size: u64,
}

impl RollingWriter {
    /// 创建写入器；目录不存在时自动创建，已存在的当前文件以追加方式打开。
    ///
    /// # Errors
    ///
    /// 目录创建或文件打开失败时返回 IO 错误。
    pub fn new(
        dir: impl Into<PathBuf>,
        stem: &str,
        max_bytes: u64,
        keep: usize,
    ) -> io::Result<Self> {
        let dir = dir.into();
        fs::create_dir_all(&dir)?;
        let mut writer = Self {
            dir,
            stem: stem.to_owned(),
            max_bytes: max_bytes.max(1),
            keep: keep.max(2),
            file: None,
            size: 0,
        };
        writer.open_current()?;
        Ok(writer)
    }

    fn path(&self, index: usize) -> PathBuf {
        if index == 0 {
            self.dir.join(format!("{}.log", self.stem))
        } else {
            self.dir.join(format!("{}.{index}.log", self.stem))
        }
    }

    fn open_current(&mut self) -> io::Result<()> {
        let path = self.path(0);
        let file = OpenOptions::new().create(true).append(true).open(&path)?;
        self.size = file.metadata()?.len();
        self.file = Some(file);
        Ok(())
    }

    /// 关闭当前文件、后移历史文件、新建当前文件。
    fn rotate(&mut self) -> io::Result<()> {
        self.file = None;
        let _ = fs::remove_file(self.path(self.keep - 1));
        for index in (1..self.keep - 1).rev() {
            let from = self.path(index);
            if from.is_file() {
                let _ = fs::rename(from, self.path(index + 1));
            }
        }
        let current = self.path(0);
        if current.is_file() {
            fs::rename(&current, self.path(1))?;
        }
        self.size = 0;
        self.open_current()
    }
}

impl Write for RollingWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if self.file.is_none() {
            self.open_current()?;
        }
        if self.size > 0 && self.size + buf.len() as u64 > self.max_bytes {
            self.rotate()?;
        }
        let file = self
            .file
            .as_mut()
            .ok_or_else(|| io::Error::other("log file is not open"))?;
        file.write_all(buf)?;
        self.size += buf.len() as u64;
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        match self.file.as_mut() {
            Some(file) => file.flush(),
            None => Ok(()),
        }
    }
}

/// 应用数据目录名（`%ProgramData%` 下）。
///
/// 原为 `McloudClient`（项目旧名）。产品已更名 MClash，路径继续沿用旧名会与
/// 安装目录（`C:\Program Files\Mclash`）、服务名（`MclashCore`）不一致，
/// 排查时容易误认为装了两套。首次启动会把旧目录的 geo/cache 迁移过来。
pub const APP_DATA_DIR: &str = "MClash";

/// 旧版本的数据目录名，仅用于一次性迁移。
const LEGACY_APP_DATA_DIR: &str = "McloudClient";

/// 默认日志目录：`%ProgramData%\MClash\logs`，非 Windows 环境回退到 `./logs`。
#[must_use]
pub fn default_dir() -> PathBuf {
    std::env::var_os("ProgramData").map_or_else(
        || PathBuf::from("logs"),
        |root| PathBuf::from(root).join(APP_DATA_DIR).join("logs"),
    )
}

/// 首次启动时把旧目录（`McloudClient`）的 `geo/`、`cache/` 迁移到新目录。
///
/// 只在新目录**不存在**时执行：存在即认为已迁移，避免覆盖用户后来的数据。
/// 日志不迁移——历史日志对新目录没有价值。
pub fn migrate_legacy_data_dir() {
    let Some(root) = std::env::var_os("ProgramData") else {
        return;
    };
    let root = PathBuf::from(root);
    let legacy = root.join(LEGACY_APP_DATA_DIR);
    let current = root.join(APP_DATA_DIR);
    if current.exists() || !legacy.exists() {
        return;
    }
    if let Err(error) = std::fs::create_dir_all(&current) {
        eprintln!(
            "migrate data dir: create {} failed: {error}",
            current.display()
        );
        return;
    }
    for sub in ["geo", "cache"] {
        let from = legacy.join(sub);
        if !from.is_dir() {
            continue;
        }
        let to = current.join(sub);
        if let Err(error) = copy_dir(&from, &to) {
            eprintln!(
                "migrate data dir: copy {} -> {} failed: {error}",
                from.display(),
                to.display()
            );
        }
    }
    // `managed-profile.json` 是配置而非日志，单独迁移（`--managed` 模式重启后
    // 靠它恢复订阅；不迁移会让升级用户重新配一遍）。其余日志一律不搬。
    let legacy_profile = legacy.join("logs").join("managed-profile.json");
    if legacy_profile.is_file() {
        let logs_dir = current.join("logs");
        let _ = std::fs::create_dir_all(&logs_dir);
        if let Err(error) = std::fs::copy(&legacy_profile, logs_dir.join("managed-profile.json")) {
            eprintln!("migrate data dir: copy managed-profile failed: {error}");
        }
    }
}

/// 递归复制目录（覆盖同名文件）。
fn copy_dir(from: &std::path::Path, to: &std::path::Path) -> std::io::Result<()> {
    std::fs::create_dir_all(to)?;
    for entry in std::fs::read_dir(from)? {
        let entry = entry?;
        let path = entry.path();
        let target = to.join(entry.file_name());
        if path.is_dir() {
            copy_dir(&path, &target)?;
        } else {
            std::fs::copy(&path, &target)?;
        }
    }
    Ok(())
}

/// 初始化全局订阅器：控制台 + 文件双写。
///
/// 返回值是 `WorkerGuard`，必须在进程存活期间持有，否则后台写入线程会提前退出。
///
/// # Errors
///
/// 日志目录不可创建，或全局订阅器已被初始化时返回错误。
pub fn init(log_dir: Option<PathBuf>) -> Result<WorkerGuard> {
    init_with(log_dir, "core")
}

/// 构造日志过滤器：默认 info，外加屏蔽 wintun crate 转发的 DLL 日志。
///
/// 抽成函数便于单测；`init_with` 与测试共用同一份指令，避免两处漂移。
fn log_filter() -> EnvFilter {
    // 默认 info：服务模式下 stdout 不可见，若沿用 EnvFilter 的 ERROR 默认值，
    // 启动与停止等关键事件会全部丢失。
    // wintun.dll 把「按名称查找适配器未命中」（正常冷启动的 open→create 回退）
    // 定为 WINTUN_LOG_ERR，wintun crate 的 default_logger 无条件转成
    // log::error! 写进 core.log。它既不是我们的失败判定，也不可通过 crate API
    // 规避（C API 无枚举接口、open 失败必报）。按 target 关掉，避免每次启动
    // 出现一条误导性的 ERROR；产品侧在 adapter.rs 用 debug! 补回该决策线索。
    // 若宿主设了 RUST_LOG，追加的这条 target 指令更具体，优先级仍最高。
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    match "wintun::log=off".parse() {
        Ok(directive) => filter.add_directive(directive),
        Err(_) => filter,
    }
}

/// 同 [`init`]，但可指定文件名前缀（内核 `core`、控制面 `sidecar`）。
///
/// # Errors
///
/// 日志目录不可创建，或全局订阅器已被初始化时返回错误。
pub fn init_with(log_dir: Option<PathBuf>, stem: &str) -> Result<WorkerGuard> {
    // 进程级 CryptoProvider 单线程安装一次：多任务并发调用
    // aws_lc_rs::default_provider() 会让竞争失败方 panic（健康检查并发首探即踩）；
    // tungstenite 的默认 TLS 也依赖进程级 provider。
    // 进程内（Android :core）可能已有宿主库安装过 provider（如面板 TLS 的显式
    // 配置依赖的其它实现）；此时沿用现有 provider，不覆盖也不失败。
    if rustls::crypto::CryptoProvider::get_default().is_none() {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    }
    if rustls::crypto::CryptoProvider::get_default().is_none() {
        anyhow::bail!("crypto provider unavailable");
    }
    let dir = log_dir.unwrap_or_else(default_dir);
    let writer = RollingWriter::new(&dir, stem, MAX_BYTES, KEEP)
        .with_context(|| format!("open log dir {}", dir.display()))?;
    // 默认 128_000 行 ≈ 3.9 MiB 常驻（每槽 32 B），对客户端来说纯浪费：
    // 8192 行足够覆盖一次启停的突发日志，且仍是 lossy（丢弃而不是阻塞）。
    let (non_blocking, guard) = tracing_appender::non_blocking::NonBlockingBuilder::default()
        .buffered_lines_limit(8 * 1024)
        .lossy(true)
        .finish(writer);

    let filter = log_filter();
    // 脱会话/服务进程的 stdout 重定向句柄会随父进程失效，同步写会冻住整个
    // runtime：控制台层仅在 stdout 可用时挂载，文件层始终非阻塞。
    let registry = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_ansi(false);
    let installed = if std::io::stdout().is_terminal() {
        registry
            .with_writer(std::io::stdout.and(non_blocking))
            .try_init()
    } else {
        registry.with_writer(non_blocking).try_init()
    };
    installed.map_err(|error| anyhow::anyhow!("install tracing subscriber: {error}"))?;

    install_panic_hook();
    tracing::info!(
        dir = %dir.display(),
        stem,
        max_bytes = MAX_BYTES,
        keep = KEEP,
        "file logging ready"
    );
    Ok(guard)
}

/// panic 只写日志（文件层）：默认 hook 会同步写 stderr，脱会话进程的重定向
/// 句柄失效时会冻住整个 runtime，故不再链交默认 hook。
fn install_panic_hook() {
    std::panic::set_hook(Box::new(|info| {
        tracing::error!(panic = %info, "thread panicked");
    }));
}

/// 日志文件是否落在给定目录下（用于测试与服务启动自检）。
#[must_use]
pub fn current_path(dir: &Path, stem: &str) -> PathBuf {
    dir.join(format!("{stem}.log"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("mcloud-log-{}-{tag}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        dir
    }

    #[test]
    fn rotates_at_threshold_and_keeps_files() {
        let dir = temp_dir("rotate");
        let mut writer = RollingWriter::new(&dir, "core", 64, 3).expect("writer");

        for _ in 0..20 {
            writer.write_all(b"0123456789").expect("write");
        }
        writer.flush().expect("flush");

        let mut files: Vec<_> = fs::read_dir(&dir)
            .expect("read dir")
            .map(|entry| entry.expect("entry").file_name())
            .collect();
        files.sort();
        assert_eq!(files.len(), 3, "keep 限制必须生效: {files:?}");

        // 总大小必须受 keep × max_bytes 约束，且最新写入落在当前文件。
        let total: u64 = files
            .iter()
            .map(|name| fs::metadata(dir.join(name)).expect("meta").len())
            .sum();
        assert!(
            total > 0 && total <= 64 * 3,
            "总大小必须受 keep × max_bytes 约束: {total}"
        );
        let latest = fs::read_to_string(dir.join("core.log")).expect("latest");
        assert!(latest.ends_with("0123456789"), "最新写入必须落在当前文件");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rotates_at_real_threshold_and_caps_disk_usage() {
        let dir = temp_dir("real");
        let mut writer = RollingWriter::new(&dir, "core", MAX_BYTES, KEEP).expect("writer");
        let chunk = vec![b'x'; 1024 * 1024];
        for _ in 0..12 {
            writer.write_all(&chunk).expect("write");
        }
        writer.flush().expect("flush");

        // 12 MiB 写入跨越一次 10 MiB 阈值：当前文件 2 MiB + 历史文件 10 MiB。
        assert_eq!(
            fs::metadata(dir.join("core.log")).expect("current").len(),
            2 * 1024 * 1024
        );
        assert_eq!(
            fs::metadata(dir.join("core.1.log")).expect("history").len(),
            MAX_BYTES
        );

        let total: u64 = fs::read_dir(&dir)
            .expect("read dir")
            .map(|entry| entry.expect("entry").path())
            .map(|path| fs::metadata(path).expect("meta").len())
            .sum();
        assert_eq!(total, 12 * 1024 * 1024);
        assert!(
            total <= MAX_BYTES * KEEP as u64,
            "磁盘上限必须成立: {total}"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn appends_to_existing_file() {
        let dir = temp_dir("append");
        fs::create_dir_all(&dir).expect("dir");
        fs::write(dir.join("core.log"), b"old").expect("seed");

        let mut writer = RollingWriter::new(&dir, "core", 1024, 5).expect("writer");
        writer.write_all(b"new").expect("write");
        writer.flush().expect("flush");
        assert_eq!(fs::read(dir.join("core.log")).expect("read"), b"oldnew");
        let _ = fs::remove_dir_all(&dir);
    }

    /// wintun.dll 把「按名称未命中」误报成 ERR，过滤器必须按 target 关掉。
    /// 即使宿主通过 RUST_LOG 自定义级别，后追加的 target 指令仍须生效。
    #[test]
    fn log_filter_mutes_wintun_dll_noise() {
        let directives = log_filter().to_string();
        assert!(
            directives.contains("wintun::log=off"),
            "wintun::log 必须被关闭，实际指令: {directives}"
        );
    }
}
