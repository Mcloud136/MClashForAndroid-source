//! 进程资源采样：内核常驻内存（RSS），供仪表盘内存卡使用。
//!
//! 经 `sysinfo` 安全封装读取当前进程工作集；采样失败返回 0（UI 显示为未知），
//! 不影响数据面。

use std::sync::OnceLock;

use sysinfo::{ProcessRefreshKind, ProcessesToUpdate, System};

static SYSTEM: OnceLock<std::sync::Mutex<Option<System>>> = OnceLock::new();

fn system() -> &'static std::sync::Mutex<Option<System>> {
    SYSTEM.get_or_init(|| std::sync::Mutex::new(System::new().ok()))
}

/// 系统物理内存总量（字节）；采样失败时为 0。
#[must_use]
pub fn total_memory_bytes() -> u64 {
    let Ok(mut guard) = system().lock() else {
        return 0;
    };
    let Some(sys) = guard.as_mut() else {
        return 0;
    };
    sys.refresh_memory();
    sys.total_memory()
}

/// 当前进程常驻内存（字节）；采样失败时为 0。
#[must_use]
pub fn rss_bytes() -> u64 {
    let Some(pid) = sysinfo::get_current_pid().ok() else {
        return 0;
    };
    let mutex = system();
    let Ok(mut guard) = mutex.lock() else {
        return 0;
    };
    let Some(system) = guard.as_mut() else {
        return 0;
    };
    let refreshed = system.refresh_processes_specifics(
        ProcessesToUpdate::Some(&[pid]),
        true,
        ProcessRefreshKind::nothing().with_memory(),
    );
    if refreshed == 0 {
        return 0;
    }
    system.process(pid).map_or(0, sysinfo::Process::memory)
}

#[cfg(test)]
mod tests {
    #[test]
    fn total_memory_is_sane() {
        let total = super::total_memory_bytes();
        assert!(total > 0, "total memory should be positive");
        assert!(total >= super::rss_bytes(), "total must cover own rss");
    }

    #[test]
    fn rss_sample_is_sane() {
        let rss = super::rss_bytes();
        assert!(rss > 0, "rss should be positive, got {rss}");
        assert!(
            rss < 64 * 1024 * 1024 * 1024,
            "rss implausibly large: {rss}"
        );
    }
}
