//! 全局运行上下文。
//!
//! 路由器需要支持**热重载**（订阅内容变化时原子替换），因此不能简单
//! 地以 `Arc<Router>` 传给各模块。这里用 [`ArcSwap`] 做无锁原子替换：
//! 读路径（每个连接一次）无锁，写路径（配置更新）极少发生。
//!
//! 替换路由器时同步重启健康检查任务——否则旧任务会继续用旧成员探测，
//! 结果写进新路由器的健康表，造成选路错乱。

use std::sync::{Arc, Mutex};
#[cfg(test)]
use std::time::Duration;

use arc_swap::ArcSwap;
use serde_json::Value;
use tokio::sync::Mutex as AsyncMutex;
use tokio::sync::broadcast;
use tokio::task::JoinHandle;

use crate::{dns::FakeIp, health, metrics::KernelMetrics, router::Router, tracker::ConnTracker};

/// 数据面事件（连接建立 / DNS 查询 / 流量增量），供兼容层推送给宿主。
#[derive(Debug, Clone)]
pub struct CoreEvent {
    /// 事件类型：`request` / `dns` / `requestTraffic`。
    pub kind: &'static str,
    pub data: Value,
}

/// 进程内共享状态。
pub struct AppContext {
    router: ArcSwap<Router>,
    /// fake-ip 池（跨配置重载保留，避免已连接的客户端反查失败）。
    pub fakeip: Arc<FakeIp>,
    /// 连接与字节计数器，供 IPC `metrics` 读取。
    pub metrics: Arc<KernelMetrics>,
    /// capability secret 内存快照；仅由受控 IPC 注入，不随 profile 持久化。
    pub capability_secrets: crate::capability::Secrets,
    /// 活跃连接跟踪，供 IPC `connections` 读取。
    pub tracker: Arc<ConnTracker>,
    health_tasks: Mutex<Vec<JoinHandle<()>>>,
    /// 配置变更临界区：覆盖 IPC reload/apply_profile 与定时 reload。
    config_change: AsyncMutex<()>,
    /// 数据面事件广播（无订阅者时发送静默丢弃，不影响数据面）。
    events: broadcast::Sender<CoreEvent>,
    /// 域名嗅探配置（config.setup 从 overlay 读，热替换）。
    sniffer: ArcSwap<crate::sniffer::Config>,
    /// DNS 解析器（分流上游 + DoH + TTL 缓存；config.setup 从 overlay 读，热替换）。
    resolver: ArcSwap<crate::resolver::Resolver>,
}

impl AppContext {
    /// 用初始路由器构造，并启动健康检查。
    #[must_use]
    pub fn new(router: Router, fakeip: Arc<FakeIp>) -> Arc<Self> {
        let (events, _) = broadcast::channel(256);
        let context = Arc::new(Self {
            router: ArcSwap::from_pointee(router),
            fakeip,
            metrics: Arc::new(KernelMetrics::default()),
            capability_secrets: crate::capability::global().clone(),
            tracker: Arc::new(ConnTracker::default()),
            health_tasks: Mutex::new(Vec::new()),
            config_change: AsyncMutex::new(()),
            events,
            sniffer: ArcSwap::from_pointee(crate::sniffer::Config::default()),
            resolver: ArcSwap::from_pointee(crate::resolver::Resolver::new(
                crate::resolver::Config::default(),
                Arc::new(crate::geo::GeoData::default()),
            )),
        });
        context.restart_health();
        context
    }

    /// 推送数据面事件；无订阅者或队列满时静默丢弃（不阻塞数据面）。
    pub fn emit(&self, kind: &'static str, data: Value) {
        let _ = self.events.send(CoreEvent { kind, data });
    }

    /// 订阅数据面事件。
    #[must_use]
    pub fn subscribe(&self) -> broadcast::Receiver<CoreEvent> {
        self.events.subscribe()
    }

    /// 取当前路由器（无锁原子读）。
    #[must_use]
    pub fn router(&self) -> Arc<Router> {
        self.router.load_full()
    }

    /// 取当前嗅探配置（无锁原子读）。
    #[must_use]
    pub fn sniffer_config(&self) -> Arc<crate::sniffer::Config> {
        self.sniffer.load_full()
    }

    /// 替换嗅探配置（config.setup 调用）。
    pub fn set_sniffer_config(&self, config: crate::sniffer::Config) {
        self.sniffer.store(Arc::new(config));
    }

    /// 取当前 DNS 解析器（无锁原子读）。
    #[must_use]
    pub fn resolver(&self) -> Arc<crate::resolver::Resolver> {
        self.resolver.load_full()
    }

    /// 替换 DNS 解析器（config.setup 调用；新解析器自带空缓存）。
    pub fn set_resolver(&self, resolver: crate::resolver::Resolver) {
        self.resolver.store(Arc::new(resolver));
    }

    /// 获取配置变更锁；调用方应覆盖拉取、校验、持久化与路由替换全过程。
    pub async fn lock_config_change(&self) -> tokio::sync::MutexGuard<'_, ()> {
        self.config_change.lock().await
    }

    /// 原子替换路由器，并按新配置重启健康检查。
    ///
    /// 用户手动锁定的节点选择会迁移到新路由器；新配置中已不存在的成员自动丢弃。
    pub fn replace_router(self: &Arc<Self>, router: Router) {
        tracing::info!(rules = router.rule_count(), "router reloaded");
        let previous = self.router.load_full();
        router.inherit_selections(&previous);
        self.router.store(Arc::new(router));
        self.restart_health();
    }

    /// 中止旧探测任务，按当前路由器重新启动。
    fn restart_health(self: &Arc<Self>) {
        let mut guard = match self.health_tasks.lock() {
            Ok(guard) => guard,
            Err(error) => {
                tracing::warn!(%error, "health task registry poisoned");
                return;
            }
        };
        for task in guard.drain(..) {
            task.abort();
        }
        let specs = self.router.load().health_specs();
        if specs.is_empty() {
            return;
        }
        guard.extend(health::spawn_all(Arc::clone(self), specs));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{dns::FakeIp, geo::GeoData, reload};

    #[tokio::test]
    async fn config_change_lock_serializes_writers() {
        let router = reload::build_router(
            br#"{"proxies":[],"proxy-groups":[],"rules":["MATCH,DIRECT"]}"#,
            Arc::new(GeoData::default()),
        )
        .expect("router");
        let context = AppContext::new(router, Arc::new(FakeIp::default()));
        let first = context.lock_config_change().await;
        let second_context = Arc::clone(&context);
        let mut second = tokio::spawn(async move {
            let _guard = second_context.lock_config_change().await;
        });
        assert!(!second.is_finished());
        drop(first);
        tokio::time::timeout(Duration::from_secs(1), &mut second)
            .await
            .expect("second writer acquires lock")
            .expect("writer task");
    }
}

/// 当前运行上下文快照（Android 进程内 TUN 启动时取用）。
#[cfg(target_os = "android")]
mod android_current {
    use std::sync::{Arc, Mutex, OnceLock, PoisonError};

    static CURRENT: OnceLock<Mutex<Option<Arc<super::AppContext>>>> = OnceLock::new();

    pub fn set(context: Arc<super::AppContext>) {
        let slot = CURRENT.get_or_init(|| Mutex::new(None));
        *slot.lock().unwrap_or_else(PoisonError::into_inner) = Some(context);
    }

    pub fn get() -> Option<Arc<super::AppContext>> {
        let slot = CURRENT.get_or_init(|| Mutex::new(None));
        slot.lock().unwrap_or_else(PoisonError::into_inner).clone()
    }

    /// 内核停止后清空快照，避免 VPN 在 core 已退出时继续拿到旧 context。
    pub fn clear() {
        let slot = CURRENT.get_or_init(|| Mutex::new(None));
        *slot.lock().unwrap_or_else(PoisonError::into_inner) = None;
    }
}

#[cfg(target_os = "android")]
pub use android_current::{
    clear as clear_current_context, get as current_context, set as set_current_context,
};
