//! `client-core`：最小 Rust 客户端数据面。
//!
//! 链路：`SOCKS5 入站 -> 规则分流 -> VLESS/WS/TLS/mlkem 出站`。
//! 复用 `v2node-proto` 的客户端加密握手。
//!
//! 已实现：TCP + UDP（SOCKS5 UDP ASSOCIATE / VLESS `command=2`）、
//! P0 规则引擎、GEOIP/GEOSITE、rule-set、fake-ip DNS、
//! `url-test`/`fallback` 健康检查、订阅热重载、文件日志、Windows 服务入口。
//!
//! 明确不做：TUN、完整 rule 生态、非 VLESS 协议。

use anyhow::Result;
use clap::Parser;

use client_core::{app, config::Config, logging, service};

fn main() -> Result<()> {
    // FlClash 兼容模式：单个管道地址位置参数（\\.\pipe\FlClashCore_*）。
    // 绕过 clap，直接以 FlClash 线协议服务原版 UI。
    #[cfg(windows)]
    {
        let args: Vec<String> = std::env::args().collect();
        if args.len() == 2 && client_core::flclash::is_flclash_address(&args[1]) {
            // 先把旧目录（McloudClient）的 geo/cache/profile 迁移到 MClash，再初始化日志。
            logging::migrate_legacy_data_dir();
            let log_guard = logging::init(None)?;
            let runtime = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()?;
            let address = args[1].clone();
            // 位置参数入口没有 shutdown 源（前台运行，Ctrl-C 即结束）。
            let result = runtime.block_on(client_core::flclash::run(&address, None));
            drop(log_guard);
            return result.map(|_| ());
        }
    }

    let config = Config::parse();
    // 日志必须在任何业务动作前就绪：服务模式下 stdout 不可见，文件是唯一证据。
    // 目录改名后的首启迁移也要先做，否则旧 geo/profile 读不到。
    logging::migrate_legacy_data_dir();
    let log_guard = logging::init(config.log_dir.clone())?;
    // 互斥参数必须在任何业务动作前拦下：`--flclash-pipe` 命中后主导航直接
    // 进入兼容模式，被吞掉的 `--ipc-pipe` 会让内核与 GUI 抢同名管道。
    config.validate()?;

    if config.service {
        return service::run(config, log_guard);
    }

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    runtime.block_on(async {
        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        drop(tokio::spawn(async move {
            let _ = tokio::signal::ctrl_c().await;
            let _ = shutdown_tx.send(true);
        }));
        app::run(config, shutdown_rx).await
    })
}
