//! FlClash 兼容层入口。
//!
//! 以 `FlClashCore.exe <pipe-address>` 启动时进入本模式：主动 dial FlClash 宿主
//! 创建的命名管道，按 FlClash 线协议（u32 小端帧 + area.verb 方法）服务原版 UI。
//! 数据面复用 client-core 既有 socks5/httpproxy/router/outbound/health/tracker。
//!
//! 协议精简：数据面仅 vless+ws（自家订阅）；控制面含分享链接编解码与结构校验。

pub mod filter_validate;
pub mod methods;
pub mod profile;
pub mod proxy_validate;
pub mod services;
pub mod share_link;
pub mod transport;

use std::sync::Arc;

use anyhow::{Context, Result};
use serde_json::Value;
use tokio::io::{AsyncWriteExt, WriteHalf};
use tokio::net::windows::named_pipe::ClientOptions;
use tokio::sync::{Mutex, mpsc};

use crate::geo::GeoData;

use methods::CompatState;
use transport::{Event, MessageBatch, MethodResponse, read_call, write_json};

/// 判断命令行是否为 FlClash 兼容模式（单个管道地址位置参数）。
#[must_use]
pub fn is_flclash_address(arg: &str) -> bool {
    arg.starts_with(r"\\.\pipe\") || arg.starts_with("//./pipe/")
}

/// 会话结束原因：区分对端正常关闭、帧/IO 错误、主动取消。
///
/// 服务层按变体分级记日志：`PeerClosed` 是 GUI 侧的常态（transport 重建或
/// 进程退出），`Io` 才需要警惕，`Cancelled` 是收到 shutdown 信号。
pub enum SessionEnd {
    /// 对端关闭写端（GUI transport 重建或进程退出）。
    PeerClosed,
    /// 帧头/载荷读取失败（含超长帧、serde 失败）。
    Io { error: std::io::Error },
    /// shutdown 信号触发的主动退出。
    Cancelled,
}

/// 等待取消信号置位；没有取消源时永不返回（保持长连接）。
async fn wait_cancel(cancel: &mut Option<tokio::sync::watch::Receiver<bool>>) {
    match cancel {
        Some(rx) => {
            if *rx.borrow() {
                return;
            }
            let _ = rx.changed().await;
        }
        None => std::future::pending::<()>().await,
    }
}

/// 会话结束时的数据面收尾（幂等）：先停 listener，再停 TUN。
///
/// 必须在 `run` 的所有退出路径上调用——`TunRuntime::drop` 只做同步兜底，
/// 不做 `sessions.clear()`/`clear_interface()`/撤路由，靠它清理会留残。
async fn teardown(state: &Arc<CompatState>) {
    methods::stop_listener_inner(state).await;
    methods::stop_tun(state).await;
}

/// FlClash 兼容模式主循环：dial 管道 → 读帧分发 → 写响应/事件，直到连接断开
/// 或收到取消信号；返回前统一收尾数据面。
///
/// # Errors
///
/// 管道连接失败、geo 加载失败时返回错误。
pub async fn run(
    address: &str,
    cancel: Option<tokio::sync::watch::Receiver<bool>>,
) -> Result<SessionEnd> {
    // geo：用现成的完整离线 CN txt（ProgramData/McloudClient/geo，
    // apnic+chnroutes2 合并 IPv4 / v2fly cn 域名）；自家订阅仅 GEOIP,CN / GEOSITE,cn。
    let geo = Arc::new(load_geo()?);
    let state = CompatState::new(geo);
    let mut cancel = cancel;

    let stream = ClientOptions::new()
        .open(address)
        .with_context(|| format!("dial FlClash pipe {address}"))?;
    let (mut reader, writer) = tokio::io::split(stream);
    let writer = Arc::new(Mutex::new(writer));

    // 事件写帧任务：批量推送（16ms 批处理，同 Go messageBatchInterval）。
    let (event_tx, mut event_rx) = mpsc::channel::<Event>(256);
    let mut event_sub = state.events.subscribe();
    let writer_for_events = Arc::clone(&writer);
    let event_task = tokio::spawn(async move {
        // 转发 broadcast → mpsc（broadcast 慢消费者会丢，mpsc 保序）。
        let forward = tokio::spawn(async move {
            while let Ok(event) = event_sub.recv().await {
                if event_tx.send(event).await.is_err() {
                    break;
                }
            }
        });
        let mut batch: Vec<Event> = Vec::new();
        let mut ticker = tokio::time::interval(std::time::Duration::from_millis(16));
        ticker.tick().await;
        loop {
            tokio::select! {
                maybe = event_rx.recv() => {
                    match maybe {
                        Some(event) => {
                            batch.push(event);
                            if batch.len() >= 32
                                && flush_batch(&writer_for_events, &mut batch).await.is_err()
                            {
                                break;
                            }
                        }
                        None => break,
                    }
                }
                _ = ticker.tick() => {
                    if !batch.is_empty() && flush_batch(&writer_for_events, &mut batch).await.is_err() {
                        break;
                    }
                }
            }
        }
        forward.abort();
    });

    // 读帧分发循环。三条退出路径统一收尾：对端关闭、读帧错误、收到取消信号。
    let ended = loop {
        let call = tokio::select! {
            () = wait_cancel(&mut cancel) => break SessionEnd::Cancelled,
            r = read_call(&mut reader) => match r {
                Ok(call) => call,
                Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
                    break SessionEnd::PeerClosed;
                }
                Err(e) => {
                    tracing::warn!(%e, kind = ?e.kind(), "flclash read frame failed");
                    break SessionEnd::Io { error: e };
                }
            },
        };
        let state = Arc::clone(&state);
        let writer = Arc::clone(&writer);
        tokio::spawn(async move {
            let response = match methods::dispatch(&state, &call.method, call.arguments).await {
                Ok(result) => MethodResponse::ok(call.id, result),
                Err(msg) => {
                    let (code, message) = match msg.split_once(':') {
                        Some(("not_implemented", rest)) => ("not_implemented", rest.to_owned()),
                        Some(("config_rejected", rest)) => ("config_rejected", rest.to_owned()),
                        Some((code, rest)) if code.starts_with("panel_") => (code, rest.to_owned()),
                        _ => ("core_error", msg),
                    };
                    MethodResponse::err(call.id, code, message)
                }
            };
            let value = serde_json::to_value(&response).unwrap_or(Value::Null);
            let mut w = writer.lock().await;
            if write_json(&mut *w, &value).await.is_err() {
                tracing::debug!("flclash response write failed");
            }
        });
    };

    event_task.abort();
    // 关闭写端，让宿主读到 EOF。
    let mut w = writer.lock().await;
    let _ = w.shutdown().await;
    drop(w);
    // 收尾数据面：停 listener + 停 TUN（幂等，三条退出路径共用）。
    teardown(&state).await;
    Ok(ended)
}

async fn flush_batch(
    writer: &Arc<Mutex<WriteHalf<tokio::net::windows::named_pipe::NamedPipeClient>>>,
    batch: &mut Vec<Event>,
) -> std::io::Result<()> {
    if batch.is_empty() {
        return Ok(());
    }
    let envelope = MessageBatch {
        method: "message",
        arguments: batch,
    };
    let value = serde_json::to_value(&envelope)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    let mut w = writer.lock().await;
    write_json(&mut *w, &value).await?;
    batch.clear();
    Ok(())
}

/// 加载 geo：与 app 模式共用 [`crate::geo::candidate_dirs`] 的候选顺序。
///
/// 两个模式此前各有一套查找逻辑，导致「GUI（flclash）能起来、app 模式起不来」：
/// app 的 `build_geo` 只看 `ProgramData`，而新机器上安装包自带的 geo 在 exe 同级。
/// 现在统一走 [`crate::geo::load_with_fallback`]，只在非首选目录命中时告警。
fn load_geo() -> Result<GeoData> {
    let dirs = crate::geo::candidate_dirs();
    let (data, dir) = crate::geo::load_with_fallback()?;
    if dir.as_os_str().is_empty() {
        tracing::warn!(
            dirs = ?dirs,
            "geo: no geoip-cn.txt/geosite-cn.txt found; GEOSITE/GEOIP rules will be rejected"
        );
        return Ok(data);
    }
    if dirs.first() != Some(&dir) {
        tracing::warn!(dir = %dir.display(), "geo: loaded from fallback path");
    }
    // 成功也打一条：此前成功是静默的，现场只能靠 `--geosite data` 报错反推，
    // 无法区分「没找到文件」与「找到了但解析为空」。
    tracing::info!(
        dir = %dir.display(),
        geoip_cn = data.geoip_cn.is_some(),
        geosite_cn = data.geosite_cn.is_some(),
        "flclash: geo loaded"
    );
    Ok(data)
}
