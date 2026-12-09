//! Windows 命名管道传输实现。
//!
//! 服务端用 SDDL 限制为 `SYSTEM` + 当前用户；客户端走同一路径连接。
//! C+B 并发模型：多个管道实例并行接受连接，每条连接内按请求 id 并发处理；
//! 响应与事件由唯一 writer 串行写出，在途请求与连接数均有上限。

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use serde_json::Value;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, WriteHalf};
use tokio::net::windows::named_pipe::{
    ClientOptions, NamedPipeClient, NamedPipeServer, ServerOptions,
};
use tokio::sync::{Mutex, Semaphore, broadcast, mpsc, oneshot, watch};

use crate::error::IpcError;
use crate::ipc_transport::acl::PipeSecurity;
use crate::ipc_transport::{EventSink, EventStream, Handler, IpcTransport};
use crate::protocol::{self, ErrorBody, Message, VERSION};

/// 请求等待上限。apply_profile 需重建路由并重启健康检查，内核繁忙时可能数秒，
/// 3s 会误超时导致 GUI 同步卡死；放宽到 30s（与面板 HTTP 超时一致）。
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
const EVENT_BUFFER: usize = 256;
/// 同名管道实例上限；Windows 允许 1..254，64 足够覆盖 GUI/CLI/监控并发。
const MAX_PIPE_INSTANCES: usize = 64;
/// 每连接在途请求上限；达到上限后暂停读帧，让管道缓冲区自然反压。
const MAX_IN_FLIGHT_PER_CONNECTION: usize = 64;
/// 连接空闲无完整帧的上限；回收僵尸连接，但不限制合法请求的执行/排队时长。
const CONNECTION_IDLE_TIMEOUT: Duration = Duration::from_secs(30);

pub struct PipeClient {
    writer: Mutex<WriteHalf<NamedPipeClient>>,
    pending: Arc<Mutex<HashMap<u64, oneshot::Sender<Message>>>>,
    events: broadcast::Sender<Message>,
    next_id: AtomicU64,
    shutdown: watch::Sender<bool>,
    reader: Option<tokio::task::JoinHandle<()>>,
}

impl PipeClient {
    pub async fn connect(name: &str) -> Result<Self, IpcError> {
        let stream = ClientOptions::new().open(name)?;
        let (mut reader, writer) = tokio::io::split(stream);
        let pending = Arc::new(Mutex::new(HashMap::<u64, oneshot::Sender<Message>>::new()));
        let (events, _) = broadcast::channel(EVENT_BUFFER);
        let (shutdown, mut shutdown_rx) = watch::channel(false);

        let pending_task = Arc::clone(&pending);
        let events_task = events.clone();
        let reader_task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = shutdown_rx.changed() => break,
                    result = protocol::read_frame(&mut reader) => {
                        match result {
                            Ok(message @ Message::Response { id, .. }) => {
                                if let Some(sender) = pending_task.lock().await.remove(&id) {
                                    let _ = sender.send(message);
                                }
                            }
                            Ok(message @ Message::Event { .. }) => {
                                let _ = events_task.send(message);
                            }
                            Ok(Message::Request { .. }) => {}
                            Err(_) => break,
                        }
                    }
                }
            }
            // 连接断开或主动关闭：唤醒所有等待者，避免请求永久挂起。
            pending_task.lock().await.clear();
        });

        Ok(Self {
            writer: Mutex::new(writer),
            pending,
            events,
            next_id: AtomicU64::new(1),
            shutdown,
            reader: Some(reader_task),
        })
    }

    /// 关闭写端并等待读任务退出；服务端会因此读到 EOF。
    pub async fn close(mut self) {
        let _ = self.shutdown.send(true);
        {
            let mut writer = self.writer.lock().await;
            let _ = writer.shutdown().await;
        }
        if let Some(handle) = self.reader.take() {
            let _ = tokio::time::timeout(Duration::from_secs(2), handle).await;
        }
    }
}

impl Drop for PipeClient {
    fn drop(&mut self) {
        // 未显式 close 时也通知读任务退出，避免任务泄漏。
        let _ = self.shutdown.send(true);
    }
}

#[async_trait]
impl IpcTransport for PipeClient {
    async fn request(&self, method: &str, params: Value) -> Result<Value, IpcError> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let (sender, receiver) = oneshot::channel();
        self.pending.lock().await.insert(id, sender);

        let message = Message::Request {
            v: VERSION,
            id,
            method: method.to_owned(),
            params,
        };
        {
            let mut writer = self.writer.lock().await;
            protocol::write_frame(&mut *writer, &message).await?;
        }

        let reply = tokio::time::timeout(REQUEST_TIMEOUT, receiver)
            .await
            .map_err(|_| IpcError::Timeout)??;

        match reply {
            Message::Response {
                ok: true, result, ..
            } => Ok(result.unwrap_or(Value::Null)),
            Message::Response {
                error: Some(error), ..
            } => Err(IpcError::Remote {
                code: error.code,
                message: error.message,
            }),
            _ => Err(IpcError::Unexpected),
        }
    }

    fn events(&self) -> EventStream {
        self.events.subscribe()
    }
}

/// 接受一条连接、处理到断开后返回。供测试与单次调用使用。
pub async fn accept_once<H>(name: &str, handler: Arc<H>) -> Result<(), IpcError>
where
    H: Handler + 'static,
{
    let server = create_server(name, true)?;
    server.connect().await?;
    let (reader, writer) = tokio::io::split(server);
    run_connection(reader, writer, handler, Some(CONNECTION_IDLE_TIMEOUT)).await
}

/// 循环接受多客户端连接；每条连接在独立任务中处理，accept 不被慢请求阻塞。
///
/// 瞬时错误（创建替代实例失败/accept 失败）退避重试，**不永久退出**：
/// 否则一次失败会让管道消失而进程存活，GUI 全部 IPC 误报"内核未运行"（D13）。
pub async fn serve<H>(name: &str, handler: Arc<H>) -> Result<(), IpcError>
where
    H: Handler + 'static,
{
    let mut listener = create_server(name, true)?;
    loop {
        if let Err(error) = listener.connect().await {
            tracing::warn!(%error, "ipc accept failed; retrying");
            tokio::time::sleep(Duration::from_millis(200)).await;
            continue;
        }
        // 先发布空闲替代实例，再等待连接完成；避免“首实例已占用但替代实例尚未创建”窗口。
        let replacement = match create_server(name, false) {
            Ok(server) => server,
            Err(error) => {
                tracing::warn!(%error, "ipc create replacement failed; retrying");
                tokio::time::sleep(Duration::from_millis(200)).await;
                continue;
            }
        };
        let connected = std::mem::replace(&mut listener, replacement);
        let handler = Arc::clone(&handler);
        tokio::spawn(async move {
            let (reader, writer) = tokio::io::split(connected);
            if let Err(error) =
                run_connection(reader, writer, handler, Some(CONNECTION_IDLE_TIMEOUT)).await
            {
                tracing::warn!(%error, "ipc connection ended with error");
            }
        });
    }
}

/// 以客户端身份连接 GUI 持有的管道（GUI 侧 `IpcServer.bind` 持有服务端），
/// 连上后复用 [`run_connection`] 处理请求。
///
/// 与 [`serve`] 的区别：
/// - 方向相反：这里是 `connect`，不是 `accept`；
/// - 不设空闲超时：GUI 把连接断开视为 `unexpected_disconnect`，长连接必须保持；
/// - GUI 未启动时退避重试（250ms 起、上限 2s），GUI 关闭后自动回到重试。
///
/// # Errors
///
/// 仅在 `handler` 无法构造等不可恢复场景返回错误；连接失败一律重试。
pub async fn connect_serve<H>(name: &str, handler: Arc<H>) -> Result<(), IpcError>
where
    H: Handler + 'static,
{
    let mut backoff = Duration::from_millis(250);
    loop {
        match ClientOptions::new().open(name) {
            Ok(stream) => {
                backoff = Duration::from_millis(250);
                tracing::info!(pipe = %name, "ipc client connected");
                let (reader, writer) = tokio::io::split(stream);
                if let Err(error) = run_connection(reader, writer, Arc::clone(&handler), None).await
                {
                    tracing::warn!(%error, "ipc connection ended");
                }
                tracing::info!(pipe = %name, "ipc client disconnected; reconnecting");
            }
            Err(error) => {
                tracing::debug!(%error, pipe = %name, "ipc connect failed; retrying");
                tokio::time::sleep(backoff).await;
                backoff = (backoff * 2).min(Duration::from_secs(2));
            }
        }
    }
}

async fn run_connection<R, W, H>(
    mut reader: R,
    mut writer: W,
    handler: Arc<H>,
    idle_timeout: Option<Duration>,
) -> Result<(), IpcError>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin + Send + 'static,
    H: Handler + 'static,
{
    // 响应与事件共用同一条 writer，由独立任务串行写出：
    // 避免在 `select!` 里取消到一半的 `write_frame`，造成帧错位。
    let (tx, mut rx) = mpsc::channel::<Message>(EVENT_BUFFER);
    let events = EventSink::new(tx.clone());
    let (writer_done, writer_closed) = oneshot::channel::<()>();
    let writer_task = tokio::spawn(async move {
        while let Some(message) = rx.recv().await {
            if let Err(error) = protocol::write_frame(&mut writer, &message).await {
                tracing::debug!(%error, "ipc writer stopped");
                break;
            }
        }
        if writer_done.send(()).is_err() {
            tracing::debug!("ipc connection owner dropped before writer stopped");
        }
    });
    let in_flight = Arc::new(Semaphore::new(MAX_IN_FLIGHT_PER_CONNECTION));
    let mut writer_closed = writer_closed;

    let result = loop {
        // idle_timeout 为 None 表示长连接（服务模式下的客户端）：
        // 不能因空闲断开，否则 GUI 会把断开判成 unexpected_disconnect。
        let read_result = async {
            match idle_timeout {
                Some(limit) => tokio::time::timeout(limit, protocol::read_frame(&mut reader)).await,
                None => Ok(protocol::read_frame(&mut reader).await),
            }
        };
        let message = tokio::select! {
            result = read_result => match result {
                Ok(Ok(message)) => message,
                Ok(Err(protocol::ProtocolError::Io(error)))
                    if error.kind() == std::io::ErrorKind::UnexpectedEof =>
                {
                    break Ok(());
                }
                Ok(Err(error)) => break Err(error.into()),
                Err(_) => break Err(IpcError::Timeout),
            },
            _ = &mut writer_closed => break Err(IpcError::Closed),
        };

        let Message::Request {
            v,
            id,
            method,
            params,
        } = message
        else {
            continue;
        };

        let Ok(permit) = Arc::clone(&in_flight).acquire_owned().await else {
            break Err(IpcError::Closed);
        };
        let handler = Arc::clone(&handler);
        let events = events.clone();
        let tx = tx.clone();
        tokio::spawn(async move {
            let response = build_response(v, id, &method, params, handler.as_ref(), &events).await;
            // 先释放执行槽位再等待 writer，避免慢消费者占满请求并发额度。
            drop(permit);
            if tx.send(response).await.is_err() {
                tracing::debug!(request_id = id, "ipc response receiver closed");
            }
        });
    };

    drop(tx);
    drop(events);
    // reader 已 EOF：不再接受新请求，等待在途请求自然完成并排空 writer。
    // 不 abort，避免取消 apply_profile/reload 的临界区。
    in_flight.close();
    match writer_task.await {
        Ok(()) => result,
        Err(error) => {
            tracing::error!(%error, "ipc writer task failed");
            Err(IpcError::Closed)
        }
    }
}

async fn build_response<H>(
    v: u16,
    id: u64,
    method: &str,
    params: Value,
    handler: &H,
    events: &EventSink,
) -> Message
where
    H: Handler + ?Sized,
{
    if v != VERSION {
        return Message::Response {
            v: VERSION,
            id,
            ok: false,
            result: None,
            error: Some(ErrorBody {
                code: "version_mismatch".to_owned(),
                message: format!("expected {VERSION}, got {v}"),
            }),
        };
    }

    let result = handler.handle_with(method, params, events).await;
    match result {
        Ok(value) => Message::Response {
            v: VERSION,
            id,
            ok: true,
            result: Some(value),
            error: None,
        },
        Err(error) => Message::Response {
            v: VERSION,
            id,
            ok: false,
            result: None,
            error: Some(error_body(error)),
        },
    }
}

/// 保留处理器给出的错误码（如 `fetch_failed` / `validate_failed`），其余归为 `handler_error`。
fn error_body(error: IpcError) -> ErrorBody {
    match error {
        IpcError::Remote { code, message } => ErrorBody { code, message },
        other => ErrorBody {
            code: "handler_error".to_owned(),
            message: other.to_string(),
        },
    }
}

// 单一授权点：仅此处构造并传入安全描述符。
#[allow(unsafe_code)]
fn create_server(name: &str, first_instance: bool) -> Result<NamedPipeServer, IpcError> {
    let mut options = ServerOptions::new();
    options.first_pipe_instance(first_instance);
    options.max_instances(MAX_PIPE_INSTANCES);
    let mut security = PipeSecurity::for_current_user()?;
    // Safety: `security` 在调用期间存活，指针指向有效的 SECURITY_ATTRIBUTES。
    let server =
        unsafe { options.create_with_security_attributes_raw(name, security.as_mut_ptr())? };
    Ok(server)
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Echo;

    #[async_trait]
    impl Handler for Echo {
        async fn handle(&self, method: &str, params: Value) -> Result<Value, IpcError> {
            Ok(serde_json::json!({ "method": method, "params": params }))
        }
    }

    fn pipe_name(tag: &str) -> String {
        format!(r"\\.\pipe\mcloud-test-{}-{tag}", std::process::id())
    }

    async fn connect_with_retry(name: &str) -> PipeClient {
        for _ in 0..100 {
            if let Ok(client) = PipeClient::connect(name).await {
                return client;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        panic!("pipe never became available: {name}");
    }

    #[tokio::test]
    async fn request_response_roundtrip() {
        let name = pipe_name("rr");
        let server = tokio::spawn({
            let name = name.clone();
            async move { accept_once(&name, Arc::new(Echo)).await }
        });

        let client = connect_with_retry(&name).await;
        let result = client
            .request("status", serde_json::json!({"detail": true}))
            .await
            .expect("request");
        assert_eq!(result["method"], "status");
        assert_eq!(result["params"]["detail"], true);
        client.close().await;
        server.await.expect("join").expect("server");
    }

    struct Emitter;

    #[async_trait]
    impl Handler for Emitter {
        async fn handle(&self, _method: &str, _params: Value) -> Result<Value, IpcError> {
            Ok(Value::Null)
        }

        async fn handle_with(
            &self,
            _method: &str,
            _params: Value,
            events: &EventSink,
        ) -> Result<Value, IpcError> {
            assert!(events.send(
                "reload",
                serde_json::json!({"state": "applied", "version": 1})
            ));
            Ok(serde_json::json!({"ok": true}))
        }
    }

    #[tokio::test]
    async fn handler_can_push_event_before_response() {
        let name = pipe_name("evt");
        let server = tokio::spawn({
            let name = name.clone();
            async move { accept_once(&name, Arc::new(Emitter)).await }
        });

        let client = connect_with_retry(&name).await;
        // 必须在请求前订阅，否则广播会错过事件。
        let mut events = client.events();
        let result = client
            .request("reload", Value::Null)
            .await
            .expect("request");
        assert_eq!(result["ok"], true);

        let event = tokio::time::timeout(Duration::from_secs(2), events.recv())
            .await
            .expect("event timeout")
            .expect("event");
        match event {
            Message::Event { kind, payload, .. } => {
                assert_eq!(kind, "reload");
                assert_eq!(payload["state"], "applied");
                assert_eq!(payload["version"], 1);
            }
            other => panic!("unexpected message: {other:?}"),
        }

        client.close().await;
        server.await.expect("join").expect("server");
    }

    struct Rejecting;

    #[async_trait]
    impl Handler for Rejecting {
        async fn handle(&self, _method: &str, _params: Value) -> Result<Value, IpcError> {
            Err(IpcError::Unsupported)
        }

        async fn handle_with(
            &self,
            _method: &str,
            _params: Value,
            events: &EventSink,
        ) -> Result<Value, IpcError> {
            assert!(events.send(
                "reload",
                serde_json::json!({"state": "rejected", "code": "validate_failed"})
            ));
            Err(IpcError::Remote {
                code: "validate_failed".to_owned(),
                message: "rules is empty".to_owned(),
            })
        }
    }

    #[tokio::test]
    async fn rejected_event_and_error_response_coexist() {
        let name = pipe_name("rej");
        let server = tokio::spawn({
            let name = name.clone();
            async move { accept_once(&name, Arc::new(Rejecting)).await }
        });

        let client = connect_with_retry(&name).await;
        let mut events = client.events();
        let error = client
            .request("reload", Value::Null)
            .await
            .expect_err("should fail");
        match error {
            IpcError::Remote { code, .. } => assert_eq!(code, "validate_failed"),
            other => panic!("unexpected error: {other}"),
        }

        let event = tokio::time::timeout(Duration::from_secs(2), events.recv())
            .await
            .expect("event timeout")
            .expect("event");
        match event {
            Message::Event { payload, .. } => {
                assert_eq!(payload["state"], "rejected");
                assert_eq!(payload["code"], "validate_failed");
            }
            other => panic!("unexpected message: {other:?}"),
        }

        client.close().await;
        server.await.expect("join").expect("server");
    }

    struct Delayed;

    #[async_trait]
    impl Handler for Delayed {
        async fn handle(&self, method: &str, params: Value) -> Result<Value, IpcError> {
            let delay = params.get("delay_ms").and_then(Value::as_u64).unwrap_or(0);
            tokio::time::sleep(Duration::from_millis(delay)).await;
            Ok(serde_json::json!({"method": method, "delay_ms": delay}))
        }
    }

    async fn connect_raw_with_retry(name: &str) -> NamedPipeClient {
        for _ in 0..200 {
            if let Ok(client) = ClientOptions::new().open(name) {
                return client;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        panic!("raw pipe never became available: {name}");
    }

    async fn raw_request(
        pipe: &mut NamedPipeClient,
        id: u64,
        method: &str,
        delay_ms: u64,
    ) -> Message {
        let request = Message::Request {
            v: VERSION,
            id,
            method: method.to_owned(),
            params: serde_json::json!({"delay_ms": delay_ms}),
        };
        protocol::write_frame(pipe, &request)
            .await
            .expect("write request");
        protocol::read_frame(pipe).await.expect("read response")
    }

    #[tokio::test]
    async fn slow_request_does_not_block_fast_request_on_same_connection() {
        let name = pipe_name("mixed");
        let server = tokio::spawn({
            let name = name.clone();
            async move { accept_once(&name, Arc::new(Delayed)).await }
        });
        let mut pipe = connect_raw_with_retry(&name).await;
        let slow = Message::Request {
            v: VERSION,
            id: 1,
            method: "slow".to_owned(),
            params: serde_json::json!({"delay_ms": 200}),
        };
        protocol::write_frame(&mut pipe, &slow)
            .await
            .expect("write slow");
        let started = tokio::time::Instant::now();
        let fast = raw_request(&mut pipe, 2, "fast", 0).await;
        assert!(started.elapsed() < Duration::from_millis(100));
        assert!(matches!(
            fast,
            Message::Response {
                id: 2,
                ok: true,
                ..
            }
        ));
        let slow = protocol::read_frame(&mut pipe)
            .await
            .expect("slow response");
        assert!(matches!(
            slow,
            Message::Response {
                id: 1,
                ok: true,
                ..
            }
        ));
        drop(pipe);
        server.await.expect("join").expect("server");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn serve_accepts_multiple_clients_concurrently() {
        let name = pipe_name("multi");
        let server = tokio::spawn({
            let name = name.clone();
            async move { serve(&name, Arc::new(Delayed)).await }
        });
        let mut tasks = Vec::new();
        for id in 0..8u64 {
            let name = name.clone();
            tasks.push(tokio::spawn(async move {
                let mut pipe = connect_raw_with_retry(&name).await;
                let response = raw_request(&mut pipe, id, "slow", 50).await;
                assert!(matches!(response, Message::Response { id: response_id, ok: true, .. } if response_id == id));
            }));
        }
        let started = tokio::time::Instant::now();
        for task in tasks {
            task.await.expect("client task");
        }
        assert!(started.elapsed() < Duration::from_millis(500));
        server.abort();
        match server.await {
            Err(error) => assert!(error.is_cancelled()),
            Ok(_) => panic!("serve should run until aborted"),
        }
    }

    struct ConcurrentPeak {
        active: Arc<std::sync::atomic::AtomicUsize>,
        peak: Arc<std::sync::atomic::AtomicUsize>,
        release: Arc<Semaphore>,
    }

    #[async_trait]
    impl Handler for ConcurrentPeak {
        async fn handle(&self, _method: &str, _params: Value) -> Result<Value, IpcError> {
            let active = self.active.fetch_add(1, Ordering::SeqCst) + 1;
            self.peak.fetch_max(active, Ordering::SeqCst);
            let permit = self
                .release
                .acquire()
                .await
                .expect("release semaphore open");
            permit.forget();
            self.active.fetch_sub(1, Ordering::SeqCst);
            Ok(Value::Null)
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn in_flight_requests_are_bounded_per_connection() {
        let name = pipe_name("bound");
        let active = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let peak = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let release = Arc::new(Semaphore::new(0));
        let handler = Arc::new(ConcurrentPeak {
            active: Arc::clone(&active),
            peak: Arc::clone(&peak),
            release: Arc::clone(&release),
        });
        let server = tokio::spawn({
            let name = name.clone();
            async move { accept_once(&name, handler).await }
        });
        let mut pipe = connect_raw_with_retry(&name).await;
        let count = MAX_IN_FLIGHT_PER_CONNECTION + 8;
        for id in 0..count {
            let request = Message::Request {
                v: VERSION,
                id: id as u64,
                method: "wait".to_owned(),
                params: Value::Null,
            };
            protocol::write_frame(&mut pipe, &request)
                .await
                .expect("write request");
        }
        tokio::time::timeout(Duration::from_secs(2), async {
            while active.load(Ordering::SeqCst) < MAX_IN_FLIGHT_PER_CONNECTION {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("64 requests should start");
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert_eq!(peak.load(Ordering::SeqCst), MAX_IN_FLIGHT_PER_CONNECTION);
        release.add_permits(count);
        for _ in 0..count {
            let response = protocol::read_frame(&mut pipe).await.expect("response");
            assert!(matches!(response, Message::Response { ok: true, .. }));
        }
        drop(pipe);
        server.await.expect("join").expect("server");
    }

    #[tokio::test]
    async fn disconnect_drains_in_flight_request_without_cancellation() {
        let name = pipe_name("drain");
        let finished = Arc::new(std::sync::atomic::AtomicBool::new(false));
        struct FinishOnDrop(Arc<std::sync::atomic::AtomicBool>);
        impl Drop for FinishOnDrop {
            fn drop(&mut self) {
                self.0.store(true, Ordering::SeqCst);
            }
        }
        struct DrainHandler(Arc<std::sync::atomic::AtomicBool>);
        #[async_trait]
        impl Handler for DrainHandler {
            async fn handle(&self, _method: &str, _params: Value) -> Result<Value, IpcError> {
                let _finish = FinishOnDrop(Arc::clone(&self.0));
                tokio::time::sleep(Duration::from_millis(100)).await;
                Ok(Value::Null)
            }
        }
        let server = tokio::spawn({
            let name = name.clone();
            let finished = Arc::clone(&finished);
            async move { accept_once(&name, Arc::new(DrainHandler(finished))).await }
        });
        let mut pipe = connect_raw_with_retry(&name).await;
        let request = Message::Request {
            v: VERSION,
            id: 1,
            method: "wait".to_owned(),
            params: Value::Null,
        };
        protocol::write_frame(&mut pipe, &request)
            .await
            .expect("write");
        tokio::time::sleep(Duration::from_millis(10)).await;
        drop(pipe);
        server.await.expect("join").expect("server");
        assert!(finished.load(Ordering::SeqCst));
    }

    #[tokio::test]
    async fn event_sink_drops_and_counts_when_queue_is_full() {
        let (tx, mut rx) = mpsc::channel::<Message>(1);
        let sink = EventSink::new(tx);
        assert!(sink.send("first", Value::Null));
        assert!(!sink.send("second", Value::Null));
        assert_eq!(sink.dropped(), 1);

        let first = rx.recv().await.expect("first");
        assert!(matches!(first, Message::Event { .. }));
    }

    #[tokio::test]
    async fn handler_error_is_returned_as_remote_error() {
        struct Failing;

        #[async_trait]
        impl Handler for Failing {
            async fn handle(&self, _method: &str, _params: Value) -> Result<Value, IpcError> {
                Err(IpcError::Unsupported)
            }
        }

        let name = pipe_name("err");
        let server = tokio::spawn({
            let name = name.clone();
            async move { accept_once(&name, Arc::new(Failing)).await }
        });

        let client = connect_with_retry(&name).await;
        let error = client
            .request("nope", Value::Null)
            .await
            .expect_err("should fail");
        match error {
            IpcError::Remote { code, .. } => assert_eq!(code, "handler_error"),
            other => panic!("unexpected error: {other}"),
        }
        client.close().await;
        server.await.expect("join").expect("server");
    }
}
