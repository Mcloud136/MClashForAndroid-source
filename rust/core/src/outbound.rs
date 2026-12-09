//! 出站：VLESS/WS/TLS/mlkem 代理出站，以及 DIRECT 直连出站。

use std::{
    collections::HashSet,
    io,
    net::IpAddr,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
    time::Duration,
};

use anyhow::{Context as _, Result};
use bytes::Bytes;
use futures::{SinkExt, StreamExt};
use rustls::{
    ClientConfig, DigitallySignedStruct, PeerIncompatible, SignatureScheme,
    client::{
        EchStatus,
        danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    },
    internal::msgs::{codec::Codec, handshake::EchConfigPayload},
    pki_types::{CertificateDer, ServerName, UnixTime},
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf},
    net::TcpStream,
    task::JoinHandle,
    time::{Instant, timeout, timeout_at},
};
use tokio_tungstenite::{
    WebSocketStream, client_async_with_config,
    tungstenite::{
        Error as WsError, Message,
        handshake::client::Request,
        http::{HeaderName, HeaderValue, Method, Version},
    },
};

/// WS 缓冲配置。
///
/// tungstenite 默认 `read_buffer_size = 128 KiB` 且**建连即分配**，写缓冲更是
/// 无上限。对「几百条 keep-alive 连接」的客户端来说，光读缓冲 512 条就要
/// 64 MiB，而且完全在 TUN 的预算模型之外。32 KiB 已远大于 MTU(9000)，
/// 单帧不会被额外拆分；写缓冲给 256 KiB 上界，避免慢节点把内存写穿。
fn ws_config() -> tokio_tungstenite::tungstenite::protocol::WebSocketConfig {
    let mut cfg = tokio_tungstenite::tungstenite::protocol::WebSocketConfig::default();
    cfg.read_buffer_size = 32 * 1024;
    cfg.write_buffer_size = 16 * 1024;
    cfg.max_write_buffer_size = 256 * 1024;
    cfg
}
use v2node_proto::encryption::{self, ClientEncryptionConfig};

#[cfg(test)]
use tokio_tungstenite::tungstenite::client::IntoClientRequest;

use crate::{
    capability::{self, Secret, TokenRequest},
    metrics::{ConnectionError, ConnectionRecorder, EchState, KernelMetrics},
    network::AddressFamily,
    profile::{EchMode, Proxy},
    socks5::{Target, TargetAddr},
};

/// 统一出站流类型（代理出站是内存双工流，DIRECT 出站是 TCP 流）。
pub trait AsyncReadWrite: AsyncRead + AsyncWrite + Unpin + Send {}

impl<T: AsyncRead + AsyncWrite + Unpin + Send> AsyncReadWrite for T {}

/// XHTTP 的 TTFB 必须等首次读响应；连接建立时把 recorder 交给 gate，
/// 由首次响应字节（或提前关闭）完成 metrics 落账。
struct GateMetrics {
    started: Instant,
    slot: Arc<std::sync::Mutex<Option<ConnectionRecorder>>>,
}

impl GateMetrics {
    fn finish(&mut self, result: ConnectionError) {
        let Some(mut recorder) = self
            .slot
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
        else {
            return;
        };
        if result == ConnectionError::Success {
            recorder.set_first_byte(self.started.elapsed());
            recorder.finish(Ok(()));
        } else {
            recorder.finish(Err(result));
        }
    }
}

/// XHTTP 允许在 VLESS 响应前发送应用数据；首次读取时剥离 2 字节响应。
struct VlessResponseGate<S> {
    inner: S,
    response: [u8; 2],
    filled: usize,
    checked: bool,
    metrics: Option<GateMetrics>,
}

impl<S> VlessResponseGate<S> {
    fn new(inner: S, metrics: Option<GateMetrics>) -> Self {
        Self {
            inner,
            response: [0; 2],
            filled: 0,
            checked: false,
            metrics,
        }
    }

    fn finish_metrics(&mut self, result: ConnectionError) {
        if let Some(metrics) = self.metrics.as_mut() {
            metrics.finish(result);
        }
    }
}

impl<S> Drop for VlessResponseGate<S> {
    fn drop(&mut self) {
        // 调用方拿到流后未读就关闭：记录为未知失败，避免连接计数丢失。
        self.finish_metrics(ConnectionError::Unknown);
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for VlessResponseGate<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        while !this.checked {
            if this.filled == this.response.len() {
                if this.response != [0, 0] {
                    this.finish_metrics(ConnectionError::VlessFailed);
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "invalid VLESS response",
                    )));
                }
                this.checked = true;
                this.finish_metrics(ConnectionError::Success);
                break;
            }
            let mut head = ReadBuf::new(&mut this.response[this.filled..]);
            match Pin::new(&mut this.inner).poll_read(context, &mut head) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(error)) => {
                    this.finish_metrics(ConnectionError::VlessFailed);
                    return Poll::Ready(Err(error));
                }
                Poll::Ready(Ok(())) => {
                    let read = head.filled().len();
                    if read == 0 {
                        this.finish_metrics(ConnectionError::VlessFailed);
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "VLESS response closed",
                        )));
                    }
                    this.filled += read;
                }
            }
        }
        Pin::new(&mut this.inner).poll_read(context, buffer)
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for VlessResponseGate<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(context, buffer)
    }

    fn poll_flush(self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(context)
    }

    fn poll_shutdown(self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(context)
    }
}

/// VLESS 命令字：TCP 代理。
const VLESS_CMD_TCP: u8 = 1;
/// VLESS 命令字：UDP 中继（一条连接绑定一个目标）。
const VLESS_CMD_UDP: u8 = 2;
/// 代理建连整体上限（TCP＋TLS/ECH＋WS＋VLESS 响应头）：节点半开时宁可失败，
/// 也不能让 TUN 数据面任务无限挂起、占用连接槽。
pub(crate) const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const ECH_BUDGET: Duration = Duration::from_secs(9);
const PLAIN_RESERVE: Duration = Duration::from_secs(5);
const ECH_DOH_TIMEOUT: Duration = Duration::from_secs(2);
const ECH_HANDSHAKE_TIMEOUT: Duration = Duration::from_millis(2500);
const MIN_ECH_SLICE: Duration = Duration::from_secs(1);

const XHTTP_H2_TIMEOUT: Duration = Duration::from_secs(5);
const XHTTP_GET_HEADERS_TIMEOUT: Duration = Duration::from_secs(10);
const XHTTP_PING_INTERVAL: Duration = Duration::from_secs(45);
const XHTTP_PING_TIMEOUT: Duration = Duration::from_secs(15);
const XHTTP_STALL_TIMEOUT: Duration = Duration::from_secs(30);
const XHTTP_STREAM_WINDOW: u32 = 2 * 1024 * 1024;
const XHTTP_CONNECTION_WINDOW: u32 = 4 * 1024 * 1024;
const XHTTP_MAX_SEND_BUFFER: usize = 256 * 1024;
const XHTTP_MAX_HEADER_LIST: u32 = 16 * 1024;
const XHTTP_DATA_FRAME_BUDGET: usize = 8 * 1024 * 1024;

/// 后台 pump 的所有权守卫：调用方 Drop、提前返回或外层超时都会 abort。
pub struct PumpHandle {
    join: Option<JoinHandle<()>>,
}

impl PumpHandle {
    pub(crate) fn new(join: JoinHandle<()>) -> Self {
        Self { join: Some(join) }
    }

    pub fn abort(&self) {
        if let Some(join) = &self.join {
            join.abort();
        }
    }

    pub fn is_finished(&self) -> bool {
        self.join.as_ref().is_none_or(JoinHandle::is_finished)
    }
}

impl Drop for PumpHandle {
    fn drop(&mut self) {
        self.abort();
    }
}

struct AbortOnDrop(JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ConnectFailure {
    kind: ConnectionError,
    retry_previous: bool,
}

impl ConnectFailure {
    fn new(kind: ConnectionError, message: &'static str) -> Self {
        tracing::debug!(result = kind.as_str(), "{message}");
        Self {
            kind,
            retry_previous: false,
        }
    }

    fn websocket_404() -> Self {
        Self {
            kind: ConnectionError::CapabilityRejected,
            retry_previous: true,
        }
    }
}

impl std::fmt::Display for ConnectFailure {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.kind.as_str())
    }
}

impl std::error::Error for ConnectFailure {}

/// 建立到节点的 VLESS TCP 连接，返回明文流与需要保活的 pump 任务。
///
/// 兼容入口使用独立指标存储；生产调用应使用
/// [`connect_proxy_with_budget_and_metrics`] 传入共享指标。
pub async fn connect_proxy(
    proxy: &Proxy,
    target: &Target,
) -> Result<(Box<dyn AsyncReadWrite>, Vec<PumpHandle>)> {
    connect_proxy_with_budget(proxy, target, CONNECT_TIMEOUT).await
}

/// 按调用方给定的总预算建立代理连接；兼容入口不写入调用方指标。
pub(crate) async fn connect_proxy_with_budget(
    proxy: &Proxy,
    target: &Target,
    budget: Duration,
) -> Result<(Box<dyn AsyncReadWrite>, Vec<PumpHandle>)> {
    connect_proxy_with_budget_and_metrics(proxy, target, budget, Arc::new(KernelMetrics::default()))
        .await
}

/// 按总预算建立 VLESS TCP 连接，并把分段指标写入共享存储。
///
/// # Errors
///
/// DNS/TCP/TLS/WS/capability/VLESS 任一步失败或预算耗尽时返回固定分类错误。
pub async fn connect_proxy_with_budget_and_metrics(
    proxy: &Proxy,
    target: &Target,
    budget: Duration,
    metrics: Arc<KernelMetrics>,
) -> Result<(Box<dyn AsyncReadWrite>, Vec<PumpHandle>)> {
    connect_proxy_command_with_metrics(proxy, target, VLESS_CMD_TCP, budget, metrics).await
}

/// 建立到节点的 VLESS UDP 连接（`command=2`）；兼容入口使用独立指标存储。
pub async fn connect_proxy_udp(
    proxy: &Proxy,
    target: &Target,
) -> Result<(Box<dyn AsyncReadWrite>, Vec<PumpHandle>)> {
    connect_proxy_udp_with_metrics(proxy, target, Arc::new(KernelMetrics::default())).await
}

/// 建立 VLESS UDP 连接并把分段指标写入共享存储。
///
/// 服务端把这条连接上的每个 `length + payload` 数据报发往请求头指定的同一目标，
/// 因此调用方需要按目标分别建连。
pub async fn connect_proxy_udp_with_metrics(
    proxy: &Proxy,
    target: &Target,
    metrics: Arc<KernelMetrics>,
) -> Result<(Box<dyn AsyncReadWrite>, Vec<PumpHandle>)> {
    connect_proxy_command_with_metrics(proxy, target, VLESS_CMD_UDP, CONNECT_TIMEOUT, metrics).await
}

async fn connect_proxy_command_with_metrics(
    proxy: &Proxy,
    target: &Target,
    command: u8,
    budget: Duration,
    metrics: Arc<KernelMetrics>,
) -> Result<(Box<dyn AsyncReadWrite>, Vec<PumpHandle>)> {
    let deadline = Instant::now()
        .checked_add(budget)
        .context("proxy connect deadline overflow")?;
    let node_id = proxy
        .capability
        .as_ref()
        .map(|metadata| u64::from(metadata.node_id))
        .or_else(|| Some(proxy.node_key()));
    let mut recorder = ConnectionRecorder::new(metrics, node_id, "proxy");
    let started = Instant::now();
    let gate_slot: Option<Arc<std::sync::Mutex<Option<ConnectionRecorder>>>> = proxy
        .is_xhttp()
        .then(|| Arc::new(std::sync::Mutex::new(None)));
    let result = match timeout_at(
        deadline,
        connect_vless(
            proxy,
            target,
            command,
            deadline,
            started,
            &mut recorder,
            gate_slot.as_ref(),
        ),
    )
    .await
    {
        Ok(result) => result,
        Err(_) => Err(ConnectFailure::new(
            ConnectionError::Cancelled,
            "proxy connect timeout",
        )),
    };
    match result {
        Ok(connected) => {
            if let Some(slot) = gate_slot.as_ref() {
                // TTFB 在 VlessResponseGate 首次读到响应时落账。
                *slot
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(recorder);
            } else {
                recorder.finish(Ok(()));
            }
            Ok(connected)
        }
        Err(error) => {
            recorder.finish(Err(error.kind));
            Err(error.into())
        }
    }
}

async fn connect_vless(
    proxy: &Proxy,
    target: &Target,
    command: u8,
    total_deadline: Instant,
    started: Instant,
    recorder: &mut ConnectionRecorder,
    gate_slot: Option<&Arc<std::sync::Mutex<Option<ConnectionRecorder>>>>,
) -> Result<(Box<dyn AsyncReadWrite>, Vec<PumpHandle>), ConnectFailure> {
    if proxy.is_xhttp() && command == VLESS_CMD_UDP {
        return Err(ConnectFailure::new(
            ConnectionError::VlessFailed,
            "xhttp UDP is not supported",
        ));
    }
    validate_alpn_policy(proxy)?;
    let sni_host = proxy.servername.as_deref().unwrap_or(&proxy.server);
    let app = if proxy.is_xhttp() {
        connect_xhttp_transport(proxy, sni_host, total_deadline, recorder).await?
    } else {
        let mut secret =
            capability::secret_for_proxy(proxy.capability.as_ref(), capability::global()).map_err(
                |_| {
                    ConnectFailure::new(
                        ConnectionError::CapabilityRejected,
                        "capability secret selection failed",
                    )
                },
            )?;
        let current_kid = proxy
            .capability
            .as_ref()
            .map(|metadata| metadata.kid.as_str())
            .unwrap_or_default();
        let mut retried_previous = false;

        loop {
            let result = {
                let mut request = || build_ws_request(proxy, secret.as_ref());
                connect_transport(proxy, sni_host, &mut request, total_deadline, recorder).await
            };
            match result {
                Err(error)
                    if error.retry_previous
                        && !retried_previous
                        && secret
                            .as_ref()
                            .is_some_and(|selected| selected.kid() == current_kid) =>
                {
                    secret = Some(previous_capability_secret(proxy)?);
                    retried_previous = true;
                }
                result => break result?,
            }
        }
    };

    let mut pumps = vec![app.1];
    let vless_started = Instant::now();
    let mut plain = if let Some(encryption) = &proxy.encryption {
        let enc_config = ClientEncryptionConfig::parse(encryption).map_err(|_| {
            ConnectFailure::new(ConnectionError::VlessFailed, "invalid encryption config")
        })?;
        let (plain, enc_pump) = encryption::client_handshake(app.0, &enc_config)
            .await
            .map_err(|_| {
                ConnectFailure::new(
                    ConnectionError::VlessFailed,
                    "client encryption handshake failed",
                )
            })?;
        pumps.push(PumpHandle::new(enc_pump));
        plain
    } else {
        app.0
    };

    let header = vless_header(&proxy.uuid, target, command)
        .map_err(|_| ConnectFailure::new(ConnectionError::VlessFailed, "invalid VLESS request"))?;
    plain.write_all(&header).await.map_err(|_| {
        ConnectFailure::new(ConnectionError::VlessFailed, "write VLESS request failed")
    })?;
    plain.flush().await.map_err(|_| {
        ConnectFailure::new(ConnectionError::VlessFailed, "flush VLESS request failed")
    })?;

    if proxy.is_xhttp() {
        // Xray 的 XHTTP 下行可能等到应用数据才冲刷响应；先返回写端，
        // 首次读取时再剥离并校验 VLESS 的 2 字节响应并结算 TTFB。
        recorder.set_vless(vless_started.elapsed());
        let gate_metrics = gate_slot.map(|slot| GateMetrics {
            started,
            slot: Arc::clone(slot),
        });
        return Ok((Box::new(VlessResponseGate::new(plain, gate_metrics)), pumps));
    }

    let mut response = [0u8; 2];
    plain.read_exact(&mut response).await.map_err(|_| {
        ConnectFailure::new(ConnectionError::VlessFailed, "read VLESS response failed")
    })?;
    recorder.set_first_byte(started.elapsed());
    recorder.set_vless(vless_started.elapsed());
    if response != [0u8, 0u8] {
        return Err(ConnectFailure::new(
            ConnectionError::VlessFailed,
            "invalid VLESS response",
        ));
    }
    Ok((Box::new(plain), pumps))
}

fn previous_capability_secret(proxy: &Proxy) -> Result<Arc<Secret>, ConnectFailure> {
    let metadata = proxy.capability.as_ref().ok_or_else(|| {
        ConnectFailure::new(
            ConnectionError::CapabilityRejected,
            "missing capability metadata",
        )
    })?;
    let previous_kid = metadata.previous_kid.as_deref().ok_or_else(|| {
        ConnectFailure::new(
            ConnectionError::CapabilityRejected,
            "missing previous capability kid",
        )
    })?;
    let mut selected = metadata.clone();
    selected.kid = previous_kid.to_owned();
    selected.previous_kid = None;
    capability::secret_for_proxy(Some(&selected), capability::global())
        .map_err(|_| {
            ConnectFailure::new(
                ConnectionError::CapabilityRejected,
                "previous capability secret selection failed",
            )
        })?
        .ok_or_else(|| {
            ConnectFailure::new(
                ConnectionError::CapabilityRejected,
                "previous capability secret unavailable",
            )
        })
}

fn validate_alpn_policy(proxy: &Proxy) -> Result<(), ConnectFailure> {
    if proxy.is_xhttp() {
        if !proxy.tls {
            return Err(ConnectFailure::new(
                ConnectionError::AlpnRejected,
                "xhttp requires TLS",
            ));
        }
        if !proxy.alpn.is_empty() && proxy.alpn.iter().any(|protocol| protocol != "h2") {
            return Err(ConnectFailure::new(
                ConnectionError::AlpnRejected,
                "xhttp supports h2 only",
            ));
        }
        return Ok(());
    }
    if proxy.require_alpn && !proxy.tls {
        return Err(ConnectFailure::new(
            ConnectionError::AlpnRejected,
            "ALPN required without TLS",
        ));
    }
    if proxy.alpn.iter().any(|protocol| protocol != "http/1.1") {
        return Err(ConnectFailure::new(
            ConnectionError::AlpnRejected,
            "unsupported ALPN policy",
        ));
    }
    Ok(())
}

async fn connect_transport<F>(
    proxy: &Proxy,
    sni_host: &str,
    request: &mut F,
    total_deadline: Instant,
    recorder: &mut ConnectionRecorder,
) -> Result<(DuplexStream, PumpHandle), ConnectFailure>
where
    F: FnMut() -> Result<Request, ConnectFailure>,
{
    let tcp = connect_node_tcp(proxy, total_deadline, recorder).await?;
    if !proxy.tls {
        return ws_over_io(request, tcp, recorder).await;
    }
    match proxy.effective_mode() {
        EchMode::Off => {
            set_ech_state(recorder, EchState::NotOffered);
            let tls = plain_tls_connect(proxy, Some(tcp), sni_host, recorder).await?;
            ws_over_io(request, tls, recorder).await
        }
        mode => {
            let query_name = proxy
                .ech_opts
                .as_ref()
                .and_then(|options| options.query_server_name.as_deref())
                .unwrap_or(sni_host);
            let mut dial = RustlsDial {
                proxy,
                sni_host: sni_host.to_owned(),
            };
            let tls =
                connect_ech_or_plain_tls(
                    &mut dial,
                    proxy,
                    tcp,
                    query_name,
                    total_deadline,
                    mode,
                    recorder,
                    |name, refresh, deadline| async move {
                        lookup_phase(&name, refresh, deadline).await
                    },
                )
                .await?;
            ws_over_io(request, tls, recorder).await
        }
    }
}

async fn connect_node_tcp(
    proxy: &Proxy,
    deadline: Instant,
    recorder: &mut ConnectionRecorder,
) -> Result<TcpStream, ConnectFailure> {
    let connected = match timeout_at(
        deadline,
        crate::net_bind::connect_host_detailed(&proxy.server, proxy.port),
    )
    .await
    {
        Ok(Ok(connected)) => connected,
        Ok(Err(error)) => {
            let kind = classify_tcp_error(&error);
            return Err(ConnectFailure::new(kind, "node connection failed"));
        }
        Err(_) => {
            return Err(ConnectFailure::new(
                ConnectionError::TcpTimeout,
                "node connection timeout",
            ));
        }
    };
    recorder.set_dns(connected.dns_duration);
    recorder.set_tcp(connected.tcp_duration);
    recorder.set_address_family(AddressFamily::from(connected.remote.ip()));
    connected.stream.set_nodelay(true).map_err(|_| {
        ConnectFailure::new(ConnectionError::ConnectFailed, "set TCP nodelay failed")
    })?;
    Ok(connected.stream)
}

fn classify_tcp_error(error: &io::Error) -> ConnectionError {
    match error.kind() {
        io::ErrorKind::AddrNotAvailable | io::ErrorKind::InvalidInput => ConnectionError::DnsFailed,
        io::ErrorKind::TimedOut => ConnectionError::TcpTimeout,
        io::ErrorKind::ConnectionRefused
        | io::ErrorKind::ConnectionReset
        | io::ErrorKind::ConnectionAborted
        | io::ErrorKind::BrokenPipe
        | io::ErrorKind::NotConnected
        | io::ErrorKind::NetworkUnreachable
        | io::ErrorKind::HostUnreachable
        | io::ErrorKind::UnexpectedEof => ConnectionError::ConnectFailed,
        _ => ConnectionError::DnsFailed,
    }
}

fn build_ws_request(
    proxy: &Proxy,
    secret: Option<&Arc<Secret>>,
) -> Result<Request, ConnectFailure> {
    let sni_host = proxy.servername.as_deref().unwrap_or(&proxy.server);
    let uri_host = match sni_host.parse::<IpAddr>() {
        Ok(IpAddr::V6(ip)) => format!("[{ip}]"),
        _ => sni_host.to_owned(),
    };
    let raw_path = proxy.ws_path();
    let path = if raw_path.starts_with('/') {
        raw_path.to_owned()
    } else {
        format!("/{raw_path}")
    };
    if path.bytes().any(|byte| {
        !byte.is_ascii() || byte <= 0x20 || byte == 0x7f || matches!(byte, b'#' | b'\\')
    }) {
        return Err(ConnectFailure::new(
            ConnectionError::WsRejected,
            "invalid WebSocket path",
        ));
    }
    let scheme = if proxy.tls { "wss" } else { "ws" };
    let absolute_uri = format!("{scheme}://{uri_host}:{}{path}", proxy.port);
    let mut request = Request::builder()
        .method(Method::GET)
        .version(Version::HTTP_11)
        .uri(absolute_uri)
        .body(())
        .map_err(|_| ConnectFailure::new(ConnectionError::WsRejected, "invalid WebSocket URI"))?;

    let (host, extra_headers) = safe_ws_headers(proxy)?;
    request.headers_mut().insert(
        HeaderName::from_static("host"),
        safe_header_value(&host, ConnectionError::WsRejected)?,
    );
    for (name, value) in extra_headers {
        request.headers_mut().insert(
            name,
            safe_header_value(&value, ConnectionError::WsRejected)?,
        );
    }
    request.headers_mut().insert(
        HeaderName::from_static("connection"),
        HeaderValue::from_static("Upgrade"),
    );
    request.headers_mut().insert(
        HeaderName::from_static("upgrade"),
        HeaderValue::from_static("websocket"),
    );
    let websocket_key = capability::generate_websocket_key().map_err(|_| {
        ConnectFailure::new(
            ConnectionError::WsRejected,
            "WebSocket key generation failed",
        )
    })?;
    request.headers_mut().insert(
        HeaderName::from_static("sec-websocket-key"),
        safe_header_value(&websocket_key, ConnectionError::WsRejected)?,
    );
    request.headers_mut().insert(
        HeaderName::from_static("sec-websocket-version"),
        HeaderValue::from_static("13"),
    );

    if let Some(secret) = secret {
        let metadata = proxy.capability.as_ref().ok_or_else(|| {
            ConnectFailure::new(
                ConnectionError::CapabilityRejected,
                "missing capability metadata",
            )
        })?;
        let raw_target = request
            .uri()
            .path_and_query()
            .map(|value| value.as_str())
            .ok_or_else(|| {
                ConnectFailure::new(
                    ConnectionError::CapabilityRejected,
                    "missing capability request target",
                )
            })?;
        let final_host = request
            .headers()
            .get("host")
            .and_then(|value| value.to_str().ok())
            .ok_or_else(|| {
                ConnectFailure::new(
                    ConnectionError::CapabilityRejected,
                    "invalid capability host",
                )
            })?;
        let final_key = request
            .headers()
            .get("sec-websocket-key")
            .and_then(|value| value.to_str().ok())
            .ok_or_else(|| {
                ConnectFailure::new(
                    ConnectionError::CapabilityRejected,
                    "invalid capability WebSocket key",
                )
            })?;
        let now = capability::now_unix().map_err(|_| {
            ConnectFailure::new(
                ConnectionError::CapabilityRejected,
                "capability clock unavailable",
            )
        })?;
        let token = capability::generate_token(
            secret,
            metadata,
            TokenRequest {
                method: request.method().as_str(),
                scheme: request.uri().scheme_str().unwrap_or_default(),
                host: final_host,
                raw_request_target: raw_target,
                sec_websocket_key: final_key,
            },
            now,
        )
        .map_err(|_| {
            ConnectFailure::new(
                ConnectionError::CapabilityRejected,
                "capability token generation failed",
            )
        })?;
        let header = HeaderName::from_bytes(metadata.header.as_bytes()).map_err(|_| {
            ConnectFailure::new(
                ConnectionError::CapabilityRejected,
                "invalid capability header",
            )
        })?;
        if matches!(
            header.as_str(),
            "host"
                | "user-agent"
                | "origin"
                | "accept-language"
                | "connection"
                | "upgrade"
                | "sec-websocket-key"
                | "sec-websocket-accept"
                | "sec-websocket-version"
                | "sec-websocket-protocol"
                | "sec-websocket-extensions"
                | "content-length"
                | "transfer-encoding"
                | "http2-settings"
        ) {
            return Err(ConnectFailure::new(
                ConnectionError::CapabilityRejected,
                "reserved capability header",
            ));
        }
        request.headers_mut().insert(
            header,
            safe_header_value(&token, ConnectionError::CapabilityRejected)?,
        );
    }
    Ok(request)
}

fn safe_ws_headers(proxy: &Proxy) -> Result<(String, Vec<(HeaderName, String)>), ConnectFailure> {
    let mut host = None;
    let mut extras = proxy
        .effective_http_headers()
        .into_iter()
        .map(|(name, value)| {
            HeaderName::from_bytes(name.as_bytes())
                .map(|name| (name, value))
                .map_err(|_| {
                    ConnectFailure::new(ConnectionError::WsRejected, "invalid HTTP header name")
                })
        })
        .collect::<Result<Vec<_>, _>>()?;
    let mut seen = HashSet::new();
    for (raw_name, value) in proxy.ws_headers() {
        let name = HeaderName::from_bytes(raw_name.as_bytes()).map_err(|_| {
            ConnectFailure::new(ConnectionError::WsRejected, "invalid HTTP header name")
        })?;
        let lower = name.as_str().to_owned();
        if !seen.insert(lower.clone()) {
            return Err(ConnectFailure::new(
                ConnectionError::WsRejected,
                "duplicate HTTP header",
            ));
        }
        safe_header_value(value, ConnectionError::WsRejected)?;
        if lower == "host" {
            safe_header_value(value, ConnectionError::WsRejected)?
                .to_str()
                .map_err(|_| {
                    ConnectFailure::new(ConnectionError::WsRejected, "invalid HTTP Host")
                })?;
            host = Some(value.clone());
        } else if matches!(lower.as_str(), "user-agent" | "origin" | "accept-language") {
            if let Some((_, existing)) = extras.iter_mut().find(|(name, _)| name.as_str() == lower)
            {
                *existing = value.clone();
            } else {
                extras.push((name, value.clone()));
            }
        } else {
            return Err(ConnectFailure::new(
                ConnectionError::WsRejected,
                "disallowed HTTP header",
            ));
        }
    }
    let host = host.unwrap_or_else(|| proxy.ws_host());
    if matches!(host.parse::<IpAddr>(), Ok(IpAddr::V6(_))) && !host.starts_with('[') {
        return Ok((format!("[{host}]"), extras));
    }
    Ok((host, extras))
}

fn safe_header_value(value: &str, kind: ConnectionError) -> Result<HeaderValue, ConnectFailure> {
    if value.bytes().any(|byte| {
        matches!(byte, b'\r' | b'\n' | 0) || (byte < 0x20 && byte != b'\t') || byte == 0x7f
    }) {
        return Err(ConnectFailure::new(kind, "invalid HTTP header value"));
    }
    HeaderValue::from_bytes(value.as_bytes())
        .map_err(|_| ConnectFailure::new(kind, "invalid HTTP header value"))
}

#[derive(Debug)]
enum EchFailure {
    /// 服务端拒绝 ECH；携带已认证拒绝中的 retry configs（可能为空）。
    Rejected {
        retry_configs: Vec<u8>,
    },
    ConfigUnusable {
        detail: String,
    },
    Unavailable {
        detail: String,
    },
    Fatal {
        detail: String,
    },
}

/// 测试观察点：策略对非空 retry configs 调用 `ech::degrade` 的次数。
#[cfg(test)]
static ECH_POLICY_DEGRADES: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// 测试观察点：最近一次 `ech::degrade` 的返回值（是否对匹配 generation 生效）。
#[cfg(test)]
static ECH_LAST_DEGRADE_RESULT: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

/// 串行化使用上述 test-only 观察点的用例，避免并行测试互相覆盖计数/结果。
#[cfg(test)]
static ECH_POLICY_TEST_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// 把 rustls 解析出的 ECH retry configs 重新编码为 ECHConfigList 字节，
/// 保持与 BoringSSL 路径相同的“字节”契约（计划 §5）。
fn encode_retry_configs(configs: Option<&[EchConfigPayload]>) -> Vec<u8> {
    let Some(configs) = configs else {
        return Vec::new();
    };
    let mut inner = Vec::new();
    for config in configs {
        config.encode(&mut inner);
    }
    let Ok(len) = u16::try_from(inner.len()) else {
        return Vec::new();
    };
    let mut list = Vec::with_capacity(2 + inner.len());
    list.extend_from_slice(&len.to_be_bytes());
    list.extend_from_slice(&inner);
    list
}

fn classify_ech_error(error: &io::Error) -> EchFailure {
    let detail = error.to_string();
    if let Some(rustls_error) = error
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<rustls::Error>())
    {
        return match rustls_error {
            rustls::Error::PeerIncompatible(
                PeerIncompatible::ServerRejectedEncryptedClientHello(configs),
            ) => EchFailure::Rejected {
                retry_configs: encode_retry_configs(configs.as_deref()),
            },
            other => EchFailure::Fatal {
                detail: other.to_string(),
            },
        };
    }
    match error.kind() {
        io::ErrorKind::TimedOut
        | io::ErrorKind::ConnectionReset
        | io::ErrorKind::ConnectionAborted
        | io::ErrorKind::ConnectionRefused
        | io::ErrorKind::UnexpectedEof
        | io::ErrorKind::WriteZero
        | io::ErrorKind::BrokenPipe
        | io::ErrorKind::NotConnected => EchFailure::Unavailable { detail },
        _ => EchFailure::Fatal { detail },
    }
}

fn ech_budget_deadline(total_deadline: Instant) -> Option<Instant> {
    let now = Instant::now();
    let budget = now.checked_add(ECH_BUDGET)?;
    let reserved = total_deadline.checked_sub(PLAIN_RESERVE)?;
    let deadline = budget.min(reserved);
    deadline
        .checked_duration_since(now)
        .is_some_and(|remaining| remaining >= MIN_ECH_SLICE)
        .then_some(deadline)
}

fn phase_deadline(ech_deadline: Instant, cap: Duration) -> Option<Instant> {
    let now = Instant::now();
    let deadline = now.checked_add(cap)?.min(ech_deadline);
    (deadline > now).then_some(deadline)
}

async fn lookup_phase(
    query_name: &str,
    mode: crate::ech::Refresh,
    ech_deadline: Instant,
) -> Option<crate::ech::Lookup> {
    let deadline = phase_deadline(ech_deadline, ECH_DOH_TIMEOUT)?;
    timeout_at(deadline, crate::ech::lookup(query_name, mode))
        .await
        .ok()
}

async fn ech_handshake(
    proxy: &Proxy,
    config: rustls::client::EchConfig,
    server_name: ServerName<'static>,
    tcp: TcpStream,
    ech_deadline: Instant,
    recorder: &mut ConnectionRecorder,
) -> Result<tokio_rustls::client::TlsStream<TcpStream>, EchFailure> {
    let started = Instant::now();
    let Some(deadline) = phase_deadline(ech_deadline, ECH_HANDSHAKE_TIMEOUT) else {
        recorder.add_tls(started.elapsed());
        return Err(EchFailure::Unavailable {
            detail: "ECH handshake budget exhausted".to_owned(),
        });
    };
    let Ok(config) = proxy_tls_config(proxy, Some(config)) else {
        recorder.add_tls(started.elapsed());
        return Err(EchFailure::Fatal {
            detail: "ECH TLS configuration failed".to_owned(),
        });
    };
    let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
    let result = timeout_at(deadline, connector.connect(server_name, tcp)).await;
    recorder.add_tls(started.elapsed());
    match result {
        Err(_) => Err(EchFailure::Unavailable {
            detail: "ECH handshake timeout".to_owned(),
        }),
        Ok(Err(error)) => Err(classify_ech_error(&error)),
        Ok(Ok(tls)) => match tls.get_ref().1.ech_status() {
            EchStatus::Accepted => Ok(tls),
            EchStatus::Rejected => Err(EchFailure::Rejected {
                retry_configs: Vec::new(),
            }),
            status => Err(EchFailure::Unavailable {
                detail: ech_state(status).as_str().to_owned(),
            }),
        },
    }
}

#[allow(clippy::too_many_arguments)]
/// 出站 TLS 后端差异：rustls 服务 WS（非指纹路径），BoringSSL 服务 XHTTP（Chromium 指纹）。
trait TlsDial {
    type Stream;

    async fn ech_handshake(
        &mut self,
        handle: &crate::ech::EchConfigHandle,
        tcp: TcpStream,
        deadline: Instant,
        recorder: &mut ConnectionRecorder,
    ) -> Result<Self::Stream, EchFailure>;

    async fn plain_handshake(
        &mut self,
        tcp: Option<TcpStream>,
        recorder: &mut ConnectionRecorder,
    ) -> Result<Self::Stream, ConnectFailure>;

    fn negotiated_alpn(stream: &Self::Stream) -> Option<&[u8]>;
}

struct RustlsDial<'a> {
    proxy: &'a Proxy,
    sni_host: String,
}

impl TlsDial for RustlsDial<'_> {
    type Stream = tokio_rustls::client::TlsStream<TcpStream>;

    async fn ech_handshake(
        &mut self,
        handle: &crate::ech::EchConfigHandle,
        tcp: TcpStream,
        deadline: Instant,
        recorder: &mut ConnectionRecorder,
    ) -> Result<Self::Stream, EchFailure> {
        let server_name =
            ServerName::try_from(self.sni_host.clone()).map_err(|_| EchFailure::Fatal {
                detail: "invalid ECH server name".to_owned(),
            })?;
        ech_handshake(
            self.proxy,
            handle.config.clone(),
            server_name,
            tcp,
            deadline,
            recorder,
        )
        .await
    }

    async fn plain_handshake(
        &mut self,
        tcp: Option<TcpStream>,
        recorder: &mut ConnectionRecorder,
    ) -> Result<Self::Stream, ConnectFailure> {
        plain_tls_connect(self.proxy, tcp, &self.sni_host, recorder).await
    }

    fn negotiated_alpn(stream: &Self::Stream) -> Option<&[u8]> {
        stream.get_ref().1.alpn_protocol()
    }
}

/// 无配置/回退时 Chromium 仍发送 ECH GREASE；off 模式则完全不发 ECH。
#[derive(Clone, Copy, Eq, PartialEq)]
enum FallbackEch {
    Off,
    Grease,
}

struct BoringDial<'a> {
    proxy: &'a Proxy,
    sni_host: String,
    verifier: Arc<dyn ServerCertVerifier>,
    fallback_ech: FallbackEch,
    strict_ech: bool,
}

impl BoringDial<'_> {
    fn client_config(
        &self,
        ech: tls_boring::EchSettings,
    ) -> Result<tls_boring::ClientConfig, ConnectFailure> {
        let alpn = self.proxy.alpn_protocols();
        let alpn_refs: Vec<&[u8]> = alpn.iter().map(Vec::as_slice).collect();
        tls_boring::ClientConfig::new(&alpn_refs, ech).map_err(|_| {
            ConnectFailure::new(ConnectionError::TlsFailed, "TLS configuration failed")
        })
    }

    fn verify_closure(&self) -> impl FnOnce(&tls_boring::PeerInfo) -> io::Result<()> {
        let verifier = Arc::clone(&self.verifier);
        let server_name = self.sni_host.clone();
        move |info| verify_peer_certificates(&verifier, &server_name, info)
    }
}

impl TlsDial for BoringDial<'_> {
    type Stream = tls_boring::TlsStream<TcpStream>;

    async fn ech_handshake(
        &mut self,
        handle: &crate::ech::EchConfigHandle,
        tcp: TcpStream,
        deadline: Instant,
        recorder: &mut ConnectionRecorder,
    ) -> Result<Self::Stream, EchFailure> {
        let settings = tls_boring::EchSettings::Config {
            list: handle.raw.clone(),
            strict: self.strict_ech,
        };
        let Ok(config) = self.client_config(settings) else {
            return Err(EchFailure::Fatal {
                detail: "ECH TLS configuration failed".to_owned(),
            });
        };
        let started = Instant::now();
        let result = timeout_at(
            deadline,
            tls_boring::connect(&config, &self.sni_host, tcp, self.verify_closure()),
        )
        .await;
        recorder.add_tls(started.elapsed());
        let stream = match result {
            Err(_) => {
                return Err(EchFailure::Unavailable {
                    detail: "ECH handshake timeout".to_owned(),
                });
            }
            Ok(Err(error)) => return Err(classify_boring_ech_error(error)),
            Ok(Ok(stream)) => stream,
        };
        if stream.ech_accepted() {
            Ok(stream)
        } else {
            // 传入真实配置但握手成功且 ECH 未被接受：BoringSSL 未选中可用配置
            // （如 KEM 不受支持）。非 strict 走明文回退，strict 由策略层报错。
            Err(EchFailure::ConfigUnusable {
                detail: "ECH config was not offered".to_owned(),
            })
        }
    }

    async fn plain_handshake(
        &mut self,
        tcp: Option<TcpStream>,
        recorder: &mut ConnectionRecorder,
    ) -> Result<Self::Stream, ConnectFailure> {
        let tcp = match tcp {
            Some(tcp) => tcp,
            None => {
                let deadline = Instant::now().checked_add(CONNECT_TIMEOUT).ok_or_else(|| {
                    ConnectFailure::new(ConnectionError::ConnectFailed, "TCP deadline overflow")
                })?;
                connect_node_tcp(self.proxy, deadline, recorder).await?
            }
        };
        // TCP 已建立并计入 set_tcp；TLS 计时从这里开始，避免与 TCP 时间重复。
        let started = Instant::now();
        let settings = match self.fallback_ech {
            FallbackEch::Off => tls_boring::EchSettings::Off,
            FallbackEch::Grease => tls_boring::EchSettings::Grease,
        };
        let config = self.client_config(settings)?;
        let result = tls_boring::connect(&config, &self.sni_host, tcp, self.verify_closure()).await;
        recorder.add_tls(started.elapsed());
        match result {
            Ok(stream) => {
                // 与 rustls 明文路径一致：交付流之前校验协商 ALPN（XHTTP 必须 h2）。
                validate_negotiated_alpn(self.proxy, stream.alpn_protocol(), recorder)?;
                Ok(stream)
            }
            Err(error) => Err(classify_boring_connect_error(error)),
        }
    }

    fn negotiated_alpn(stream: &Self::Stream) -> Option<&[u8]> {
        stream.alpn_protocol()
    }
}

fn classify_boring_ech_error(error: tls_boring::ConnectError) -> EchFailure {
    match error {
        tls_boring::ConnectError::Io(error) => match error.kind() {
            io::ErrorKind::TimedOut
            | io::ErrorKind::WouldBlock
            | io::ErrorKind::ConnectionRefused
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::BrokenPipe
            | io::ErrorKind::NotConnected
            | io::ErrorKind::WriteZero
            | io::ErrorKind::UnexpectedEof => EchFailure::Unavailable {
                detail: error.to_string(),
            },
            _ => EchFailure::Fatal {
                detail: error.to_string(),
            },
        },
        tls_boring::ConnectError::EchRejected {
            retry_configs,
            detail,
        } => {
            tracing::debug!(
                detail = %detail,
                retry_configs = retry_configs.len(),
                "ECH rejected by server"
            );
            EchFailure::Rejected { retry_configs }
        }
        tls_boring::ConnectError::EchConfigUnusable { detail } => {
            tracing::debug!(detail = %detail, "ECH config unusable");
            EchFailure::ConfigUnusable { detail }
        }
        tls_boring::ConnectError::Tls(detail) => EchFailure::Fatal { detail },
        tls_boring::ConnectError::Verify(error) => EchFailure::Fatal {
            detail: error.to_string(),
        },
    }
}

fn classify_boring_connect_error(error: tls_boring::ConnectError) -> ConnectFailure {
    match error {
        tls_boring::ConnectError::Io(error) => {
            let kind = if error.kind() == io::ErrorKind::TimedOut {
                ConnectionError::TlsTimeout
            } else {
                ConnectionError::TlsFailed
            };
            tracing::debug!(%error, "TLS handshake failed");
            ConnectFailure::new(kind, "TLS handshake failed")
        }
        tls_boring::ConnectError::Tls(detail) => {
            tracing::debug!(detail = %detail, "TLS handshake failed");
            ConnectFailure::new(ConnectionError::TlsFailed, "TLS handshake failed")
        }
        tls_boring::ConnectError::EchRejected { detail, .. }
        | tls_boring::ConnectError::EchConfigUnusable { detail } => {
            // 非 ECH 路径不会产生这两类错误；防御性归类为 TLS 失败。
            tracing::debug!(detail = %detail, "TLS handshake failed (ECH)");
            ConnectFailure::new(ConnectionError::TlsFailed, "TLS handshake failed")
        }
        tls_boring::ConnectError::Verify(error) => {
            tracing::warn!(%error, "certificate verification failed");
            ConnectFailure::new(
                ConnectionError::TlsFailed,
                "certificate verification failed",
            )
        }
    }
}

/// 用既有 rustls 验证器评估 BoringSSL 收到的证书链（链 + 主机名）。
fn verify_peer_certificates(
    verifier: &Arc<dyn ServerCertVerifier>,
    server_name: &str,
    info: &tls_boring::PeerInfo,
) -> io::Result<()> {
    let end_entity = info.certificates.first().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "peer did not present a certificate",
        )
    })?;
    let end_entity = CertificateDer::from(end_entity.clone());
    let intermediates: Vec<CertificateDer<'static>> = info.certificates[1..]
        .iter()
        .cloned()
        .map(CertificateDer::from)
        .collect();
    let name = ServerName::try_from(server_name.to_owned())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid TLS server name"))?;
    verifier
        .verify_server_cert(
            &end_entity,
            &intermediates,
            &name,
            &info.ocsp_response,
            UnixTime::now(),
        )
        .map(|_| ())
        .map_err(|error| io::Error::other(format!("{error:?}")))
}

#[allow(clippy::too_many_arguments)]
async fn connect_ech_or_plain_tls<D, F, Fut>(
    dial: &mut D,
    proxy: &Proxy,
    tcp: TcpStream,
    query_name: &str,
    total_deadline: Instant,
    mode: EchMode,
    recorder: &mut ConnectionRecorder,
    mut lookup: F,
) -> Result<D::Stream, ConnectFailure>
where
    D: TlsDial,
    F: FnMut(String, crate::ech::Refresh, Instant) -> Fut,
    Fut: std::future::Future<Output = Option<crate::ech::Lookup>>,
{
    let mut reusable_tcp = Some(tcp);
    let Some(ech_deadline) = ech_budget_deadline(total_deadline) else {
        return ech_plain_tls(
            dial,
            proxy,
            reusable_tcp.take(),
            mode,
            recorder,
            EchState::NotOffered,
            ConnectionError::EchRejected,
            "budget_skip",
        )
        .await;
    };

    let Some(initial) = lookup(
        query_name.to_owned(),
        crate::ech::Refresh::Auto,
        ech_deadline,
    )
    .await
    else {
        return ech_plain_tls(
            dial,
            proxy,
            reusable_tcp.take(),
            mode,
            recorder,
            EchState::FetchFailed,
            ConnectionError::EchFetchFailed,
            "lookup_timeout",
        )
        .await;
    };

    match initial {
        crate::ech::Lookup::Ready(handle) => {
            let tcp = reusable_tcp.take().ok_or_else(|| {
                ConnectFailure::new(
                    ConnectionError::ConnectFailed,
                    "missing initial ECH TCP stream",
                )
            })?;
            match dial
                .ech_handshake(&handle, tcp, ech_deadline, recorder)
                .await
            {
                Ok(tls) => {
                    set_ech_state(recorder, EchState::Accepted);
                    validate_negotiated_alpn(proxy, D::negotiated_alpn(&tls), recorder)?;
                    Ok(tls)
                }
                Err(failure) => {
                    ech_attempt_failure(
                        dial,
                        proxy,
                        mode,
                        recorder,
                        &failure,
                        "handshake_failure",
                        query_name,
                        handle.generation,
                    )
                    .await
                }
            }
        }
        crate::ech::Lookup::NotFound => {
            ech_plain_tls(
                dial,
                proxy,
                reusable_tcp.take(),
                mode,
                recorder,
                EchState::NoConfig,
                ConnectionError::NoEchConfig,
                "not_found",
            )
            .await
        }
        crate::ech::Lookup::Transient => {
            ech_plain_tls(
                dial,
                proxy,
                reusable_tcp.take(),
                mode,
                recorder,
                EchState::FetchFailed,
                ConnectionError::EchFetchFailed,
                "transient",
            )
            .await
        }
        crate::ech::Lookup::Degraded => {
            ech_plain_tls(
                dial,
                proxy,
                reusable_tcp.take(),
                mode,
                recorder,
                EchState::Degraded,
                ConnectionError::EchRejected,
                "degraded",
            )
            .await
        }
    }
}

async fn ech_attempt_failure<D: TlsDial>(
    dial: &mut D,
    proxy: &Proxy,
    mode: EchMode,
    recorder: &mut ConnectionRecorder,
    failure: &EchFailure,
    reason: &'static str,
    query_name: &str,
    generation: u64,
) -> Result<D::Stream, ConnectFailure> {
    match failure {
        EchFailure::Rejected { retry_configs } => {
            // 计划 §5：非空 retry configs 且 auto → degrade + 一次明文回退；
            // 空 retry → 明文回退（记录 NotOffered）；strict 不降级、直接报错。
            if mode != EchMode::Strict && !retry_configs.is_empty() {
                #[cfg(test)]
                ECH_POLICY_DEGRADES.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                let degraded = crate::ech::degrade(query_name, generation);
                #[cfg(test)]
                ECH_LAST_DEGRADE_RESULT.store(degraded, std::sync::atomic::Ordering::Relaxed);
                #[cfg(not(test))]
                let _ = degraded;
            }
            let status = if retry_configs.is_empty() {
                EchState::NotOffered
            } else {
                EchState::Rejected
            };
            tracing::warn!(
                node_id = recorder_node_id(proxy),
                retry_configs = retry_configs.len(),
                "ECH rejected by server; applying ECH policy"
            );
            ech_plain_tls(
                dial,
                proxy,
                None,
                mode,
                recorder,
                status,
                ConnectionError::EchRejected,
                reason,
            )
            .await
        }
        EchFailure::ConfigUnusable { detail } => {
            tracing::warn!(%detail, "ECH config unusable");
            if mode == EchMode::Strict {
                set_ech_state(recorder, EchState::FetchFailed);
                return Err(ConnectFailure::new(
                    ConnectionError::EchFetchFailed,
                    "strict ECH config unusable",
                ));
            }
            ech_plain_tls(
                dial,
                proxy,
                None,
                mode,
                recorder,
                EchState::FetchFailed,
                ConnectionError::EchFetchFailed,
                "config_unusable",
            )
            .await
        }
        EchFailure::Unavailable { detail } => {
            let status = match detail.as_str() {
                "not_offered" => EchState::NotOffered,
                "grease" => EchState::Grease,
                "offered" => EchState::Offered,
                _ => EchState::Offered,
            };
            let error = if detail == "ECH handshake timeout"
                || detail == "ECH handshake budget exhausted"
            {
                ConnectionError::TlsTimeout
            } else if status == EchState::Offered {
                ConnectionError::TlsFailed
            } else {
                ConnectionError::EchRejected
            };
            if mode == EchMode::Strict {
                set_ech_state(recorder, status);
                return Err(ConnectFailure::new(error, "strict ECH handshake failed"));
            }
            ech_plain_tls(
                dial,
                proxy,
                None,
                mode,
                recorder,
                EchState::NotOffered,
                ConnectionError::EchRejected,
                reason,
            )
            .await
        }
        EchFailure::Fatal { detail } => {
            tracing::debug!(%detail, "ECH TLS handshake failed");
            set_ech_state(recorder, EchState::Offered);
            Err(ConnectFailure::new(
                ConnectionError::TlsFailed,
                "ECH TLS handshake failed",
            ))
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn ech_plain_tls<D: TlsDial>(
    dial: &mut D,
    proxy: &Proxy,
    tcp: Option<TcpStream>,
    mode: EchMode,
    recorder: &mut ConnectionRecorder,
    status: EchState,
    error: ConnectionError,
    reason: &'static str,
) -> Result<D::Stream, ConnectFailure> {
    set_ech_state(recorder, status);
    if mode == EchMode::Strict {
        return Err(ConnectFailure::new(
            error,
            "strict ECH rejected plaintext fallback",
        ));
    }
    tracing::warn!(
        node_id = recorder_node_id(proxy),
        reason,
        "ECH policy fallback to plain TLS"
    );
    dial.plain_handshake(tcp, recorder).await
}

fn recorder_node_id(proxy: &Proxy) -> u64 {
    proxy
        .capability
        .as_ref()
        .map(|metadata| u64::from(metadata.node_id))
        .unwrap_or_else(|| proxy.node_key())
}

fn ech_state(status: EchStatus) -> EchState {
    match status {
        EchStatus::Accepted => EchState::Accepted,
        EchStatus::Rejected => EchState::Rejected,
        EchStatus::NotOffered => EchState::NotOffered,
        EchStatus::Grease => EchState::Grease,
        EchStatus::Offered => EchState::Offered,
    }
}

fn set_ech_state(recorder: &mut ConnectionRecorder, status: EchState) {
    recorder.set_ech(status);
    let legacy = match status {
        EchState::Accepted => crate::metrics::ECH_ACCEPTED,
        EchState::Rejected => crate::metrics::ECH_REJECTED,
        _ => crate::metrics::ECH_NOT_OFFERED,
    };
    crate::ech::set_last_status(legacy);
}

async fn plain_tls_connect(
    proxy: &Proxy,
    tcp: Option<TcpStream>,
    sni_host: &str,
    recorder: &mut ConnectionRecorder,
) -> Result<tokio_rustls::client::TlsStream<TcpStream>, ConnectFailure> {
    let tcp = match tcp {
        Some(tcp) => tcp,
        None => {
            let deadline = Instant::now().checked_add(CONNECT_TIMEOUT).ok_or_else(|| {
                ConnectFailure::new(ConnectionError::ConnectFailed, "TCP deadline overflow")
            })?;
            connect_node_tcp(proxy, deadline, recorder).await?
        }
    };
    let started = Instant::now();
    let Ok(config) = proxy_tls_config(proxy, None) else {
        recorder.add_tls(started.elapsed());
        return Err(ConnectFailure::new(
            ConnectionError::TlsFailed,
            "TLS configuration failed",
        ));
    };
    let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
    let server_name = ServerName::try_from(sni_host.to_owned()).map_err(|_| {
        recorder.add_tls(started.elapsed());
        ConnectFailure::new(ConnectionError::TlsFailed, "invalid TLS server name")
    })?;
    let tls = match connector.connect(server_name, tcp).await {
        Ok(tls) => tls,
        Err(error) => {
            recorder.add_tls(started.elapsed());
            tracing::debug!(%error, "TLS handshake failed");
            let kind = if error.kind() == io::ErrorKind::TimedOut {
                ConnectionError::TlsTimeout
            } else {
                ConnectionError::TlsFailed
            };
            return Err(ConnectFailure::new(kind, "TLS handshake failed"));
        }
    };
    recorder.add_tls(started.elapsed());
    validate_negotiated_alpn(proxy, tls.get_ref().1.alpn_protocol(), recorder)?;
    Ok(tls)
}

fn xhttp_authority(host: &str) -> String {
    if host.starts_with('[') {
        return host.to_owned();
    }
    match host.parse::<IpAddr>() {
        Ok(IpAddr::V6(ip)) => format!("[{ip}]"),
        _ => host.to_owned(),
    }
}

fn xhttp_session_id() -> Result<String, ConnectFailure> {
    use std::fmt::Write as _;

    use ring::rand::SecureRandom as _;

    let rng = ring::rand::SystemRandom::new();
    let mut bytes = [0u8; 16];
    rng.fill(&mut bytes).map_err(|_| {
        ConnectFailure::new(ConnectionError::ConnectFailed, "xhttp session id failed")
    })?;
    let mut session = String::with_capacity(32);
    for byte in bytes {
        write!(&mut session, "{byte:02x}").map_err(|_| {
            ConnectFailure::new(ConnectionError::ConnectFailed, "xhttp session id failed")
        })?;
    }
    Ok(session)
}

/// stream-up 的 session ID：UUID v4 字符串（官方 Xray 默认格式）。
fn xhttp_stream_up_session_id() -> Result<String, ConnectFailure> {
    use std::fmt::Write as _;

    use ring::rand::SecureRandom as _;

    let rng = ring::rand::SystemRandom::new();
    let mut bytes = [0u8; 16];
    rng.fill(&mut bytes).map_err(|_| {
        ConnectFailure::new(ConnectionError::ConnectFailed, "xhttp session id failed")
    })?;
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    let mut session = String::with_capacity(36);
    for (index, byte) in bytes.iter().enumerate() {
        if matches!(index, 4 | 6 | 8 | 10) {
            session.push('-');
        }
        write!(&mut session, "{byte:02x}").map_err(|_| {
            ConnectFailure::new(ConnectionError::ConnectFailed, "xhttp session id failed")
        })?;
    }
    Ok(session)
}

fn xhttp_header_pairs(proxy: &Proxy) -> Result<Vec<(HeaderName, HeaderValue)>, ConnectFailure> {
    let Some(opts) = &proxy.xhttp_opts else {
        return Ok(Vec::new());
    };
    let mut headers = Vec::new();
    for (name, value) in &opts.headers {
        let lower = name.to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "host"
                | "connection"
                | "upgrade"
                | "content-length"
                | "transfer-encoding"
                | "te"
                | "trailer"
                | "content-type"
                | "accept-encoding"
                | "referer"
        ) {
            continue;
        }
        let name = HeaderName::try_from(name.as_str()).map_err(|_| {
            ConnectFailure::new(ConnectionError::ConnectFailed, "invalid xhttp header name")
        })?;
        let value = HeaderValue::try_from(value.as_str()).map_err(|_| {
            ConnectFailure::new(ConnectionError::ConnectFailed, "invalid xhttp header value")
        })?;
        headers.push((name, value));
    }
    Ok(headers)
}

fn xhttp_padding_uri(uri: &str) -> Result<String, ConnectFailure> {
    use ring::rand::SecureRandom as _;

    let rng = ring::rand::SystemRandom::new();
    let mut byte = [0u8; 1];
    rng.fill(&mut byte)
        .map_err(|_| ConnectFailure::new(ConnectionError::ConnectFailed, "xhttp padding failed"))?;
    let length = 100 + usize::from(byte[0]) % 901;
    Ok(format!("{uri}?x_padding={}", "X".repeat(length)))
}

fn xhttp_padding_length(proxy: &Proxy) -> Result<usize, ConnectFailure> {
    use ring::rand::SecureRandom as _;

    let (from, to) = proxy.xhttp_padding_range().map_err(|_| {
        ConnectFailure::new(
            ConnectionError::ConnectFailed,
            "invalid xhttp padding range",
        )
    })?;
    if to == 0 {
        return Ok(0);
    }
    let rng = ring::rand::SystemRandom::new();
    let mut bytes = [0u8; 4];
    rng.fill(&mut bytes)
        .map_err(|_| ConnectFailure::new(ConnectionError::ConnectFailed, "xhttp padding failed"))?;
    let span = to - from + 1;
    Ok(from + (u32::from_be_bytes(bytes) as usize % span))
}

fn xhttp_stream_up_referer(proxy: &Proxy, url: &str) -> Result<Option<String>, ConnectFailure> {
    let length = xhttp_padding_length(proxy)?;
    if length == 0 {
        return Ok(None);
    }
    Ok(Some(format!("{url}?x_padding={}", "X".repeat(length))))
}

fn build_xhttp_request(
    method: http::Method,
    uri: &str,
    headers: &[(HeaderName, HeaderValue)],
    content_length: Option<usize>,
    content_type: Option<&str>,
    referer: Option<&str>,
) -> Result<http::Request<()>, ConnectFailure> {
    let has_header = |name: &str| headers.iter().any(|(header, _)| header.as_str() == name);
    let mut builder = http::Request::builder().method(method).uri(uri);
    if !has_header("user-agent") {
        builder = builder.header(
            http::header::USER_AGENT,
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 \
             (KHTML, like Gecko) Chrome/150.0.0.0 Safari/537.36",
        );
    }
    if !has_header("accept") {
        builder = builder.header(http::header::ACCEPT, "*/*");
    }
    if let Some(referer) = referer {
        builder = builder.header(http::header::REFERER, referer);
    }
    if let Some(length) = content_length {
        builder = builder.header(http::header::CONTENT_LENGTH, length);
    }
    if let Some(content_type) = content_type {
        builder = builder.header(http::header::CONTENT_TYPE, content_type);
    }
    for (name, value) in headers {
        builder = builder.header(name.clone(), value.clone());
    }
    builder
        .body(())
        .map_err(|_| ConnectFailure::new(ConnectionError::ConnectFailed, "invalid xhttp request"))
}

async fn connect_xhttp_transport(
    proxy: &Proxy,
    sni_host: &str,
    total_deadline: Instant,
    recorder: &mut ConnectionRecorder,
) -> Result<(DuplexStream, PumpHandle), ConnectFailure> {
    let tls = connect_xhttp_tls(proxy, sni_host, total_deadline, recorder).await?;
    match proxy.xhttp_mode() {
        "packet-up" => connect_xhttp_packet_up(proxy, tls, total_deadline, recorder).await,
        "stream-up" => connect_xhttp_stream_up(proxy, tls, total_deadline, recorder).await,
        _ => Err(ConnectFailure::new(
            ConnectionError::VlessFailed,
            "xhttp mode is not supported",
        )),
    }
}

async fn connect_xhttp_tls(
    proxy: &Proxy,
    sni_host: &str,
    total_deadline: Instant,
    recorder: &mut ConnectionRecorder,
) -> Result<tls_boring::TlsStream<TcpStream>, ConnectFailure> {
    let tcp = connect_node_tcp(proxy, total_deadline, recorder).await?;
    let verifier = server_verifier(proxy.skip_cert_verify).map_err(|error| {
        tracing::debug!(%error, "certificate verifier setup failed");
        ConnectFailure::new(ConnectionError::TlsFailed, "TLS configuration failed")
    })?;
    let mode = proxy.effective_mode();
    let mut dial = BoringDial {
        proxy,
        sni_host: sni_host.to_owned(),
        verifier,
        fallback_ech: if mode == EchMode::Off {
            FallbackEch::Off
        } else {
            FallbackEch::Grease
        },
        strict_ech: mode == EchMode::Strict,
    };
    match mode {
        EchMode::Off => {
            set_ech_state(recorder, EchState::NotOffered);
            dial.plain_handshake(Some(tcp), recorder).await
        }
        mode => {
            let query_name = proxy
                .ech_opts
                .as_ref()
                .and_then(|options| options.query_server_name.as_deref())
                .unwrap_or(sni_host);
            connect_ech_or_plain_tls(
                &mut dial,
                proxy,
                tcp,
                query_name,
                total_deadline,
                mode,
                recorder,
                |name, refresh, deadline| async move {
                    lookup_phase(&name, refresh, deadline).await
                },
            )
            .await
        }
    }
}

async fn connect_xhttp_packet_up(
    proxy: &Proxy,
    tls: tls_boring::TlsStream<TcpStream>,
    total_deadline: Instant,
    recorder: &mut ConnectionRecorder,
) -> Result<(DuplexStream, PumpHandle), ConnectFailure> {
    let setup_started = Instant::now();
    let (mut send_request, connection) = timeout_at(total_deadline, h2::client::handshake(tls))
        .await
        .map_err(|_| ConnectFailure::new(ConnectionError::ConnectFailed, "xhttp h2 timeout"))?
        .map_err(|_| ConnectFailure::new(ConnectionError::ConnectFailed, "xhttp h2 failed"))?;
    let session = xhttp_session_id()?;
    let authority = xhttp_authority(&proxy.xhttp_host());
    let base_path = proxy.xhttp_path();
    let headers = xhttp_header_pairs(proxy)?;
    let downlink_uri = xhttp_padding_uri(&format!("https://{authority}{base_path}/{session}"))?;
    let request =
        build_xhttp_request(http::Method::GET, &downlink_uri, &headers, None, None, None)?;
    let mut connection_task = AbortOnDrop(tokio::spawn(async move {
        let _ = connection.await;
    }));
    tracing::debug!("xhttp downlink request sent");
    let (response, _) = send_request.send_request(request, true).map_err(|_| {
        ConnectFailure::new(ConnectionError::ConnectFailed, "xhttp downlink failed")
    })?;
    recorder.set_ws(setup_started.elapsed());

    let (app, io) = tokio::io::duplex(256 * 1024);
    let (mut io_read, mut io_write) = tokio::io::split(io);
    let pump = tokio::spawn(async move {
        let downlink_loop = async move {
            let response = match timeout_at(total_deadline, response).await {
                Ok(Ok(response)) if response.status() == http::StatusCode::OK => response,
                Ok(Ok(response)) => {
                    tracing::debug!(status = %response.status(), "xhttp downlink rejected");
                    return;
                }
                Ok(Err(error)) => {
                    tracing::debug!(%error, "xhttp downlink failed");
                    return;
                }
                Err(_) => {
                    tracing::debug!("xhttp downlink timeout");
                    return;
                }
            };
            tracing::debug!("xhttp downlink ready");
            let mut downlink = response.into_body();
            while let Some(chunk) = downlink.data().await {
                match chunk {
                    Ok(bytes) => {
                        tracing::debug!(len = bytes.len(), "xhttp downlink data");
                        if io_write.write_all(&bytes).await.is_err() {
                            break;
                        }
                        if downlink
                            .flow_control()
                            .release_capacity(bytes.len())
                            .is_err()
                        {
                            break;
                        }
                    }
                    Err(error) => {
                        tracing::debug!(%error, "xhttp downlink error");
                        break;
                    }
                }
            }
            let _ = io_write.shutdown().await;
        };
        let uplink_loop = async move {
            let mut sender = send_request;
            let mut seq = 0u64;
            let mut buffer = vec![0u8; 64 * 1024];
            loop {
                let read = match io_read.read(&mut buffer).await {
                    Ok(0) | Err(_) => break,
                    Ok(read) => read,
                };
                let Ok(uri) =
                    xhttp_padding_uri(&format!("https://{authority}{base_path}/{session}/{seq}"))
                else {
                    break;
                };
                seq = seq.saturating_add(1);
                let Ok(request) = build_xhttp_request(
                    http::Method::POST,
                    &uri,
                    &headers,
                    Some(read),
                    Some("application/octet-stream"),
                    None,
                ) else {
                    break;
                };
                let (response, mut body) = match sender.send_request(request, false) {
                    Ok(pair) => pair,
                    Err(error) => {
                        tracing::debug!(%error, "xhttp uplink request failed");
                        break;
                    }
                };
                if body
                    .send_data(Bytes::copy_from_slice(&buffer[..read]), true)
                    .is_err()
                {
                    tracing::debug!(seq, read, "xhttp uplink send failed");
                    break;
                }
                match response.await {
                    Ok(response) if response.status() == http::StatusCode::OK => {
                        tracing::debug!(seq, read, "xhttp uplink accepted");
                        let _ = response.into_body();
                    }
                    Ok(response) => {
                        tracing::debug!(seq, status = %response.status(), "xhttp uplink rejected");
                        break;
                    }
                    Err(error) => {
                        tracing::debug!(%error, "xhttp uplink response failed");
                        break;
                    }
                }
            }
        };
        tokio::select! {
            () = downlink_loop => {},
            () = uplink_loop => {},
            _ = &mut connection_task.0 => {},
        }
    });
    Ok((app, PumpHandle::new(pump)))
}

async fn send_h2_body(send: &mut h2::SendStream<Bytes>, data: &[u8]) -> Result<(), ConnectFailure> {
    let mut offset = 0;
    while offset < data.len() {
        let mut capacity = send.capacity();
        if capacity == 0 {
            send.reserve_capacity(data.len() - offset);
            match timeout(
                XHTTP_STALL_TIMEOUT,
                std::future::poll_fn(|context| send.poll_capacity(context)),
            )
            .await
            {
                Ok(Some(Ok(_))) => continue,
                Ok(Some(Err(_)) | None) => {
                    return Err(ConnectFailure::new(
                        ConnectionError::XhttpFailed,
                        "xhttp stream-up send capacity failed",
                    ));
                }
                Err(_) => {
                    return Err(ConnectFailure::new(
                        ConnectionError::XhttpStall,
                        "xhttp stream-up send stalled",
                    ));
                }
            }
        }
        capacity = capacity.min(data.len() - offset);
        send.send_data(
            Bytes::copy_from_slice(&data[offset..offset + capacity]),
            false,
        )
        .map_err(|_| {
            ConnectFailure::new(ConnectionError::XhttpFailed, "xhttp stream-up send failed")
        })?;
        offset += capacity;
    }
    Ok(())
}

async fn connect_xhttp_stream_up(
    proxy: &Proxy,
    tls: tls_boring::TlsStream<TcpStream>,
    _total_deadline: Instant,
    _recorder: &mut ConnectionRecorder,
) -> Result<(DuplexStream, PumpHandle), ConnectFailure> {
    let mut builder = h2::client::Builder::new();
    builder
        .initial_window_size(XHTTP_STREAM_WINDOW)
        .initial_connection_window_size(XHTTP_CONNECTION_WINDOW)
        .max_frame_size(16 * 1024)
        .max_send_buffer_size(XHTTP_MAX_SEND_BUFFER)
        .max_header_list_size(XHTTP_MAX_HEADER_LIST)
        .data_frame_budget(XHTTP_DATA_FRAME_BUDGET);
    let (mut send_request, mut connection) = timeout(XHTTP_H2_TIMEOUT, builder.handshake(tls))
        .await
        .map_err(|_| ConnectFailure::new(ConnectionError::H2Timeout, "xhttp h2 timeout"))?
        .map_err(|_| ConnectFailure::new(ConnectionError::H2Failed, "xhttp h2 failed"))?;
    let ping_pong = connection.ping_pong();
    let mut connection_task = AbortOnDrop(tokio::spawn(async move {
        let _ = connection.await;
    }));
    let session = xhttp_stream_up_session_id()?;
    let authority = xhttp_authority(&proxy.xhttp_host());
    let base_path = proxy.xhttp_path();
    let headers = xhttp_header_pairs(proxy)?;
    let base_url = format!("https://{authority}{base_path}/{session}");
    let get_referer = xhttp_stream_up_referer(proxy, &base_url)?;
    let post_referer = xhttp_stream_up_referer(proxy, &base_url)?;
    let content_type = if proxy.xhttp_no_grpc_header() {
        None
    } else {
        Some("application/grpc")
    };

    let get_request = build_xhttp_request(
        http::Method::GET,
        &base_url,
        &headers,
        None,
        None,
        get_referer.as_deref(),
    )?;
    let (get_response, _) = send_request.send_request(get_request, true).map_err(|_| {
        ConnectFailure::new(ConnectionError::XhttpFailed, "xhttp GET request failed")
    })?;
    let post_request = build_xhttp_request(
        http::Method::POST,
        &base_url,
        &headers,
        None,
        content_type,
        post_referer.as_deref(),
    )?;
    let (post_response, mut send_body) =
        send_request
            .send_request(post_request, false)
            .map_err(|_| {
                ConnectFailure::new(ConnectionError::XhttpFailed, "xhttp POST request failed")
            })?;
    drop(send_request);

    let (app, io) = tokio::io::duplex(256 * 1024);
    let (mut io_read, mut io_write) = tokio::io::split(io);
    let get_loop = async move {
        let response = timeout(XHTTP_GET_HEADERS_TIMEOUT, get_response)
            .await
            .map_err(|_| {
                ConnectFailure::new(ConnectionError::XhttpTimeout, "xhttp GET headers timeout")
            })?
            .map_err(|_| {
                ConnectFailure::new(ConnectionError::XhttpFailed, "xhttp GET response failed")
            })?;
        if response.status() != http::StatusCode::OK {
            tracing::debug!(status = %response.status(), "xhttp GET rejected");
            return Err(ConnectFailure::new(
                ConnectionError::XhttpGetRejected,
                "xhttp GET rejected",
            ));
        }
        let mut body = response.into_body();
        while let Some(chunk) = body.data().await {
            let bytes = chunk.map_err(|_| {
                ConnectFailure::new(ConnectionError::XhttpFailed, "xhttp GET body failed")
            })?;
            io_write.write_all(&bytes).await.map_err(|_| {
                ConnectFailure::new(ConnectionError::XhttpFailed, "xhttp GET delivery failed")
            })?;
            body.flow_control()
                .release_capacity(bytes.len())
                .map_err(|_| {
                    ConnectFailure::new(ConnectionError::XhttpFailed, "xhttp GET flow failed")
                })?;
        }
        let _ = io_write.shutdown().await;
        Ok::<(), ConnectFailure>(())
    };
    let post_loop = async move {
        // Official Xray sends GET and POST back-to-back. Gating the POST body on
        // GET 200 deadlocks through Cloudflare in the 2026-12 production HK test;
        // keep the official ordering.
        let mut buffer = vec![0u8; 64 * 1024];
        loop {
            let read = io_read.read(&mut buffer).await.map_err(|_| {
                ConnectFailure::new(ConnectionError::XhttpFailed, "xhttp POST read failed")
            })?;
            if read == 0 {
                send_body.send_data(Bytes::new(), true).map_err(|_| {
                    ConnectFailure::new(ConnectionError::XhttpFailed, "xhttp POST end failed")
                })?;
                break;
            }
            send_h2_body(&mut send_body, &buffer[..read]).await?;
        }
        Ok::<(), ConnectFailure>(())
    };
    // POST response headers are optional in stream-up: the server may send them
    // only with the first keepalive padding or at upload end. Never make them a
    // session-fatal timeout; only a non-200 status or body error terminates.
    let post_drain = async move {
        let response = post_response.await.map_err(|_| {
            ConnectFailure::new(ConnectionError::XhttpFailed, "xhttp POST response failed")
        })?;
        if response.status() != http::StatusCode::OK {
            let kind = if response.status() == http::StatusCode::PAYLOAD_TOO_LARGE {
                ConnectionError::XhttpUploadLimit
            } else {
                ConnectionError::XhttpPostRejected
            };
            tracing::debug!(status = %response.status(), "xhttp POST rejected");
            return Err(ConnectFailure::new(kind, "xhttp POST rejected"));
        }
        let mut body = response.into_body();
        while let Some(chunk) = body.data().await {
            let bytes = chunk.map_err(|_| {
                ConnectFailure::new(ConnectionError::XhttpFailed, "xhttp POST body failed")
            })?;
            body.flow_control()
                .release_capacity(bytes.len())
                .map_err(|_| {
                    ConnectFailure::new(ConnectionError::XhttpFailed, "xhttp POST flow failed")
                })?;
        }
        Ok::<(), ConnectFailure>(())
    };
    let ping_loop = async move {
        let Some(mut ping_pong) = ping_pong else {
            return std::future::pending::<Result<(), ConnectFailure>>().await;
        };
        loop {
            tokio::time::sleep(XHTTP_PING_INTERVAL).await;
            let result = timeout(XHTTP_PING_TIMEOUT, ping_pong.ping(h2::Ping::opaque())).await;
            match result {
                Ok(Ok(_)) => {}
                _ => {
                    return Err(ConnectFailure::new(
                        ConnectionError::XhttpLiveness,
                        "xhttp liveness failed",
                    ));
                }
            }
        }
    };
    let pump = tokio::spawn(async move {
        let mut get_loop = Box::pin(get_loop);
        let mut post_loop = Box::pin(post_loop);
        let mut post_drain = Box::pin(post_drain);
        let mut ping_loop = Box::pin(ping_loop);
        let mut post_done = false;
        let mut drain_done = false;
        let mut ping_done = false;
        loop {
            tokio::select! {
                result = &mut get_loop => {
                    // The upstream closes the whole VLESS connection when GET
                    // ends; there is no useful half-closed state to keep.
                    let _ = result;
                    break;
                }
                result = &mut post_loop, if !post_done => {
                    post_done = true;
                    if result.is_err() {
                        break;
                    }
                }
                result = &mut post_drain, if !drain_done => {
                    drain_done = true;
                    if result.is_err() {
                        break;
                    }
                }
                result = &mut ping_loop, if !ping_done => {
                    ping_done = true;
                    if result.is_err() {
                        break;
                    }
                }
                _ = &mut connection_task.0 => break,
            }
        }
    });
    Ok((app, PumpHandle::new(pump)))
}

fn validate_negotiated_alpn(
    proxy: &Proxy,
    negotiated: Option<&[u8]>,
    recorder: &mut ConnectionRecorder,
) -> Result<(), ConnectFailure> {
    if proxy.is_xhttp() {
        return match negotiated {
            Some(b"h2") => {
                recorder.set_alpn("h2");
                Ok(())
            }
            Some(_) => Err(ConnectFailure::new(
                ConnectionError::AlpnRejected,
                "xhttp requires h2",
            )),
            None => Err(ConnectFailure::new(
                ConnectionError::AlpnRejected,
                "xhttp requires negotiated h2",
            )),
        };
    }
    match negotiated {
        Some(protocol) if protocol == b"http/1.1" => {
            recorder.set_alpn("http/1.1");
            Ok(())
        }
        Some(protocol) if protocol == b"h2" => {
            recorder.set_alpn("h2");
            Err(ConnectFailure::new(
                ConnectionError::AlpnRejected,
                "h2 is not supported over WebSocket",
            ))
        }
        Some(protocol) if protocol == b"h3" => {
            recorder.set_alpn("h3");
            Err(ConnectFailure::new(
                ConnectionError::AlpnRejected,
                "h3 is not supported over WebSocket",
            ))
        }
        Some(_) => Err(ConnectFailure::new(
            ConnectionError::AlpnRejected,
            "unsupported negotiated ALPN",
        )),
        None if proxy.require_alpn => Err(ConnectFailure::new(
            ConnectionError::AlpnRejected,
            "required ALPN was not negotiated",
        )),
        None => Ok(()),
    }
}

async fn ws_over_io<F, S>(
    request: &mut F,
    stream: S,
    recorder: &mut ConnectionRecorder,
) -> Result<(DuplexStream, PumpHandle), ConnectFailure>
where
    F: FnMut() -> Result<Request, ConnectFailure>,
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let request = request()?;
    let started = Instant::now();
    let result = client_async_with_config(request, stream, Some(ws_config())).await;
    recorder.set_ws(started.elapsed());
    match result {
        Ok((ws, _response)) => Ok(ws_to_io(ws, 16384)),
        Err(WsError::Http(response)) if response.status().as_u16() == 404 => {
            Err(ConnectFailure::websocket_404())
        }
        Err(_error) => Err(ConnectFailure::new(
            ConnectionError::WsRejected,
            "WebSocket upgrade rejected",
        )),
    }
}

/// 直连目标（`DIRECT` 策略）。
///
/// 域名目标经内核解析器解析（消费 DNS 设置的分流上游/缓存）；
/// 解析失败或 dns.enable=false 时回退系统 DNS，保持既有直连行为。
///
/// # Errors
///
/// 目标连接失败时返回错误。
pub async fn connect_direct(
    target: &Target,
    resolver: &crate::resolver::Resolver,
) -> Result<Box<dyn AsyncReadWrite>> {
    connect_direct_with_metrics(target, resolver, Arc::new(KernelMetrics::default())).await
}

/// DIRECT 建连并记录 DNS/TCP/地址族指标。
pub async fn connect_direct_with_metrics(
    target: &Target,
    resolver: &crate::resolver::Resolver,
    metrics: Arc<KernelMetrics>,
) -> Result<Box<dyn AsyncReadWrite>> {
    let mut recorder = ConnectionRecorder::new(metrics, None, "direct");
    let started = Instant::now();
    let result = connect_direct_inner(target, resolver, &mut recorder).await;
    match result {
        Ok(stream) => {
            recorder.set_first_byte(started.elapsed());
            recorder.finish(Ok(()));
            Ok(stream)
        }
        Err(error) => {
            let kind = error
                .downcast_ref::<io::Error>()
                .map(classify_tcp_error)
                .unwrap_or(ConnectionError::DnsFailed);
            recorder.finish(Err(kind));
            Err(error)
        }
    }
}

async fn connect_direct_inner(
    target: &Target,
    resolver: &crate::resolver::Resolver,
    recorder: &mut ConnectionRecorder,
) -> Result<Box<dyn AsyncReadWrite>> {
    let stream = match &target.addr {
        TargetAddr::Domain(domain) => {
            let dns_started = Instant::now();
            let resolved = if resolver.is_enabled() {
                resolver
                    .resolve_a(domain)
                    .await
                    .answers
                    .first()
                    .and_then(|ip| ip.parse::<std::net::Ipv4Addr>().ok())
            } else {
                None
            };
            recorder.set_dns(dns_started.elapsed());
            match resolved {
                Some(ip) => {
                    let addr = std::net::SocketAddr::new(ip.into(), target.port);
                    let tcp_started = Instant::now();
                    let stream = crate::net_bind::connect(addr).await?;
                    recorder.set_tcp(tcp_started.elapsed());
                    recorder.set_address_family(AddressFamily::from(addr.ip()));
                    stream
                }
                None => {
                    let connected =
                        crate::net_bind::connect_host_detailed(domain, target.port).await?;
                    recorder.set_tcp(connected.tcp_duration);
                    recorder.set_address_family(AddressFamily::from(connected.remote.ip()));
                    connected.stream
                }
            }
        }
        TargetAddr::Ip(ip) => {
            let addr = std::net::SocketAddr::new(*ip, target.port);
            let tcp_started = Instant::now();
            let stream = crate::net_bind::connect(addr).await?;
            recorder.set_tcp(tcp_started.elapsed());
            recorder.set_address_family(AddressFamily::from(addr.ip()));
            stream
        }
    };
    stream.set_nodelay(true).context("set nodelay")?;
    Ok(Box::new(stream))
}

fn vless_header(uuid: &str, target: &Target, command: u8) -> Result<Vec<u8>> {
    let uuid = uuid::Uuid::parse_str(uuid).context("parse uuid")?;
    let mut data = Vec::with_capacity(1 + 16 + 1 + 1 + 2 + 1 + 16);
    data.push(0); // version
    data.extend_from_slice(uuid.as_bytes());
    data.push(0); // addon length
    data.push(command);
    data.extend_from_slice(&target.port.to_be_bytes());
    match &target.addr {
        TargetAddr::Ip(IpAddr::V4(ip)) => {
            data.push(1);
            data.extend_from_slice(&ip.octets());
        }
        TargetAddr::Domain(domain) => {
            let len = u8::try_from(domain.len()).context("target domain too long")?;
            data.push(2);
            data.push(len);
            data.extend_from_slice(domain.as_bytes());
        }
        TargetAddr::Ip(IpAddr::V6(ip)) => {
            data.push(3);
            data.extend_from_slice(&ip.octets());
        }
    }
    Ok(data)
}

fn ws_to_io<S>(mut ws: WebSocketStream<S>, capacity: usize) -> (DuplexStream, PumpHandle)
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (app, pump) = tokio::io::duplex(capacity);
    let (mut pump_reader, mut pump_writer) = tokio::io::split(pump);
    let join = tokio::spawn(async move {
        let mut buffer = vec![0u8; capacity.max(1024)];
        loop {
            tokio::select! {
                message = ws.next() => {
                    match message {
                        Some(Ok(Message::Binary(data))) => {
                            if pump_writer.write_all(&data).await.is_err() { break; }
                        }
                        Some(Ok(Message::Text(text))) => {
                            if pump_writer.write_all(text.as_str().as_bytes()).await.is_err() { break; }
                        }
                        Some(Ok(Message::Ping(data))) => {
                            let _ = ws.send(Message::Pong(data)).await;
                        }
                        Some(Ok(Message::Close(_))) | None => break,
                        Some(Ok(_)) => {}
                        Some(Err(_)) => break,
                    }
                }
                read = pump_reader.read(&mut buffer) => {
                    match read {
                        Ok(0) => {
                            let _ = ws.send(Message::Close(None)).await;
                            break;
                        }
                        Ok(read) => {
                            if ws.send(Message::Binary(buffer[..read].to_vec().into())).await.is_err() { break; }
                        }
                        Err(_) => break,
                    }
                }
            }
        }
        let _ = pump_writer.shutdown().await;
    });
    (app, PumpHandle::new(join))
}

/// 非 Windows 平台保留原生根证书快照；Windows 服务必须使用平台链验证。
#[cfg(not(windows))]
pub(crate) fn native_roots() -> Arc<rustls::RootCertStore> {
    static ROOTS: std::sync::LazyLock<Arc<rustls::RootCertStore>> =
        std::sync::LazyLock::new(|| {
            let started = std::time::Instant::now();
            let mut roots = rustls::RootCertStore::empty();
            roots.add_parsable_certificates(rustls_native_certs::load_native_certs().certs);
            let native_count = roots.len();
            if native_count == 0 {
                // Android CLI/无系统根库环境（如 VpnService 之外的测试进程）没有
                // 可用的原生证书库；内置 Mozilla 根库保证 DoH/ECH/节点 TLS 可用。
                roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            }
            tracing::info!(
                count = roots.len(),
                native = native_count,
                ms = started.elapsed().as_millis(),
                "tls: native roots loaded (cached for process lifetime)"
            );
            Arc::new(roots)
        });
    Arc::clone(&ROOTS)
}

/// 进程内唯一的证书验证器来源：rustls 路径与 BoringSSL 路径共用同一策略
/// （Windows 平台验证 / 非 Windows webpki + 原生根快照）。
fn server_verifier(skip_cert_verify: bool) -> Result<Arc<dyn ServerCertVerifier>, rustls::Error> {
    if skip_cert_verify {
        return Ok(Arc::new(NoVerify));
    }
    #[cfg(windows)]
    {
        Ok(Arc::new(rustls_platform_verifier::Verifier::new(
            crypto_provider(),
        )?))
    }
    #[cfg(not(windows))]
    {
        let verifier = rustls::client::WebPkiServerVerifier::builder_with_provider(
            native_roots(),
            crypto_provider(),
        )
        .build()
        .map_err(|_| rustls::Error::General("failed to build webpki verifier".to_owned()))?;
        let verifier: Arc<dyn ServerCertVerifier> = verifier;
        Ok(verifier)
    }
}

fn with_verifier(
    builder: rustls::ConfigBuilder<ClientConfig, rustls::WantsVerifier>,
    skip_cert_verify: bool,
) -> Result<rustls::ConfigBuilder<ClientConfig, rustls::client::WantsClientCert>, rustls::Error> {
    let verifier = server_verifier(skip_cert_verify)?;
    Ok(builder
        .dangerous()
        .with_custom_certificate_verifier(verifier))
}

/// 普通 TLS 配置：Windows 使用平台链验证，非 Windows 使用原生根快照。
pub(crate) fn tls_client_config(skip_cert_verify: bool) -> Result<ClientConfig> {
    tls_config(skip_cert_verify, Vec::new(), None)
}

fn proxy_tls_config(
    proxy: &Proxy,
    ech_config: Option<rustls::client::EchConfig>,
) -> Result<ClientConfig> {
    tls_config(proxy.skip_cert_verify, proxy.alpn_protocols(), ech_config)
}

/// 内核固定的 rustls provider（aws-lc-rs）。
///
/// Android `:core` 进程内面板 TLS 以显式 ring 配置运行，可能把 ring 装成
/// 进程默认 provider；内核的 ECH/HPKE 与 PQ 组必须与会话端保持一致，
/// 因此所有出站 TLS 配置显式使用本 provider，不读取进程默认值。
fn crypto_provider() -> Arc<rustls::crypto::CryptoProvider> {
    static PROVIDER: std::sync::LazyLock<Arc<rustls::crypto::CryptoProvider>> =
        std::sync::LazyLock::new(|| Arc::new(rustls::crypto::aws_lc_rs::default_provider()));
    Arc::clone(&PROVIDER)
}

fn tls_config(
    skip_cert_verify: bool,
    alpn: Vec<Vec<u8>>,
    ech_config: Option<rustls::client::EchConfig>,
) -> Result<ClientConfig> {
    let provider = crypto_provider();
    let builder = ClientConfig::builder_with_provider(provider);
    let builder = match ech_config {
        Some(config) => builder
            .with_ech(config.into())
            .context("build ECH TLS config")?,
        None => builder
            .with_safe_default_protocol_versions()
            .context("build TLS config")?,
    };
    let mut config = with_verifier(builder, skip_cert_verify)?.with_no_client_auth();
    config.alpn_protocols = alpn;
    Ok(config)
}

/// 仅测试用：跳过证书校验。
#[derive(Debug)]
struct NoVerify;

impl ServerCertVerifier for NoVerify {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        crypto_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

#[cfg(test)]
fn test_proxy(server: &str, port: u16) -> Proxy {
    Proxy {
        name: "outbound-test".to_owned(),
        kind: "vless".to_owned(),
        server: server.to_owned(),
        port,
        uuid: "11111111-1111-1111-1111-111111111111".to_owned(),
        network: "ws".to_owned(),
        tls: false,
        servername: None,
        encryption: None,
        ws_opts: None,
        xhttp_opts: None,
        ech_opts: None,
        alpn: Vec::new(),
        require_alpn: false,
        happy_eyeballs: None,
        http_headers: Default::default(),
        capability: None,
        skip_cert_verify: false,
    }
}

#[cfg(test)]
mod ws_buffer_tests {
    use std::sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    };
    use std::time::Duration;

    use rustls::{Error as RustlsError, PeerIncompatible};

    use super::{EchFailure, PumpHandle, classify_ech_error, ws_config};

    /// WS 缓冲必须显式收敛：默认读缓冲 128 KiB 且建连即分配，
    /// 512 条连接就是 64 MiB，且完全在 TUN 预算模型之外。
    #[test]
    fn ws_buffers_are_bounded() {
        let cfg = ws_config();
        assert_eq!(cfg.read_buffer_size, 32 * 1024);
        assert_eq!(cfg.write_buffer_size, 16 * 1024);
        assert_eq!(cfg.max_write_buffer_size, 256 * 1024);
        // 读缓冲要能装下 MTU 9000 的整帧，避免每帧额外扩容。
        assert!(cfg.read_buffer_size > 9 * 1024);
    }

    #[test]
    fn classifies_ech_tls_errors() {
        let rejected = std::io::Error::other(RustlsError::PeerIncompatible(
            PeerIncompatible::ServerRejectedEncryptedClientHello(None),
        ));
        assert!(matches!(
            classify_ech_error(&rejected),
            EchFailure::Rejected { retry_configs } if retry_configs.is_empty()
        ));

        let decrypt = std::io::Error::other(RustlsError::DecryptError);
        assert!(matches!(
            classify_ech_error(&decrypt),
            EchFailure::Fatal { .. }
        ));

        let timeout = std::io::Error::from(std::io::ErrorKind::TimedOut);
        assert!(matches!(
            classify_ech_error(&timeout),
            EchFailure::Unavailable { .. }
        ));

        let reset = std::io::Error::from(std::io::ErrorKind::ConnectionReset);
        assert!(matches!(
            classify_ech_error(&reset),
            EchFailure::Unavailable { .. }
        ));

        let unknown = std::io::Error::from(std::io::ErrorKind::InvalidData);
        assert!(matches!(
            classify_ech_error(&unknown),
            EchFailure::Fatal { .. }
        ));
    }

    struct DropFlag(Arc<AtomicBool>);

    impl Drop for DropFlag {
        fn drop(&mut self) {
            self.0.store(true, Ordering::Relaxed);
        }
    }

    #[tokio::test]
    async fn pump_handle_aborts_on_drop() {
        let dropped = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&dropped);
        let (started_tx, started_rx) = tokio::sync::oneshot::channel();
        let handle = PumpHandle::new(tokio::spawn(async move {
            let _guard = DropFlag(flag);
            let _ = started_tx.send(());
            tokio::time::sleep(Duration::from_secs(60)).await;
        }));
        let _ = started_rx.await;
        drop(handle);
        for _ in 0..50 {
            if dropped.load(Ordering::Relaxed) {
                break;
            }
            tokio::task::yield_now().await;
        }
        assert!(dropped.load(Ordering::Relaxed));
    }
}

#[cfg(test)]
mod ech_rejection_tests {
    use std::sync::{
        Arc, Mutex, Once,
        atomic::{AtomicUsize, Ordering},
    };
    use std::time::Duration;

    use rustls::{
        client::EchConfig,
        crypto::hpke::Hpke,
        internal::msgs::{
            base::PayloadU16,
            codec::Codec,
            handshake::{EchConfigContents, EchConfigPayload, HpkeKeyConfig},
        },
        pki_types::{DnsName, EchConfigListBytes},
    };
    use tokio::{
        io::AsyncReadExt,
        net::{TcpListener, TcpStream},
        sync::mpsc,
        task::{JoinHandle, JoinSet},
        time::{Instant, timeout},
    };
    use tokio_rustls::TlsAcceptor;
    use tokio_tungstenite::accept_async;

    use super::*;
    use crate::{
        ech::{EchConfigHandle, Lookup, Refresh},
        profile::EchOpts,
    };

    fn ensure_provider() {
        static ONCE: Once = Once::new();
        ONCE.call_once(|| {
            let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        });
    }

    fn test_ech_config_list() -> Vec<u8> {
        let suite = rustls::crypto::aws_lc_rs::hpke::DH_KEM_X25519_HKDF_SHA256_AES_128;
        let (public_key, _private_key) = suite.generate_key_pair().expect("generate HPKE key pair");
        let suite = suite.suite();
        let payload = EchConfigPayload::V18(EchConfigContents {
            key_config: HpkeKeyConfig {
                config_id: 1,
                kem_id: suite.kem,
                public_key: PayloadU16::new(public_key.0),
                symmetric_cipher_suites: vec![suite.sym],
            },
            maximum_name_length: 0,
            public_name: DnsName::try_from("public.example".to_owned())
                .expect("test public name")
                .to_owned(),
            extensions: vec![],
        });
        let mut encoded = Vec::new();
        payload.encode(&mut encoded);
        let mut list = (encoded.len() as u16).to_be_bytes().to_vec();
        list.extend_from_slice(&encoded);
        list
    }

    fn test_ech_config() -> EchConfig {
        let list = test_ech_config_list();
        EchConfig::new(
            EchConfigListBytes::from(list.as_slice()),
            rustls::crypto::aws_lc_rs::hpke::ALL_SUPPORTED_SUITES,
        )
        .expect("build test ECH config")
    }

    async fn rejecting_ws_server() -> (
        std::net::SocketAddr,
        JoinHandle<()>,
        Arc<AtomicUsize>,
        Arc<AtomicUsize>,
        mpsc::UnboundedReceiver<()>,
    ) {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()])
            .expect("generate test certificate");
        let mut config = rustls::ServerConfig::builder_with_provider(
            rustls::crypto::CryptoProvider::get_default()
                .expect("provider installed")
                .clone(),
        )
        .with_safe_default_protocol_versions()
        .expect("protocol versions")
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.cert.der().clone()],
            rustls::pki_types::PrivateKeyDer::Pkcs8(cert.signing_key.serialize_der().into()),
        )
        .expect("server certificate");
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        let acceptor = Arc::new(TlsAcceptor::from(Arc::new(config)));
        let listener = TcpListener::bind(("127.0.0.1", 0))
            .await
            .expect("bind test server");
        let addr = listener.local_addr().expect("server address");
        let accepted = Arc::new(AtomicUsize::new(0));
        let rejected_app_bytes = Arc::new(AtomicUsize::new(0));
        let (ws_tx, ws_rx) = mpsc::unbounded_channel();
        let accepted_task = Arc::clone(&accepted);
        let rejected_task = Arc::clone(&rejected_app_bytes);
        let task = tokio::spawn(async move {
            let mut connections = JoinSet::new();
            loop {
                let Ok((tcp, _)) = listener.accept().await else {
                    break;
                };
                let id = accepted_task.fetch_add(1, Ordering::SeqCst);
                let acceptor = Arc::clone(&acceptor);
                let rejected_task = Arc::clone(&rejected_task);
                let ws_tx = ws_tx.clone();
                connections.spawn(async move {
                    let Ok(mut tls) = acceptor.accept(tcp).await else {
                        return;
                    };
                    if id < 1 {
                        let mut buffer = [0u8; 1024];
                        let read = timeout(Duration::from_millis(300), tls.read(&mut buffer)).await;
                        let bytes = match read {
                            Ok(Ok(bytes)) => bytes,
                            _ => 0,
                        };
                        rejected_task.fetch_add(bytes, Ordering::SeqCst);
                        return;
                    }
                    if let Ok(ws) = accept_async(tls).await {
                        let _ = ws_tx.send(());
                        tokio::time::sleep(Duration::from_secs(5)).await;
                        drop(ws);
                    }
                });
            }
        });
        (addr, task, accepted, rejected_app_bytes, ws_rx)
    }

    #[tokio::test]
    async fn boring_dial_maps_server_ech_rejection_to_rejected() {
        ensure_provider();
        let (addr, server, ..) = rejecting_ws_server().await;
        let mut proxy = test_proxy("127.0.0.1", addr.port());
        proxy.network = "xhttp".to_owned();
        proxy.tls = true;
        proxy.alpn = vec!["http/1.1".to_owned()];
        proxy.skip_cert_verify = true;
        let handle = EchConfigHandle {
            config: test_ech_config(),
            raw: test_ech_config_list(),
            generation: 1,
        };
        let mut dial = BoringDial {
            proxy: &proxy,
            sni_host: "localhost".to_owned(),
            verifier: server_verifier(true).expect("verifier"),
            fallback_ech: FallbackEch::Grease,
            strict_ech: false,
        };
        let tcp = TcpStream::connect(addr).await.expect("tcp");
        let mut recorder = ConnectionRecorder::new(
            Arc::new(crate::metrics::KernelMetrics::default()),
            Some(1),
            "proxy",
        );
        let failure = dial
            .ech_handshake(
                &handle,
                tcp,
                Instant::now() + Duration::from_secs(10),
                &mut recorder,
            )
            .await
            .map(|_| ())
            .expect_err("non-ECH server must reject the real config");
        assert!(
            matches!(
                &failure,
                EchFailure::Rejected { retry_configs } if retry_configs.is_empty()
            ),
            "{failure:?}"
        );
        server.abort();
    }

    async fn accept_fin_then_plain_server()
    -> (std::net::SocketAddr, JoinHandle<()>, Arc<AtomicUsize>) {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()])
            .expect("generate test certificate");
        let mut config = rustls::ServerConfig::builder_with_provider(
            rustls::crypto::CryptoProvider::get_default()
                .expect("provider installed")
                .clone(),
        )
        .with_safe_default_protocol_versions()
        .expect("protocol versions")
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.cert.der().clone()],
            rustls::pki_types::PrivateKeyDer::Pkcs8(cert.signing_key.serialize_der().into()),
        )
        .expect("server certificate");
        config.alpn_protocols = vec![b"h2".to_vec()];
        let acceptor = TlsAcceptor::from(Arc::new(config));
        let listener = TcpListener::bind(("127.0.0.1", 0))
            .await
            .expect("bind test server");
        let addr = listener.local_addr().expect("server address");
        let accepted = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&accepted);
        let task = tokio::spawn(async move {
            let (mut first, _) = listener.accept().await.expect("first tcp");
            counter.fetch_add(1, Ordering::SeqCst);
            // 读掉 ClientHello 后再关闭，保证对端看到 FIN 而非因未读数据触发 RST。
            let mut buffer = [0u8; 4096];
            let _ = timeout(Duration::from_millis(200), first.read(&mut buffer)).await;
            drop(first);
            let (second, _) = listener.accept().await.expect("second tcp");
            counter.fetch_add(1, Ordering::SeqCst);
            let mut tls = acceptor.accept(second).await.expect("plain tls");
            let mut sink = [0u8; 1024];
            while let Ok(read) = tls.read(&mut sink).await {
                if read == 0 {
                    break;
                }
            }
        });
        (addr, task, accepted)
    }

    #[tokio::test]
    async fn handshake_eof_falls_back_to_plain_in_auto_and_fails_strict() {
        ensure_provider();
        let handle = EchConfigHandle {
            config: test_ech_config(),
            raw: test_ech_config_list(),
            generation: 7,
        };

        // auto：第一次 ECH 握手在 TCP FIN 后以 Io(UnexpectedEof) 失败，
        // 策略必须重连并完成明文 TLS。
        let (addr, server, accepted) = accept_fin_then_plain_server().await;
        let mut proxy = test_proxy("127.0.0.1", addr.port());
        proxy.network = "xhttp".to_owned();
        proxy.tls = true;
        proxy.skip_cert_verify = true;
        let mut dial = BoringDial {
            proxy: &proxy,
            sni_host: "localhost".to_owned(),
            verifier: server_verifier(true).expect("verifier"),
            fallback_ech: FallbackEch::Grease,
            strict_ech: false,
        };
        let mut recorder = ConnectionRecorder::new(
            Arc::new(crate::metrics::KernelMetrics::default()),
            Some(1),
            "proxy",
        );
        let tcp = TcpStream::connect(addr).await.expect("initial tcp");
        let result = connect_ech_or_plain_tls(
            &mut dial,
            &proxy,
            tcp,
            "test.ech.eof",
            Instant::now() + Duration::from_secs(10),
            EchMode::Auto,
            &mut recorder,
            |_name, _refresh, _deadline| {
                let handle = handle.clone();
                async move { Some(Lookup::Ready(handle)) }
            },
        )
        .await;
        let stream = result.expect("auto must fall back to plain after handshake EOF");
        assert_eq!(accepted.load(Ordering::SeqCst), 2);
        drop(stream);
        server.abort();

        // strict：同一 EOF 不得触发第二次连接/明文回退。
        let (addr, server, accepted) = accept_fin_then_plain_server().await;
        let mut proxy = test_proxy("127.0.0.1", addr.port());
        proxy.network = "xhttp".to_owned();
        proxy.tls = true;
        proxy.skip_cert_verify = true;
        let mut dial = BoringDial {
            proxy: &proxy,
            sni_host: "localhost".to_owned(),
            verifier: server_verifier(true).expect("verifier"),
            fallback_ech: FallbackEch::Grease,
            strict_ech: true,
        };
        let mut recorder = ConnectionRecorder::new(
            Arc::new(crate::metrics::KernelMetrics::default()),
            Some(2),
            "proxy",
        );
        let tcp = TcpStream::connect(addr).await.expect("initial tcp");
        let result = connect_ech_or_plain_tls(
            &mut dial,
            &proxy,
            tcp,
            "test.ech.eof",
            Instant::now() + Duration::from_secs(10),
            EchMode::Strict,
            &mut recorder,
            |_name, _refresh, _deadline| {
                let handle = handle.clone();
                async move { Some(Lookup::Ready(handle)) }
            },
        )
        .await;
        assert!(result.is_err(), "strict ECH must fail on handshake EOF");
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(
            accepted.load(Ordering::SeqCst),
            1,
            "strict must not open a plain fallback connection"
        );
        server.abort();
    }

    #[tokio::test]
    async fn real_ech_rejection_then_plain_ws_without_rejected_app_data() {
        ensure_provider();
        let (addr, server, accepted, rejected_app_bytes, mut ws_ready) =
            rejecting_ws_server().await;
        let tcp = TcpStream::connect(addr).await.expect("initial TCP connect");
        let mut proxy = test_proxy("127.0.0.1", addr.port());
        proxy.tls = true;
        proxy.servername = Some("localhost".to_owned());
        proxy.ech_opts = Some(EchOpts {
            enable: true,
            mode: None,
            query_server_name: Some("inject.example".to_owned()),
        });
        proxy.skip_cert_verify = true;
        let mut request = format!("wss://localhost:{}/", addr.port())
            .into_client_request()
            .expect("build WS request");
        request
            .headers_mut()
            .insert("Host", HeaderValue::from_static("localhost"));

        let lookup_count = Arc::new(AtomicUsize::new(0));
        let modes = Arc::new(Mutex::new(Vec::new()));
        let config = test_ech_config();
        let metrics = Arc::new(KernelMetrics::default());
        let mut recorder =
            ConnectionRecorder::new(Arc::clone(&metrics), Some(proxy.node_key()), "proxy");
        let mut dial = RustlsDial {
            proxy: &proxy,
            sni_host: "localhost".to_owned(),
        };
        let tls_result = connect_ech_or_plain_tls(
            &mut dial,
            &proxy,
            tcp,
            "inject.example",
            Instant::now() + Duration::from_secs(10),
            EchMode::Auto,
            &mut recorder,
            |_name, mode, _deadline| {
                let config = config.clone();
                let lookup_count = Arc::clone(&lookup_count);
                let modes = Arc::clone(&modes);
                async move {
                    let call = lookup_count.fetch_add(1, Ordering::SeqCst);
                    modes.lock().expect("lookup modes lock").push(mode);
                    Some(Lookup::Ready(EchConfigHandle {
                        config,
                        raw: Vec::new(),
                        generation: call as u64 + 1,
                    }))
                }
            },
        )
        .await;
        let result = match tls_result {
            Ok(tls) => ws_over_io(&mut || Ok(request.clone()), tls, &mut recorder).await,
            Err(error) => Err(error),
        };

        assert!(
            result.is_ok(),
            "ECH rejection must fall back to plain TLS after one ECH handshake"
        );
        timeout(Duration::from_secs(5), ws_ready.recv())
            .await
            .expect("plain WebSocket accepted")
            .expect("plain WebSocket notification");
        assert_eq!(
            lookup_count.load(Ordering::SeqCst),
            1,
            "no Force refresh lookup after ECH rejection"
        );
        assert_eq!(
            modes.lock().expect("lookup modes lock").as_slice(),
            &[Refresh::Auto],
            "only the initial lookup is allowed"
        );
        assert_eq!(accepted.load(Ordering::SeqCst), 2);
        assert_eq!(rejected_app_bytes.load(Ordering::SeqCst), 0);
        recorder.finish(Ok(()));
        let record = &metrics.connection_snapshot().recent[0];
        assert_eq!(record.ech_status, Some(EchState::NotOffered));
        assert_eq!(record.alpn.as_deref(), Some("http/1.1"));
        assert!(
            record
                .tls_handshake_duration_ms
                .is_some_and(|duration| duration > 0.0)
        );
        assert!(record.address_family.is_some());
        drop(result);
        server.abort();
    }

    struct RejectingDial {
        ech_calls: Arc<AtomicUsize>,
        plain_calls: Arc<AtomicUsize>,
    }

    impl TlsDial for RejectingDial {
        type Stream = DuplexStream;

        async fn ech_handshake(
            &mut self,
            _handle: &crate::ech::EchConfigHandle,
            _tcp: TcpStream,
            _deadline: Instant,
            _recorder: &mut ConnectionRecorder,
        ) -> Result<Self::Stream, EchFailure> {
            self.ech_calls.fetch_add(1, Ordering::SeqCst);
            Err(EchFailure::Rejected {
                retry_configs: vec![1, 2, 3],
            })
        }

        async fn plain_handshake(
            &mut self,
            _tcp: Option<TcpStream>,
            _recorder: &mut ConnectionRecorder,
        ) -> Result<Self::Stream, ConnectFailure> {
            self.plain_calls.fetch_add(1, Ordering::SeqCst);
            Ok(tokio::io::duplex(64).0)
        }

        fn negotiated_alpn(_stream: &Self::Stream) -> Option<&[u8]> {
            Some(b"h2")
        }
    }

    #[tokio::test]
    async fn non_empty_retry_does_one_ech_then_one_plain_end_to_end() {
        let _policy_guard = super::ECH_POLICY_TEST_LOCK.lock().await;
        let name = format!("nonempty-retry-{}.example.com", std::process::id());
        let generation = crate::ech::tests::seed_ready_for_test(&name)
            .await
            .expect("seed ECH cache");
        let handle = EchConfigHandle {
            config: test_ech_config(),
            raw: test_ech_config_list(),
            generation,
        };
        let lookup_calls = Arc::new(AtomicUsize::new(0));
        let ech_calls = Arc::new(AtomicUsize::new(0));
        let plain_calls = Arc::new(AtomicUsize::new(0));
        let mut dial = RejectingDial {
            ech_calls: Arc::clone(&ech_calls),
            plain_calls: Arc::clone(&plain_calls),
        };
        let proxy = test_proxy("127.0.0.1", 443);
        let listener = TcpListener::bind(("127.0.0.1", 0))
            .await
            .expect("bind stub tcp");
        let addr = listener.local_addr().expect("stub tcp addr");
        let server = tokio::spawn(async move {
            let _ = listener.accept().await;
        });
        let tcp = TcpStream::connect(addr).await.expect("stub tcp");
        let mut recorder = ConnectionRecorder::new(
            Arc::new(crate::metrics::KernelMetrics::default()),
            Some(1),
            "proxy",
        );
        std::sync::atomic::AtomicBool::store(
            &super::ECH_LAST_DEGRADE_RESULT,
            false,
            std::sync::atomic::Ordering::Relaxed,
        );
        let result = connect_ech_or_plain_tls(
            &mut dial,
            &proxy,
            tcp,
            &name,
            Instant::now() + Duration::from_secs(10),
            EchMode::Auto,
            &mut recorder,
            |_name, _refresh, _deadline| {
                let handle = handle.clone();
                let lookup_calls = Arc::clone(&lookup_calls);
                async move {
                    lookup_calls.fetch_add(1, Ordering::SeqCst);
                    Some(Lookup::Ready(handle))
                }
            },
        )
        .await;
        assert!(result.is_ok(), "non-empty retry must fall back to plain");
        assert_eq!(lookup_calls.load(Ordering::SeqCst), 1, "exactly one lookup");
        assert_eq!(
            ech_calls.load(Ordering::SeqCst),
            1,
            "exactly one ECH handshake"
        );
        assert_eq!(
            plain_calls.load(Ordering::SeqCst),
            1,
            "exactly one plain handshake"
        );
        assert!(
            std::sync::atomic::AtomicBool::load(
                &super::ECH_LAST_DEGRADE_RESULT,
                std::sync::atomic::Ordering::Relaxed
            ),
            "degrade must take effect for the seeded generation"
        );
        let lookup = crate::ech::tests::lookup_after_degrade_for_test(&name).await;
        assert!(
            matches!(lookup, Lookup::Degraded),
            "degraded cache must block further ECH"
        );
        drop(result);
        server.abort();
    }
}

#[cfg(test)]
mod vless_udp_tests {
    use std::time::Duration;

    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
        sync::oneshot,
        time::timeout,
    };
    use tokio_tungstenite::{accept_async, tungstenite::Message};

    use super::*;
    use crate::socks5::{Target, TargetAddr};

    #[tokio::test]
    async fn vless_udp_command_uses_one_target_and_frames_payloads() {
        let listener = TcpListener::bind(("127.0.0.1", 0))
            .await
            .expect("bind mock server");
        let addr = listener.local_addr().expect("mock address");
        let (done_tx, done_rx) = oneshot::channel();
        let server = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.expect("accept proxy");
            let mut ws = accept_async(tcp).await.expect("websocket upgrade");
            let header = match ws.next().await.expect("vless header") {
                Ok(Message::Binary(header)) => header,
                other => panic!("unexpected vless header: {other:?}"),
            };
            assert_eq!(header.len(), 26);
            assert_eq!(header[0], 0);
            assert_eq!(header[18], VLESS_CMD_UDP);
            assert_eq!(u16::from_be_bytes([header[19], header[20]]), 53);
            assert_eq!(header[21], 1);
            assert_eq!(&header[22..26], &[8, 8, 8, 8]);
            ws.send(Message::Binary(vec![0, 0].into()))
                .await
                .expect("vless response");
            let frame = match ws.next().await.expect("udp frame") {
                Ok(Message::Binary(frame)) => frame,
                other => panic!("unexpected udp frame: {other:?}"),
            };
            assert_eq!(frame.as_ref(), &[0, 3, 1, 2, 3]);
            ws.send(Message::Binary(frame))
                .await
                .expect("echo udp frame");
            if done_tx.send(()).is_err() {
                return;
            }
            tokio::time::sleep(Duration::from_secs(5)).await;
        });

        let proxy = test_proxy("127.0.0.1", addr.port());
        let target = Target {
            addr: TargetAddr::Ip("8.8.8.8".parse().expect("target ip")),
            port: 53,
        };
        let metrics = Arc::new(KernelMetrics::default());
        let (mut stream, pumps) =
            connect_proxy_udp_with_metrics(&proxy, &target, Arc::clone(&metrics))
                .await
                .expect("vless udp connect");
        let record = &metrics.connection_snapshot().recent[0];
        assert_eq!(record.connect_result, "success");
        assert_eq!(record.address_family.as_deref(), Some("ipv4"));
        assert!(record.dns_duration_ms.is_some());
        assert!(record.tcp_connect_duration_ms.is_some());
        assert!(record.ws_upgrade_duration_ms.is_some());
        assert!(record.vless_auth_duration_ms.is_some());
        assert!(record.first_byte_duration_ms.is_some());
        stream
            .write_all(&[0, 3, 1, 2, 3])
            .await
            .expect("write udp frame");
        stream.flush().await.expect("flush udp frame");
        let mut echoed = [0u8; 5];
        stream
            .read_exact(&mut echoed)
            .await
            .expect("read echoed udp frame");
        assert_eq!(echoed, [0, 3, 1, 2, 3]);
        timeout(Duration::from_secs(1), done_rx)
            .await
            .expect("mock completion timeout")
            .expect("mock completion");
        drop(stream);
        for pump in pumps {
            pump.abort();
        }
        server.abort();
    }
}

#[cfg(test)]
mod capability_ws_tests {
    use std::sync::{Arc, Mutex};

    use tokio::{net::TcpListener, task::JoinHandle};
    use tokio_tungstenite::{
        accept_hdr_async,
        tungstenite::{
            Message,
            handshake::server::{
                ErrorResponse, Request as ServerRequest, Response as ServerResponse,
            },
            http::StatusCode,
        },
    };

    use super::*;
    use crate::profile::{CapabilityMetadata, CapabilityMode, WsOpts};

    const SECRET: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8";

    #[derive(Default)]
    struct Captured {
        keys: Vec<String>,
        tokens: Vec<String>,
        token_counts: Vec<usize>,
        targets: Vec<String>,
        hosts: Vec<String>,
        user_agents: Vec<String>,
    }

    #[allow(clippy::result_large_err)]
    async fn server(
        accept: bool,
        connections: usize,
    ) -> (std::net::SocketAddr, JoinHandle<()>, Arc<Mutex<Captured>>) {
        let cert = rcgen::generate_simple_self_signed(vec!["test.example".to_owned()])
            .expect("generate test certificate");
        let mut config = rustls::ServerConfig::builder_with_provider(
            rustls::crypto::CryptoProvider::get_default()
                .expect("provider installed")
                .clone(),
        )
        .with_safe_default_protocol_versions()
        .expect("protocol versions")
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.cert.der().clone()],
            rustls::pki_types::PrivateKeyDer::Pkcs8(cert.signing_key.serialize_der().into()),
        )
        .expect("server certificate");
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        let acceptor = Arc::new(tokio_rustls::TlsAcceptor::from(Arc::new(config)));
        let listener = TcpListener::bind(("127.0.0.1", 0))
            .await
            .expect("bind test server");
        let addr = listener.local_addr().expect("server address");
        let captured = Arc::new(Mutex::new(Captured::default()));
        let task_captured = Arc::clone(&captured);
        let task = tokio::spawn(async move {
            for _ in 0..connections {
                let Ok((tcp, _)) = listener.accept().await else {
                    break;
                };
                let Ok(tls) = acceptor.accept(tcp).await else {
                    continue;
                };
                let task_captured = Arc::clone(&task_captured);
                let result = accept_hdr_async(
                    tls,
                    move |request: &ServerRequest,
                          response: ServerResponse|
                          -> Result<ServerResponse, ErrorResponse> {
                        let mut captured = task_captured.lock().expect("capture lock");
                        captured.keys.push(
                            request
                                .headers()
                                .get("sec-websocket-key")
                                .and_then(|value| value.to_str().ok())
                                .unwrap_or_default()
                                .to_owned(),
                        );
                        captured.token_counts.push(
                            request
                                .headers()
                                .get_all("x-wxmuma-capability")
                                .iter()
                                .count(),
                        );
                        captured.tokens.push(
                            request
                                .headers()
                                .get("x-wxmuma-capability")
                                .and_then(|value| value.to_str().ok())
                                .unwrap_or_default()
                                .to_owned(),
                        );
                        captured.targets.push(
                            request
                                .uri()
                                .path_and_query()
                                .map(|value| value.as_str().to_owned())
                                .unwrap_or_default(),
                        );
                        captured.hosts.push(
                            request
                                .headers()
                                .get("host")
                                .and_then(|value| value.to_str().ok())
                                .unwrap_or_default()
                                .to_owned(),
                        );
                        captured.user_agents.push(
                            request
                                .headers()
                                .get("user-agent")
                                .and_then(|value| value.to_str().ok())
                                .unwrap_or_default()
                                .to_owned(),
                        );
                        if accept {
                            Ok(response)
                        } else {
                            Err(tokio_tungstenite::tungstenite::http::Response::builder()
                                .status(StatusCode::NOT_FOUND)
                                .body(Some("not found".to_owned()))
                                .expect("404 response"))
                        }
                    },
                )
                .await;
                if let Ok(mut ws) = result {
                    let _ = ws.next().await;
                    let _ = ws.send(Message::Binary(vec![0, 0].into())).await;
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            }
        });
        (addr, task, captured)
    }

    fn proxy(addr: std::net::SocketAddr, secret_ref: &str) -> Proxy {
        let mut proxy = test_proxy("127.0.0.1", addr.port());
        proxy.tls = true;
        proxy.servername = Some("test.example".to_owned());
        proxy.skip_cert_verify = true;
        proxy.ws_opts = Some(WsOpts {
            path: "/test?x=1".to_owned(),
            headers: std::collections::HashMap::from([(
                "Host".to_owned(),
                "test.example".to_owned(),
            )]),
        });
        proxy.alpn = vec!["http/1.1".to_owned()];
        proxy.require_alpn = true;
        proxy.capability = Some(CapabilityMetadata {
            mode: CapabilityMode::Required,
            header: "X-Wxmuma-Capability".to_owned(),
            node_id: 10,
            secret_ref: Some(secret_ref.to_owned()),
            version: 1,
            max_ttl_sec: 300,
            clock_skew_sec: 120,
            kid: "k1".to_owned(),
            previous_kid: None,
            secret: None,
            current: None,
            previous: None,
        });
        proxy
    }

    #[test]
    fn request_uri_is_absolute_but_signed_target_is_origin_form() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("reserve port");
        let addr = listener.local_addr().expect("address");
        drop(listener);
        let proxy = proxy(addr, "node-uri");
        let request = build_ws_request(&proxy, None).expect("request");
        assert!(request.uri().to_string().starts_with("wss://test.example:"));
        assert_eq!(
            request.uri().path_and_query().map(|value| value.as_str()),
            Some("/test?x=1")
        );
    }

    #[tokio::test]
    async fn required_capability_is_sent_once_with_fresh_key_and_404_is_classified() {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        capability::global()
            .replace(vec![crate::capability::SecretInput {
                secret_ref: "node-10".to_owned(),
                kid: "k1".to_owned(),
                secret: SECRET.to_owned(),
            }])
            .expect("inject test secret");

        let (addr, server_task, captured) = server(true, 2).await;
        let test_profile = proxy(addr, "node-10");
        let metrics = Arc::new(KernelMetrics::default());
        for _ in 0..2 {
            let (stream, pumps) = connect_proxy_with_budget_and_metrics(
                &test_profile,
                &Target {
                    addr: TargetAddr::Ip("192.0.2.1".parse().expect("target")),
                    port: 443,
                },
                Duration::from_secs(5),
                Arc::clone(&metrics),
            )
            .await
            .expect("valid capability connection");
            drop(stream);
            for pump in pumps {
                pump.abort();
            }
        }
        server_task.abort();
        {
            let captured = captured.lock().expect("capture lock");
            assert_eq!(captured.keys.len(), 2);
            assert_ne!(captured.keys[0], captured.keys[1]);
            assert_eq!(captured.token_counts, vec![1, 1]);
            assert!(captured.tokens.iter().all(|token| token.starts_with("v1.")));
            assert_eq!(captured.targets, vec!["/test?x=1", "/test?x=1"]);
            assert_eq!(captured.hosts, vec!["test.example", "test.example"]);
            assert!(
                captured
                    .user_agents
                    .iter()
                    .all(|ua| ua.starts_with("MClash/"))
            );
        }
        let snapshot = metrics.connection_snapshot();
        assert_eq!(snapshot.succeeded, 2);
        assert!(snapshot.recent.iter().all(|record| {
            record.alpn.as_deref() == Some("http/1.1")
                && record.ech_status == Some(EchState::NotOffered)
                && record.address_family.as_deref() == Some("ipv4")
        }));

        let (addr, server_task, _) = server(false, 1).await;
        let test_profile = proxy(addr, "node-10");
        let metrics = Arc::new(KernelMetrics::default());
        let result = connect_proxy_with_budget_and_metrics(
            &test_profile,
            &Target {
                addr: TargetAddr::Ip("192.0.2.1".parse().expect("target")),
                port: 443,
            },
            Duration::from_secs(5),
            Arc::clone(&metrics),
        )
        .await;
        server_task.abort();
        assert!(result.is_err());
        assert_eq!(
            metrics.connection_snapshot().recent[0].connect_result,
            ConnectionError::CapabilityRejected.as_str()
        );
    }

    #[tokio::test]
    async fn optional_without_secret_keeps_legacy_behavior() {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let (addr, server, captured) = server(true, 1).await;
        let mut test_profile = proxy(addr, "optional-missing");
        if let Some(capability) = test_profile.capability.as_mut() {
            capability.mode = CapabilityMode::Optional;
        }
        let (stream, pumps) = connect_proxy_with_budget_and_metrics(
            &test_profile,
            &Target {
                addr: TargetAddr::Ip("192.0.2.1".parse().expect("target")),
                port: 443,
            },
            Duration::from_secs(5),
            Arc::new(KernelMetrics::default()),
        )
        .await
        .expect("optional connection without secret");
        server.abort();
        assert_eq!(captured.lock().expect("capture lock").token_counts, vec![0]);
        drop(stream);
        for pump in pumps {
            pump.abort();
        }
    }

    #[tokio::test]
    async fn required_missing_secret_fails_before_tcp() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("reserve port");
        let addr = listener.local_addr().expect("address");
        drop(listener);
        let proxy = proxy(addr, "missing-secret");
        let metrics = Arc::new(KernelMetrics::default());
        let result = connect_proxy_with_budget_and_metrics(
            &proxy,
            &Target {
                addr: TargetAddr::Ip("192.0.2.1".parse().expect("target")),
                port: 443,
            },
            Duration::from_secs(1),
            metrics.clone(),
        )
        .await;
        assert!(result.is_err());
        assert_eq!(
            metrics.connection_snapshot().recent[0].connect_result,
            ConnectionError::CapabilityRejected.as_str()
        );
    }
}

#[cfg(all(test, windows))]
mod tls_policy_tests {
    use std::sync::Once;

    use tokio::net::TcpListener;
    use tokio_rustls::TlsAcceptor;

    use super::*;

    fn ensure_provider() {
        static ONCE: Once = Once::new();
        ONCE.call_once(|| {
            let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        });
    }

    async fn self_signed_server() -> (std::net::SocketAddr, JoinHandle<()>) {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()])
            .expect("generate self-signed certificate");
        let config = rustls::ServerConfig::builder_with_provider(
            rustls::crypto::CryptoProvider::get_default()
                .expect("provider installed")
                .clone(),
        )
        .with_safe_default_protocol_versions()
        .expect("protocol versions")
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.cert.der().clone()],
            rustls::pki_types::PrivateKeyDer::Pkcs8(cert.signing_key.serialize_der().into()),
        )
        .expect("server certificate");
        let acceptor = TlsAcceptor::from(Arc::new(config));
        let listener = TcpListener::bind(("127.0.0.1", 0))
            .await
            .expect("bind test server");
        let addr = listener.local_addr().expect("server address");
        let task = tokio::spawn(async move {
            if let Ok((tcp, _)) = listener.accept().await {
                let _ = acceptor.accept(tcp).await;
            }
        });
        (addr, task)
    }

    #[tokio::test]
    async fn platform_verifier_rejects_self_signed_certificate() {
        ensure_provider();
        let (addr, server) = self_signed_server().await;
        let tcp = tokio::net::TcpStream::connect(addr)
            .await
            .expect("connect test server");
        let connector = tokio_rustls::TlsConnector::from(Arc::new(
            tls_client_config(false).expect("TLS config"),
        ));
        let result = connector
            .connect(
                ServerName::try_from("localhost".to_owned()).expect("server name"),
                tcp,
            )
            .await;
        server.abort();
        assert!(result.is_err(), "self-signed certificate must be rejected");
    }

    #[tokio::test]
    async fn skip_cert_verify_still_accepts_self_signed_certificate() {
        ensure_provider();
        let (addr, server) = self_signed_server().await;
        let tcp = tokio::net::TcpStream::connect(addr)
            .await
            .expect("connect test server");
        let connector = tokio_rustls::TlsConnector::from(Arc::new(
            tls_client_config(true).expect("TLS config"),
        ));
        let result = connector
            .connect(
                ServerName::try_from("localhost".to_owned()).expect("server name"),
                tcp,
            )
            .await;
        server.abort();
        result.expect("skip-cert-verify must preserve insecure test behavior");
    }
}

#[cfg(test)]
mod entry_policy_tests {
    use std::{collections::HashMap, sync::Arc};

    use super::*;
    use crate::{
        metrics::KernelMetrics,
        profile::{HttpHeaders, WsOpts},
    };

    fn recorder() -> ConnectionRecorder {
        ConnectionRecorder::new(Arc::new(KernelMetrics::default()), None, "test")
    }

    #[tokio::test]
    async fn boring_plain_path_rejects_non_h2_alpn() {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).expect("rcgen");
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut config = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("versions")
            .with_no_client_auth()
            .with_single_cert(
                vec![cert.cert.der().to_vec().into()],
                rustls::pki_types::PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der())
                    .into(),
            )
            .expect("server cert");
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        let server = tokio::spawn(async move {
            if let Ok((tcp, _)) = listener.accept().await {
                let _ = acceptor.accept(tcp).await;
            }
        });

        let mut proxy = test_proxy("127.0.0.1", addr.port());
        proxy.network = "xhttp".to_owned();
        proxy.tls = true;
        proxy.alpn = vec!["h2".to_owned(), "http/1.1".to_owned()];
        proxy.skip_cert_verify = true;
        let mut dial = BoringDial {
            proxy: &proxy,
            sni_host: "localhost".to_owned(),
            verifier: server_verifier(true).expect("verifier"),
            fallback_ech: FallbackEch::Off,
            strict_ech: false,
        };
        let tcp = TcpStream::connect(addr).await.expect("tcp");
        let mut recorder = recorder();
        let failure = TlsDial::plain_handshake(&mut dial, Some(tcp), &mut recorder)
            .await
            .map(|_| ())
            .expect_err("non-h2 ALPN must be rejected on the Boring path");
        assert_eq!(failure.kind, ConnectionError::AlpnRejected);
        server.abort();
    }

    #[test]
    fn xhttp_alpn_policy_requires_tls_and_h2() {
        let mut proxy = test_proxy("127.0.0.1", 443);
        proxy.network = "xhttp".to_owned();
        proxy.tls = false;
        let failure = validate_alpn_policy(&proxy).expect_err("xhttp without TLS");
        assert_eq!(failure.kind, ConnectionError::AlpnRejected);

        proxy.tls = true;
        proxy.alpn = Vec::new();
        validate_alpn_policy(&proxy).expect("xhttp default h2");
        assert_eq!(proxy.alpn_protocols(), vec![b"h2".to_vec()]);

        proxy.alpn = vec!["h2".to_owned()];
        validate_alpn_policy(&proxy).expect("xhttp h2");

        proxy.alpn = vec!["http/1.1".to_owned()];
        let failure = validate_alpn_policy(&proxy).expect_err("xhttp http/1.1");
        assert_eq!(failure.kind, ConnectionError::AlpnRejected);
    }

    #[tokio::test]
    async fn vless_gate_strips_response_header_and_relays_writes() {
        let (client, mut server) = tokio::io::duplex(1024);
        let mut gate = VlessResponseGate::new(client, None);
        server
            .write_all(&[0, 0, b'H', b'i'])
            .await
            .expect("write response");
        let mut body = [0u8; 2];
        gate.read_exact(&mut body).await.expect("read body");
        assert_eq!(&body, b"Hi");

        gate.write_all(b"ping").await.expect("write through gate");
        let mut echoed = [0u8; 4];
        server.read_exact(&mut echoed).await.expect("read write");
        assert_eq!(&echoed, b"ping");
    }

    #[tokio::test]
    async fn vless_gate_rejects_invalid_response() {
        let (client, mut server) = tokio::io::duplex(64);
        let mut gate = VlessResponseGate::new(client, None);
        server.write_all(&[1, 0]).await.expect("write response");
        let mut body = [0u8; 1];
        let error = gate
            .read_exact(&mut body)
            .await
            .expect_err("invalid response");
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    }

    #[tokio::test]
    async fn vless_gate_records_ttfb_once_at_first_response() {
        let (client, mut server) = tokio::io::duplex(64);
        server
            .write_all(&[0, 0, b'H', b'i'])
            .await
            .expect("write response");
        let metrics = Arc::new(KernelMetrics::default());
        let recorder = ConnectionRecorder::new(Arc::clone(&metrics), Some(7), "proxy");
        let slot = Arc::new(std::sync::Mutex::new(Some(recorder)));
        let mut gate = VlessResponseGate::new(
            client,
            Some(GateMetrics {
                started: Instant::now(),
                slot: Arc::clone(&slot),
            }),
        );
        let mut body = [0u8; 2];
        gate.read_exact(&mut body).await.expect("read body");
        assert_eq!(&body, b"Hi");
        let snapshot = metrics.connection_snapshot();
        assert_eq!(snapshot.total, 1);
        assert!(
            snapshot.recent[0].first_byte_duration_ms.is_some(),
            "XHTTP TTFB must be recorded on first response"
        );
        drop(gate);
        assert_eq!(metrics.connection_snapshot().total, 1, "finish only once");
    }

    #[test]
    fn xhttp_padding_uri_adds_valid_query() {
        let uri = xhttp_padding_uri("https://example.com/xhttp").expect("padding uri");
        let padding = uri
            .split_once("?x_padding=")
            .map(|(_, value)| value)
            .expect("padding query");
        assert!((100..=355).contains(&padding.len()));
        assert!(padding.bytes().all(|byte| byte == b'X'));
    }

    #[test]
    fn alpn_policy_rejects_tlsless_requirement_and_non_http1() {
        let mut proxy = test_proxy("127.0.0.1", 443);
        proxy.require_alpn = true;
        let failure = validate_alpn_policy(&proxy).expect_err("require-alpn without TLS");
        assert_eq!(failure.kind, ConnectionError::AlpnRejected);

        proxy.tls = true;
        proxy.alpn = vec!["h2".to_owned()];
        let failure = validate_alpn_policy(&proxy).expect_err("h2 policy");
        assert_eq!(failure.kind, ConnectionError::AlpnRejected);

        proxy.alpn = vec!["http/1.1".to_owned()];
        validate_alpn_policy(&proxy).expect("http/1.1 policy");
    }

    #[test]
    fn negotiated_alpn_rejects_non_http1_and_respects_require_policy() {
        let mut proxy = test_proxy("127.0.0.1", 443);
        proxy.tls = true;
        let mut recorder = recorder();
        validate_negotiated_alpn(&proxy, Some(b"http/1.1"), &mut recorder)
            .expect("http/1.1 accepted");

        for protocol in [b"h2".as_slice(), b"h3".as_slice(), b"h2c".as_slice()] {
            let failure = validate_negotiated_alpn(&proxy, Some(protocol), &mut recorder)
                .expect_err("non-http/1.1 must fail");
            assert_eq!(failure.kind, ConnectionError::AlpnRejected);
        }

        validate_negotiated_alpn(&proxy, None, &mut recorder)
            .expect("no ALPN allowed when not required");
        proxy.require_alpn = true;
        let failure = validate_negotiated_alpn(&proxy, None, &mut recorder)
            .expect_err("no ALPN must fail when required");
        assert_eq!(failure.kind, ConnectionError::AlpnRejected);
    }

    #[test]
    fn ws_headers_reject_disallowed_crlf_invalid_and_duplicate_names() {
        let mut proxy = test_proxy("127.0.0.1", 443);

        proxy.ws_opts = Some(WsOpts {
            path: "/".to_owned(),
            headers: HashMap::from([("X-Evil".to_owned(), "v".to_owned())]),
        });
        let failure = safe_ws_headers(&proxy).expect_err("disallowed header");
        assert_eq!(failure.kind, ConnectionError::WsRejected);

        proxy.ws_opts = Some(WsOpts {
            path: "/".to_owned(),
            headers: HashMap::from([("Bad Header".to_owned(), "v".to_owned())]),
        });
        let failure = safe_ws_headers(&proxy).expect_err("invalid header name");
        assert_eq!(failure.kind, ConnectionError::WsRejected);

        proxy.ws_opts = Some(WsOpts {
            path: "/".to_owned(),
            headers: HashMap::from([("Host".to_owned(), "a.example\r\nX: y".to_owned())]),
        });
        let failure = safe_ws_headers(&proxy).expect_err("CRLF header value");
        assert_eq!(failure.kind, ConnectionError::WsRejected);

        proxy.ws_opts = Some(WsOpts {
            path: "/".to_owned(),
            headers: HashMap::from([
                ("User-Agent".to_owned(), "a".to_owned()),
                ("user-agent".to_owned(), "b".to_owned()),
            ]),
        });
        proxy.http_headers = HttpHeaders::default();
        let failure = safe_ws_headers(&proxy).expect_err("duplicate header name");
        assert_eq!(failure.kind, ConnectionError::WsRejected);
    }

    struct StubDial;

    impl TlsDial for StubDial {
        type Stream = DuplexStream;

        async fn ech_handshake(
            &mut self,
            _handle: &crate::ech::EchConfigHandle,
            _tcp: TcpStream,
            _deadline: Instant,
            _recorder: &mut ConnectionRecorder,
        ) -> Result<Self::Stream, EchFailure> {
            Err(EchFailure::Fatal {
                detail: "stub dial".to_owned(),
            })
        }

        async fn plain_handshake(
            &mut self,
            _tcp: Option<TcpStream>,
            _recorder: &mut ConnectionRecorder,
        ) -> Result<Self::Stream, ConnectFailure> {
            Err(ConnectFailure::new(
                ConnectionError::ConnectFailed,
                "stub dial",
            ))
        }

        fn negotiated_alpn(_stream: &Self::Stream) -> Option<&[u8]> {
            None
        }
    }

    #[tokio::test]
    async fn strict_ech_policy_failures_never_fall_back_to_plain() {
        let proxy = test_proxy("127.0.0.1", 443);
        let mut recorder = recorder();
        let mut dial = StubDial;

        for (status, error) in [
            (EchState::FetchFailed, ConnectionError::EchFetchFailed),
            (EchState::NoConfig, ConnectionError::NoEchConfig),
            (EchState::Degraded, ConnectionError::EchRejected),
            (EchState::Rejected, ConnectionError::EchRejected),
        ] {
            let failure = ech_plain_tls(
                &mut dial,
                &proxy,
                None,
                EchMode::Strict,
                &mut recorder,
                status,
                error,
                "test",
            )
            .await
            .map(|_| ())
            .expect_err("strict ECH must not fall back");
            assert_eq!(failure.kind, error);
        }

        for (detail, expected) in [
            ("not_offered", ConnectionError::EchRejected),
            ("grease", ConnectionError::EchRejected),
            ("offered", ConnectionError::TlsFailed),
            ("ECH handshake timeout", ConnectionError::TlsTimeout),
        ] {
            let failure = ech_attempt_failure(
                &mut dial,
                &proxy,
                EchMode::Strict,
                &mut recorder,
                &EchFailure::Unavailable {
                    detail: detail.to_owned(),
                },
                "test",
                "test.strict",
                1,
            )
            .await
            .map(|_| ())
            .expect_err("strict unavailable ECH must fail");
            assert_eq!(failure.kind, expected);
        }

        for retry_configs in [vec![1, 2, 3], Vec::new()] {
            let failure = ech_attempt_failure(
                &mut dial,
                &proxy,
                EchMode::Strict,
                &mut recorder,
                &EchFailure::Rejected { retry_configs },
                "test",
                "test.strict",
                1,
            )
            .await
            .map(|_| ())
            .expect_err("strict rejected ECH must fail");
            assert_eq!(failure.kind, ConnectionError::EchRejected);
        }

        let failure = ech_attempt_failure(
            &mut dial,
            &proxy,
            EchMode::Strict,
            &mut recorder,
            &EchFailure::ConfigUnusable {
                detail: "bad config".to_owned(),
            },
            "test",
            "test.strict",
            1,
        )
        .await
        .map(|_| ())
        .expect_err("strict unusable ECH config must fail");
        assert_eq!(failure.kind, ConnectionError::EchFetchFailed);

        // auto 模式必须尝试明文回退；StubDial::plain_handshake 返回 ConnectFailed，
        // 说明流程确实走到了回退分支。
        let failure = ech_attempt_failure(
            &mut dial,
            &proxy,
            EchMode::Auto,
            &mut recorder,
            &EchFailure::ConfigUnusable {
                detail: "bad config".to_owned(),
            },
            "test",
            "test.auto",
            1,
        )
        .await
        .map(|_| ())
        .expect_err("stub plain handshake fails");
        assert_eq!(failure.kind, ConnectionError::ConnectFailed);

        let failure = ech_attempt_failure(
            &mut dial,
            &proxy,
            EchMode::Strict,
            &mut recorder,
            &EchFailure::Fatal {
                detail: "fatal".to_owned(),
            },
            "test",
            "test.strict",
            1,
        )
        .await
        .map(|_| ())
        .expect_err("fatal ECH must fail");
        assert_eq!(failure.kind, ConnectionError::TlsFailed);
    }

    #[test]
    fn boring_ech_errors_are_classified_for_policy() {
        let rejected = classify_boring_ech_error(tls_boring::ConnectError::EchRejected {
            retry_configs: vec![1, 2, 3],
            detail: "ECH_REJECTED".to_owned(),
        });
        assert!(matches!(
            rejected,
            EchFailure::Rejected { retry_configs } if retry_configs == vec![1, 2, 3]
        ));

        let rejected = classify_boring_ech_error(tls_boring::ConnectError::EchRejected {
            retry_configs: Vec::new(),
            detail: "ECH_REJECTED".to_owned(),
        });
        assert!(matches!(
            rejected,
            EchFailure::Rejected { retry_configs } if retry_configs.is_empty()
        ));

        let unusable = classify_boring_ech_error(tls_boring::ConnectError::EchConfigUnusable {
            detail: "UNUSABLE_ECH_CONFIG_LIST".to_owned(),
        });
        assert!(matches!(unusable, EchFailure::ConfigUnusable { .. }));

        let fatal = classify_boring_ech_error(tls_boring::ConnectError::Tls("tls".to_owned()));
        assert!(matches!(fatal, EchFailure::Fatal { .. }));

        // N7/R1：WriteZero 是 EOF 类传输错误，必须允许 auto 回退而非 Fatal。
        let write_zero = classify_boring_ech_error(tls_boring::ConnectError::Io(io::Error::from(
            io::ErrorKind::WriteZero,
        )));
        assert!(matches!(write_zero, EchFailure::Unavailable { .. }));
    }

    struct PlainOkDial;

    impl TlsDial for PlainOkDial {
        type Stream = DuplexStream;

        async fn ech_handshake(
            &mut self,
            _handle: &crate::ech::EchConfigHandle,
            _tcp: TcpStream,
            _deadline: Instant,
            _recorder: &mut ConnectionRecorder,
        ) -> Result<Self::Stream, EchFailure> {
            unreachable!("PlainOkDial only exercises the fallback path")
        }

        async fn plain_handshake(
            &mut self,
            _tcp: Option<TcpStream>,
            _recorder: &mut ConnectionRecorder,
        ) -> Result<Self::Stream, ConnectFailure> {
            Ok(tokio::io::duplex(64).0)
        }

        fn negotiated_alpn(_stream: &Self::Stream) -> Option<&[u8]> {
            Some(b"h2")
        }
    }

    #[tokio::test]
    async fn auto_ech_failures_fall_back_and_record_state() {
        let _policy_guard = super::ECH_POLICY_TEST_LOCK.lock().await;
        let proxy = test_proxy("127.0.0.1", 443);
        let metrics = Arc::new(KernelMetrics::default());
        // 预置真实缓存条目，使非空 retry 的 degrade 能对匹配 generation 生效。
        let degrade_name = format!("policy-degrade-{}.example.com", std::process::id());
        let generation = crate::ech::tests::seed_ready_for_test(&degrade_name)
            .await
            .expect("seed ECH cache");
        let cases = [
            (
                EchFailure::Rejected {
                    retry_configs: vec![1, 2, 3],
                },
                "rejected",
            ),
            (
                EchFailure::Rejected {
                    retry_configs: Vec::new(),
                },
                "not_offered",
            ),
            (
                EchFailure::ConfigUnusable {
                    detail: "bad config".to_owned(),
                },
                "fetch_failed",
            ),
            (
                EchFailure::Unavailable {
                    detail: "ECH handshake timeout".to_owned(),
                },
                "not_offered",
            ),
        ];
        for (index, (failure, expected)) in cases.into_iter().enumerate() {
            let node_id = index as u64 + 1;
            let mut recorder =
                ConnectionRecorder::new(Arc::clone(&metrics), Some(node_id), "proxy");
            let mut dial = PlainOkDial;
            std::sync::atomic::AtomicBool::store(
                &super::ECH_LAST_DEGRADE_RESULT,
                false,
                std::sync::atomic::Ordering::Relaxed,
            );
            let before_degrade = std::sync::atomic::AtomicUsize::load(
                &super::ECH_POLICY_DEGRADES,
                std::sync::atomic::Ordering::Relaxed,
            );
            let stream = ech_attempt_failure(
                &mut dial,
                &proxy,
                EchMode::Auto,
                &mut recorder,
                &failure,
                "test",
                &degrade_name,
                generation,
            )
            .await
            .expect("auto ECH failure must fall back to plain TLS");
            let after_degrade = std::sync::atomic::AtomicUsize::load(
                &super::ECH_POLICY_DEGRADES,
                std::sync::atomic::Ordering::Relaxed,
            );
            let degraded = std::sync::atomic::AtomicBool::load(
                &super::ECH_LAST_DEGRADE_RESULT,
                std::sync::atomic::Ordering::Relaxed,
            );
            if expected == "rejected" {
                assert!(
                    after_degrade > before_degrade,
                    "non-empty retry configs must trigger ech::degrade"
                );
                assert!(degraded, "degrade must take effect for matching generation");
                let lookup = crate::ech::tests::lookup_after_degrade_for_test(&degrade_name).await;
                assert!(
                    matches!(lookup, crate::ech::Lookup::Degraded),
                    "degraded cache must block ECH"
                );
            } else {
                assert_eq!(
                    after_degrade, before_degrade,
                    "empty retry configs / other failures must not degrade"
                );
                assert!(!degraded);
            }
            let _ = stream;
            recorder.finish(Ok(()));
            let snapshot = metrics.connection_snapshot();
            assert_eq!(
                snapshot.node_ech_status[&node_id.to_string()],
                expected,
                "recorded ECH state for auto fallback"
            );
        }
    }
}

#[cfg(test)]
mod stream_up_tests {
    use std::sync::{Arc, Mutex, Once};

    use bytes::Bytes;
    use http::header::{CONTENT_LENGTH, CONTENT_TYPE, REFERER};
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
        sync::mpsc,
        time::timeout,
    };
    use tokio_rustls::TlsAcceptor;

    use super::*;

    fn ensure_provider() {
        static ONCE: Once = Once::new();
        ONCE.call_once(|| {
            let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        });
    }

    async fn mock_stream_up_server() -> (
        std::net::SocketAddr,
        tokio::task::JoinHandle<()>,
        Arc<Mutex<Vec<(http::Method, String, bool, http::HeaderMap)>>>,
    ) {
        mock_stream_up_server_with_get_status(http::StatusCode::OK).await
    }

    async fn mock_stream_up_server_with_get_status(
        get_status: http::StatusCode,
    ) -> (
        std::net::SocketAddr,
        tokio::task::JoinHandle<()>,
        Arc<Mutex<Vec<(http::Method, String, bool, http::HeaderMap)>>>,
    ) {
        mock_stream_up_server_with_statuses(get_status, http::StatusCode::OK).await
    }

    async fn mock_stream_up_server_with_post_delay(
        delay: Duration,
    ) -> (
        std::net::SocketAddr,
        tokio::task::JoinHandle<()>,
        Arc<Mutex<Vec<(http::Method, String, bool, http::HeaderMap)>>>,
    ) {
        mock_stream_up_server_with_options(http::StatusCode::OK, http::StatusCode::OK, Some(delay))
            .await
    }

    async fn mock_stream_up_server_with_statuses(
        get_status: http::StatusCode,
        post_status: http::StatusCode,
    ) -> (
        std::net::SocketAddr,
        tokio::task::JoinHandle<()>,
        Arc<Mutex<Vec<(http::Method, String, bool, http::HeaderMap)>>>,
    ) {
        mock_stream_up_server_with_options(get_status, post_status, None).await
    }

    async fn mock_stream_up_server_with_options(
        get_status: http::StatusCode,
        post_status: http::StatusCode,
        post_headers_delay: Option<Duration>,
    ) -> (
        std::net::SocketAddr,
        tokio::task::JoinHandle<()>,
        Arc<Mutex<Vec<(http::Method, String, bool, http::HeaderMap)>>>,
    ) {
        ensure_provider();
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()])
            .expect("generate test certificate");
        let mut config = rustls::ServerConfig::builder_with_provider(
            rustls::crypto::CryptoProvider::get_default()
                .expect("provider installed")
                .clone(),
        )
        .with_safe_default_protocol_versions()
        .expect("protocol versions")
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.cert.der().clone()],
            rustls::pki_types::PrivateKeyDer::Pkcs8(cert.signing_key.serialize_der().into()),
        )
        .expect("server certificate");
        config.alpn_protocols = vec![b"h2".to_vec()];
        let acceptor = TlsAcceptor::from(Arc::new(config));
        let listener = TcpListener::bind(("127.0.0.1", 0))
            .await
            .expect("bind mock server");
        let addr = listener.local_addr().expect("mock address");
        let events = Arc::new(Mutex::new(Vec::new()));
        let task_events = Arc::clone(&events);
        let task = tokio::spawn(async move {
            let Ok((tcp, _)) = listener.accept().await else {
                return;
            };
            let Ok(tls) = acceptor.accept(tcp).await else {
                return;
            };
            let Ok(mut server) = h2::server::handshake(tls).await else {
                return;
            };
            let mut get_tx: Option<mpsc::Sender<Option<Bytes>>> = None;
            while let Some(accepted) = server.accept().await {
                let Ok((request, mut respond)) = accepted else {
                    return;
                };
                let method = request.method().clone();
                let uri = request.uri().to_string();
                let has_content_length = request.headers().contains_key(CONTENT_LENGTH);
                task_events.lock().expect("events lock").push((
                    method.clone(),
                    uri,
                    has_content_length,
                    request.headers().clone(),
                ));
                let status = if method == http::Method::GET {
                    get_status
                } else {
                    post_status
                };
                let response = http::Response::builder()
                    .status(status)
                    .body(())
                    .expect("response");
                if method == http::Method::GET {
                    let (tx, mut rx) = mpsc::channel::<Option<Bytes>>(8);
                    get_tx = Some(tx);
                    let Ok(mut get_stream) = respond.send_response(response, false) else {
                        return;
                    };
                    tokio::spawn(async move {
                        while let Some(Some(bytes)) = rx.recv().await {
                            if get_stream.send_data(bytes, false).is_err() {
                                break;
                            }
                        }
                        let _ = get_stream.send_data(Bytes::new(), true);
                    });
                } else {
                    let tx = get_tx.clone();
                    let stream_up = request
                        .uri()
                        .path()
                        .split('/')
                        .filter(|part| !part.is_empty())
                        .count()
                        == 2;
                    let mut body = request.into_body();
                    if let Some(delay) = post_headers_delay {
                        tokio::spawn(async move {
                            while let Some(chunk) = body.data().await {
                                let Ok(bytes) = chunk else {
                                    break;
                                };
                                let len = bytes.len();
                                if let Some(tx) = &tx
                                    && tx.send(Some(bytes)).await.is_err()
                                {
                                    break;
                                }
                                if body.flow_control().release_capacity(len).is_err() {
                                    break;
                                }
                            }
                            if stream_up && let Some(tx) = &tx {
                                let _ = tx.send(None).await;
                            }
                        });
                        tokio::spawn(async move {
                            tokio::time::sleep(delay).await;
                            let Ok(mut post_stream) = respond.send_response(response, false) else {
                                return;
                            };
                            let _ = post_stream.send_data(Bytes::from_static(b"padding"), true);
                        });
                    } else {
                        let Ok(mut post_stream) = respond.send_response(response, false) else {
                            return;
                        };
                        tokio::spawn(async move {
                            while let Some(chunk) = body.data().await {
                                let Ok(bytes) = chunk else {
                                    break;
                                };
                                let len = bytes.len();
                                if let Some(tx) = &tx
                                    && tx.send(Some(bytes)).await.is_err()
                                {
                                    break;
                                }
                                if body.flow_control().release_capacity(len).is_err() {
                                    break;
                                }
                            }
                            if stream_up && let Some(tx) = &tx {
                                let _ = tx.send(None).await;
                            }
                            let _ = post_stream.send_data(Bytes::from_static(b"padding"), true);
                        });
                    }
                }
            }
        });
        (addr, task, events)
    }

    #[tokio::test]
    async fn stream_up_bidirectional_200k() {
        let (addr, server, _) = mock_stream_up_server().await;
        let proxy: Proxy = serde_json::from_value(serde_json::json!({
            "name": "xhttp-stream",
            "type": "vless",
            "server": "127.0.0.1",
            "port": addr.port(),
            "uuid": "00000000-0000-4000-8000-000000000001",
            "network": "xhttp",
            "tls": true,
            "skip-cert-verify": true,
            "servername": "localhost",
            "xhttp-opts": {"path": "/xhttp", "mode": "stream-up"}
        }))
        .expect("proxy");
        let mut recorder =
            ConnectionRecorder::new(Arc::new(KernelMetrics::default()), None, "test");
        let (mut app, pump) = timeout(
            Duration::from_secs(5),
            connect_xhttp_transport(
                &proxy,
                "localhost",
                Instant::now() + Duration::from_secs(5),
                &mut recorder,
            ),
        )
        .await
        .expect("connect timeout")
        .expect("connect");
        let payload = vec![0x6b; 200 * 1024];
        app.write_all(&payload).await.expect("write app");
        let mut echoed = Vec::with_capacity(payload.len());
        let mut buffer = [0u8; 16 * 1024];
        while echoed.len() < payload.len() {
            match timeout(Duration::from_secs(5), app.read(&mut buffer)).await {
                Ok(Ok(0)) => panic!("early EOF after {} bytes", echoed.len()),
                Ok(Ok(read)) => echoed.extend_from_slice(&buffer[..read]),
                Ok(Err(error)) => panic!("read echo: {error}"),
                Err(_) => panic!("read timeout after {} bytes", echoed.len()),
            }
        }
        assert_eq!(echoed, payload);
        drop(app);
        drop(pump);
        server.abort();
    }

    #[ignore = "95MiB local soak; run explicitly"]
    #[tokio::test]
    async fn stream_up_bidirectional_95m() {
        let (addr, server, _) = mock_stream_up_server().await;
        let proxy: Proxy = serde_json::from_value(serde_json::json!({
            "name": "xhttp-stream",
            "type": "vless",
            "server": "127.0.0.1",
            "port": addr.port(),
            "uuid": "00000000-0000-4000-8000-000000000001",
            "network": "xhttp",
            "tls": true,
            "skip-cert-verify": true,
            "servername": "localhost",
            "xhttp-opts": {"path": "/xhttp", "mode": "stream-up"}
        }))
        .expect("proxy");
        let mut recorder =
            ConnectionRecorder::new(Arc::new(KernelMetrics::default()), None, "test");
        let (mut app, pump) = timeout(
            Duration::from_secs(10),
            connect_xhttp_transport(
                &proxy,
                "localhost",
                Instant::now() + Duration::from_secs(10),
                &mut recorder,
            ),
        )
        .await
        .expect("connect timeout")
        .expect("connect");
        let size = 95 * 1024 * 1024;
        let payload = vec![0x95; size];
        app.write_all(&payload).await.expect("write app");
        let mut echoed = Vec::with_capacity(size);
        let mut buffer = [0u8; 64 * 1024];
        while echoed.len() < size {
            match timeout(Duration::from_secs(30), app.read(&mut buffer)).await {
                Ok(Ok(0)) => panic!("early EOF after {} bytes", echoed.len()),
                Ok(Ok(read)) => echoed.extend_from_slice(&buffer[..read]),
                Ok(Err(error)) => panic!("read echo: {error}"),
                Err(_) => panic!("read timeout after {} bytes", echoed.len()),
            }
        }
        assert_eq!(echoed, payload);
        drop(app);
        drop(pump);
        server.abort();
    }

    #[tokio::test]
    async fn packet_up_still_echoes_after_xhttp_tls_refactor() {
        let (addr, server, events) = mock_stream_up_server().await;
        let proxy: Proxy = serde_json::from_value(serde_json::json!({
            "name": "xhttp-packet",
            "type": "vless",
            "server": "127.0.0.1",
            "port": addr.port(),
            "uuid": "00000000-0000-4000-8000-000000000001",
            "network": "xhttp",
            "tls": true,
            "skip-cert-verify": true,
            "servername": "localhost",
            "xhttp-opts": {"path": "/xhttp", "mode": "packet-up"}
        }))
        .expect("proxy");
        let mut recorder =
            ConnectionRecorder::new(Arc::new(KernelMetrics::default()), None, "test");
        let (mut app, pump) = timeout(
            Duration::from_secs(5),
            connect_xhttp_transport(
                &proxy,
                "localhost",
                Instant::now() + Duration::from_secs(5),
                &mut recorder,
            ),
        )
        .await
        .expect("connect timeout")
        .expect("connect");
        let payload = vec![0x5a; 32 * 1024];
        app.write_all(&payload).await.expect("write app");
        let mut echoed = Vec::with_capacity(payload.len());
        let mut buffer = [0u8; 16 * 1024];
        while echoed.len() < payload.len() {
            match timeout(Duration::from_secs(5), app.read(&mut buffer)).await {
                Ok(Ok(0)) => panic!("early EOF after {} bytes", echoed.len()),
                Ok(Ok(read)) => echoed.extend_from_slice(&buffer[..read]),
                Ok(Err(error)) => panic!("read echo: {error}"),
                Err(_) => panic!("read timeout after {} bytes", echoed.len()),
            }
        }
        assert_eq!(echoed, payload);
        let events = events.lock().expect("events lock").clone();
        assert_eq!(events[0].0, http::Method::GET);
        assert!(
            events
                .iter()
                .skip(1)
                .all(|event| event.0 == http::Method::POST)
        );
        assert!(events.iter().skip(1).all(|event| event.2));
        drop(app);
        drop(pump);
        server.abort();
    }

    #[tokio::test]
    async fn stream_up_post_non_200_closes_session() {
        let (addr, server, events) = mock_stream_up_server_with_statuses(
            http::StatusCode::OK,
            http::StatusCode::INTERNAL_SERVER_ERROR,
        )
        .await;
        let proxy: Proxy = serde_json::from_value(serde_json::json!({
            "name": "xhttp-stream",
            "type": "vless",
            "server": "127.0.0.1",
            "port": addr.port(),
            "uuid": "00000000-0000-4000-8000-000000000001",
            "network": "xhttp",
            "tls": true,
            "skip-cert-verify": true,
            "servername": "localhost",
            "xhttp-opts": {"path": "/xhttp", "mode": "stream-up"}
        }))
        .expect("proxy");
        let mut recorder =
            ConnectionRecorder::new(Arc::new(KernelMetrics::default()), None, "test");
        let (app, pump) = timeout(
            Duration::from_secs(5),
            connect_xhttp_transport(
                &proxy,
                "localhost",
                Instant::now() + Duration::from_secs(5),
                &mut recorder,
            ),
        )
        .await
        .expect("connect timeout")
        .expect("connect");
        timeout(Duration::from_secs(2), async {
            while !pump.is_finished() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("POST 500 must close the pump");
        let events = events.lock().expect("events lock").clone();
        assert_eq!(events[0].0, http::Method::GET);
        assert_eq!(events[1].0, http::Method::POST);
        drop(app);
        drop(pump);
        server.abort();
    }

    #[tokio::test]
    async fn stream_up_delayed_post_headers_do_not_block_data() {
        let (addr, server, _) =
            mock_stream_up_server_with_post_delay(Duration::from_millis(500)).await;
        let proxy: Proxy = serde_json::from_value(serde_json::json!({
            "name": "xhttp-stream",
            "type": "vless",
            "server": "127.0.0.1",
            "port": addr.port(),
            "uuid": "00000000-0000-4000-8000-000000000001",
            "network": "xhttp",
            "tls": true,
            "skip-cert-verify": true,
            "servername": "localhost",
            "xhttp-opts": {"path": "/xhttp", "mode": "stream-up"}
        }))
        .expect("proxy");
        let mut recorder =
            ConnectionRecorder::new(Arc::new(KernelMetrics::default()), None, "test");
        let (mut app, pump) = timeout(
            Duration::from_secs(5),
            connect_xhttp_transport(
                &proxy,
                "localhost",
                Instant::now() + Duration::from_secs(5),
                &mut recorder,
            ),
        )
        .await
        .expect("connect timeout")
        .expect("connect");
        app.write_all(b"hello").await.expect("write app");
        let mut echoed = [0u8; 5];
        timeout(Duration::from_secs(2), app.read_exact(&mut echoed))
            .await
            .expect("delayed POST headers must not block data")
            .expect("read echo");
        assert_eq!(&echoed, b"hello");
        assert!(!pump.is_finished(), "session should stay open");
        drop(app);
        drop(pump);
        server.abort();
    }

    #[tokio::test]
    async fn stream_up_uses_official_wire_format() {
        let (addr, server, events) = mock_stream_up_server().await;
        let proxy: Proxy = serde_json::from_value(serde_json::json!({
            "name": "xhttp-stream",
            "type": "vless",
            "server": "127.0.0.1",
            "port": addr.port(),
            "uuid": "00000000-0000-4000-8000-000000000001",
            "network": "xhttp",
            "tls": true,
            "skip-cert-verify": true,
            "servername": "localhost",
            "xhttp-opts": {"path": "/xhttp", "mode": "stream-up"}
        }))
        .expect("proxy");
        let mut recorder =
            ConnectionRecorder::new(Arc::new(KernelMetrics::default()), None, "test");
        let (app, pump) = timeout(
            Duration::from_secs(5),
            connect_xhttp_transport(
                &proxy,
                "localhost",
                Instant::now() + Duration::from_secs(5),
                &mut recorder,
            ),
        )
        .await
        .expect("connect timeout")
        .expect("connect");
        timeout(Duration::from_secs(2), async {
            while events.lock().expect("events lock").len() < 2 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("GET and POST headers");
        let events = events.lock().expect("events lock").clone();
        let (get_method, get_uri, get_has_length, get_headers) = &events[0];
        let (post_method, post_uri, post_has_length, post_headers) = &events[1];
        assert_eq!(*get_method, http::Method::GET);
        assert_eq!(*post_method, http::Method::POST);
        assert_eq!(get_uri, post_uri);
        let session = get_uri.rsplit('/').next().expect("session");
        assert_eq!(session.len(), 36, "session must be a UUID");
        let bytes = session.as_bytes();
        assert_eq!(
            [bytes[8], bytes[13], bytes[18], bytes[23]],
            [b'-', b'-', b'-', b'-']
        );
        assert_eq!(bytes[14], b'4', "UUID version");
        assert!(
            matches!(bytes[19], b'8' | b'9' | b'a' | b'b'),
            "UUID variant"
        );
        let referer = get_headers
            .get(REFERER)
            .and_then(|value| value.to_str().ok())
            .expect("GET Referer padding");
        assert!(referer.starts_with(&format!("https://localhost/xhttp/{session}?x_padding=")));
        assert!(
            referer
                .split_once("x_padding=")
                .is_some_and(|(_, padding)| (100..=1000).contains(&padding.len()))
        );
        assert!(!get_headers.contains_key(CONTENT_TYPE));
        assert!(!*get_has_length);
        assert!(!*post_has_length);
        assert_eq!(
            post_headers
                .get(CONTENT_TYPE)
                .and_then(|value| value.to_str().ok()),
            Some("application/grpc")
        );
        drop(app);
        drop(pump);
        server.abort();
    }

    #[tokio::test]
    async fn stream_up_no_grpc_header_omits_content_type() {
        let (addr, server, events) = mock_stream_up_server().await;
        let proxy: Proxy = serde_json::from_value(serde_json::json!({
            "name": "xhttp-stream",
            "type": "vless",
            "server": "127.0.0.1",
            "port": addr.port(),
            "uuid": "00000000-0000-4000-8000-000000000001",
            "network": "xhttp",
            "tls": true,
            "skip-cert-verify": true,
            "servername": "localhost",
            "xhttp-opts": {"path": "/xhttp", "mode": "stream-up", "no-grpc-header": true}
        }))
        .expect("proxy");
        let mut recorder =
            ConnectionRecorder::new(Arc::new(KernelMetrics::default()), None, "test");
        let (app, pump) = timeout(
            Duration::from_secs(5),
            connect_xhttp_transport(
                &proxy,
                "localhost",
                Instant::now() + Duration::from_secs(5),
                &mut recorder,
            ),
        )
        .await
        .expect("connect timeout")
        .expect("connect");
        timeout(Duration::from_secs(2), async {
            while events.lock().expect("events lock").len() < 2 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("GET and POST headers");
        let events = events.lock().expect("events lock").clone();
        assert!(
            !events[1].3.contains_key(CONTENT_TYPE),
            "no-grpc-header must omit Content-Type"
        );
        drop(app);
        drop(pump);
        server.abort();
    }

    #[tokio::test]
    async fn stream_up_get_non_200_closes_session() {
        let (addr, server, events) =
            mock_stream_up_server_with_get_status(http::StatusCode::INTERNAL_SERVER_ERROR).await;
        let proxy: Proxy = serde_json::from_value(serde_json::json!({
            "name": "xhttp-stream",
            "type": "vless",
            "server": "127.0.0.1",
            "port": addr.port(),
            "uuid": "00000000-0000-4000-8000-000000000001",
            "network": "xhttp",
            "tls": true,
            "skip-cert-verify": true,
            "servername": "localhost",
            "xhttp-opts": {"path": "/xhttp", "mode": "stream-up"}
        }))
        .expect("proxy");
        let mut recorder =
            ConnectionRecorder::new(Arc::new(KernelMetrics::default()), None, "test");
        let (mut app, pump) = timeout(
            Duration::from_secs(5),
            connect_xhttp_transport(
                &proxy,
                "localhost",
                Instant::now() + Duration::from_secs(5),
                &mut recorder,
            ),
        )
        .await
        .expect("connect timeout")
        .expect("connect");
        let mut buffer = [0u8; 1];
        let read = timeout(Duration::from_secs(2), app.read(&mut buffer))
            .await
            .expect("GET 500 must close the app side");
        assert!(
            matches!(read, Ok(0) | Err(_)),
            "GET 500 must not deliver data"
        );
        timeout(Duration::from_secs(2), async {
            while !pump.is_finished() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("GET 500 must close the pump");
        let events = events.lock().expect("events lock").clone();
        assert_eq!(events[0].0, http::Method::GET);
        server.abort();
    }

    #[tokio::test]
    async fn stream_up_get_first_echo_and_post_drain() {
        let (addr, server, events) = mock_stream_up_server().await;
        let proxy: Proxy = serde_json::from_value(serde_json::json!({
            "name": "xhttp-stream",
            "type": "vless",
            "server": "127.0.0.1",
            "port": addr.port(),
            "uuid": "00000000-0000-4000-8000-000000000001",
            "network": "xhttp",
            "tls": true,
            "skip-cert-verify": true,
            "servername": "localhost",
            "xhttp-opts": {"path": "/xhttp", "mode": "stream-up"}
        }))
        .expect("proxy");
        let mut recorder =
            ConnectionRecorder::new(Arc::new(KernelMetrics::default()), None, "test");
        let (mut app, pump) = timeout(
            Duration::from_secs(5),
            connect_xhttp_transport(
                &proxy,
                "localhost",
                Instant::now() + Duration::from_secs(5),
                &mut recorder,
            ),
        )
        .await
        .expect("connect timeout")
        .expect("connect");

        app.write_all(b"hello").await.expect("write app");
        let mut echoed = [0u8; 5];
        timeout(Duration::from_secs(5), app.read_exact(&mut echoed))
            .await
            .expect("read timeout")
            .expect("read echo");
        assert_eq!(&echoed, b"hello");
        let events = events.lock().expect("events lock").clone();
        assert_eq!(events.len(), 2);
        assert_eq!(events[0].0, http::Method::GET);
        assert_eq!(events[1].0, http::Method::POST);
        assert_eq!(events[0].1, events[1].1);
        assert!(!events[1].2, "stream-up POST must not send Content-Length");
        app.shutdown().await.expect("half-close app write");
        timeout(Duration::from_secs(2), async {
            while !pump.is_finished() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("pump did not finish after half-close");
        drop(app);
        drop(pump);
        server.abort();
    }
}
