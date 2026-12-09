//! 策略组健康检查。
//!
//! 对 `url-test` / `fallback` 组的每个成员，经该节点发起一次 HTTP
//! 请求并计时，把结果写入 [`Router`] 的健康表，供路由时选择。
//!
//! 支持 `http://` 与 `https://`：https 经节点隧道做标准 TLS 校验
//! （系统根证书库，SNI 取探测地址 host），与出站共用 aws-lc provider。

use std::{
    sync::Arc,
    time::{Duration, Instant},
};

use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    task::JoinHandle,
    time::{interval, timeout},
};

use crate::{
    context::AppContext,
    outbound,
    profile::{HealthSpec, Proxy},
    socks5::{Target, TargetAddr},
};

/// 单次探测超时。
///
/// 取 10 秒而非 Clash 默认的 5 秒：跨境链路叠加 WS/TLS/mlkem 握手后，
/// 国内构建机实测单次探测可达 5 秒以上，5 秒阈值会产生假失败。
const PROBE_TIMEOUT: Duration = Duration::from_secs(10);
/// 未配置 `interval` 时的默认间隔。
const DEFAULT_INTERVAL_SECS: u64 = 300;

/// 探测目标。
#[derive(Debug, Clone)]
struct Endpoint {
    https: bool,
    host: String,
    port: u16,
    path: String,
}

impl Endpoint {
    fn parse(url: &str) -> Option<Self> {
        let (https, rest) = match url.strip_prefix("https://") {
            Some(rest) => (true, rest),
            None => (false, url.strip_prefix("http://")?),
        };
        let (authority, path) = match rest.split_once('/') {
            Some((authority, tail)) => (authority, format!("/{tail}")),
            None => (rest, String::from("/")),
        };
        if authority.is_empty() {
            return None;
        }
        let default_port = if https { 443 } else { 80 };
        let (host, port) = match authority.rsplit_once(':') {
            Some((host, port)) => (host.to_owned(), port.parse().ok()?),
            None => (authority.to_owned(), default_port),
        };
        if host.is_empty() {
            return None;
        }
        Some(Self {
            https,
            host,
            port,
            path,
        })
    }
}

/// 为所有 `url-test` / `fallback` 组启动健康检查任务。
#[must_use]
pub fn spawn_all(context: Arc<AppContext>, specs: Vec<HealthSpec>) -> Vec<JoinHandle<()>> {
    specs
        .into_iter()
        .map(|spec| tokio::spawn(run_group(Arc::clone(&context), spec)))
        .collect()
}

/// 单节点测速结果（对齐 Go `delayValue` 的三态）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DelayOutcome {
    /// 往返毫秒。
    Ms(u32),
    /// URL 非法或连接/请求失败（Go 记 -2）。
    Failed,
    /// 整体超时（Go `ctx.Err() != nil` 记 -1）。
    TimedOut,
}

/// 单节点经代理 HTTP(S) 测速（FlClash `proxy.testDelay` 复用）。
///
/// 区分超时与失败：`timeout_ms` 为 0 时用默认 10s 上限。
pub async fn probe_one_detailed(proxy: &Proxy, url: &str, timeout_ms: u64) -> DelayOutcome {
    probe_one_detailed_with_metrics(
        proxy,
        url,
        timeout_ms,
        Arc::new(crate::metrics::KernelMetrics::default()),
    )
    .await
}

/// 单节点经代理 HTTP(S) 测速，并将出站分段指标写入调用方存储。
pub async fn probe_one_detailed_with_metrics(
    proxy: &Proxy,
    url: &str,
    timeout_ms: u64,
    metrics: Arc<crate::metrics::KernelMetrics>,
) -> DelayOutcome {
    let Some(endpoint) = Endpoint::parse(url) else {
        return DelayOutcome::Failed;
    };
    let limit = if timeout_ms == 0 {
        PROBE_TIMEOUT
    } else {
        Duration::from_millis(timeout_ms)
    };
    match timeout(limit, probe(proxy, &endpoint, metrics)).await {
        Ok(Some(ms)) => DelayOutcome::Ms(ms),
        Ok(None) => DelayOutcome::Failed,
        Err(_) => DelayOutcome::TimedOut,
    }
}

async fn run_group(context: Arc<AppContext>, spec: HealthSpec) {
    let Some(endpoint) = Endpoint::parse(&spec.url) else {
        tracing::warn!(
            group = %spec.group,
            url = %spec.url,
            "health check skipped: unsupported URL scheme (expected http:// or https://)"
        );
        return;
    };
    let secs = if spec.interval.is_zero() {
        DEFAULT_INTERVAL_SECS
    } else {
        spec.interval.as_secs()
    };
    tracing::info!(
        group = %spec.group,
        kind = %spec.kind,
        members = spec.members.len(),
        interval_secs = secs,
        tolerance_ms = spec.tolerance,
        url = %spec.url,
        "health check started"
    );
    let mut ticker = interval(Duration::from_secs(secs));
    loop {
        ticker.tick().await;
        for proxy in &spec.members {
            let latency = probe(proxy, &endpoint, Arc::clone(&context.metrics)).await;
            // 每次取当前路由器：配置重载后旧任务会被中止，这里只是兜底。
            context.router().set_health(&proxy.name, latency);
            match latency {
                Some(ms) => {
                    tracing::debug!(group = %spec.group, node = %proxy.name, ms, "health ok");
                }
                None => {
                    tracing::debug!(group = %spec.group, node = %proxy.name, "health failed");
                }
            }
        }
    }
}

/// 经指定节点请求探测地址，返回端到端耗时（毫秒）。
async fn probe(
    proxy: &Proxy,
    endpoint: &Endpoint,
    metrics: Arc<crate::metrics::KernelMetrics>,
) -> Option<u32> {
    let target = Target {
        addr: TargetAddr::Domain(endpoint.host.clone()),
        port: endpoint.port,
    };
    let started = Instant::now();
    let Ok((stream, pumps)) =
        outbound::connect_proxy_with_budget_and_metrics(proxy, &target, PROBE_TIMEOUT, metrics)
            .await
    else {
        return None;
    };
    let responded = if endpoint.https {
        https_request(stream, endpoint).await
    } else {
        http_request(stream, endpoint).await
    };
    for pump in pumps {
        pump.abort();
    }
    responded?;
    Some(u32::try_from(started.elapsed().as_millis()).unwrap_or(u32::MAX))
}

/// 明文 HTTP 探测：发出 GET 并读到首字节即视为可达。
async fn http_request<S>(mut stream: S, endpoint: &Endpoint) -> Option<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let request = format!(
        "GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: client-core-health\r\nConnection: close\r\n\r\n",
        endpoint.path, endpoint.host
    );
    stream.write_all(request.as_bytes()).await.ok()?;
    stream.flush().await.ok()?;
    let mut buffer = [0u8; 32];
    let read = timeout(PROBE_TIMEOUT, stream.read(&mut buffer))
        .await
        .ok()?
        .ok()?;
    (read > 0).then_some(())
}

/// HTTPS 探测：经节点隧道做标准证书校验的 TLS 握手后发 GET。
async fn https_request<S>(stream: S, endpoint: &Endpoint) -> Option<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let server_name = rustls_pki_types::ServerName::try_from(endpoint.host.clone()).ok()?;
    let connector = tokio_rustls::TlsConnector::from(Arc::new(https_tls_config()?));
    let tls = timeout(PROBE_TIMEOUT, connector.connect(server_name, stream))
        .await
        .ok()?
        .ok()?;
    http_request(tls, endpoint).await
}

/// 探测用 TLS 配置：Windows 使用平台链验证，非 Windows 使用原生根快照。
fn https_tls_config() -> Option<rustls::ClientConfig> {
    crate::outbound::tls_client_config(false).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ensure_provider() {
        static ONCE: std::sync::Once = std::sync::Once::new();
        ONCE.call_once(|| {
            let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        });
    }

    #[test]
    fn parses_http_url() {
        let endpoint = Endpoint::parse("http://www.gstatic.com/generate_204").unwrap();
        assert_eq!(endpoint.host, "www.gstatic.com");
        assert_eq!(endpoint.port, 80);
        assert_eq!(endpoint.path, "/generate_204");
    }

    #[test]
    fn parses_custom_port_and_root() {
        let endpoint = Endpoint::parse("http://example.com:8080").unwrap();
        assert_eq!(endpoint.host, "example.com");
        assert_eq!(endpoint.port, 8080);
        assert_eq!(endpoint.path, "/");
    }

    #[test]
    fn parses_https_default_port() {
        let endpoint = Endpoint::parse("https://1.1.1.1/cdn-cgi/trace").unwrap();
        assert!(endpoint.https);
        assert_eq!(endpoint.host, "1.1.1.1");
        assert_eq!(endpoint.port, 443);
        assert_eq!(endpoint.path, "/cdn-cgi/trace");
    }

    #[test]
    fn parses_https_custom_port() {
        let endpoint = Endpoint::parse("https://example.com:8443/x").unwrap();
        assert!(endpoint.https);
        assert_eq!(endpoint.port, 8443);
    }

    #[test]
    fn rejects_garbage() {
        assert!(Endpoint::parse("example.com").is_none());
        assert!(Endpoint::parse("http://").is_none());
        assert!(Endpoint::parse("https://").is_none());
        assert!(Endpoint::parse("ftp://example.com").is_none());
    }

    /// 本地自签 TLS 服务验证 https 探测路径：自定义根证书握手 + GET 计时。
    #[tokio::test]
    async fn https_request_measures_local_tls_server() {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()])
            .expect("self-signed cert");
        let cert_der = rustls_pki_types::CertificateDer::from(cert.cert.der().to_vec());
        let key_der = rustls_pki_types::PrivateKeyDer::try_from(cert.signing_key.serialize_der())
            .expect("private key der");
        ensure_provider();
        let server_config = rustls::ServerConfig::builder_with_provider(
            rustls::crypto::CryptoProvider::get_default()
                .unwrap()
                .clone(),
        )
        .with_safe_default_protocol_versions()
        .expect("protocol versions")
        .with_no_client_auth()
        .with_single_cert(vec![cert_der.clone()], key_der)
        .expect("server config");
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_config));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        let server = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.expect("accept");
            let mut tls = acceptor.accept(tcp).await.expect("tls accept");
            let mut buf = [0u8; 512];
            let n = tls.read(&mut buf).await.expect("read request");
            assert!(buf[..n].starts_with(b"GET /cdn-cgi/trace "));
            tls.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                .await
                .expect("write response");
        });

        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert_der).expect("add root");
        let client_config = rustls::ClientConfig::builder_with_provider(
            rustls::crypto::CryptoProvider::get_default()
                .unwrap()
                .clone(),
        )
        .with_safe_default_protocol_versions()
        .expect("protocol versions")
        .with_root_certificates(roots)
        .with_no_client_auth();
        let tcp = tokio::net::TcpStream::connect(addr).await.expect("connect");
        let tls = tokio_rustls::TlsConnector::from(Arc::new(client_config))
            .connect(
                rustls_pki_types::ServerName::try_from("localhost").expect("server name"),
                tcp,
            )
            .await
            .expect("tls connect");
        let endpoint = Endpoint {
            https: true,
            host: "localhost".to_owned(),
            port: addr.port(),
            path: "/cdn-cgi/trace".to_owned(),
        };
        assert!(http_request(tls, &endpoint).await.is_some());
        server.await.expect("server");
    }
}
