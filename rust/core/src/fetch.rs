//! 最小 HTTP/1.1 客户端，供订阅拉取与面板 API 共用。
//!
//! 不引入完整 HTTP 客户端：`GET`/`POST` + 自定义头 + JSON 体 +
//! `Content-Length` / chunked 响应。订阅 URL 与面板凭据敏感，
//! 本模块不打印 URL、请求体、响应体与 Authorization 头。

use std::{path::Path, sync::Arc, time::Duration};

use anyhow::{Context, Result, bail};
use base64::Engine as _;
use rustls::pki_types::ServerName;
use tokio::{
    io::{AsyncBufRead, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader},
    net::TcpStream,
    time::{Instant, timeout},
};
use tokio_rustls::TlsConnector;

/// 统一读写对象，避免为 TLS 与明文各写一份。
trait AsyncReadWrite: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> AsyncReadWrite for T {}

const MAX_HEADER_BYTES: usize = 64 * 1024;
const MAX_CHUNK_LINE_BYTES: usize = 4096;
const MAX_TRAILER_BYTES: usize = 8192;
const MAX_INFORMATIONAL: usize = 8;
const MAX_REDIRECTS: usize = 5;
const MAX_METHOD_BYTES: usize = 16;
const MAX_DOH_BODY_BYTES: u64 = 65_535;
const READ_BUFFER_BYTES: usize = 16 * 1024;

/// 单次 fetch 的边界。
#[derive(Debug, Clone, Copy)]
pub struct FetchPolicy {
    pub max_body: u64,
    pub total_timeout: Duration,
    pub connect_timeout: Duration,
    pub tls_timeout: Duration,
    pub head_timeout: Duration,
    pub body_idle_timeout: Duration,
    /// 要求 Content-Length 或 chunked，不接受 close-delimited。
    pub require_framing: bool,
}

impl FetchPolicy {
    pub const ECH: Self = Self {
        max_body: 256 * 1024,
        total_timeout: Duration::from_secs(4),
        connect_timeout: Duration::from_secs(2),
        tls_timeout: Duration::from_secs(2),
        head_timeout: Duration::from_secs(2),
        body_idle_timeout: Duration::from_secs(2),
        require_framing: false,
    };

    pub const SUBSCRIPTION: Self = Self {
        max_body: 256 * 1024 * 1024,
        total_timeout: Duration::from_secs(120),
        connect_timeout: Duration::from_secs(5),
        tls_timeout: Duration::from_secs(5),
        head_timeout: Duration::from_secs(5),
        body_idle_timeout: Duration::from_secs(10),
        require_framing: false,
    };

    pub const GEO: Self = Self {
        max_body: 512 * 1024 * 1024,
        total_timeout: Duration::from_secs(300),
        connect_timeout: Duration::from_secs(5),
        tls_timeout: Duration::from_secs(5),
        head_timeout: Duration::from_secs(5),
        body_idle_timeout: Duration::from_secs(15),
        require_framing: true,
    };
}

/// HTTP 响应：状态码 + 原始 body + 响应头（小写名）。业务层自行解释 JSON 与错误码。
#[derive(Debug, Clone)]
pub struct HttpResponse {
    pub status: u16,
    pub body: Vec<u8>,
    pub headers: Vec<(String, String)>,
}

/// 统一建连：经 net_bind（Android 下先 protect，TUN 模式绑物理口）。
async fn connect_target(
    host: &str,
    port: u16,
    pinned: Option<std::net::Ipv4Addr>,
) -> std::io::Result<TcpStream> {
    if let Some(v4) = pinned {
        return crate::net_bind::connect(std::net::SocketAddr::new(std::net::IpAddr::V4(v4), port))
            .await;
    }
    let mut last: Option<std::io::Error> = None;
    for addr in tokio::net::lookup_host((host, port)).await? {
        match crate::net_bind::connect(addr).await {
            Ok(stream) => return Ok(stream),
            Err(error) => last = Some(error),
        }
    }
    Err(last.unwrap_or_else(|| std::io::Error::new(std::io::ErrorKind::NotFound, "no address")))
}

/// 拉取一次订阅内容（支持 `http://` 与 `https://`），要求 200。
///
/// # Errors
///
/// URL 非法、连接/TLS 失败、HTTP 非 200 或响应格式错误时返回错误。
pub async fn fetch_url(url: &str) -> Result<Vec<u8>> {
    fetch_url_with_policy(url, FetchPolicy::SUBSCRIPTION).await
}

/// 按指定边界拉取 URL，要求 200。
pub async fn fetch_url_with_policy(url: &str, policy: FetchPolicy) -> Result<Vec<u8>> {
    let response = request_with_policy("GET", url, &[], None, policy).await?;
    if response.status != 200 {
        bail!("profile server returned HTTP {}", response.status);
    }
    Ok(response.body)
}

/// 下载到指定文件（调用方应传入同目录临时路径）。成功返回字节数。
///
/// 只接受 200；要求确定性长度时拒绝 close-delimited。失败会尽力删除部分文件。
pub async fn fetch_to_file_with_policy(url: &str, policy: FetchPolicy, path: &Path) -> Result<u64> {
    let result = fetch_to_file_inner(url, policy, path).await;
    if result.is_err() {
        let _ = tokio::fs::remove_file(path).await;
    }
    result
}

async fn fetch_to_file_inner(url: &str, policy: FetchPolicy, path: &Path) -> Result<u64> {
    let deadline = Deadline::new(policy.total_timeout)?;
    let mut current = url.to_owned();
    let mut headers: Vec<(String, String)> = Vec::new();
    let mut redirects = 0usize;
    loop {
        let parsed = parse_url(&current)?;
        let (mut connection, head) =
            send_and_read_head("GET", &parsed, &headers, None, policy, &deadline).await?;

        if let Some(location) = redirect_location(&head) {
            if redirects >= MAX_REDIRECTS {
                bail!("too many redirects");
            }
            let next = resolve_location(&current, &location)?;
            if !same_origin(&current, &next) {
                strip_sensitive_headers(&mut headers);
            }
            current = next;
            redirects += 1;
            continue;
        }

        if head.status != 200 {
            bail!("profile server returned HTTP {}", head.status);
        }
        if policy.require_framing && matches!(head.framing, BodyFraming::CloseDelimited) {
            bail!("response has no deterministic body length");
        }

        let file = tokio::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)
            .await
            .context("create download file")?;
        let mut sink = BodySink::File { file, written: 0 };
        read_body(&mut connection, &head, policy, &deadline, Some(&mut sink)).await?;
        let BodyOutput::File { written } = sink.finish(&deadline).await? else {
            bail!("file sink type mismatch");
        };
        return Ok(written);
    }
}

/// 发送一次 HTTP 请求（`http://` 与 `https://`），返回状态码与 body。
///
/// `headers` 为附加请求头（如 `Authorization`、`Content-Type`）；
/// `body` 为请求体（POST JSON 等）。头名/头值含 CR/LF/NUL 时拒绝，
/// 防止经由用户可配置站点地址注入额外请求头。
///
/// # Errors
///
/// URL 非法、头非法、连接/TLS/读写失败或响应格式错误时返回错误。
pub async fn request(
    method: &str,
    url: &str,
    headers: &[(String, String)],
    body: Option<&[u8]>,
) -> Result<HttpResponse> {
    request_with_policy(method, url, headers, body, FetchPolicy::SUBSCRIPTION).await
}

/// 按指定边界发送 HTTP 请求。仅 GET 跟随重定向，最多 5 跳。
pub async fn request_with_policy(
    method: &str,
    url: &str,
    headers: &[(String, String)],
    body: Option<&[u8]>,
    policy: FetchPolicy,
) -> Result<HttpResponse> {
    validate_method(method)?;
    let deadline = Deadline::new(policy.total_timeout)?;
    let mut current = url.to_owned();
    let mut headers: Vec<(String, String)> = headers.to_vec();
    let mut redirects = 0usize;

    loop {
        let parsed = parse_url(&current)?;
        let (mut connection, head) =
            send_and_read_head(method, &parsed, &headers, body, policy, &deadline).await?;

        if method.eq_ignore_ascii_case("GET")
            && let Some(location) = redirect_location(&head)
        {
            if redirects >= MAX_REDIRECTS {
                bail!("too many redirects");
            }
            let next = resolve_location(&current, &location)?;
            if !same_origin(&current, &next) {
                strip_sensitive_headers(&mut headers);
            }
            current = next;
            redirects += 1;
            continue;
        }

        let mut sink = BodySink::Memory(Vec::new());
        read_body(&mut connection, &head, policy, &deadline, Some(&mut sink)).await?;
        let BodyOutput::Memory(body) = sink.finish(&deadline).await? else {
            bail!("memory sink type mismatch");
        };
        return Ok(HttpResponse {
            status: head.status,
            body,
            headers: head.headers,
        });
    }
}

fn redirect_location(head: &ResponseHead) -> Option<String> {
    if !matches!(head.status, 301 | 302 | 303 | 307 | 308) {
        return None;
    }
    header_value(head, "location")
}

/// 从响应头取指定字段（大小写不敏感）。
fn header_value(head: &ResponseHead, name: &str) -> Option<String> {
    head.headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.clone())
}

#[derive(Debug, Clone)]
struct ResponseHead {
    status: u16,
    headers: Vec<(String, String)>,
    framing: BodyFraming,
}

#[derive(Debug, Clone, Copy)]
enum BodyFraming {
    None,
    ContentLength(u64),
    Chunked,
    CloseDelimited,
}

struct Deadline {
    at: Instant,
}

impl Deadline {
    fn new(total: Duration) -> Result<Self> {
        let at = Instant::now()
            .checked_add(total)
            .context("request deadline overflow")?;
        Ok(Self { at })
    }

    fn from_instant(at: Instant) -> Self {
        Self { at }
    }

    fn remaining(&self) -> Result<Duration> {
        let remaining = self
            .at
            .checked_duration_since(Instant::now())
            .context("request deadline exceeded")?;
        if remaining.is_zero() {
            bail!("request deadline exceeded");
        }
        Ok(remaining)
    }

    fn phase(&self, limit: Duration) -> Result<Duration> {
        Ok(self.remaining()?.min(limit))
    }
}

fn io_timeout(limit: Duration) -> Result<Duration> {
    if limit.is_zero() {
        bail!("request deadline exceeded");
    }
    Ok(limit)
}

async fn send_and_read_head(
    method: &str,
    parsed: &ParsedUrl,
    headers: &[(String, String)],
    body: Option<&[u8]>,
    policy: FetchPolicy,
    deadline: &Deadline,
) -> Result<(BufReader<Box<dyn AsyncReadWrite>>, ResponseHead)> {
    for (name, value) in headers {
        validate_header(name, value)?;
    }
    let request = build_request(method, parsed, headers, body)?;
    let connection = connect(parsed, policy, deadline).await?;
    let mut connection = BufReader::with_capacity(READ_BUFFER_BYTES, connection);

    let write_limit = deadline.phase(policy.head_timeout)?;
    timeout(write_limit, connection.get_mut().write_all(&request))
        .await
        .map_err(|_| anyhow::anyhow!("write request head timeout"))?
        .context("write request head")?;
    if let Some(body) = body {
        let write_limit = deadline.phase(policy.body_idle_timeout)?;
        timeout(write_limit, connection.get_mut().write_all(body))
            .await
            .map_err(|_| anyhow::anyhow!("write request body timeout"))?
            .context("write request body")?;
    }
    let write_limit = deadline.phase(policy.body_idle_timeout)?;
    timeout(write_limit, connection.get_mut().flush())
        .await
        .map_err(|_| anyhow::anyhow!("flush request timeout"))?
        .context("flush request")?;

    let head_limit = deadline.phase(policy.head_timeout)?;
    let head = timeout(
        head_limit,
        read_head(&mut connection, method, policy.max_body, false),
    )
    .await
    .map_err(|_| anyhow::anyhow!("read response head timeout"))??;
    Ok((connection, head))
}

async fn connect(
    parsed: &ParsedUrl,
    policy: FetchPolicy,
    deadline: &Deadline,
) -> Result<Box<dyn AsyncReadWrite>> {
    let connect_limit = deadline.phase(policy.connect_timeout)?;
    let stream = timeout(
        connect_limit,
        TcpStream::connect((parsed.host.as_str(), parsed.port)),
    )
    .await
    .map_err(|_| anyhow::anyhow!("connect {}:{} timeout", parsed.host, parsed.port))?
    .with_context(|| format!("connect {}:{}", parsed.host, parsed.port))?;

    match parsed.scheme.as_str() {
        "http" => Ok(Box::new(stream)),
        "https" => {
            let tls_limit = deadline.phase(policy.tls_timeout)?;
            let connector = tls_connector()?;
            let server_name = ServerName::try_from(parsed.host.clone())
                .map_err(|_| anyhow::anyhow!("invalid TLS server name {}", parsed.host))?;
            let tls = timeout(tls_limit, connector.connect(server_name, stream))
                .await
                .map_err(|_| {
                    anyhow::anyhow!("TLS connect {}:{} timeout", parsed.host, parsed.port)
                })?
                .with_context(|| format!("TLS connect {}:{}", parsed.host, parsed.port))?;
            Ok(Box::new(tls))
        }
        other => bail!("unsupported url scheme {other}"),
    }
}

fn build_request(
    method: &str,
    parsed: &ParsedUrl,
    headers: &[(String, String)],
    body: Option<&[u8]>,
) -> Result<Vec<u8>> {
    let mut request = format!(
        "{} {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: client-sidecar/0.2\r\n\
         Accept: */*\r\nAccept-Encoding: identity\r\nConnection: close\r\n",
        method.to_ascii_uppercase(),
        parsed.path,
        parsed.host_header
    );
    for (name, value) in headers {
        let lower = name.to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "host" | "content-length" | "transfer-encoding" | "connection"
        ) {
            bail!("reserved request header");
        }
        request.push_str(name);
        request.push_str(": ");
        request.push_str(value);
        request.push_str("\r\n");
    }
    if let Some(body) = body {
        request.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    request.push_str("\r\n");
    if request.len() > MAX_HEADER_BYTES {
        bail!("request headers too large");
    }
    Ok(request.into_bytes())
}

/// 头名/头值不得含 CR/LF/NUL；头名必须是 token。
fn validate_header(name: &str, value: &str) -> Result<()> {
    if name.is_empty() || name.len() > 256 || !name.bytes().all(is_token_byte) {
        bail!("invalid header name");
    }
    if value.len() > MAX_HEADER_BYTES
        || value
            .bytes()
            .any(|b| b == b'\r' || b == b'\n' || b == 0 || (b < 0x20 && b != b'\t'))
    {
        bail!("invalid header value");
    }
    Ok(())
}

fn validate_method(method: &str) -> Result<()> {
    if method.is_empty() || method.len() > MAX_METHOD_BYTES || !method.bytes().all(is_token_byte) {
        bail!("invalid HTTP method");
    }
    Ok(())
}

fn is_token_byte(byte: u8) -> bool {
    matches!(
        byte,
        b'!' | b'#'
            | b'$'
            | b'%'
            | b'&'
            | b'\''
            | b'*'
            | b'+'
            | b'-'
            | b'.'
            | b'^'
            | b'_'
            | b'`'
            | b'|'
            | b'~'
    ) || byte.is_ascii_alphanumeric()
}

#[derive(Debug, Clone)]
struct ParsedUrl {
    scheme: String,
    host: String,
    port: u16,
    host_header: String,
    path: String,
}

fn parse_url(url: &str) -> Result<ParsedUrl> {
    let (scheme, rest) = url
        .split_once("://")
        .context("url must include http:// or https://")?;
    let scheme = scheme.to_ascii_lowercase();
    if scheme != "http" && scheme != "https" {
        bail!("unsupported url scheme");
    }
    if rest
        .bytes()
        .any(|b| b == b'\r' || b == b'\n' || b == b' ' || b == 0)
    {
        bail!("invalid url");
    }
    let cut = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..cut];
    if authority.is_empty() || authority.contains('@') {
        bail!("invalid url authority");
    }
    let (host, host_header, port) = parse_authority(authority, &scheme)?;
    let mut tail = &rest[cut..];
    if let Some(fragment) = tail.find('#') {
        tail = &tail[..fragment];
    }
    let path = match tail {
        "" => "/".to_owned(),
        p if p.starts_with('/') => p.to_owned(),
        p if p.starts_with('?') => format!("/{p}"),
        _ => bail!("invalid url path"),
    };
    if path
        .bytes()
        .any(|b| b == b'\r' || b == b'\n' || b == b' ' || b == 0)
    {
        bail!("invalid url path");
    }
    Ok(ParsedUrl {
        scheme,
        host,
        port,
        host_header,
        path,
    })
}

fn parse_authority(authority: &str, scheme: &str) -> Result<(String, String, u16)> {
    let default_port = if scheme == "https" { 443 } else { 80 };
    let (host, explicit_port) = if let Some(rest) = authority.strip_prefix('[') {
        let end = rest.find(']').context("invalid IPv6 authority")?;
        let host = &rest[..end];
        let after = &rest[end + 1..];
        let port = match after {
            "" => None,
            p => Some(p.strip_prefix(':').context("invalid authority port")?),
        };
        (host.to_owned(), port)
    } else if let Some((host, port)) = authority.rsplit_once(':') {
        if host.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) {
            bail!("invalid url authority");
        }
        (host.to_owned(), Some(port))
    } else {
        (authority.to_owned(), None)
    };
    if host.is_empty() || host.contains('/') || host.contains('\\') {
        bail!("invalid url host");
    }
    let port = match explicit_port {
        Some(port) => port.parse::<u16>().context("invalid url port")?,
        None => default_port,
    };
    let display_host = if host.contains(':') {
        format!("[{host}]")
    } else {
        host.clone()
    };
    let host_header = if port == default_port {
        display_host
    } else {
        format!("{display_host}:{port}")
    };
    Ok((host, host_header, port))
}

/// 解析 Location（绝对 URL、协议相对、根路径、相对路径、query-only）。
fn resolve_location(base: &str, location: &str) -> Result<String> {
    if location
        .bytes()
        .any(|b| b == b'\r' || b == b'\n' || b == b' ' || b == 0)
    {
        bail!("invalid redirect location");
    }
    let location = location.split('#').next().unwrap_or(location);
    if location.contains("://") {
        parse_url(location)?;
        return Ok(location.to_owned());
    }
    let base = parse_url(base)?;
    if let Some(rest) = location.strip_prefix("//") {
        return Ok(format!("{}://{rest}", base.scheme));
    }
    if location.starts_with('/') {
        return Ok(format!(
            "{}://{}{}",
            base.scheme, base.host_header, location
        ));
    }
    if location.starts_with('?') {
        let path = base.path.split('?').next().unwrap_or(&base.path);
        return Ok(format!(
            "{}://{}{}{}",
            base.scheme, base.host_header, path, location
        ));
    }
    let base_path = base.path.split('?').next().unwrap_or(&base.path);
    let dir = base_path.rsplit_once('/').map(|(dir, _)| dir).unwrap_or("");
    let merged = format!("{dir}/{location}");
    let normalized = normalize_path(&merged)?;
    Ok(format!(
        "{}://{}{}",
        base.scheme, base.host_header, normalized
    ))
}

fn normalize_path(path: &str) -> Result<String> {
    let (path, query) = match path.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (path, None),
    };
    let mut segments: Vec<&str> = Vec::new();
    for segment in path.split('/') {
        match segment {
            "" | "." => {}
            ".." => {
                segments.pop();
            }
            value => segments.push(value),
        }
    }
    let mut normalized = format!("/{}", segments.join("/"));
    if normalized.is_empty() {
        normalized.push('/');
    }
    if let Some(query) = query {
        normalized.push('?');
        normalized.push_str(query);
    }
    Ok(normalized)
}

fn same_origin(a: &str, b: &str) -> bool {
    let Ok(a) = parse_url(a) else {
        return false;
    };
    let Ok(b) = parse_url(b) else {
        return false;
    };
    a.scheme.eq_ignore_ascii_case(&b.scheme)
        && a.host.eq_ignore_ascii_case(&b.host)
        && a.port == b.port
}

fn strip_sensitive_headers(headers: &mut Vec<(String, String)>) {
    headers.retain(|(name, _)| {
        !matches!(
            name.to_ascii_lowercase().as_str(),
            "authorization" | "proxy-authorization" | "cookie"
        )
    });
}

/// 解析 HTTP 响应：状态码 + body（支持 `Content-Length` 与 chunked）。
#[cfg(test)]
async fn parse_response(raw: &[u8]) -> Result<HttpResponse> {
    parse_response_with(raw, FetchPolicy::SUBSCRIPTION).await
}

#[cfg(test)]
async fn parse_response_with(raw: &[u8], policy: FetchPolicy) -> Result<HttpResponse> {
    let mut reader = BufReader::new(raw);
    let head = read_head(&mut reader, "GET", policy.max_body, false).await?;
    let mut sink = BodySink::Memory(Vec::new());
    let deadline = Deadline::new(policy.total_timeout)?;
    read_body(&mut reader, &head, policy, &deadline, Some(&mut sink)).await?;
    let BodyOutput::Memory(body) = sink.finish(&deadline).await? else {
        bail!("memory sink type mismatch");
    };
    Ok(HttpResponse {
        status: head.status,
        body,
        headers: head.headers,
    })
}

async fn read_head<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    method: &str,
    max_body: u64,
    require_framing: bool,
) -> Result<ResponseHead> {
    let mut informational = 0usize;
    loop {
        let status_line = read_crlf_line(reader, MAX_HEADER_BYTES).await?;
        if status_line.is_empty() {
            bail!("missing HTTP status line");
        }
        let status_text =
            std::str::from_utf8(&status_line).context("HTTP status line is not ASCII")?;
        let mut parts = status_text.splitn(3, ' ');
        let version = parts.next().context("missing HTTP version")?;
        if !is_http_version(version) {
            bail!("invalid HTTP version");
        }
        let status = parts
            .next()
            .context("missing HTTP status code")?
            .parse::<u16>()
            .context("invalid HTTP status code")?;
        if !(100..=599).contains(&status) {
            bail!("invalid HTTP status code");
        }

        let mut headers = Vec::new();
        let mut total = status_line.len() + 2;
        loop {
            let remaining = MAX_HEADER_BYTES.saturating_sub(total);
            if remaining == 0 {
                bail!("response headers too large");
            }
            let line = read_crlf_line(reader, remaining).await?;
            total = total
                .checked_add(line.len() + 2)
                .context("response headers too large")?;
            if total > MAX_HEADER_BYTES {
                bail!("response headers too large");
            }
            if line.is_empty() {
                break;
            }
            parse_header_line(&line, &mut headers)?;
        }

        if (100..200).contains(&status) {
            if status == 101 {
                bail!("unexpected protocol switch");
            }
            informational = informational
                .checked_add(1)
                .context("too many informational responses")?;
            if informational > MAX_INFORMATIONAL {
                bail!("too many informational responses");
            }
            continue;
        }

        let framing = body_framing(status, method, &headers, max_body)?;
        if require_framing && matches!(framing, BodyFraming::CloseDelimited) {
            bail!("response has no deterministic body length");
        }
        return Ok(ResponseHead {
            status,
            headers,
            framing,
        });
    }
}

fn is_http_version(version: &str) -> bool {
    let Some(rest) = version.strip_prefix("HTTP/") else {
        return false;
    };
    let mut parts = rest.split('.');
    matches!((parts.next(), parts.next(), parts.next()), (Some(a), Some(b), None)
        if !a.is_empty() && !b.is_empty() && a.bytes().all(|c| c.is_ascii_digit())
            && b.bytes().all(|c| c.is_ascii_digit()))
}

fn parse_header_line(line: &[u8], headers: &mut Vec<(String, String)>) -> Result<()> {
    if line.first().is_some_and(|b| *b == b' ' || *b == b'\t') {
        bail!("obsolete header folding");
    }
    let colon = line
        .iter()
        .position(|b| *b == b':')
        .context("missing header colon")?;
    let name = &line[..colon];
    if name.is_empty() || !name.iter().all(|b| is_token_byte(*b)) {
        bail!("invalid header name");
    }
    let value = &line[colon + 1..];
    if value
        .iter()
        .any(|b| *b == 0 || (*b < 0x20 && *b != b'\t') || *b == 0x7f)
    {
        bail!("invalid header value");
    }
    let name = std::str::from_utf8(name)
        .context("header name is not ASCII")?
        .to_ascii_lowercase();
    let value = String::from_utf8_lossy(value).trim().to_owned();
    headers.push((name, value));
    Ok(())
}

fn body_framing(
    status: u16,
    method: &str,
    headers: &[(String, String)],
    max_body: u64,
) -> Result<BodyFraming> {
    let chunked = transfer_encoding_is_chunked(headers)?;
    let length = content_length(headers)?;
    if chunked && length.is_some() {
        bail!("both Transfer-Encoding and Content-Length present");
    }
    if method.eq_ignore_ascii_case("HEAD") || status == 204 || status == 304 {
        return Ok(BodyFraming::None);
    }
    if chunked {
        return Ok(BodyFraming::Chunked);
    }
    if let Some(length) = length {
        if length > max_body {
            bail!("response body too large");
        }
        return Ok(BodyFraming::ContentLength(length));
    }
    Ok(BodyFraming::CloseDelimited)
}

fn transfer_encoding_is_chunked(headers: &[(String, String)]) -> Result<bool> {
    let mut codings = Vec::new();
    for (name, value) in headers {
        if name != "transfer-encoding" {
            continue;
        }
        for part in value.split(',') {
            let coding = part.trim().to_ascii_lowercase();
            if coding.is_empty() {
                bail!("invalid Transfer-Encoding");
            }
            codings.push(coding);
        }
    }
    if codings.is_empty() {
        return Ok(false);
    }
    if codings.len() != 1 || codings[0] != "chunked" {
        bail!("unsupported Transfer-Encoding");
    }
    Ok(true)
}

fn content_length(headers: &[(String, String)]) -> Result<Option<u64>> {
    let mut length = None;
    for (name, value) in headers {
        if name != "content-length" {
            continue;
        }
        for part in value.split(',') {
            let text = part.trim();
            if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
                bail!("invalid Content-Length");
            }
            let parsed = text.parse::<u64>().context("invalid Content-Length")?;
            match length {
                Some(existing) if existing != parsed => bail!("conflicting Content-Length"),
                _ => length = Some(parsed),
            }
        }
    }
    Ok(length)
}

async fn read_body<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    head: &ResponseHead,
    policy: FetchPolicy,
    deadline: &Deadline,
    sink: Option<&mut BodySink>,
) -> Result<()> {
    let Some(sink) = sink else {
        bail!("body sink missing");
    };
    match head.framing {
        BodyFraming::None => Ok(()),
        BodyFraming::ContentLength(length) => {
            read_fixed_body(reader, length, policy.body_idle_timeout, deadline, sink).await
        }
        BodyFraming::Chunked => {
            read_chunked_body(
                reader,
                policy.max_body,
                policy.body_idle_timeout,
                deadline,
                sink,
            )
            .await
        }
        BodyFraming::CloseDelimited => {
            if policy.require_framing {
                bail!("response has no deterministic body length");
            }
            read_close_body(
                reader,
                policy.max_body,
                policy.body_idle_timeout,
                deadline,
                sink,
            )
            .await
        }
    }
}

async fn read_fixed_body<R: AsyncRead + Unpin>(
    reader: &mut R,
    length: u64,
    idle: Duration,
    deadline: &Deadline,
    sink: &mut BodySink,
) -> Result<()> {
    let mut remaining = length;
    let mut buffer = vec![0u8; READ_BUFFER_BYTES];
    while remaining > 0 {
        let want =
            usize::try_from(remaining.min(buffer.len() as u64)).context("body length overflow")?;
        let read = read_some(reader, &mut buffer[..want], idle, deadline).await?;
        if read == 0 {
            bail!("connection closed before Content-Length body completed");
        }
        sink.check_add(read as u64, u64::MAX)?;
        sink.write(&buffer[..read], deadline).await?;
        remaining -= read as u64;
    }
    Ok(())
}

async fn read_close_body<R: AsyncRead + Unpin>(
    reader: &mut R,
    max_body: u64,
    idle: Duration,
    deadline: &Deadline,
    sink: &mut BodySink,
) -> Result<()> {
    let mut buffer = vec![0u8; READ_BUFFER_BYTES];
    loop {
        let read = read_some(reader, &mut buffer, idle, deadline).await?;
        if read == 0 {
            return Ok(());
        }
        sink.check_add(read as u64, max_body)?;
        sink.write(&buffer[..read], deadline).await?;
    }
}

async fn read_chunked_body<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    max_body: u64,
    idle: Duration,
    deadline: &Deadline,
    sink: &mut BodySink,
) -> Result<()> {
    let mut buffer = vec![0u8; READ_BUFFER_BYTES];
    loop {
        let line_limit = deadline.phase(idle)?;
        let line = timeout(
            io_timeout(line_limit)?,
            read_crlf_line(reader, MAX_CHUNK_LINE_BYTES),
        )
        .await
        .map_err(|_| anyhow::anyhow!("read chunk header timeout"))??;
        let size_text = line.split(|b| *b == b';').next().unwrap_or(&line);
        let size_text = trim_ascii(size_text);
        if size_text.is_empty() || !size_text.iter().all(|b| b.is_ascii_hexdigit()) {
            bail!("invalid chunk size");
        }
        let size_text = std::str::from_utf8(size_text).context("chunk size is not ASCII")?;
        let size = u64::from_str_radix(size_text, 16).context("invalid chunk size")?;
        sink.check_add(size, max_body)?;
        if size == 0 {
            read_trailers(reader, idle, deadline).await?;
            return Ok(());
        }

        let mut remaining = size;
        while remaining > 0 {
            let want =
                usize::try_from(remaining.min(buffer.len() as u64)).context("chunk too large")?;
            let read = read_some(reader, &mut buffer[..want], idle, deadline).await?;
            if read == 0 {
                bail!("truncated chunked body");
            }
            sink.check_add(read as u64, max_body)?;
            sink.write(&buffer[..read], deadline).await?;
            remaining -= read as u64;
        }
        let mut crlf = [0u8; 2];
        read_exact_body(reader, &mut crlf, idle, deadline).await?;
        if crlf != *b"\r\n" {
            bail!("missing CRLF after chunk data");
        }
    }
}

async fn read_trailers<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    idle: Duration,
    deadline: &Deadline,
) -> Result<()> {
    let mut total = 0usize;
    loop {
        let remaining = max_trailer_line(total)?;
        let line_limit = deadline.phase(idle)?;
        let line = timeout(io_timeout(line_limit)?, read_crlf_line(reader, remaining))
            .await
            .map_err(|_| anyhow::anyhow!("read trailer timeout"))??;
        total = total
            .checked_add(line.len() + 2)
            .context("trailers too large")?;
        if total > MAX_TRAILER_BYTES {
            bail!("trailers too large");
        }
        if line.is_empty() {
            return Ok(());
        }
        parse_header_line(&line, &mut Vec::new())?;
    }
}

fn max_trailer_line(total: usize) -> Result<usize> {
    let remaining = MAX_TRAILER_BYTES
        .checked_sub(total)
        .context("trailers too large")?;
    if remaining == 0 {
        bail!("trailers too large");
    }
    Ok(remaining.min(MAX_CHUNK_LINE_BYTES))
}

async fn read_some<R: AsyncRead + Unpin>(
    reader: &mut R,
    buffer: &mut [u8],
    idle: Duration,
    deadline: &Deadline,
) -> Result<usize> {
    let limit = deadline.phase(idle)?;
    match timeout(io_timeout(limit)?, reader.read(buffer)).await {
        Ok(Ok(read)) => Ok(read),
        Ok(Err(error)) => Err(error).context("read response body"),
        Err(_) => bail!("read response body timeout"),
    }
}

async fn read_exact_body<R: AsyncRead + Unpin>(
    reader: &mut R,
    buffer: &mut [u8],
    idle: Duration,
    deadline: &Deadline,
) -> Result<()> {
    let mut offset = 0usize;
    while offset < buffer.len() {
        let read = read_some(reader, &mut buffer[offset..], idle, deadline).await?;
        if read == 0 {
            bail!("connection closed mid-body");
        }
        offset += read;
    }
    Ok(())
}

fn trim_ascii(mut bytes: &[u8]) -> &[u8] {
    while bytes.first().is_some_and(|b| b.is_ascii_whitespace()) {
        bytes = &bytes[1..];
    }
    while bytes.last().is_some_and(|b| b.is_ascii_whitespace()) {
        bytes = &bytes[..bytes.len() - 1];
    }
    bytes
}

enum BodySink {
    Memory(Vec<u8>),
    File { file: tokio::fs::File, written: u64 },
}

enum BodyOutput {
    Memory(Vec<u8>),
    File { written: u64 },
}

impl BodySink {
    fn check_add(&self, additional: u64, limit: u64) -> Result<()> {
        let current = match self {
            Self::Memory(body) => body.len() as u64,
            Self::File { written, .. } => *written,
        };
        let next = current
            .checked_add(additional)
            .context("response body too large")?;
        if next > limit {
            bail!("response body too large");
        }
        Ok(())
    }

    async fn write(&mut self, data: &[u8], deadline: &Deadline) -> Result<()> {
        match self {
            Self::Memory(body) => {
                body.try_reserve(data.len())
                    .context("response body too large")?;
                body.extend_from_slice(data);
            }
            Self::File { file, written } => {
                let limit = deadline.remaining()?;
                timeout(io_timeout(limit)?, file.write_all(data))
                    .await
                    .map_err(|_| anyhow::anyhow!("write download timeout"))?
                    .context("write download")?;
                *written = written
                    .checked_add(data.len() as u64)
                    .context("response body too large")?;
            }
        }
        Ok(())
    }

    async fn finish(self, deadline: &Deadline) -> Result<BodyOutput> {
        match self {
            Self::Memory(body) => Ok(BodyOutput::Memory(body)),
            Self::File { mut file, written } => {
                let limit = deadline.remaining()?;
                timeout(io_timeout(limit)?, file.flush())
                    .await
                    .map_err(|_| anyhow::anyhow!("flush download timeout"))?
                    .context("flush download")?;
                let limit = deadline.remaining()?;
                timeout(io_timeout(limit)?, file.sync_all())
                    .await
                    .map_err(|_| anyhow::anyhow!("sync download timeout"))?
                    .context("sync download")?;
                drop(file);
                Ok(BodyOutput::File { written })
            }
        }
    }
}

async fn read_crlf_line<R: AsyncBufRead + Unpin>(reader: &mut R, max: usize) -> Result<Vec<u8>> {
    let mut line = Vec::new();
    loop {
        let byte = reader.read_u8().await.context("read line")?;
        match byte {
            b'\n' => {
                if line.last() != Some(&b'\r') {
                    bail!("bare LF in HTTP message");
                }
                line.pop();
                return Ok(line);
            }
            b'\r' => {
                let next = reader.read_u8().await.context("read line")?;
                if next != b'\n' {
                    bail!("bare CR in HTTP message");
                }
                return Ok(line);
            }
            0 => bail!("NUL in HTTP message"),
            b if b < 0x20 && b != b'\t' => bail!("control character in HTTP message"),
            b => {
                if line.len() >= max {
                    bail!("HTTP line too long");
                }
                line.push(b);
            }
        }
    }
}

pub(crate) fn tls_connector() -> Result<TlsConnector> {
    let config = crate::outbound::tls_client_config(false)?;
    Ok(TlsConnector::from(Arc::new(config)))
}

// ===== DoH 专用通道（resolver 使用）：固定 IP 拨号 + Keep-Alive + 增量读 =====

/// 单条 Keep-Alive 连接缓存：DNS QPS 低，单连接串行足够。
struct DohConn {
    key: String,
    stream: Box<dyn AsyncReadWrite>,
}

static DOH_KEEPALIVE: tokio::sync::Mutex<Option<DohConn>> = tokio::sync::Mutex::const_new(None);

async fn read_http_response<S: AsyncRead + Unpin + ?Sized>(
    connection: &mut S,
) -> Result<HttpResponse> {
    let mut reader = BufReader::with_capacity(READ_BUFFER_BYTES, connection);
    let head = read_head(&mut reader, "GET", MAX_DOH_BODY_BYTES, true).await?;
    let mut sink = BodySink::Memory(Vec::new());
    let deadline = Deadline::from_instant(
        Instant::now()
            .checked_add(Duration::from_secs(300))
            .context("DoH deadline overflow")?,
    );
    let policy = FetchPolicy {
        max_body: MAX_DOH_BODY_BYTES,
        total_timeout: Duration::from_secs(300),
        connect_timeout: Duration::from_secs(5),
        tls_timeout: Duration::from_secs(5),
        head_timeout: Duration::from_secs(5),
        body_idle_timeout: Duration::from_secs(5),
        require_framing: true,
    };
    read_body(&mut reader, &head, policy, &deadline, Some(&mut sink)).await?;
    let BodyOutput::Memory(body) = sink.finish(&deadline).await? else {
        bail!("memory sink type mismatch");
    };
    Ok(HttpResponse {
        status: head.status,
        body,
        headers: head.headers,
    })
}

async fn send_http<S: AsyncWrite + Unpin + ?Sized>(
    connection: &mut S,
    request: &[u8],
) -> Result<()> {
    connection
        .write_all(request)
        .await
        .context("write request")?;
    connection.flush().await.context("flush request")
}

/// DoH 查询：Keep-Alive 连接（缓存命中失败即重建），可选固定 IP 拨号
/// （TUN 内 OS 解析会得到 fake-ip，DoH 服务器地址必须经纯 IP 引导解析）。
pub(crate) async fn dns_query_via(
    url: &str,
    packet: &[u8],
    pinned: Option<std::net::Ipv4Addr>,
) -> Result<Vec<u8>> {
    let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(packet);
    let sep = if url.contains('?') { '&' } else { '?' };
    let full = format!("{url}{sep}dns={encoded}");
    let parsed = parse_url(&full)?;
    let request = format!(
        "GET {} HTTP/1.1\r\nHost: {}\r\nAccept: application/dns-message\r\n\
         User-Agent: client-core/0.2\r\n\r\n",
        parsed.path, parsed.host_header
    );
    // 复用缓存连接；写读任一失败即重建。
    {
        let mut guard = DOH_KEEPALIVE.lock().await;
        if let Some(conn) = guard.as_mut()
            && conn.key == url
        {
            let sent = send_http(conn.stream.as_mut(), request.as_bytes()).await;
            let attempt = match sent {
                Err(e) => Err(e),
                Ok(()) => read_http_response(conn.stream.as_mut()).await,
            };
            match attempt {
                Ok(resp) if resp.status == 200 => return Ok(resp.body),
                _ => {
                    *guard = None;
                }
            }
        }
    }
    let mut guard = DOH_KEEPALIVE.lock().await;
    let stream = match pinned {
        Some(v4) => connect_target(&parsed.host, parsed.port, Some(v4))
            .await
            .context("connect pinned doh")?,
        None => connect_target(&parsed.host, parsed.port, None)
            .await
            .context("connect doh")?,
    };
    let mut connection: Box<dyn AsyncReadWrite> = match parsed.scheme.as_str() {
        "http" => Box::new(stream),
        "https" => {
            let connector = tls_connector()?;
            let server_name = ServerName::try_from(parsed.host.clone())
                .map_err(|_| anyhow::anyhow!("invalid TLS server name {}", parsed.host))?;
            Box::new(
                connector
                    .connect(server_name, stream)
                    .await
                    .context("TLS connect")?,
            )
        }
        other => bail!("unsupported url scheme {other}"),
    };
    send_http(connection.as_mut(), request.as_bytes()).await?;
    let resp = read_http_response(connection.as_mut()).await?;
    if resp.status != 200 {
        bail!("doh upstream HTTP {}", resp.status);
    }
    *guard = Some(DohConn {
        key: url.to_owned(),
        stream: connection,
    });
    Ok(resp.body)
}

/// 取 URL 的 host 部分（供 bootstrap 解析）。
pub(crate) fn url_host(url: &str) -> Result<String> {
    Ok(parse_url(url)?.host)
}

#[cfg(test)]
mod tests {
    use super::{
        FetchPolicy, fetch_to_file_with_policy, parse_response, parse_response_with, request,
        resolve_location, validate_header,
    };
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn parses_content_length_response() {
        let raw = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhelloTAIL";
        let response = parse_response(raw).await.expect("parse");
        assert_eq!(response.status, 200);
        assert_eq!(response.body, b"hello");
    }

    #[tokio::test]
    async fn parses_chunked_response() {
        let raw = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5;x=y\r\nhello\r\n0\r\nX-T: v\r\n\r\n";
        let response = parse_response(raw).await.expect("parse");
        assert_eq!(response.body, b"hello");
    }

    #[tokio::test]
    async fn keeps_non_200_status_and_body() {
        let raw =
            "HTTP/1.1 429 Too Many Requests\r\nContent-Length: 17\r\n\r\n{\"message\":\"慢\"}"
                .as_bytes();
        let response = parse_response(raw).await.expect("parse");
        assert_eq!(response.status, 429);
        assert_eq!(response.body, "{\"message\":\"慢\"}".as_bytes());
    }

    #[tokio::test]
    async fn rejects_truncated_and_conflicting_lengths() {
        let truncated = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhi";
        assert!(parse_response(truncated).await.is_err());

        let conflict = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Length: 6\r\n\r\nhello";
        assert!(parse_response(conflict).await.is_err());

        let both =
            b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n";
        assert!(parse_response(both).await.is_err());
    }

    #[tokio::test]
    async fn accepts_identical_duplicate_content_length() {
        let raw = b"HTTP/1.1 200 OK\r\nContent-Length: 5, 5\r\n\r\nhello";
        let response = parse_response(raw).await.expect("parse");
        assert_eq!(response.body, b"hello");
    }

    #[tokio::test]
    async fn handles_informational_then_final_response() {
        let raw = b"HTTP/1.1 103 Early Hints\r\nLink: </x>\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
        let response = parse_response(raw).await.expect("parse");
        assert_eq!(response.status, 200);
        assert_eq!(response.body, b"ok");
    }

    #[tokio::test]
    async fn rejects_protocol_switch_and_folded_headers() {
        let switching = b"HTTP/1.1 101 Switching Protocols\r\n\r\n";
        assert!(parse_response(switching).await.is_err());

        let folded = b"HTTP/1.1 200 OK\r\nX-Test: a\r\n b\r\nContent-Length: 0\r\n\r\n";
        assert!(parse_response(folded).await.is_err());
    }

    #[tokio::test]
    async fn no_body_status_ignores_declared_length() {
        let raw = b"HTTP/1.1 304 Not Modified\r\nContent-Length: 10\r\n\r\n";
        let response = parse_response(raw).await.expect("parse");
        assert_eq!(response.status, 304);
        assert!(response.body.is_empty());
    }

    #[tokio::test]
    async fn rejects_header_injection() {
        assert!(validate_header("X-Ok", "value").is_ok());
        assert!(validate_header("X-Bad", "a\r\nInjected: 1").is_err());
        assert!(validate_header("X-Bad\n", "v").is_err());
        assert!(validate_header("", "v").is_err());
        assert!(validate_header("X:Bad", "v").is_err());
        assert!(validate_header("X-Bad", "a\0b").is_err());
    }

    #[tokio::test]
    async fn post_json_roundtrip_with_headers() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.expect("accept");
            let mut buf = Vec::new();
            let mut tmp = [0u8; 4096];
            loop {
                let n = socket.read(&mut tmp).await.expect("read");
                if n == 0 {
                    break;
                }
                buf.extend_from_slice(&tmp[..n]);
                if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    let head = String::from_utf8_lossy(&buf[..pos]).to_string();
                    let length: usize = head
                        .lines()
                        .find_map(|l| l.strip_prefix("Content-Length: "))
                        .and_then(|v| v.trim().parse().ok())
                        .unwrap_or(0);
                    while buf.len() < pos + 4 + length {
                        let n = socket.read(&mut tmp).await.expect("read body");
                        if n == 0 {
                            break;
                        }
                        buf.extend_from_slice(&tmp[..n]);
                    }
                    assert!(head.starts_with("POST /api/v1/passport/auth/login "));
                    assert!(head.contains("Authorization: mock-jwt"));
                    assert!(head.contains("Content-Type: application/json"));
                    let body = &buf[pos + 4..pos + 4 + length];
                    assert_eq!(body, br#"{"email":"a@b.c","password":"12345678"}"#);
                    break;
                }
            }
            let response = b"HTTP/1.1 200 OK\r\nContent-Length: 20\r\n\r\n{\"data\":{\"ok\":true}}";
            socket.write_all(response).await.expect("write");
        });
        let response = request(
            "POST",
            &format!("http://{addr}/api/v1/passport/auth/login"),
            &[
                ("Authorization".to_owned(), "mock-jwt".to_owned()),
                ("Content-Type".to_owned(), "application/json".to_owned()),
            ],
            Some(br#"{"email":"a@b.c","password":"12345678"}"#),
        )
        .await
        .expect("request");
        server.await.expect("server");
        assert_eq!(response.status, 200);
        assert_eq!(response.body, br#"{"data":{"ok":true}}"#);
    }

    #[test]
    fn resolve_location_absolute_and_relative() {
        assert_eq!(
            resolve_location("https://a.com/x", "https://b.com/y").expect("abs"),
            "https://b.com/y"
        );
        assert_eq!(
            resolve_location("https://a.com/x/y", "/z").expect("root"),
            "https://a.com/z"
        );
        assert_eq!(
            resolve_location("https://a.com/x/y", "z").expect("rel"),
            "https://a.com/x/z"
        );
        assert_eq!(
            resolve_location("https://a.com/x/y?old=1", "?new=2").expect("query"),
            "https://a.com/x/y?new=2"
        );
        assert_eq!(
            resolve_location("https://a.com/x/y", "../z").expect("dotdot"),
            "https://a.com/z"
        );
        assert!(resolve_location("https://a.com/x", "https://u:p@b.com/y").is_err());
    }

    #[tokio::test]
    async fn get_follows_redirect() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let server = tokio::spawn(async move {
            for i in 0..2 {
                let (mut socket, _) = listener.accept().await.expect("accept");
                let mut buf = Vec::new();
                let mut tmp = [0u8; 4096];
                loop {
                    let n = socket.read(&mut tmp).await.expect("read");
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                    if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                        break;
                    }
                }
                let head = String::from_utf8_lossy(&buf);
                let response = if i == 0 {
                    assert!(head.starts_with("GET /start "));
                    b"HTTP/1.1 302 Found\r\nLocation: /final\r\nContent-Length: 0\r\n\r\n".to_vec()
                } else {
                    assert!(head.starts_with("GET /final "));
                    b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\ndone".to_vec()
                };
                socket.write_all(&response).await.expect("write");
            }
        });
        let response = request("GET", &format!("http://{addr}/start"), &[], None)
            .await
            .expect("request");
        server.await.expect("server");
        assert_eq!(response.status, 200);
        assert_eq!(response.body, b"done");
    }

    #[tokio::test]
    async fn body_idle_timeout_applies() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.expect("accept");
            let mut tmp = [0u8; 4096];
            let _ = socket.read(&mut tmp).await;
            socket
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nh")
                .await
                .expect("write head");
            tokio::time::sleep(Duration::from_millis(300)).await;
        });
        let policy = FetchPolicy {
            max_body: 16,
            total_timeout: Duration::from_secs(1),
            connect_timeout: Duration::from_secs(1),
            tls_timeout: Duration::from_secs(1),
            head_timeout: Duration::from_secs(1),
            body_idle_timeout: Duration::from_millis(50),
            require_framing: false,
        };
        let result =
            super::request_with_policy("GET", &format!("http://{addr}/slow"), &[], None, policy)
                .await;
        assert!(result.is_err());
        server.await.expect("server");
    }

    #[tokio::test]
    async fn close_delimited_body_is_bounded_and_accepted_for_subscription() {
        let raw = b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nhello";
        let response = parse_response(raw).await.expect("parse");
        assert_eq!(response.body, b"hello");

        let policy = FetchPolicy {
            max_body: 4,
            total_timeout: Duration::from_secs(1),
            connect_timeout: Duration::from_secs(1),
            tls_timeout: Duration::from_secs(1),
            head_timeout: Duration::from_secs(1),
            body_idle_timeout: Duration::from_secs(1),
            require_framing: false,
        };
        assert!(parse_response_with(raw, policy).await.is_err());
    }

    #[tokio::test]
    async fn chunked_body_limit_is_cumulative() {
        let raw =
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n3\r\ndef\r\n0\r\n\r\n";
        let policy = FetchPolicy {
            max_body: 5,
            total_timeout: Duration::from_secs(1),
            connect_timeout: Duration::from_secs(1),
            tls_timeout: Duration::from_secs(1),
            head_timeout: Duration::from_secs(1),
            body_idle_timeout: Duration::from_secs(1),
            require_framing: false,
        };
        assert!(parse_response_with(raw, policy).await.is_err());
    }

    #[tokio::test]
    async fn doh_body_limit_boundary_and_overflow() {
        let policy = FetchPolicy {
            max_body: 65_535,
            total_timeout: Duration::from_secs(4),
            connect_timeout: Duration::from_secs(2),
            tls_timeout: Duration::from_secs(2),
            head_timeout: Duration::from_secs(2),
            body_idle_timeout: Duration::from_secs(2),
            require_framing: true,
        };
        let mut exact = b"HTTP/1.1 200 OK\r\nContent-Length: 65535\r\n\r\n".to_vec();
        exact.resize(exact.len() + 65_535, b'x');
        let response = parse_response_with(&exact, policy)
            .await
            .expect("exact boundary");
        assert_eq!(response.body.len(), 65_535);

        let mut over = b"HTTP/1.1 200 OK\r\nContent-Length: 65536\r\n\r\n".to_vec();
        over.resize(over.len() + 65_536, b'x');
        assert!(parse_response_with(&over, policy).await.is_err());
    }

    fn temp_path(name: &str) -> std::path::PathBuf {
        std::env::temp_dir().join(format!("mclash-fetch-{}-{name}.bin", std::process::id()))
    }

    #[tokio::test]
    async fn file_fetch_requires_framing_and_persists_body() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.expect("accept");
            let mut tmp = [0u8; 4096];
            let _ = socket.read(&mut tmp).await;
            socket
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello")
                .await
                .expect("write");
        });
        let path = temp_path("ok");
        let _ = tokio::fs::remove_file(&path).await;
        let written =
            fetch_to_file_with_policy(&format!("http://{addr}/geo"), FetchPolicy::GEO, &path)
                .await
                .expect("download");
        server.await.expect("server");
        assert_eq!(written, 5);
        assert_eq!(tokio::fs::read(&path).await.expect("read"), b"hello");
        let _ = tokio::fs::remove_file(&path).await;
    }

    #[tokio::test]
    async fn file_fetch_rejects_close_delimited_without_creating_file() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.expect("accept");
            let mut tmp = [0u8; 4096];
            let _ = socket.read(&mut tmp).await;
            socket
                .write_all(b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nhello")
                .await
                .expect("write");
        });
        let path = temp_path("noframing");
        let _ = tokio::fs::remove_file(&path).await;
        let result =
            fetch_to_file_with_policy(&format!("http://{addr}/geo"), FetchPolicy::GEO, &path).await;
        server.await.expect("server");
        assert!(result.is_err());
        assert!(!path.exists());
    }

    #[tokio::test]
    async fn cross_origin_redirect_strips_authorization() {
        let target = TcpListener::bind("127.0.0.1:0").await.expect("bind target");
        let target_addr = target.local_addr().expect("target addr");
        let target_server = tokio::spawn(async move {
            let (mut socket, _) = target.accept().await.expect("accept target");
            let mut buf = Vec::new();
            let mut tmp = [0u8; 4096];
            loop {
                let n = socket.read(&mut tmp).await.expect("read target");
                if n == 0 {
                    break;
                }
                buf.extend_from_slice(&tmp[..n]);
                if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    break;
                }
            }
            socket
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                .await
                .expect("write target");
            String::from_utf8_lossy(&buf).to_string()
        });

        let source = TcpListener::bind("127.0.0.1:0").await.expect("bind source");
        let source_addr = source.local_addr().expect("source addr");
        let source_server = tokio::spawn(async move {
            let (mut socket, _) = source.accept().await.expect("accept source");
            let mut tmp = [0u8; 4096];
            let _ = socket.read(&mut tmp).await;
            let response = format!(
                "HTTP/1.1 302 Found\r\nLocation: http://{target_addr}/final\r\nContent-Length: 0\r\n\r\n"
            );
            socket
                .write_all(response.as_bytes())
                .await
                .expect("write source");
        });

        let response = request(
            "GET",
            &format!("http://{source_addr}/start"),
            &[("Authorization".to_owned(), "secret".to_owned())],
            None,
        )
        .await
        .expect("request");
        source_server.await.expect("source server");
        let target_head = target_server.await.expect("target server");
        assert_eq!(response.status, 200);
        assert_eq!(response.body, b"ok");
        assert!(!target_head.to_ascii_lowercase().contains("authorization:"));
    }
}
