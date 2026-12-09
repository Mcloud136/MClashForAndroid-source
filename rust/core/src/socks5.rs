//! 最小 SOCKS5 服务端（CONNECT / UDP ASSOCIATE）。
//!
//! 只实现 PoC 需要的最小子集：无认证、CONNECT、UDP ASSOCIATE、
//! IPv4 / 域名 / IPv6 目标。BIND 明确不支持。

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

use anyhow::{Context, Result, bail};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::{
    context::AppContext, dns::FakeIp, metrics, relay, rules::Target as RuleTarget, tracker, udp,
};

/// SOCKS5 目标地址。
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum TargetAddr {
    Ip(IpAddr),
    Domain(String),
}

/// SOCKS5 目标（地址 + 端口）。
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Target {
    pub addr: TargetAddr,
    pub port: u16,
}

pub(crate) const SOCKS5_VERSION: u8 = 0x05;
pub(crate) const SOCKS5_NO_AUTH: u8 = 0x00;
const SOCKS5_CMD_CONNECT: u8 = 0x01;
const SOCKS5_CMD_UDP_ASSOCIATE: u8 = 0x03;
pub(crate) const ATYP_IPV4: u8 = 0x01;
pub(crate) const ATYP_DOMAIN: u8 = 0x03;
pub(crate) const ATYP_IPV6: u8 = 0x04;
pub(crate) const REP_SUCCEEDED: u8 = 0x00;
const REP_GENERAL_FAILURE: u8 = 0x01;

/// 处理一条 SOCKS5 连接。
pub async fn serve(mut stream: TcpStream, context: Arc<AppContext>) -> Result<()> {
    let _active = metrics::on_accept(&context.metrics);
    stream.set_nodelay(true).context("set nodelay")?;
    handshake(&mut stream).await?;
    let (command, mut target) = read_request(&mut stream).await?;
    if command == SOCKS5_CMD_UDP_ASSOCIATE {
        return udp::serve_associate(stream, context).await;
    }
    let mut rule_target = resolve_fake_ip(&mut target, &context.fakeip);
    // 嗅探：仅当目标是 IP（fake-ip 没反查到域名）时，peek 首包还原域名。
    // 已有域名的目标无需嗅探。peek 不消费字节，首包仍原样转发。
    if matches!(rule_target, RuleTarget::Ip(_)) {
        let sniffer = context.sniffer_config();
        if sniffer.enable
            && let Some(protocol) = sniffer.protocol_for_port(target.port)
            && let Some(domain) = peek_and_sniff(&mut stream, protocol).await
        {
            tracing::debug!(%domain, "sniffer restored domain from first packet");
            if sniffer.override_destination {
                target.addr = TargetAddr::Domain(domain.clone());
            }
            rule_target = RuleTarget::Domain(domain);
        }
    }
    let Some(dialed) = crate::dial::dial_only(&context, &mut target, &rule_target).await? else {
        stream.write_all(&failure_reply()).await?;
        return Ok(());
    };
    let crate::dial::Dialed {
        plain,
        pumps,
        chain,
        rule_line,
    } = dialed;

    // 登记活跃连接（host/链路/规则），字节经计数流实时累加，结束自动移除。
    let host = match &target.addr {
        TargetAddr::Domain(d) => format!("{d}:{}", target.port),
        TargetAddr::Ip(ip) => format!("{ip}:{}", target.port),
    };
    let (id, up, down, close) =
        context
            .tracker
            .register(host.clone(), chain.clone(), rule_line.clone());
    // 推送 request 事件（FlClash 请求页 / 实时连接表）。
    context.emit(
        "request",
        tracker::tracker_request_json(id, &host, &chain, &rule_line, 0, 0),
    );
    let _conn_guard = tracker::ConnGuard::new(Arc::clone(&context.tracker), id);
    let mut counted = tracker::CountedStream::new(stream, up, down);

    counted_success_reply(&mut counted).await?;

    let result = relay::bidirectional(counted, plain, &context.metrics, &close).await;
    for pump in pumps {
        pump.abort();
    }
    result
}

/// 经计数流发送成功响应（计入上行字节）。
async fn counted_success_reply<S: tokio::io::AsyncWrite + Unpin>(s: &mut S) -> Result<()> {
    s.write_all(&success_reply()).await?;
    s.flush().await?;
    Ok(())
}

async fn handshake(stream: &mut TcpStream) -> Result<()> {
    let mut head = [0u8; 2];
    stream
        .read_exact(&mut head)
        .await
        .context("read socks5 greeting")?;
    if head[0] != SOCKS5_VERSION {
        bail!("unsupported socks version {}", head[0]);
    }
    let mut methods = vec![0u8; usize::from(head[1])];
    stream
        .read_exact(&mut methods)
        .await
        .context("read socks5 methods")?;
    if !methods.contains(&SOCKS5_NO_AUTH) {
        bail!("socks5 client does not offer no-auth");
    }
    stream
        .write_all(&[SOCKS5_VERSION, SOCKS5_NO_AUTH])
        .await
        .context("write socks5 method")?;
    Ok(())
}

async fn read_request(stream: &mut TcpStream) -> Result<(u8, Target)> {
    let mut head = [0u8; 4];
    stream
        .read_exact(&mut head)
        .await
        .context("read socks5 request")?;
    if head[0] != SOCKS5_VERSION {
        bail!("unsupported socks version {}", head[0]);
    }
    if head[1] != SOCKS5_CMD_CONNECT && head[1] != SOCKS5_CMD_UDP_ASSOCIATE {
        bail!("unsupported socks5 command {}", head[1]);
    }
    let addr = read_addr(stream, head[3]).await?;
    let mut port = [0u8; 2];
    stream
        .read_exact(&mut port)
        .await
        .context("read socks5 port")?;
    Ok((
        head[1],
        Target {
            addr,
            port: u16::from_be_bytes(port),
        },
    ))
}

async fn read_addr(stream: &mut TcpStream, atyp: u8) -> Result<TargetAddr> {
    match atyp {
        ATYP_IPV4 => {
            let mut octets = [0u8; 4];
            stream
                .read_exact(&mut octets)
                .await
                .context("read socks5 ipv4")?;
            Ok(TargetAddr::Ip(IpAddr::V4(Ipv4Addr::from(octets))))
        }
        ATYP_DOMAIN => {
            let mut len = [0u8; 1];
            stream
                .read_exact(&mut len)
                .await
                .context("read socks5 domain length")?;
            let mut domain = vec![0u8; usize::from(len[0])];
            stream
                .read_exact(&mut domain)
                .await
                .context("read socks5 domain")?;
            let domain = String::from_utf8(domain).context("socks5 domain is not utf-8")?;
            Ok(TargetAddr::Domain(domain))
        }
        ATYP_IPV6 => {
            let mut octets = [0u8; 16];
            stream
                .read_exact(&mut octets)
                .await
                .context("read socks5 ipv6")?;
            Ok(TargetAddr::Ip(IpAddr::V6(Ipv6Addr::from(octets))))
        }
        other => bail!("unsupported socks5 address type {other}"),
    }
}

pub(crate) fn rule_target(target: &Target) -> RuleTarget {
    match &target.addr {
        TargetAddr::Domain(domain) => RuleTarget::Domain(domain.to_ascii_lowercase()),
        TargetAddr::Ip(ip) => RuleTarget::Ip(*ip),
    }
}

/// peek 首包并嗅探域名（不消费字节，首包仍会被后续 relay 读到）。
///
/// 最多 peek 16KB（TLS ClientHello 上限）；超时 2s 防慢客户端阻塞。
/// 嗅不出或读失败返回 None，调用方按原 IP 目标继续。
async fn peek_and_sniff(
    stream: &mut TcpStream,
    protocol: crate::sniffer::Protocol,
) -> Option<String> {
    let mut buf = vec![0u8; 16 * 1024];
    let n = tokio::time::timeout(std::time::Duration::from_secs(2), stream.peek(&mut buf))
        .await
        .ok()?
        .ok()?;
    crate::sniffer::sniff(protocol, &buf[..n])
}

/// fake-ip 目标还原成域名：既让域名规则（`GEOSITE`）生效，也保证节点侧
/// 按域名解析（`ATYP=DOMAIN`），避免客户端本地解析。
pub(crate) fn resolve_fake_ip(target: &mut Target, fakeip: &FakeIp) -> RuleTarget {
    let candidate = match &target.addr {
        TargetAddr::Ip(IpAddr::V4(ip)) => Some(*ip),
        _ => None,
    };
    if let Some(ip) = candidate
        && let Some(domain) = fakeip.lookup(ip)
    {
        tracing::debug!(%ip, %domain, "fake-ip resolved");
        target.addr = TargetAddr::Domain(domain.clone());
        return RuleTarget::Domain(domain);
    }
    rule_target(target)
}

/// 路由决策点的 DNS 查询记录（FlClash DNS 查询页）。
///
/// 系统代理模式下应用把域名直接交给代理、本地不产生真实 DNS 查询，
/// 故在此合成查询记录：代理目标由节点侧解析（initiator=proxy）；
/// 直连目标经系统上游真实解析一次以填充 answers（initiator=direct）。
pub(crate) async fn emit_dns_query(context: Arc<AppContext>, domain: String, chain: String) {
    let started = std::time::Instant::now();
    if chain == "DIRECT" {
        let result = context.resolver().resolve_a(&domain).await;
        context.emit(
            "dns",
            crate::dns::dns_query_json(
                &domain,
                "A",
                "direct",
                &result.upstream,
                result.cached,
                (&result.answers, result.rcode),
                &result.error,
                started.elapsed().as_millis() as u64,
            ),
        );
    } else {
        context.emit(
            "dns",
            crate::dns::dns_query_json(
                &domain,
                "A",
                "proxy",
                &chain,
                true,
                (&[], "NOERROR"),
                "",
                0,
            ),
        );
    }
}

fn success_reply() -> [u8; 10] {
    // VER REP RSV ATYP=IPv4 BND.ADDR=0.0.0.0 BND.PORT=0
    [
        SOCKS5_VERSION,
        REP_SUCCEEDED,
        0x00,
        ATYP_IPV4,
        0,
        0,
        0,
        0,
        0,
        0,
    ]
}

fn failure_reply() -> [u8; 10] {
    [
        SOCKS5_VERSION,
        REP_GENERAL_FAILURE,
        0x00,
        ATYP_IPV4,
        0,
        0,
        0,
        0,
        0,
        0,
    ]
}
