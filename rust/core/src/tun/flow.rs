//! TUN 流量入口：TCP 经共享 dial 链路；UDP 经共享会话层；DNS 走 fake-ip 服务。

use std::net::SocketAddr;
use std::sync::Arc;

use crate::context::AppContext;
use crate::dns::DnsServer;
use crate::socks5::{Target, TargetAddr};
use crate::udp::{Sink, dispatch};

use super::stack::{Injector, TcpStream, UdpDatagram};

pub(super) type UdpSessions = Arc<crate::udp::Sessions>;

#[derive(Clone)]
struct TunSink {
    injector: Injector,
    client: SocketAddr,
    server: SocketAddr,
}

impl Sink for TunSink {
    async fn deliver(&self, payload: &[u8]) {
        let _ = self
            .injector
            .send_udp(self.server, self.client, payload)
            .await;
    }
}

/// TCP：仅当目标无法反查 fake-ip（真实 IP）且嗅探对该端口启用时，短窥视首包
/// （≤250ms）供还原域名；否则立即拨号，避免 server-first 协议被白白延迟。
/// **不因首包迟到而丢弃连接**。
pub(super) async fn handle_tcp(context: Arc<AppContext>, mut stream: TcpStream) {
    use tokio::io::AsyncReadExt;
    let dst = stream.dst();
    let target = Target {
        addr: TargetAddr::Ip(dst.ip()),
        port: dst.port(),
    };
    if is_tun_subnet(target.addr.clone()) {
        // 目标落在 TUN 自身网段：拒绝，防止拨号再次进入 TUN 形成递归。
        return;
    }
    let sniffer = context.sniffer_config();
    let fake_hit = match dst.ip() {
        std::net::IpAddr::V4(ip) => context.fakeip.lookup(ip).is_some(),
        std::net::IpAddr::V6(_) => false,
    };
    let needs_peek = sniffer.enable && sniffer.protocol_for_port(dst.port()).is_some() && !fake_hit;
    let first = if needs_peek {
        let mut buf = vec![0u8; 16 * 1024];
        let n = match tokio::time::timeout(
            std::time::Duration::from_millis(250),
            stream.read(&mut buf),
        )
        .await
        {
            Ok(Ok(n)) if n > 0 => n,
            Ok(_) | Err(_) => 0,
        };
        buf.truncate(n);
        buf
    } else {
        Vec::new()
    };
    tracing::debug!(id = stream.id(), dst = %dst, n = first.len(), "tun tcp accepted");
    if let Err(e) = crate::dial::relay_with_target(context, stream, target, &first).await {
        // 客户端 RST 拆除常态也会走到这里，逐连接输出只归 TRACE。
        // 用 {e:#} 输出完整错误链（anyhow 顶层 context 会掩盖 OS 错误码）。
        tracing::debug!(error = %format!("{e:#}"), "tun tcp relay failed");
        if super::trace_on() {
            eprintln!("[tun] tcp relay error: {e:#}");
        }
    }
}

/// UDP：53 端口走 fake-ip DNS；其余走共享会话层（回包经 Injector 注入）。
pub(super) async fn handle_udp(
    context: Arc<AppContext>,
    injector: Injector,
    dns: Arc<DnsServer>,
    sessions: UdpSessions,
    dgram: UdpDatagram,
) {
    if dgram.dst.port() == 53 {
        if let Some(resp) = dns.handle(&dgram.data).await {
            let _ = injector.send_udp(dgram.dst, dgram.src, &resp).await;
        }
        return;
    }
    let target = Target {
        addr: TargetAddr::Ip(dgram.dst.ip()),
        port: dgram.dst.port(),
    };
    let sink = TunSink {
        injector,
        client: dgram.src,
        server: dgram.dst,
    };
    if let Err(e) = dispatch(
        context,
        sessions,
        Some(dgram.src),
        target,
        &dgram.data,
        sink,
    )
    .await
    {
        tracing::debug!(%e, "tun udp dispatch failed");
    }
}

pub(super) fn new_sessions() -> UdpSessions {
    crate::udp::Sessions::new()
}

/// 目标是否落在 TUN 自身 /24（防拨号递归）。
fn is_tun_subnet(addr: crate::socks5::TargetAddr) -> bool {
    let crate::socks5::TargetAddr::Ip(std::net::IpAddr::V4(ip)) = addr else {
        return false;
    };
    let tun = super::netcfg::tun_ip_v4();
    ip.octets()[..3] == tun.octets()[..3]
}
