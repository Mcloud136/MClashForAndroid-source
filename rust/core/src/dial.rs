//! 共享转发链路：fake-ip 还原 → 嗅探 → 路由 → 出站 → tracker → 全双工 relay。
//! SOCKS5 与 TUN 共用，保证两条入口行为一致。

#[cfg(windows)]
use std::net::IpAddr;
use std::sync::Arc;

use anyhow::Result;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};

use crate::{
    context::AppContext,
    outbound, relay,
    router::Route,
    rules::Target as RuleTarget,
    socks5::{Target, TargetAddr, resolve_fake_ip},
    tracker,
};

/// 路由决策＋出站建连（不含 tracker/relay），供入口各自包装计数与响应。
/// Reject 返回 Ok(None)。
pub(crate) struct Dialed {
    pub plain: Box<dyn outbound::AsyncReadWrite>,
    pub pumps: Vec<outbound::PumpHandle>,
    pub chain: String,
    pub rule_line: String,
}

pub(crate) async fn dial_only(
    context: &Arc<AppContext>,
    target: &mut Target,
    rule_target: &RuleTarget,
) -> Result<Option<Dialed>> {
    let (route, rule_line) = context.router().route_with_rule(rule_target)?;
    let chain = chain_of(&route);
    if let TargetAddr::Domain(domain) = &target.addr {
        tokio::spawn(crate::socks5::emit_dns_query(
            Arc::clone(context),
            domain.clone(),
            chain.clone(),
        ));
    }
    let connected = match route {
        Route::Proxy(proxy) => {
            tracing::debug!(dest = ?rule_target, proxy = %proxy.name, "dial route");
            Some(
                outbound::connect_proxy_with_budget_and_metrics(
                    &proxy,
                    target,
                    outbound::CONNECT_TIMEOUT,
                    Arc::clone(&context.metrics),
                )
                .await?,
            )
        }
        Route::Direct => {
            tracing::debug!(dest = ?rule_target, "dial direct");
            #[cfg(windows)]
            let dial_target = tun_dial_map(target).unwrap_or_else(|| target.clone());
            #[cfg(not(windows))]
            let dial_target = target.clone();
            Some((
                outbound::connect_direct_with_metrics(
                    &dial_target,
                    &context.resolver(),
                    Arc::clone(&context.metrics),
                )
                .await?,
                Vec::new(),
            ))
        }
        Route::Reject => {
            tracing::debug!(dest = ?rule_target, "dial reject");
            None
        }
    };
    Ok(connected.map(|(plain, pumps)| Dialed {
        plain,
        pumps,
        chain,
        rule_line,
    }))
}

pub(crate) fn chain_of(route: &Route) -> String {
    match route {
        Route::Proxy(p) => p.name.clone(),
        Route::Direct => "DIRECT".to_owned(),
        Route::Reject => "REJECT".to_owned(),
    }
}

/// TUN 入口：首包窥视由调用方提供（栈缓冲），其余与 SOCKS5 同链路。
/// 仅 Windows/TUN 使用；Linux 构建仍编译但允许未使用。
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) async fn relay_with_target<L>(
    context: Arc<AppContext>,
    local: L,
    mut target: Target,
    initial: &[u8],
) -> Result<()>
where
    L: AsyncRead + AsyncWrite + Unpin,
{
    let mut rule_target = resolve_fake_ip(&mut target, &context.fakeip);
    if matches!(rule_target, RuleTarget::Ip(_)) {
        let sniffer = context.sniffer_config();
        if sniffer.enable
            && let Some(protocol) = sniffer.protocol_for_port(target.port)
            && let Some(domain) = crate::sniffer::sniff(protocol, initial)
        {
            tracing::debug!(%domain, "sniffer restored domain from first packet");
            if sniffer.override_destination {
                target.addr = TargetAddr::Domain(domain.clone());
            }
            rule_target = RuleTarget::Domain(domain);
        }
    }
    let Some(dialed) = dial_only(&context, &mut target, &rule_target).await? else {
        return Ok(());
    };
    let crate::dial::Dialed {
        mut plain,
        pumps,
        chain,
        rule_line,
    } = dialed;
    if !initial.is_empty()
        && let Err(e) = plain.write_all(initial).await
    {
        for pump in pumps {
            pump.abort();
        }
        return Err(e.into());
    }
    let host = match &target.addr {
        TargetAddr::Domain(d) => format!("{d}:{}", target.port),
        TargetAddr::Ip(ip) => format!("{ip}:{}", target.port),
    };
    let (id, up, down, close) =
        context
            .tracker
            .register(host.clone(), chain.clone(), rule_line.clone());
    context.emit(
        "request",
        tracker::tracker_request_json(id, &host, &chain, &rule_line, 0, 0),
    );
    let _conn_guard = tracker::ConnGuard::new(Arc::clone(&context.tracker), id);
    let counted = tracker::CountedStream::new(local, up, down);
    let result = relay::bidirectional(counted, plain, &context.metrics, &close).await;
    for pump in pumps {
        pump.abort();
    }
    result
}

/// 测试专用拨号映射（TUN_BENCH_DIAL_MAP="203.0.113.5:19100=127.0.0.1:19100"）。
#[cfg(windows)]
fn tun_dial_map(target: &Target) -> Option<Target> {
    let map = std::env::var("MCLASH_TUN_DIAL_MAP").ok()?;
    for pair in map.split(',') {
        let Some((from, to)) = pair.split_once('=') else {
            continue;
        };
        if parse_target(from).is_some_and(|want| want == *target) {
            return parse_target(to);
        }
    }
    None
}

#[cfg(windows)]
fn parse_target(text: &str) -> Option<Target> {
    let (host, port) = text.rsplit_once(':')?;
    let port = port.parse().ok()?;
    let addr = match host.parse::<IpAddr>() {
        Ok(ip) => TargetAddr::Ip(ip),
        Err(_) => TargetAddr::Domain(host.to_owned()),
    };
    Some(Target { addr, port })
}
