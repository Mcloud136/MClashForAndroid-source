//! RFC 8305 风格的 IPv4/IPv6 地址竞速；域名解析仍由操作系统完成。

use std::{
    future::Future,
    net::{IpAddr, SocketAddr},
    time::Duration,
};

use anyhow::{Context, Result};
use futures::{FutureExt, StreamExt, future::BoxFuture, stream::FuturesUnordered};
use tokio::net::TcpStream;

/// Happy Eyeballs 可调参数。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HappyEyeballsConfig {
    pub resolution_delay: Duration,
    pub attempt_delay: Duration,
    pub minimum_attempt_delay: Duration,
    pub maximum_attempt_delay: Duration,
    pub first_address_family_count: usize,
}

impl Default for HappyEyeballsConfig {
    fn default() -> Self {
        Self {
            resolution_delay: Duration::from_millis(50),
            attempt_delay: Duration::from_millis(250),
            minimum_attempt_delay: Duration::from_millis(100),
            maximum_attempt_delay: Duration::from_secs(2),
            first_address_family_count: 1,
        }
    }
}

/// 保持各地址族内的 OS/RFC 6724 顺序，并交错地址族。
#[must_use]
pub fn interleave_addresses(
    addresses: &[SocketAddr],
    first_family_count: usize,
) -> Vec<SocketAddr> {
    let Some(first_address) = addresses.first() else {
        return Vec::new();
    };
    let first_family = first_address.ip().is_ipv4();
    let mut first = addresses
        .iter()
        .copied()
        .filter(|address| address.ip().is_ipv4() == first_family);
    let other = addresses
        .iter()
        .copied()
        .filter(|address| address.ip().is_ipv4() != first_family);
    let mut ordered = Vec::with_capacity(addresses.len());
    for _ in 0..first_family_count.max(1) {
        if let Some(address) = first.next() {
            ordered.push(address);
        }
    }
    for address in other {
        ordered.push(address);
        if let Some(address) = first.next() {
            ordered.push(address);
        }
    }
    ordered.extend(first);
    ordered
}

/// 对地址执行有界竞速；成功时丢弃未完成 future，从而取消其他连接任务。
///
/// # Errors
///
/// 所有候选地址均连接失败时返回最后一个错误。
pub async fn race_addresses<F, Fut>(
    addresses: &[SocketAddr],
    config: HappyEyeballsConfig,
    mut connect: F,
) -> std::io::Result<(TcpStream, SocketAddr)>
where
    F: FnMut(SocketAddr) -> Fut,
    Fut: Future<Output = std::io::Result<TcpStream>> + Send + 'static,
{
    let ordered = interleave_addresses(addresses, config.first_address_family_count);
    let Some((first, rest)) = ordered.split_first() else {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "no candidate addresses",
        ));
    };
    let mut pending: FuturesUnordered<
        BoxFuture<'static, (SocketAddr, std::io::Result<TcpStream>)>,
    > = FuturesUnordered::new();
    let first_address = *first;
    pending.push(
        connect(first_address)
            .map(move |result| (first_address, result))
            .boxed(),
    );
    let mut next = 0;
    let mut last_started = *first;
    let mut last_error = None;
    loop {
        if pending.is_empty() && next == rest.len() {
            return Err(last_error.unwrap_or_else(|| std::io::Error::other("all addresses failed")));
        }
        let delay = if next < rest.len() {
            let family_changed = rest[next].ip().is_ipv4() != last_started.ip().is_ipv4();
            let base = if family_changed {
                config.resolution_delay
            } else {
                config.attempt_delay
            };
            Some(base.clamp(config.minimum_attempt_delay, config.maximum_attempt_delay))
        } else {
            None
        };
        tokio::select! {
            result = pending.next(), if !pending.is_empty() => {
                let Some((address, result)) = result else {
                    continue;
                };
                match result {
                    Ok(stream) => return Ok((stream, address)),
                    Err(error) => last_error = Some(error),
                }
            }
            () = async {
                if let Some(delay) = delay {
                    tokio::time::sleep(delay).await;
                } else {
                    std::future::pending::<()>().await;
                }
            }, if next < rest.len() => {
                let address = rest[next];
                pending.push(connect(address).map(move |result| (address, result)).boxed());
                last_started = address;
                next += 1;
            }
        }
    }
}

/// 连接单个候选地址（统一走 net_bind：接口绑定与 Android protect）。
pub async fn connect_address(address: SocketAddr) -> std::io::Result<TcpStream> {
    crate::net_bind::connect(address).await
}

/// 便捷竞速入口。
///
/// # Errors
///
/// 所有候选地址均失败时返回错误。
pub async fn connect(
    addresses: &[SocketAddr],
    config: HappyEyeballsConfig,
) -> Result<(TcpStream, SocketAddr)> {
    race_addresses(addresses, config, connect_address)
        .await
        .context("happy eyeballs connect")
}

/// 地址族固定枚举，供指标使用。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AddressFamily {
    V4,
    V6,
}

impl From<IpAddr> for AddressFamily {
    fn from(ip: IpAddr) -> Self {
        match ip {
            IpAddr::V4(_) => Self::V4,
            IpAddr::V6(_) => Self::V6,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    };

    #[test]
    fn defaults_match_rfc8305_starting_point() {
        let config = HappyEyeballsConfig::default();
        assert_eq!(config.resolution_delay, Duration::from_millis(50));
        assert_eq!(config.attempt_delay, Duration::from_millis(250));
        assert_eq!(config.minimum_attempt_delay, Duration::from_millis(100));
        assert_eq!(config.maximum_attempt_delay, Duration::from_secs(2));
        assert_eq!(config.first_address_family_count, 1);
    }

    #[test]
    fn interleaves_families_without_reordering_within_family() {
        let v6: SocketAddr = "[2001:db8::1]:443".parse().expect("v6");
        let v6_second: SocketAddr = "[2001:db8::2]:443".parse().expect("v6");
        let v4: SocketAddr = "192.0.2.1:443".parse().expect("v4");
        let ordered = interleave_addresses(&[v6, v6_second, v4], 1);
        assert_eq!(ordered, vec![v6, v4, v6_second]);
    }

    struct CancellationFlag(Arc<AtomicBool>);

    impl Drop for CancellationFlag {
        fn drop(&mut self) {
            self.0.store(true, Ordering::SeqCst);
        }
    }

    #[tokio::test]
    async fn success_cancels_losing_attempts() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let winner = listener.local_addr().expect("winner");
        let loser: SocketAddr = "[2001:db8::1]:443".parse().expect("v6");
        let cancelled = Arc::new(AtomicBool::new(false));
        let config = HappyEyeballsConfig {
            resolution_delay: Duration::from_millis(1),
            minimum_attempt_delay: Duration::from_millis(1),
            ..HappyEyeballsConfig::default()
        };
        let (_, address) = race_addresses(&[winner, loser], config, |address| {
            let flag = Arc::clone(&cancelled);
            async move {
                if address == winner {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                    TcpStream::connect(address).await
                } else {
                    let _guard = CancellationFlag(flag);
                    futures::future::pending().await
                }
            }
        })
        .await
        .expect("winner");
        assert_eq!(address, winner);
        assert!(cancelled.load(Ordering::SeqCst));
    }
}
