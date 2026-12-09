//! Android 接口配置：地址/路由/DNS 由 VpnService.Builder 负责，这里只提供栈参数。
//!
//! 栈内地址必须与 Kotlin 侧 `Builder.addAddress` 一致（10.99.0.1/32），
//! `any_ip` 让目标地址任意可达，TCP 回包以原目标地址为源。

use std::net::Ipv4Addr;

pub(crate) fn tun_ip_v4() -> Ipv4Addr {
    Ipv4Addr::new(10, 99, 0, 1)
}

/// 与 `Builder.setMtu` 保持一致；1500 是 Windows 实测最优值（见 netcfg.rs 注释）。
pub(crate) fn mtu() -> usize {
    1500
}
