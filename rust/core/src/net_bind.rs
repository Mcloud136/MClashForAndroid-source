//! 出站绑定物理网卡（TUN 防回环）。
//!
//! Windows 用 `IP_UNICAST_IF` 强制内核自身的出站 socket 走物理网卡，
//! 避免 auto-route 期间代理/直连流量重新进入 TUN 形成环路。
//! 本模块是全项目第三处（也是最后一处）documented unsafe 豁免：
//! 仅对刚创建的本进程 socket 调用 setsockopt，外加经 IP Helper 只读查询
//! 物理网卡的 IPv4 源地址（`GetUnicastIpAddressTable` / `FreeMibTable`）。
//! 每个 unsafe 块都带 `// SAFETY:` 说明，不涉及写系统状态之外的任何内存操作。

use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU32, Ordering};

static IF_INDEX: AtomicU32 = AtomicU32::new(0);
/// 节点域名 → 真实 IPv4（TUN 启动前用真实解析器预热，避免 OS 解析拿到 fake-ip）。
static HOST_OVERRIDES: std::sync::LazyLock<
    std::sync::Mutex<std::collections::HashMap<String, Vec<std::net::Ipv4Addr>>>,
> = std::sync::LazyLock::new(|| std::sync::Mutex::new(std::collections::HashMap::new()));
/// 物理出口的 IPv4 源地址（TUN 模式拨号时绑定，配合 IP_UNICAST_IF 才能
/// 让 TCP 真正走物理网卡：仅设接口选项时源地址仍可能选中 TUN 地址而被丢弃）。
static PHYS_V4: std::sync::Mutex<Option<std::net::Ipv4Addr>> = std::sync::Mutex::new(None);

/// Android：VpnService `protect(fd)` 桥。CLI/未进入 VPN 时未安装，返回 None。
#[cfg(target_os = "android")]
mod android_protect {
    use std::sync::{Arc, OnceLock};

    pub type Protector = dyn Fn(i32) -> bool + Send + Sync;

    static PROTECT: OnceLock<Arc<Protector>> = OnceLock::new();

    pub fn set(protector: Arc<Protector>) {
        let _ = PROTECT.set(protector);
    }

    pub(crate) fn call(fd: i32) -> Option<bool> {
        PROTECT.get().map(|protector| protector(fd))
    }
}

#[cfg(target_os = "android")]
pub use android_protect::{
    Protector as AndroidSocketProtector, set as set_android_socket_protector,
};

/// `None`（未进入 VPN）视为放行；显式 false 是 VpnService 拒绝保护，必须失败关闭。
#[cfg(target_os = "android")]
fn protect_fd(fd: i32) -> io::Result<()> {
    match android_protect::call(fd) {
        Some(true) | None => Ok(()),
        Some(false) => Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "socket protect rejected",
        )),
    }
}

pub fn set_interface(index: u32) {
    IF_INDEX.store(index, Ordering::Release);
    let ip = physical_ip(index);
    *PHYS_V4.lock().unwrap_or_else(|e| e.into_inner()) = ip;
    if ip.is_none() {
        // 接口无有效 IPv4（断开/无地址）：宁可关闭防回环绑定，也不要绑到链路本地
        // 地址导致所有出站 10065。此时仍保留 IP_UNICAST_IF（对节点 /32 生效）。
        //
        // 但必须重试：本函数只由 `network.changed` 触发，而 Wi-Fi 重连的
        // 「网卡已 up、DHCP 未完成」窗口有 1–3 s——事件正好落在窗口里就会把
        // 绑定永久定格成「有接口、无源地址」，直到下一次网络变化才可能恢复。
        tracing::warn!(
            index,
            "physical interface has no usable ipv4; scheduling retry"
        );
        spawn_ipv4_retry(index);
    }
}

/// 后台重试获取物理出口 IPv4（1s / 3s / 9s，拿到即停）。
///
/// 每次唤醒都确认 `IF_INDEX` 仍是同一个接口，避免旧事件的重试覆盖新接口的绑定。
fn spawn_ipv4_retry(index: u32) {
    std::thread::spawn(move || {
        for delay_secs in [1u64, 3, 9] {
            std::thread::sleep(std::time::Duration::from_secs(delay_secs));
            if interface() != index {
                return;
            }
            if let Some(ip) = physical_ip(index) {
                if interface() == index {
                    *PHYS_V4.lock().unwrap_or_else(|e| e.into_inner()) = Some(ip);
                }
                tracing::info!(index, %ip, "physical egress ipv4 recovered after retry");
                return;
            }
        }
        tracing::warn!(index, "physical egress still has no ipv4 after retries");
    });
}

/// 物理网卡 IPv4 源地址：Windows 走 IP Helper（旧实现起 PowerShell 实测 1900ms）。
#[cfg(windows)]
fn physical_ip(index: u32) -> Option<std::net::Ipv4Addr> {
    let started = std::time::Instant::now();
    match physical_ip_via_iphelper(index) {
        // 查表成功但可能确实没有可用地址（断开/只有链路本地）：不要再起子进程，
        // 把 None 交给调用方告警；找到与否都记一条，便于实测对照耗时。
        Ok(ip) => {
            // 语义约定：`ms=` 只给 mod.rs 的 stage 行（累计）；这里的阶段耗时
            // 一律 `dur_ms=`，避免解析器把两种语义混算。
            tracing::info!(
                dur_ms = started.elapsed().as_millis() as u64,
                index,
                found = ip.is_some(),
                "tun: physical ip via iphelper"
            );
            ip
        }
        Err(()) => {
            tracing::warn!(
                index,
                "tun: iphelper query failed; falling back to powershell"
            );
            physical_ip_via_powershell(index)
        }
    }
}

#[cfg(not(windows))]
fn physical_ip(index: u32) -> Option<std::net::Ipv4Addr> {
    physical_ip_via_powershell(index)
}

/// 指定接口上是否有可作源地址的 IPv4。
///
/// 默认出口探测（netcfg）复用同一份扫描，避免两处各写一遍
/// `GetUnicastIpAddressTable` 与链路本地过滤。
#[cfg(windows)]
pub(crate) fn has_usable_ipv4(index: u32) -> bool {
    matches!(physical_ip_via_iphelper(index), Ok(Some(_)))
}

#[cfg(not(windows))]
#[allow(dead_code)]
pub(crate) fn has_usable_ipv4(_index: u32) -> bool {
    false
}

/// 只接受能当源地址用的物理 IPv4：链路本地 169.254/16、环回、0.0.0.0 都会让
/// 出站直接失败（10065/10049），必须排除。
#[cfg(windows)]
fn is_usable_phys_ip(ip: std::net::Ipv4Addr) -> bool {
    let o = ip.octets();
    !ip.is_loopback() && !ip.is_unspecified() && !(o[0] == 169 && o[1] == 254)
}

/// 经 `GetUnicastIpAddressTable(AF_INET)` 查指定接口的 IPv4。
///
/// `Ok(None)` = 查询成功但没有可用地址；`Err(())` = 查询本身失败（调用方回落）。
#[cfg(windows)]
#[allow(unsafe_code)]
fn physical_ip_via_iphelper(index: u32) -> Result<Option<std::net::Ipv4Addr>, ()> {
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        FreeMibTable, GetUnicastIpAddressTable, MIB_UNICASTIPADDRESS_TABLE,
    };
    use windows_sys::Win32::Networking::WinSock::{AF_INET, NldsPreferred};

    let mut table: *mut MIB_UNICASTIPADDRESS_TABLE = std::ptr::null_mut();
    // SAFETY: 输出指针指向本栈帧的局部变量；成功时系统分配表内存，由下方
    // FreeMibTable 成对释放，期间不跨线程共享该指针。
    let rc = unsafe { GetUnicastIpAddressTable(AF_INET, &mut table) };
    if rc != 0 || table.is_null() {
        return Err(());
    }
    // SAFETY: 表头声明 Table 为长度 1 的定长数组（Win32 的柔性数组写法），
    // 实际后面紧跟 NumEntries 个行结构；范围由系统分配时保证。
    let rows = unsafe {
        std::slice::from_raw_parts((*table).Table.as_ptr(), (*table).NumEntries as usize)
    };
    let mut found = None;
    for row in rows {
        if row.InterfaceIndex != index {
            continue;
        }
        if row.DadState != NldsPreferred {
            // IPv4 的 DAD 状态在正常网卡上恒为 Preferred；非 Preferred 说明地址
            // 还在探测或已弃用。跳过但留痕——实测出现「no usable ipv4」时这是
            // 第一现场（旧 PowerShell 版本用 AddressState 过滤，语义一致）。
            tracing::debug!(
                index,
                dad = row.DadState,
                "skip unicast ipv4 (not preferred)"
            );
            continue;
        }
        // SAFETY: 查询已用 AF_INET 过滤，union 中有效的就是 Ipv4 成员；
        // 直接取 4 个字节，避免 S_addr 的主机/网络字节序歧义。
        let b = unsafe { row.Address.Ipv4.sin_addr.S_un.S_un_b };
        let ip = std::net::Ipv4Addr::new(b.s_b1, b.s_b2, b.s_b3, b.s_b4);
        if is_usable_phys_ip(ip) {
            found = Some(ip);
            break;
        }
    }
    // SAFETY: table 由 GetUnicastIpAddressTable 分配、此处不再使用，必须释放。
    unsafe { FreeMibTable(table.cast()) };
    Ok(found)
}

/// 回落路径：按接口索引查 `Get-NetIPAddress`（唯一会起子进程的地方）。
fn physical_ip_via_powershell(index: u32) -> Option<std::net::Ipv4Addr> {
    std::process::Command::new("powershell")
        .args([
            "-NoProfile",
            "-Command",
            &format!(
                "(Get-NetIPAddress -InterfaceIndex {index} -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object {{ $_.IPAddress -notlike '169.254*' -and $_.AddressState -eq 'Preferred' }} | Select-Object -First 1).IPAddress"
            ),
        ])
        .output()
        .ok()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_owned())
        .and_then(|t| t.parse().ok())
}

pub fn clear_interface() {
    IF_INDEX.store(0, Ordering::Release);
    *PHYS_V4.lock().unwrap_or_else(|e| e.into_inner()) = None;
    HOST_OVERRIDES
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clear();
}

/// 仅撤销接口/源地址绑定，保留节点域名预解析覆盖（网络切换自愈用）。
pub fn clear_binding() {
    IF_INDEX.store(0, Ordering::Release);
    *PHYS_V4.lock().unwrap_or_else(|e| e.into_inner()) = None;
}

/// 设置节点域名预解析结果（TUN 启动/配置刷新时调用）。
pub fn set_host_overrides(map: std::collections::HashMap<String, Vec<std::net::Ipv4Addr>>) {
    let mut guard = HOST_OVERRIDES.lock().unwrap_or_else(|e| e.into_inner());
    *guard = map;
}

fn physical_v4() -> Option<std::net::Ipv4Addr> {
    *PHYS_V4.lock().unwrap_or_else(|e| e.into_inner())
}

#[must_use]
pub fn interface() -> u32 {
    IF_INDEX.load(Ordering::Acquire)
}

pub async fn connect(addr: SocketAddr) -> io::Result<tokio::net::TcpStream> {
    #[cfg(target_os = "android")]
    {
        use std::os::fd::AsRawFd;

        let socket = match addr {
            SocketAddr::V4(_) => tokio::net::TcpSocket::new_v4()?,
            SocketAddr::V6(_) => tokio::net::TcpSocket::new_v6()?,
        };
        protect_fd(socket.as_raw_fd())?;
        return connect_with_timeout(socket, addr).await;
    }
    #[cfg(not(target_os = "android"))]
    {
        let idx = interface();
        if idx == 0 {
            return tokio::net::TcpStream::connect(addr).await;
        }
        let socket = tokio::net::TcpSocket::new_v4()?;
        apply_tcp(&socket, idx)?;
        if let Some(src) = physical_v4() {
            socket.bind(SocketAddr::new(std::net::IpAddr::V4(src), 0))?;
        }
        connect_with_timeout(socket, addr).await
    }
}

async fn connect_with_timeout(
    socket: tokio::net::TcpSocket,
    addr: SocketAddr,
) -> io::Result<tokio::net::TcpStream> {
    match tokio::time::timeout(std::time::Duration::from_secs(10), socket.connect(addr)).await {
        Ok(r) => r,
        Err(_) => Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "tcp connect timeout",
        )),
    }
}

/// 一次 TCP 建连的详细结果；地址仅用于内部指标，不进入日志或 IPC 标签。
pub struct TcpConnection {
    pub stream: tokio::net::TcpStream,
    pub remote: SocketAddr,
    pub dns_duration: std::time::Duration,
    pub tcp_duration: std::time::Duration,
}

pub async fn connect_host(host: &str, port: u16) -> io::Result<tokio::net::TcpStream> {
    Ok(connect_host_detailed(host, port).await?.stream)
}

pub async fn connect_host_detailed(host: &str, port: u16) -> io::Result<TcpConnection> {
    let idx = interface();
    let mut dns_duration = std::time::Duration::ZERO;
    let mut candidates = Vec::new();

    if idx != 0 {
        let override_ips = {
            let guard = HOST_OVERRIDES.lock().unwrap_or_else(|e| e.into_inner());
            guard
                .get(&host.to_ascii_lowercase())
                .cloned()
                .unwrap_or_default()
        };
        if !override_ips.is_empty() {
            candidates.extend(
                override_ips
                    .into_iter()
                    .map(|ip| SocketAddr::new(std::net::IpAddr::V4(ip), port)),
            );
            let tcp_started = std::time::Instant::now();
            if let Ok((stream, remote)) = crate::network::race_addresses(
                &candidates,
                crate::network::HappyEyeballsConfig::default(),
                connect,
            )
            .await
            {
                return Ok(TcpConnection {
                    stream,
                    remote,
                    dns_duration,
                    tcp_duration: tcp_started.elapsed(),
                });
            }
            tracing::warn!(%host, "pre-resolved node ips unreachable; falling back to os resolve");
            candidates.clear();
        }
    }

    let dns_started = std::time::Instant::now();
    for addr in tokio::net::lookup_host((host, port)).await? {
        if idx != 0 && !addr.is_ipv4() {
            continue;
        }
        if let std::net::IpAddr::V4(v4) = addr.ip()
            && crate::dns::FakeIpPool::is_fake(v4)
        {
            continue;
        }
        candidates.push(addr);
    }
    dns_duration = dns_started.elapsed();
    if candidates.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::AddrNotAvailable,
            "no usable address (fake-ip filtered)",
        ));
    }

    let tcp_started = std::time::Instant::now();
    let (stream, remote) = crate::network::race_addresses(
        &candidates,
        crate::network::HappyEyeballsConfig::default(),
        connect,
    )
    .await?;
    Ok(TcpConnection {
        stream,
        remote,
        dns_duration,
        tcp_duration: tcp_started.elapsed(),
    })
}

pub fn bind_udp() -> io::Result<tokio::net::UdpSocket> {
    let idx = interface();
    // 与 TCP 路径对齐：直接绑物理口 IPv4，避免内核选源选中 TUN 地址(10.x)
    // 导致出站被丢弃（10065）。只在有物理出口时改用具体地址。
    let socket = match (idx, physical_v4()) {
        (0, _) | (_, None) => std::net::UdpSocket::bind("0.0.0.0:0")?,
        (_, Some(src)) => std::net::UdpSocket::bind((src, 0))?,
    };
    #[cfg(target_os = "android")]
    {
        use std::os::fd::AsRawFd;

        protect_fd(socket.as_raw_fd())?;
    }
    #[cfg(not(target_os = "android"))]
    if idx != 0 {
        apply_raw(std_socket(&socket), idx)?;
    }
    socket.set_nonblocking(true)?;
    tokio::net::UdpSocket::from_std(socket)
}

#[cfg(windows)]
#[cfg(not(target_os = "android"))]
fn std_socket(socket: &std::net::UdpSocket) -> std::os::windows::io::RawSocket {
    use std::os::windows::io::AsRawSocket;
    socket.as_raw_socket()
}

#[cfg(windows)]
#[cfg(not(target_os = "android"))]
fn apply_tcp(socket: &tokio::net::TcpSocket, index: u32) -> io::Result<()> {
    use std::os::windows::io::AsRawSocket;
    apply_raw(socket.as_raw_socket(), index)
}

#[cfg(windows)]
#[allow(unsafe_code)]
#[cfg(not(target_os = "android"))]
fn apply_raw(raw: std::os::windows::io::RawSocket, index: u32) -> io::Result<()> {
    // SAFETY: raw 为本进程刚创建的有效 socket；optval 指向栈上 u32（网络字节序），
    // optlen 正确；调用期间该 socket 未被其他线程使用。
    unsafe {
        // 文档要求网络字节序（实测主机序会导致连 DNS 都不通）。
        let value = index.to_be();
        let rc = windows_sys::Win32::Networking::WinSock::setsockopt(
            raw as usize,
            windows_sys::Win32::Networking::WinSock::IPPROTO_IP,
            windows_sys::Win32::Networking::WinSock::IP_UNICAST_IF,
            &value as *const u32 as *const u8,
            std::mem::size_of::<u32>() as i32,
        );
        if rc == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }
}

#[cfg(all(not(windows), not(target_os = "android")))]
fn apply_tcp(_socket: &tokio::net::TcpSocket, _index: u32) -> io::Result<()> {
    Ok(())
}

#[cfg(all(not(windows), not(target_os = "android")))]
fn std_socket(_socket: &std::net::UdpSocket) -> i32 {
    0
}

#[cfg(all(not(windows), not(target_os = "android")))]
fn apply_raw(_raw: i32, _index: u32) -> io::Result<()> {
    Ok(())
}

#[cfg(all(test, windows))]
mod tests {
    use super::is_usable_phys_ip;

    #[test]
    fn usable_phys_ip_filter_rejects_unusable_addresses() {
        // 正常内网/公网地址可作源地址。
        assert!(is_usable_phys_ip("192.168.1.10".parse().expect("ip")));
        assert!(is_usable_phys_ip("10.99.3.7".parse().expect("ip")));
        // 链路本地（APIPA）绑上去会 10065，环回/通配同理。
        assert!(!is_usable_phys_ip("169.254.3.4".parse().expect("ip")));
        assert!(!is_usable_phys_ip("127.0.0.1".parse().expect("ip")));
        assert!(!is_usable_phys_ip("0.0.0.0".parse().expect("ip")));
    }
}
