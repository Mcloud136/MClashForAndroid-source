//! Windows 接口配置：TUN 网卡 IP/MTU、禁 IPv6 绑定、默认路由接管（auto-route）。
//!
//! 路由读写直连 IP Helper（`GetIpForwardTable2` / `CreateIpForwardEntry2` /
//! `DeleteIpForwardEntry2`），只在 API 返回硬错误时回落 netsh / PowerShell：
//! 一次冷启动里这三处子进程实测 5.0s。unsafe 只出现在 FFI 调用与 union 读写
//! 上，逐块带 `// SAFETY:` 说明，对外暴露的都是纯安全函数（便于单测）。

use std::net::{Ipv4Addr, ToSocketAddrs};

use anyhow::{Context, Result, bail};
use windows_sys::Win32::Foundation::{
    ERROR_FILE_NOT_FOUND, ERROR_NOT_FOUND, ERROR_OBJECT_ALREADY_EXISTS,
};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    ConvertInterfaceAliasToLuid, ConvertInterfaceIndexToLuid, ConvertInterfaceLuidToGuid,
    ConvertInterfaceLuidToIndex, CreateIpForwardEntry2, CreateUnicastIpAddressEntry,
    DeleteIpForwardEntry2, DeleteUnicastIpAddressEntry, FreeMibTable, GetIfEntry2,
    GetIpForwardTable2, GetIpInterfaceEntry, InitializeIpForwardEntry, InitializeIpInterfaceEntry,
    InitializeUnicastIpAddressEntry, MIB_IF_ROW2, MIB_IPFORWARD_ROW2, MIB_IPFORWARD_TABLE2,
    MIB_IPINTERFACE_ROW, MIB_UNICASTIPADDRESS_ROW, SetIpInterfaceEntry,
};
use windows_sys::Win32::NetworkManagement::Ndis::{IfOperStatusUp, NET_LUID_LH};
use windows_sys::Win32::Networking::WinSock::{
    AF_INET, AF_INET6, IN_ADDR, IN_ADDR_0, IN_ADDR_0_0, IpDadStatePreferred, MIB_IPPROTO_NETMGMT,
    SOCKADDR_IN, SOCKADDR_INET,
};

fn tun_ip_text() -> String {
    std::env::var("MCLASH_TUN_IP").unwrap_or_else(|_| "10.99.0.1".to_owned())
}

pub(crate) fn tun_ip_text_octets() -> [u8; 4] {
    tun_ip_v4().octets()
}

pub(crate) fn tun_ip_v4() -> Ipv4Addr {
    tun_ip_text().parse().unwrap_or(Ipv4Addr::new(10, 99, 0, 1))
}

/// 设备 MTU（与接口配置一致；可用 `MCLASH_TUN_MTU` 调参）。
///
/// 默认 **1500**，不是社区常见的 9000/65535——这是实测结论，不是保守取值：
///
/// | MTU | TUN 单流上行（64 MB，3 轮中位） |
/// |---|---|
/// | 9000 | 232–785 Mbit/s |
/// | 1500 | **13,101–18,610 Mbit/s** |
///
/// 包小 6 倍反而快 20 倍，说明瓶颈不是每包开销，而是**大 MSS 在 smoltcp 上的
/// 结构性问题**：`ASSEMBLER_MAX_SEGMENT_COUNT` 默认只有 4 个重组槽位，大段
/// 一旦乱序/丢失就会连续丢包并触发重传（实测栈线程 98% 在等待、窗口从未归零，
/// 正是「等重传」的特征）。smoltcp issue #949 记录过同类现象，官方建议用
/// `max_burst_size` 限制在飞数据量。
///
/// gVisor 栈（sing-box/mihomo 默认 9000）没有这个弱点，所以不能照搬它们的默认值。
/// 真正修好大 MSS 需要调 smoltcp 的重组槽位与 burst 上限，属独立议题；
/// 在此之前 1500 是唯一有实测支撑的安全值。
pub(crate) fn mtu() -> usize {
    static MTU: std::sync::LazyLock<usize> = std::sync::LazyLock::new(|| {
        std::env::var("MCLASH_TUN_MTU")
            .ok()
            .and_then(|v| v.parse::<usize>().ok())
            .map_or(1500, |v| v.clamp(1280, 9000))
    });
    *MTU
}

fn run(cmd: &str, args: &[&str]) -> Result<()> {
    let out = std::process::Command::new(cmd)
        .args(args)
        .output()
        .with_context(|| format!("spawn {cmd}"))?;
    if !out.status.success() {
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        bail!("{cmd} {args:?} failed: {}{}", stdout.trim(), stderr.trim());
    }
    Ok(())
}

fn powershell(script: &str) -> Result<()> {
    run("powershell", &["-NoProfile", "-Command", script])
}

// ===== IpHelper 路由原语 =====

/// LUID 的 64 位值。
#[allow(unsafe_code)]
fn luid_value(luid: &NET_LUID_LH) -> u64 {
    // SAFETY: NET_LUID_LH 是 union，Value: u64 覆盖全部 8 字节；只读不改。
    unsafe { luid.Value }
}

fn luid_from_value(value: u64) -> NET_LUID_LH {
    // union 字面量构造是安全操作（只写不读）。
    NET_LUID_LH { Value: value }
}

/// 接口索引 → LUID：路由行的接口必须用 LUID 定位（索引会随网卡重插变化）。
#[allow(unsafe_code)]
fn luid_from_index(index: u32) -> Option<NET_LUID_LH> {
    let mut luid = NET_LUID_LH::default();
    // SAFETY: 输出指针指向本栈帧的 8 字节结构，系统只写入它。
    let rc = unsafe { ConvertInterfaceIndexToLuid(index, &mut luid) };
    (rc == 0).then_some(luid)
}

/// 连接名（alias）→ LUID。名字来自 `TunAdapter::name()`，已是系统别名。
#[allow(unsafe_code)]
fn luid_from_alias(alias: &str) -> Option<NET_LUID_LH> {
    let wide: Vec<u16> = alias.encode_utf16().chain(std::iter::once(0)).collect();
    let mut luid = NET_LUID_LH::default();
    // SAFETY: wide 以 NUL 结尾且在整个调用期间存活；输出指针指向本栈帧。
    let rc = unsafe { ConvertInterfaceAliasToLuid(wide.as_ptr(), &mut luid) };
    (rc == 0).then_some(luid)
}

#[allow(unsafe_code)]
fn index_from_luid(luid: &NET_LUID_LH) -> Option<u32> {
    let mut index = 0u32;
    // SAFETY: 入参是本进程持有的有效 LUID，输出指针指向本栈帧的 u32。
    let rc = unsafe { ConvertInterfaceLuidToIndex(luid, &mut index) };
    (rc == 0).then_some(index)
}

/// 构造 IPv4 的 `SOCKADDR_INET`。
///
/// 按字节填 `S_un_b`，与下面的读取侧对称——`S_addr` 是「网络字节序存进 u32」，
/// 在不同编译目标上读出来还要再判一次端序，直接用 4 个 u8 无歧义。
fn sockaddr_v4(ip: Ipv4Addr) -> SOCKADDR_INET {
    let o = ip.octets();
    SOCKADDR_INET {
        Ipv4: SOCKADDR_IN {
            sin_family: AF_INET,
            sin_port: 0,
            sin_addr: IN_ADDR {
                S_un: IN_ADDR_0 {
                    S_un_b: IN_ADDR_0_0 {
                        s_b1: o[0],
                        s_b2: o[1],
                        s_b3: o[2],
                        s_b4: o[3],
                    },
                },
            },
            sin_zero: [0; 8],
        },
    }
}

/// `SOCKADDR_INET` 的地址族。
#[allow(unsafe_code)]
fn family_of(addr: &SOCKADDR_INET) -> u16 {
    // SAFETY: si_family 是 union 所有成员的公共首字段，任何分支下都有效。
    unsafe { addr.si_family }
}

/// 取 IPv4 地址；非 AF_INET 返回 None。
#[allow(unsafe_code)]
fn ipv4_of(addr: &SOCKADDR_INET) -> Option<Ipv4Addr> {
    if family_of(addr) != AF_INET {
        return None;
    }
    // SAFETY: 已确认 family == AF_INET，union 的 Ipv4 分支有效。
    let b = unsafe { addr.Ipv4.sin_addr.S_un.S_un_b };
    Some(Ipv4Addr::new(b.s_b1, b.s_b2, b.s_b3, b.s_b4))
}

/// 接口是否 Up。
///
/// 注意：`MIB_IPINTERFACE_ROW`（`GetIpInterfaceEntry`）里**没有** OperStatus，
/// 只有 Connected；要拿真正的 OperStatus 必须用 `GetIfEntry2` + `MIB_IF_ROW2`
/// （旧 PowerShell 用的是 `Get-NetAdapter.Status -eq 'Up'`，语义即 OperStatus）。
#[allow(unsafe_code)]
fn is_interface_up(index: u32) -> bool {
    let Some(luid) = luid_from_index(index) else {
        return false;
    };
    let mut row = MIB_IF_ROW2 {
        InterfaceLuid: luid,
        InterfaceIndex: index,
        ..Default::default()
    };
    // SAFETY: row 是本栈帧的可写结构，定位字段（LUID/索引）已填，系统只写入它。
    let rc = unsafe { GetIfEntry2(&mut row) };
    rc == 0 && row.OperStatus == IfOperStatusUp
}

/// 构造一条 IPv4 路由行（纯函数，单测直接验证结构字段）。
#[allow(unsafe_code)]
fn route_row(
    luid: u64,
    index: u32,
    dst: Ipv4Addr,
    prefix_len: u8,
    next_hop: Ipv4Addr,
    metric: u32,
) -> MIB_IPFORWARD_ROW2 {
    let mut row = MIB_IPFORWARD_ROW2::default();
    // 必须先初始化：未初始化字段会让 CreateIpForwardEntry2 返回
    // ERROR_INVALID_PARAMETER（生命周期/Origin 等都要有合法默认值）。
    // SAFETY: row 是本栈帧的可写结构，该函数只做字段填默认值。
    unsafe { InitializeIpForwardEntry(&mut row) };
    row.InterfaceLuid = luid_from_value(luid);
    row.InterfaceIndex = index;
    row.DestinationPrefix.Prefix = sockaddr_v4(dst);
    row.DestinationPrefix.PrefixLength = prefix_len;
    row.NextHop = sockaddr_v4(next_hop);
    row.Metric = metric;
    // 与 netsh 写入的路由同源（手工/管理面），便于 Get-NetRoute 里辨认。
    row.Protocol = MIB_IPPROTO_NETMGMT;
    row
}

/// 新增一条路由。`ERROR_OBJECT_ALREADY_EXISTS` 归一成 0（幂等）：重复启动、
/// 上一轮残留、或同批重复 IP 都不该让启动失败。
#[allow(unsafe_code)]
fn create_route(row: &MIB_IPFORWARD_ROW2) -> u32 {
    // SAFETY: row 由 route_row 完整初始化，只读传入。
    let rc = unsafe { CreateIpForwardEntry2(row) };
    if rc == ERROR_OBJECT_ALREADY_EXISTS {
        0
    } else {
        rc
    }
}

/// 删除一条路由。必须传入「从表里取回的行」：该 API 整行匹配（含 NextHop）。
#[allow(unsafe_code)]
fn delete_route(row: &MIB_IPFORWARD_ROW2) -> u32 {
    // SAFETY: row 来自 GetIpForwardTable2 的快照，字段完整且有效。
    unsafe { DeleteIpForwardEntry2(row) }
}

/// 是否「删除时目标已不存在」——停止路径上可静默忽略。
fn delete_ok(rc: u32) -> bool {
    rc == 0 || rc == ERROR_NOT_FOUND || rc == ERROR_FILE_NOT_FOUND
}

/// 遍历 IPv4 路由表快照（只读）。表内存由系统分配，回调结束立即释放。
fn for_each_v4_route<F: FnMut(&MIB_IPFORWARD_ROW2)>(f: F) -> Result<(), ()> {
    for_each_route(AF_INET, f)
}

/// 遍历指定地址族的路由表快照。`family` 只影响系统侧过滤，回调里仍自行判族。
#[allow(unsafe_code)]
fn for_each_route<F: FnMut(&MIB_IPFORWARD_ROW2)>(family: u16, mut f: F) -> Result<(), ()> {
    let mut table: *mut MIB_IPFORWARD_TABLE2 = std::ptr::null_mut();
    // SAFETY: 输出指针指向本栈帧；成功时系统分配表内存，由下方 FreeMibTable 释放。
    let rc = unsafe { GetIpForwardTable2(family, &mut table) };
    if rc != 0 || table.is_null() {
        return Err(());
    }
    // SAFETY: Table 是长度为 1 的柔性数组头，实际后面紧跟 NumEntries 行；
    // 快照在 FreeMibTable 之前保持有效，回调内不得把 &row 带出本次调用。
    let rows = unsafe {
        std::slice::from_raw_parts((*table).Table.as_ptr(), (*table).NumEntries as usize)
    };
    for row in rows {
        f(row);
    }
    // SAFETY: 与上面的 GetIpForwardTable2 成对释放，之后不再使用 table。
    unsafe { FreeMibTable(table.cast()) };
    Ok(())
}

/// 诊断（只读）：`::/0` 是否落在 TUN 接口上。
///
/// TUN 不该承载 IPv6：一旦它拿到 `::/0`，没有 IPv6 数据面就会把整机 IPv6
/// 变成黑洞。这个探测用于确认「跳过解绑」是否安全，也是后续「仅必要时解绑」
/// 的现成判据。`None` = 查表失败。
fn ipv6_default_via_tun(luid: &NET_LUID_LH) -> Option<bool> {
    let want = luid_value(luid);
    let mut hit = false;
    for_each_route(AF_INET6, |row| {
        if row.DestinationPrefix.PrefixLength != 0 {
            return;
        }
        if family_of(&row.DestinationPrefix.Prefix) != AF_INET6 {
            return;
        }
        if luid_value(&row.InterfaceLuid) == want {
            hit = true;
        }
    })
    .ok()?;
    Some(hit)
}

/// 配置 TUN 网卡地址、MTU、并解绑 IPv6（仅 IPv4 范围）。
///
/// 旧实现 `netsh set address` 要等新适配器注册进 IP 栈，实测在 2.5–6.3s 之间
/// 剧烈波动（30×100ms 重试本质是在等 DAD）。这里直接用 IP Helper 建接口属性
/// 与地址：`DadTransmits = 0` + `DadState = Preferred` 跳过 DAD，地址立即可用。
/// 任一步硬失败才回落 netsh 全流程。
pub fn configure_interface(name: &str) -> Result<()> {
    let started = std::time::Instant::now();
    match configure_interface_via_iphelper(name) {
        Ok(()) => {
            tracing::info!(
                dur_ms = started.elapsed().as_millis() as u64,
                "tun: iphelper interface setup"
            );
            Ok(())
        }
        Err(e) => {
            tracing::warn!(
                error = %format!("{e:#}"),
                "tun: iphelper interface config failed; falling back to netsh"
            );
            configure_interface_via_netsh(name)
        }
    }
}

/// 新适配器的 IP Helper 接口条目注册有延迟：`GetIpInterfaceEntry` 会先返回
/// 1168(ERROR_NOT_FOUND)，此后 `SetIpInterfaceEntry` 直接 87。原 netsh 的
/// 30×100ms 重试本质就在等这个。20×10ms 上限 200ms，超时即回落 netsh——
/// 无界重试会让启动时间重新变得不可预测。
const IF_ENTRY_RETRY: u32 = 20;
const IF_ENTRY_RETRY_DELAY: std::time::Duration = std::time::Duration::from_millis(10);

fn configure_interface_via_iphelper(name: &str) -> Result<()> {
    let t = std::time::Instant::now();
    let luid = luid_from_alias(name).context("alias->luid for TUN interface")?;
    let index = index_from_luid(&luid).unwrap_or(0);
    let ip = tun_ip_v4();
    tracing::info!(
        step = "luid",
        dur_ms = t.elapsed().as_millis() as u64,
        index,
        "tun: interface step"
    );

    // 1) 读接口条目（有界重试）+ 写回属性（MTU / 关掉 DAD）。
    let t = std::time::Instant::now();
    let mut row = ipinterface_row(&luid, index);
    let mut rc = get_ip_interface_entry(&mut row);
    let mut attempts = 1u32;
    while rc != 0 && attempts < IF_ENTRY_RETRY {
        tracing::debug!(
            attempt = attempts,
            code = rc,
            "tun: ip interface entry not ready, retry"
        );
        std::thread::sleep(IF_ENTRY_RETRY_DELAY);
        // 每次重试用新行：上一次失败后 row 里可能是半成品。
        row = ipinterface_row(&luid, index);
        rc = get_ip_interface_entry(&mut row);
        attempts += 1;
    }
    if rc != 0 {
        bail!("GetIpInterfaceEntry failed after {attempts} attempts (code {rc})");
    }
    tracing::info!(
        step = "get_if",
        dur_ms = t.elapsed().as_millis() as u64,
        attempts,
        "tun: interface step"
    );

    let t = std::time::Instant::now();
    // 读回会重置我们设过的字段，这里再应用一次。
    row.InterfaceLuid = luid;
    row.InterfaceIndex = index;
    row.Family = AF_INET;
    apply_tun_interface_fields(&mut row, mtu() as u32);
    let rc = set_ip_interface_entry(&mut row);
    if rc != 0 {
        bail!("SetIpInterfaceEntry failed (code {rc})");
    }
    tracing::info!(
        step = "set_if",
        dur_ms = t.elapsed().as_millis() as u64,
        "tun: interface step"
    );

    // 2) 地址（24 位前缀，与旧 netsh 255.255.255.0 等价；幂等）。
    let t = std::time::Instant::now();
    let addr = unicast_row(&luid, index, ip);
    let rc = create_unicast_addr(&addr);
    if rc != 0 && rc != ERROR_OBJECT_ALREADY_EXISTS {
        bail!("CreateUnicastIpAddressEntry({ip}) failed (code {rc})");
    }
    tracing::info!(
        step = "add_addr",
        dur_ms = t.elapsed().as_millis() as u64,
        existed = rc == ERROR_OBJECT_ALREADY_EXISTS,
        "tun: interface step"
    );

    // 3) IPv6 解绑（已解绑则零子进程跳过）。
    disable_ipv6_binding(&luid, name)?;
    Ok(())
}

/// 接口属性行骨架：初始化 + 定位字段。
#[allow(unsafe_code)]
fn ipinterface_row(luid: &NET_LUID_LH, index: u32) -> MIB_IPINTERFACE_ROW {
    let mut row = MIB_IPINTERFACE_ROW::default();
    // SAFETY: row 是本栈帧的可写结构，该函数只做字段填默认值。
    unsafe { InitializeIpInterfaceEntry(&mut row) };
    row.InterfaceLuid = *luid;
    row.InterfaceIndex = index;
    row.Family = AF_INET;
    row
}

/// TUN 接口必须覆盖的字段（纯函数，便于单测）。
fn apply_tun_interface_fields(row: &mut MIB_IPINTERFACE_ROW, mtu: u32) {
    row.NlMtu = mtu;
    // TUN 是点对点虚拟链路，没有站点前缀概念。
    row.SitePrefixLength = 0;
    // 对端由本进程自己应答，DAD 探测只会白等 1s（旧 netsh 重试就是在等这个）。
    row.DadTransmits = 0;
}

/// 地址行骨架（纯函数，便于单测）。
#[allow(unsafe_code)]
fn unicast_row(luid: &NET_LUID_LH, index: u32, ip: Ipv4Addr) -> MIB_UNICASTIPADDRESS_ROW {
    let mut row = MIB_UNICASTIPADDRESS_ROW::default();
    // SAFETY: row 是本栈帧的可写结构，该函数只做字段填默认值。
    unsafe { InitializeUnicastIpAddressEntry(&mut row) };
    row.InterfaceLuid = *luid;
    row.InterfaceIndex = index;
    row.Address = sockaddr_v4(ip);
    // 与 netsh 的 255.255.255.0 等价。
    row.OnLinkPrefixLength = 24;
    // 直接声明为 Preferred：否则内核要等 DAD 完成才把地址标成可用。
    row.DadState = IpDadStatePreferred;
    row
}

#[allow(unsafe_code)]
fn get_ip_interface_entry(row: &mut MIB_IPINTERFACE_ROW) -> u32 {
    // SAFETY: row 是本栈帧的可写结构，定位字段（LUID/Family）已填。
    unsafe { GetIpInterfaceEntry(row) }
}

#[allow(unsafe_code)]
fn set_ip_interface_entry(row: &mut MIB_IPINTERFACE_ROW) -> u32 {
    // SAFETY: row 由 GetIpInterfaceEntry 读回现场值后修改，字段完整；只写不越界。
    unsafe { SetIpInterfaceEntry(row) }
}

#[allow(unsafe_code)]
fn create_unicast_addr(row: &MIB_UNICASTIPADDRESS_ROW) -> u32 {
    // SAFETY: row 由 unicast_row 构造并完整初始化，只读传入。
    unsafe { CreateUnicastIpAddressEntry(row) }
}

#[allow(unsafe_code)]
fn delete_unicast_addr(row: &MIB_UNICASTIPADDRESS_ROW) -> u32 {
    // SAFETY: row 与创建时同构（同一 LUID/索引/地址/前缀），只读传入。
    unsafe { DeleteUnicastIpAddressEntry(row) }
}

/// 删除 TUN 接口上的 IPv4 地址（停止时调用）。
///
/// 适配器由服务预创建持有，TUN 关闭后设备**不会消失**；若不清地址，网卡会一直
/// 显示「已配置 IP 的 Up」状态。旧实现每次 stop 都删设备，所以这个问题从未暴露。
///
/// 返回 Win32 错误码；`1168`（ERROR_NOT_FOUND，地址本就不存在）视为成功。
pub(crate) fn remove_tun_addr(alias: &str, ip: Ipv4Addr) -> u32 {
    let Some(luid) = luid_from_alias(alias) else {
        return 1168;
    };
    let Some(index) = index_from_luid(&luid) else {
        return 1168;
    };
    // 必须与创建时用同一前缀长度（unicast_row 固定 /24），否则删不到条目。
    let row = unicast_row(&luid, index, ip);
    delete_unicast_addr(&row)
}

/// TUN 接口当前是否仍绑定 ms_tcpip6。`None` = 无法判定。
///
/// 绑定状态写在 `HKLM\SYSTEM\CurrentControlSet\Services\Tcpip6\Linkage\Bind`
/// 这个 multi-sz 里，每条形如 `\Device\{GUID}`；解绑后该设备条目消失。
/// 这里的 GUID 是接口 GUID（`ConvertInterfaceLuidToGuid` / Get-NetAdapter
/// .InterfaceGuid），本机已用只读命令核对过两者一致。
#[allow(unsafe_code)]
fn ipv6_binding_state(luid: &NET_LUID_LH) -> Option<bool> {
    let mut guid = windows_sys::core::GUID::default();
    // SAFETY: 入参是本进程持有的有效 LUID，输出指针指向本栈帧的 GUID。
    let rc = unsafe { ConvertInterfaceLuidToGuid(luid, &mut guid) };
    if rc != 0 {
        tracing::warn!(code = rc, "tun: luid->guid failed for ipv6 state");
        return None;
    }
    let needle = guid_device_path(&guid);
    let Some(binds) = read_reg_multi_sz(
        windows_sys::Win32::System::Registry::HKEY_LOCAL_MACHINE,
        "SYSTEM\\CurrentControlSet\\Services\\Tcpip6\\Linkage",
        "Bind",
    ) else {
        tracing::warn!("tun: read Tcpip6\\Linkage\\Bind failed");
        return None;
    };
    let bound = binds.iter().any(|e| e.eq_ignore_ascii_case(&needle));
    tracing::debug!(
        needle = %needle,
        entries = binds.len(),
        bound,
        "tun: ipv6 binding probe"
    );
    Some(bound)
}

/// GUID → Windows 设备路径 `\Device\{XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX}`。
fn guid_device_path(guid: &windows_sys::core::GUID) -> String {
    let d = &guid.data4;
    format!(
        "\\Device\\{{{:08X}-{:04X}-{:04X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}}}",
        guid.data1, guid.data2, guid.data3, d[0], d[1], d[2], d[3], d[4], d[5], d[6], d[7]
    )
}

/// 读 REG_MULTI_SZ（UTF-16 双 NUL 结尾）。失败或超出缓冲一律返回 None。
#[allow(unsafe_code)]
fn read_reg_multi_sz(
    hkey: windows_sys::Win32::System::Registry::HKEY,
    subkey: &str,
    value: &str,
) -> Option<Vec<String>> {
    use windows_sys::Win32::System::Registry::{RRF_RT_REG_MULTI_SZ, RegGetValueW};

    let sub: Vec<u16> = subkey.encode_utf16().chain(std::iter::once(0)).collect();
    let val: Vec<u16> = value.encode_utf16().chain(std::iter::once(0)).collect();
    // 16KB 足够装下几十个网卡的绑定项；超了会返回 ERROR_MORE_DATA，按「无法判定」
    // 处理（宁可多跑一次解绑，也不要漏解）。
    let mut buf = vec![0u16; 8192];
    let mut len = (buf.len() * std::mem::size_of::<u16>()) as u32;
    // SAFETY: sub/val 均以 NUL 结尾且在本调用期间存活；buf 是 16KB 可写缓冲，
    // len 与其字节长度一致，函数只在该范围内写入。
    let rc = unsafe {
        RegGetValueW(
            hkey,
            sub.as_ptr(),
            val.as_ptr(),
            RRF_RT_REG_MULTI_SZ,
            std::ptr::null_mut(),
            buf.as_mut_ptr().cast(),
            &mut len,
        )
    };
    if rc != 0 {
        return None;
    }
    let chars = (len as usize / std::mem::size_of::<u16>()).min(buf.len());
    let mut out = Vec::new();
    for part in buf[..chars].split(|c| *c == 0) {
        if part.is_empty() {
            continue;
        }
        out.push(String::from_utf16_lossy(part));
    }
    Some(out)
}

/// 强制解绑开关：`MCLASH_TUN_FORCE_IPV6_UNBIND=1` 时无条件走解绑慢路径。
///
/// 默认已是「探测 `::/0` 是否落在 TUN 上，只有存在才解绑」：本机实测 TUN 只
/// 拿到 link-local（`::/0` 仍在 WLAN/以太网），而解绑一次要 3.2s，且设备每次
/// 新建都会把绑定恢复成 bound——条件化永远跳不过，所以默认跳过是唯一出路。
/// 取值语义很窄：只有 `1`/`true`（忽略大小写与空白）才生效，其余按默认探测。
fn force_ipv6_unbind() -> bool {
    static ON: std::sync::LazyLock<bool> = std::sync::LazyLock::new(|| {
        parse_flag(
            std::env::var("MCLASH_TUN_FORCE_IPV6_UNBIND")
                .ok()
                .as_deref(),
        )
    });
    *ON
}

fn parse_flag(raw: Option<&str>) -> bool {
    matches!(
        raw.map(|v| v.trim().to_ascii_lowercase()),
        Some(v) if v == "1" || v == "true"
    )
}

/// 显式实验开关 `MCLASH_TUN_SKIP_IPV6_UNBIND=1`：强制跳过（A/B 对照用）。
/// 默认行为已经与它一致，这里保留只为排障时能固定住一侧。
fn skip_ipv6_unbind_by_env() -> bool {
    static ON: std::sync::LazyLock<bool> = std::sync::LazyLock::new(|| {
        parse_flag(std::env::var("MCLASH_TUN_SKIP_IPV6_UNBIND").ok().as_deref())
    });
    *ON
}

/// 是否跳过 IPv6 解绑（纯判定表，入参全部来自调用方，便于单测）。
///
/// 1. `MCLASH_TUN_FORCE_IPV6_UNBIND=1` → 不跳过（排障/特殊环境强制慢路径）；
/// 2. `MCLASH_TUN_SKIP_IPV6_UNBIND=1` → 跳过（A/B 对照）；
/// 3. 默认判据：探测到 TUN 没有 `::/0` 才跳过。
///    `Some(true)`（TUN 抢了默认路由 → 无 IPv6 数据面就是黑洞）与
///    `None`（路由表读不到）都保守解绑。
fn should_skip_ipv6_unbind(forced: bool, skip_env: bool, via_tun: Option<bool>) -> bool {
    if forced {
        return false;
    }
    if skip_env {
        return true;
    }
    matches!(via_tun, Some(false))
}

/// IPv6 绑定处理：默认只读探测，命中风险或显式强制时才解绑。
fn disable_ipv6_binding(luid: &NET_LUID_LH, name: &str) -> Result<()> {
    let t = std::time::Instant::now();
    let forced = force_ipv6_unbind();
    let skip_env = skip_ipv6_unbind_by_env();
    // 强制开关命中时不必探测（省一次查表，也让日志不含误导性 None）。
    let via_tun = if forced {
        None
    } else {
        ipv6_default_via_tun(luid)
    };
    if should_skip_ipv6_unbind(forced, skip_env, via_tun) {
        tracing::info!(
            step = "ipv6_unbind",
            skipped = true,
            dur_ms = t.elapsed().as_millis() as u64,
            by_env = skip_env,
            ipv6_default_via_tun = ?via_tun,
            "tun: ipv6 not routed via tun; skip unbind"
        );
        return Ok(());
    }
    tracing::warn!(
        step = "ipv6_unbind",
        forced,
        ipv6_default_via_tun = ?via_tun,
        "tun: ipv6 unbind required"
    );
    let t = std::time::Instant::now();
    let state = ipv6_binding_state(luid);
    let state_text = match state {
        Some(true) => "bound",
        Some(false) => "unbound",
        None => "unknown",
    };
    tracing::info!(
        step = "ipv6_state",
        state = state_text,
        dur_ms = t.elapsed().as_millis() as u64,
        "tun: interface step"
    );

    if state == Some(false) {
        return Ok(());
    }

    let t = std::time::Instant::now();
    let result = powershell(&format!(
        "Disable-NetAdapterBinding -Name '{}' -ComponentID ms_tcpip6 -ErrorAction Stop",
        name
    ));
    // 解绑后再读一次现场：能确认 cmdlet 是否真的把条目从 Bind 列表里去掉，
    // 否则「每次都判 bound」这种状态会被静默吞掉。
    let after = ipv6_binding_state(luid);
    tracing::info!(
        step = "ipv6_unbind",
        dur_ms = t.elapsed().as_millis() as u64,
        ok = result.is_ok(),
        after = match after {
            Some(true) => "bound",
            Some(false) => "unbound",
            None => "unknown",
        },
        "tun: interface step"
    );
    result
}

/// 回落：旧的 netsh 全流程（含 30×100ms 重试与目标缓存清理）。
fn configure_interface_via_netsh(name: &str) -> Result<()> {
    let mut last: Option<anyhow::Error> = None;
    for _ in 0..30 {
        match run(
            "netsh",
            &[
                "interface",
                "ipv4",
                "set",
                "address",
                &format!("name={name}"),
                "static",
                &tun_ip_text(),
                "255.255.255.0",
            ],
        ) {
            Ok(()) => {
                last = None;
                break;
            }
            Err(e) => {
                last = Some(e);
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
        }
    }
    if let Some(e) = last {
        return Err(e);
    }
    // 清空目标缓存：新地址/路由生效前，TCP 可能缓存了"不可达"判定，
    // 导致首批连接被静默丢弃（UDP 不受影响）。刷新后首个 TCP 连接即可达。
    let _ = run(
        "netsh",
        &["interface", "ipv4", "delete", "destinationcache"],
    );
    powershell(&format!(
        "Disable-NetAdapterBinding -Name '{}' -ComponentID ms_tcpip6 -ErrorAction Stop",
        name
    ))?;
    run(
        "netsh",
        &[
            "interface",
            "ipv4",
            "set",
            "subinterface",
            &format!("name={name}"),
            &format!("mtu={}", mtu()),
            "store=active",
        ],
    )?;
    Ok(())
}

/// 默认路由接管：两条 /1 覆盖默认路由指向 TUN（metric 1）。
///
/// 先走 IpHelper（重复调用幂等）；任何一步拿不到 LUID 或返回硬错误才回落
/// netsh。回落仍失败必须返回 Err——调用方会撤销已接管的路由并中止启动，
/// 绝不能带着半张路由表继续跑（会变成单方向黑洞）。
pub fn add_default_routes(name: &str) -> Result<()> {
    let started = std::time::Instant::now();
    if let Some(applied) = try_add_default_routes_via_iphelper(name) {
        tracing::info!(
            dur_ms = started.elapsed().as_millis() as u64,
            applied,
            "tun: route takeover via iphelper"
        );
        return Ok(());
    }
    tracing::warn!("tun: iphelper default routes failed; falling back to netsh");
    add_default_routes_via_netsh(name)
}

/// `None` = API 路径不可用（调用方回落 netsh）；`Some(n)` = 全部 n 条成功。
fn try_add_default_routes_via_iphelper(name: &str) -> Option<usize> {
    let luid = luid_from_alias(name)?;
    // 索引只作副本：LUID 才是稳定键，索引取不到就用 0（系统会按 LUID 解析）。
    let index = index_from_luid(&luid).unwrap_or(0);
    let luid = luid_value(&luid);
    let prefixes = [Ipv4Addr::new(0, 0, 0, 0), Ipv4Addr::new(128, 0, 0, 0)];
    for dst in prefixes {
        let row = route_row(luid, index, dst, 1, Ipv4Addr::UNSPECIFIED, 1);
        let rc = create_route(&row);
        if rc != 0 {
            tracing::error!(prefix = %dst, code = rc, "tun: default route add failed");
            return None;
        }
    }
    Some(prefixes.len())
}

fn add_default_routes_via_netsh(name: &str) -> Result<()> {
    for prefix in ["0.0.0.0/1", "128.0.0.0/1"] {
        run(
            "netsh",
            &[
                "interface",
                "ipv4",
                "add",
                "route",
                prefix,
                &format!("interface={name}"),
                "nexthop=0.0.0.0",
                "metric=1",
            ],
        )?;
    }
    Ok(())
}

/// 撤销默认路由接管。停止路径尽力而为：失败只留日志，不能阻塞退出。
pub fn remove_default_routes(name: &str) {
    let started = std::time::Instant::now();
    let Some(luid) = luid_from_alias(name) else {
        tracing::warn!("tun: alias->luid failed; falling back to netsh route cleanup");
        remove_default_routes_via_netsh(name);
        return;
    };
    let want = luid_value(&luid);
    let mut removed = 0usize;
    let scan = for_each_v4_route(|row| {
        if luid_value(&row.InterfaceLuid) != want || row.DestinationPrefix.PrefixLength != 1 {
            return;
        }
        let Some(dst) = ipv4_of(&row.DestinationPrefix.Prefix) else {
            return;
        };
        if dst != Ipv4Addr::UNSPECIFIED && dst != Ipv4Addr::new(128, 0, 0, 0) {
            return;
        }
        // 用表里的整行删除：DeleteIpForwardEntry2 整行匹配（含 NextHop），
        // 凭记忆构造的 NextHop 对不上就会删不掉，留下指向死接口的 /1。
        if delete_ok(delete_route(row)) {
            removed += 1;
        }
    });
    if scan.is_err() {
        tracing::warn!("tun: iphelper route scan failed; falling back to netsh");
        remove_default_routes_via_netsh(name);
        return;
    }
    tracing::info!(
        removed,
        dur_ms = started.elapsed().as_millis() as u64,
        "tun: route teardown via iphelper"
    );
}

fn remove_default_routes_via_netsh(name: &str) {
    for prefix in ["0.0.0.0/1", "128.0.0.0/1"] {
        let _ = run(
            "netsh",
            &[
                "interface",
                "ipv4",
                "delete",
                "route",
                prefix,
                &format!("interface={name}"),
            ],
        );
    }
}

/// 防回环：节点落地 IP 走物理网关（T2 接入节点地址后调用）。
#[allow(dead_code)]
pub fn tun_ip() -> String {
    tun_ip_text()
}

/// 物理默认出口（接口索引＋网关）。
///
/// 取默认路由中「有真实下一跳」「接口处于 Up」「有非链路本地 IPv4」且
/// metric 最小者。TUN 类接口默认路由 next hop 为 0.0.0.0 会被排除；
/// 断开/无地址的网卡（如未连接的 WLAN，只剩 169.254.x.x）也必须排除——
/// 否则内核出站会绑定到链路本地地址并报 WSAEHOSTUNREACH(10065)。
pub(crate) fn physical_default_route() -> Option<(u32, Ipv4Addr)> {
    let started = std::time::Instant::now();
    match physical_default_route_via_iphelper() {
        Ok(found) => {
            tracing::info!(
                dur_ms = started.elapsed().as_millis() as u64,
                found = found.is_some(),
                "tun: physical default route via iphelper"
            );
            found
        }
        Err(()) => {
            tracing::warn!("tun: iphelper default-route query failed; falling back to powershell");
            physical_default_route_via_powershell()
        }
    }
}

/// `Ok(None)` = 查表成功但确实没有合格默认路由（必须让调用方中止启动，
/// 不能猜一个）；`Err(())` = 查询失败（回落 PowerShell）。
fn physical_default_route_via_iphelper() -> Result<Option<(u32, Ipv4Addr)>, ()> {
    // (metric, index, gateway)：取 metric 最小的合格候选。
    let mut best: Option<(u32, u32, Ipv4Addr)> = None;
    let mut candidates = 0usize;
    for_each_v4_route(|row| {
        if row.DestinationPrefix.PrefixLength != 0 {
            return;
        }
        candidates += 1;
        let Some(dst) = ipv4_of(&row.DestinationPrefix.Prefix) else {
            return;
        };
        if !dst.is_unspecified() {
            return;
        }
        let Some(next_hop) = ipv4_of(&row.NextHop) else {
            return;
        };
        // TUN 类接口的默认路由 next hop 为 0.0.0.0，不能当作物理出口。
        if next_hop.is_unspecified() {
            tracing::debug!(
                index = row.InterfaceIndex,
                "skip default route: zero next hop"
            );
            return;
        }
        let index = row.InterfaceIndex;
        if !is_interface_up(index) {
            tracing::debug!(index, "skip default route: interface not up");
            return;
        }
        // 断开/无地址的网卡（只剩 169.254.x.x）必须排除：否则内核出站会绑到
        // 链路本地地址并报 WSAEHOSTUNREACH(10065)。
        if !crate::net_bind::has_usable_ipv4(index) {
            tracing::debug!(index, "skip default route: no usable ipv4");
            return;
        }
        if best.is_none_or(|(metric, _, _)| row.Metric < metric) {
            best = Some((row.Metric, index, next_hop));
        }
    })?;
    // 探测失败会让启动中止，这里留一条能直接对上「为什么没选中」的线索。
    tracing::debug!(
        candidates,
        found = best.is_some(),
        "physical default route scan"
    );
    Ok(best.map(|(_, index, next_hop)| (index, next_hop)))
}

fn physical_default_route_via_powershell() -> Option<(u32, Ipv4Addr)> {
    // 单行管道版：断开网卡没有 IPv4 或状态非 Up 时跳过，返回首个合格候选。
    let script = "$c = Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | Where-Object { $_.NextHop -ne '0.0.0.0' } | Sort-Object RouteMetric | ForEach-Object { $r=$_; $ip=(Get-NetIPAddress -InterfaceIndex $r.InterfaceIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object { $_.IPAddress -notlike '169.254*' } | Select-Object -First 1).IPAddress; $st=(Get-NetAdapter -InterfaceIndex $r.InterfaceIndex -ErrorAction SilentlyContinue).Status; if($ip -and $st -eq 'Up'){ \"$($r.InterfaceIndex),$($r.NextHop)\" } } | Select-Object -First 1; $c";
    let out = std::process::Command::new("powershell")
        .args(["-NoProfile", "-Command", script])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let (idx, gw) = text.trim().split_once(',')?;
    Some((idx.trim().parse().ok()?, gw.trim().parse().ok()?))
}

/// 面板等固定域名排除路由（默认路由接管前解析并固化 /32 走物理出口）。
/// 返回已添加的 (IP, 接口索引) 供停止时清理。
/// OS 解析走阻塞式 `to_socket_addrs`，DNS 不可达时可挂起数十秒——放阻塞
/// 线程池并加 4s 超时；物理出口探测只做一次复用结果。
pub async fn add_exclude_host_routes(hosts: &[&str]) -> Vec<(Ipv4Addr, u32)> {
    let Some((idx, gw)) = physical_default_route() else {
        tracing::warn!("tun: no physical default route; skip exclude routes");
        return Vec::new();
    };
    let mut ips: Vec<Ipv4Addr> = Vec::new();
    for host in hosts {
        let host = (*host).to_owned();
        let resolved = tokio::time::timeout(
            std::time::Duration::from_secs(4),
            tokio::task::spawn_blocking({
                let host = host.clone();
                move || (host, 443u16).to_socket_addrs().ok()
            }),
        )
        .await;
        let Ok(Ok(Some(addrs))) = resolved else {
            tracing::warn!(%host, "tun: exclude-route resolve timeout/fail");
            continue;
        };
        for addr in addrs {
            let std::net::IpAddr::V4(ip) = addr.ip() else {
                continue;
            };
            if !ips.contains(&ip) {
                ips.push(ip);
            }
        }
    }
    if ips.is_empty() {
        return Vec::new();
    }
    apply_exclude_routes(&ips, idx, gw);
    // 与批量路径一致：全部登记，停止时按 /32 逐个删（不存在的删失败即跳过），
    // 宁可多删也不留残留路由。
    ips.into_iter().map(|ip| (ip, idx)).collect()
}

/// 批量下发 /32 排除路由：IpHelper → 批量 PowerShell → 逐条 netsh 三级回落。
///
/// 排除路由是防回环的命脉：普通浏览器流量走 TUN，节点流量必须走物理网关，
/// 少一条就会把节点连接也卷进 TUN 形成环路，因此这里宁可多花一次子进程。
fn apply_exclude_routes(ips: &[Ipv4Addr], idx: u32, gw: Ipv4Addr) {
    let (ok, failed) = try_apply_exclude_routes_via_iphelper(ips, idx, gw);
    if ok == 0 && failed > 0 {
        tracing::warn!(
            count = ips.len(),
            "tun: batch exclude routes unavailable; falling back"
        );
        if add_exclude_host_routes_via_powershell(ips, idx, gw).is_err() {
            add_exclude_host_routes_via_netsh(ips, idx, gw);
        }
    } else if failed > 0 {
        tracing::warn!(
            applied = ok,
            failed,
            "tun: exclude routes partially applied"
        );
    }
}

/// 返回 (成功, 失败)；LUID 拿不到时整批计入失败，由调用方回落。
fn try_apply_exclude_routes_via_iphelper(
    ips: &[Ipv4Addr],
    idx: u32,
    gw: Ipv4Addr,
) -> (usize, usize) {
    let Some(luid) = luid_from_index(idx) else {
        tracing::warn!(index = idx, "tun: index->luid failed for exclude routes");
        return (0, ips.len());
    };
    let luid = luid_value(&luid);
    let started = std::time::Instant::now();
    let (mut ok, mut failed) = (0usize, 0usize);
    for ip in ips {
        let row = route_row(luid, idx, *ip, 32, gw, 1);
        let mut rc = create_route(&row);
        if rc != 0 {
            // 一次重试：接口刚 Up 或邻居未就绪时偶发失败，重试成本远低于回落。
            std::thread::sleep(std::time::Duration::from_millis(20));
            rc = create_route(&row);
        }
        if rc == 0 {
            ok += 1;
        } else {
            failed += 1;
            if failed <= 3 {
                tracing::error!(%ip, code = rc, "tun: exclude route add failed");
            }
        }
    }
    tracing::info!(
        dur_ms = started.elapsed().as_millis() as u64,
        applied = ok,
        failed,
        "tun: exclude routes via iphelper"
    );
    (ok, failed)
}

/// 已知物理出口时批量添加 /32 排除路由。
///
/// 逐条 `netsh` 在 40 节点订阅下要 5–7 秒（每次进程启动约 150ms），是启动
/// 时间的主要来源之一。这里先并行解析，再用一次 PowerShell 批量下发；
/// PowerShell 失败才回退逐条 netsh，保证策略受限环境下仍可用。
pub async fn add_exclude_host_routes_via(
    hosts: &[&str],
    idx: u32,
    gw: Ipv4Addr,
) -> Vec<(Ipv4Addr, u32)> {
    let mut ips: Vec<Ipv4Addr> = Vec::new();
    let mut domains: Vec<String> = Vec::new();
    for host in hosts {
        if let Ok(ip) = host.parse::<Ipv4Addr>() {
            if !ips.contains(&ip) {
                ips.push(ip);
            }
        } else if !domains.iter().any(|d| d == host) {
            domains.push((*host).to_owned());
        }
    }
    // 面板域名（app/www.wxmuma.cn）也走同一份 dns_cache：之前它们每次启动都实时
    // DoH 解析，实测占 1097ms。命中即用落盘结果，缺失项才解析，解析结果并回缓存。
    let cached = super::dns_cache::load_fresh();
    let mut need_resolve: Vec<String> = Vec::new();
    let mut cache_hits = 0usize;
    for host in domains {
        let key = host.to_ascii_lowercase();
        match cached.as_ref().and_then(|map| map.get(&key)) {
            Some(addrs) if !addrs.is_empty() => {
                cache_hits += 1;
                for ip in addrs {
                    if !ips.contains(ip) {
                        ips.push(*ip);
                    }
                }
            }
            _ => need_resolve.push(host),
        }
    }
    if cache_hits > 0 {
        tracing::info!(hits = cache_hits, "tun: exclude-route dns cache hit");
    }

    let mut futs = Vec::new();
    for host in &need_resolve {
        let resolve_host = host.clone();
        let name = host.clone();
        futs.push(async move {
            let resolved = tokio::time::timeout(
                std::time::Duration::from_secs(4),
                tokio::task::spawn_blocking(move || {
                    (resolve_host.as_str(), 443u16).to_socket_addrs().ok()
                }),
            )
            .await;
            match resolved {
                Ok(Ok(addrs)) => (name, addrs),
                _ => (name, None),
            }
        });
    }
    let mut fresh: std::collections::HashMap<String, Vec<Ipv4Addr>> =
        std::collections::HashMap::new();
    for (host, addrs) in futures::future::join_all(futs).await {
        let Some(addrs) = addrs else {
            tracing::warn!(%host, "tun: exclude-route resolve timeout/fail");
            continue;
        };
        // `to_socket_addrs` 返回 IntoIter，其 is_empty() 依赖不稳定的
        // ExactSizeIterator::is_empty（#35428）；先收集成 Vec 再用稳定的 Vec::is_empty。
        let addrs: Vec<_> = addrs.collect();
        if addrs.is_empty() {
            tracing::warn!(%host, "tun: exclude-route resolve empty");
            continue;
        }
        let mut v4: Vec<Ipv4Addr> = Vec::new();
        for addr in addrs {
            if let std::net::IpAddr::V4(ip) = addr.ip() {
                v4.push(ip);
                if !ips.contains(&ip) {
                    ips.push(ip);
                }
            }
        }
        if !v4.is_empty() {
            fresh.insert(host.to_ascii_lowercase(), v4);
        }
    }
    // 合并写回：保留缓存里本次未涉及的条目，避免刷新时丢域名。
    if !fresh.is_empty() {
        let mut merged = cached.unwrap_or_default();
        merged.extend(fresh);
        super::dns_cache::store(&merged);
    }
    if ips.is_empty() {
        return Vec::new();
    }
    let started = std::time::Instant::now();
    apply_exclude_routes(&ips, idx, gw);
    // 语义约定：`ms=` 只用于 mod.rs 的 stage 行（从 started 起的累计），
    // 本文件所有耗时一律 `dur_ms=`（阶段耗时），避免解析器把两者混算。
    tracing::info!(
        count = ips.len(),
        dur_ms = started.elapsed().as_millis() as u64,
        "tun: batch exclude routes applied"
    );
    // 无论批量是否部分失败，都把全部 IP 登记进清理列表：停止时
    // remove_host_routes 对不存在的路由静默失败，宁可多删也不留残留 /32。
    ips.into_iter().map(|ip| (ip, idx)).collect()
}

/// 回落 1：批量 PowerShell（旧实现原样保留，仅在 IpHelper 全部失败时调用）。
fn add_exclude_host_routes_via_powershell(ips: &[Ipv4Addr], idx: u32, gw: Ipv4Addr) -> Result<()> {
    let list = ips
        .iter()
        .map(|ip| format!("'{ip}'"))
        .collect::<Vec<_>>()
        .join(",");
    // 脚本按「最终实际存在的 /32 路由」计数：已存在的路由（上次未清理干净）
    // 视为成功，全部失败才退出 1 触发 netsh 回退。若用 SilentlyContinue 直接
    // 吞掉错误，进程退出码恒为 0，New-NetRoute 不可用时会被误判为全部成功。
    let script = format!(
        "$idx={idx}; $ok=0; \
         foreach($ip in @({list})) {{ \
           $p=\"$ip/32\"; \
           if (-not (Get-NetRoute -DestinationPrefix $p -InterfaceIndex $idx -ErrorAction SilentlyContinue)) {{ \
             try {{ New-NetRoute -DestinationPrefix $p -InterfaceIndex $idx -NextHop '{gw}' \
               -RouteMetric 1 -PolicyStore ActiveStore -ErrorAction Stop | Out-Null }} catch {{ }} \
           }}; \
           if (Get-NetRoute -DestinationPrefix $p -InterfaceIndex $idx -ErrorAction SilentlyContinue) {{ $ok=$ok+1 }} \
         }}; \
         if ($ok -eq 0) {{ exit 1 }}"
    );
    powershell(&script)
}

/// 回落 2：逐条 netsh（策略受限环境下最后可用路径，失败静默）。
fn add_exclude_host_routes_via_netsh(ips: &[Ipv4Addr], idx: u32, gw: Ipv4Addr) {
    for ip in ips {
        let _ = run(
            "netsh",
            &[
                "interface",
                "ipv4",
                "add",
                "route",
                &format!("{ip}/32"),
                &format!("interface={idx}"),
                &format!("nexthop={gw}"),
                "metric=1",
                "store=active",
            ],
        );
    }
}

/// 撤销排除路由。用表里的整行删除（整行匹配含 NextHop），找不到即跳过。
pub fn remove_host_routes(routes: &[(Ipv4Addr, u32)]) {
    if routes.is_empty() {
        return;
    }
    let started = std::time::Instant::now();
    let mut removed = 0usize;
    let mut scan_failed = false;
    for (ip, idx) in routes {
        let Some(luid) = luid_from_index(*idx) else {
            scan_failed = true;
            continue;
        };
        let want = luid_value(&luid);
        let scan = for_each_v4_route(|row| {
            if luid_value(&row.InterfaceLuid) != want
                || row.DestinationPrefix.PrefixLength != 32
                || ipv4_of(&row.DestinationPrefix.Prefix) != Some(*ip)
            {
                return;
            }
            if delete_ok(delete_route(row)) {
                removed += 1;
            }
        });
        if scan.is_err() {
            scan_failed = true;
        }
    }
    if scan_failed {
        tracing::warn!("tun: iphelper host-route scan failed; falling back to netsh");
        remove_host_routes_via_netsh(routes);
        return;
    }
    tracing::info!(
        removed,
        total = routes.len(),
        dur_ms = started.elapsed().as_millis() as u64,
        "tun: host routes removed via iphelper"
    );
}

fn remove_host_routes_via_netsh(routes: &[(Ipv4Addr, u32)]) {
    for (ip, idx) in routes {
        let _ = run(
            "netsh",
            &[
                "interface",
                "ipv4",
                "delete",
                "route",
                &format!("{ip}/32"),
                &format!("interface={idx}"),
            ],
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_route_row_has_expected_shape() {
        let luid = 0x0000_0101_0000_00a5u64;
        let row = route_row(
            luid,
            12,
            Ipv4Addr::new(0, 0, 0, 0),
            1,
            Ipv4Addr::UNSPECIFIED,
            1,
        );
        // 接口用 LUID 定位（索引只作副本，LUID 才是稳定键）。
        assert_eq!(luid_value(&row.InterfaceLuid), luid);
        assert_eq!(row.InterfaceIndex, 12);
        // 地址族必须显式是 AF_INET，否则整行会被当作 IPv6 拒绝。
        assert_eq!(family_of(&row.DestinationPrefix.Prefix), AF_INET);
        assert_eq!(family_of(&row.NextHop), AF_INET);
        assert_eq!(row.DestinationPrefix.PrefixLength, 1);
        assert_eq!(
            ipv4_of(&row.DestinationPrefix.Prefix),
            Some(Ipv4Addr::UNSPECIFIED)
        );
        assert_eq!(ipv4_of(&row.NextHop), Some(Ipv4Addr::UNSPECIFIED));
        assert_eq!(row.Metric, 1);
        assert_eq!(row.Protocol, MIB_IPPROTO_NETMGMT);
    }

    #[test]
    fn host_route_row_keeps_prefix_len_and_gateway() {
        let row = route_row(
            0x1_0000_0002,
            7,
            Ipv4Addr::new(203, 0, 113, 9),
            32,
            Ipv4Addr::new(192, 168, 1, 1),
            1,
        );
        assert_eq!(row.DestinationPrefix.PrefixLength, 32);
        assert_eq!(
            ipv4_of(&row.DestinationPrefix.Prefix),
            Some(Ipv4Addr::new(203, 0, 113, 9))
        );
        assert_eq!(ipv4_of(&row.NextHop), Some(Ipv4Addr::new(192, 168, 1, 1)));
        assert_eq!(row.Metric, 1);
    }

    #[test]
    fn sockaddr_v4_roundtrips_octets() {
        // 覆盖会踩到字节序/符号位的取值：跨端序用 S_un_b 而非 S_addr。
        for ip in [
            "1.2.3.4",
            "10.99.0.1",
            "169.254.9.9",
            "128.0.0.0",
            "255.255.255.255",
        ] {
            let ip: Ipv4Addr = ip.parse().expect("ipv4 literal");
            let addr = sockaddr_v4(ip);
            assert_eq!(family_of(&addr), AF_INET);
            assert_eq!(ipv4_of(&addr), Some(ip));
        }
    }

    #[test]
    fn tun_interface_fields_set_mtu_and_skip_dad() {
        let luid = luid_from_value(0x0000_0101_0000_00b6);
        let mut row = ipinterface_row(&luid, 21);
        apply_tun_interface_fields(&mut row, 9000);
        assert_eq!(luid_value(&row.InterfaceLuid), luid_value(&luid));
        assert_eq!(row.InterfaceIndex, 21);
        assert_eq!(row.Family, AF_INET);
        assert_eq!(row.NlMtu, 9000);
        // DadTransmits=0 是关键：否则内核要等 DAD 完成才把地址标为可用
        // （旧 netsh 路径的 30×100ms 重试就是在等这个）。
        assert_eq!(row.DadTransmits, 0);
        assert_eq!(row.SitePrefixLength, 0);
    }

    #[test]
    fn unicast_row_uses_24_prefix_and_preferred_state() {
        let luid = luid_from_value(0x0000_0101_0000_00b6);
        let ip = Ipv4Addr::new(10, 97, 0, 1);
        let row = unicast_row(&luid, 21, ip);
        assert_eq!(family_of(&row.Address), AF_INET);
        assert_eq!(ipv4_of(&row.Address), Some(ip));
        // 与旧 netsh 的 255.255.255.0 等价。
        assert_eq!(row.OnLinkPrefixLength, 24);
        // 直接声明 Preferred，绕开 DAD 等待。
        assert_eq!(row.DadState, IpDadStatePreferred);
        assert_eq!(luid_value(&row.InterfaceLuid), luid_value(&luid));
    }

    #[test]
    fn guid_device_path_matches_windows_convention() {
        let guid = windows_sys::core::GUID {
            data1: 0xD61C_D77D,
            data2: 0x383D,
            data3: 0x4CAE,
            data4: [0x9A, 0x49, 0x37, 0xA0, 0x01, 0xC2, 0xCE, 0xAB],
        };
        // 与 HKLM\...\Tcpip6\Linkage\Bind 里的实际格式逐字一致（本机读取核对过）。
        assert_eq!(
            guid_device_path(&guid),
            r"\Device\{D61CD77D-383D-4CAE-9A49-37A001C2CEAB}"
        );
    }

    #[test]
    fn ipv6_skip_decision_table() {
        // 默认：TUN 没有 ::/0 → 跳过（普通用户开箱即快路径）。
        assert!(should_skip_ipv6_unbind(false, false, Some(false)));
        // TUN 抢了 ::/0 → 必须解绑。
        assert!(!should_skip_ipv6_unbind(false, false, Some(true)));
        // 探测失败 → 保守解绑。
        assert!(!should_skip_ipv6_unbind(false, false, None));
        // A/B 开关可强制跳过；强制开关优先级最高。
        assert!(should_skip_ipv6_unbind(false, true, Some(true)));
        assert!(!should_skip_ipv6_unbind(true, false, Some(false)));
        assert!(!should_skip_ipv6_unbind(true, true, Some(false)));
    }

    #[test]
    fn force_flag_parsing_is_strict() {
        assert!(parse_flag(Some("1")));
        assert!(parse_flag(Some("true")));
        assert!(parse_flag(Some(" TRUE ")));
        // 拼错/其它值一律不生效：宁可多跑一次解绑，也不要误把 IPv6 放出去。
        assert!(!parse_flag(None));
        assert!(!parse_flag(Some("")));
        assert!(!parse_flag(Some("0")));
        assert!(!parse_flag(Some("yes")));
    }

    /// 只读自检：确认 RegGetValueW + multi-sz 解析在本机真的能读出绑定列表。    /// 键不存在（极端精简系统）时直接跳过，不让测试依赖机器环境。
    #[test]
    fn read_tcpip6_bindings_parses_when_present() {
        let list = read_reg_multi_sz(
            windows_sys::Win32::System::Registry::HKEY_LOCAL_MACHINE,
            "SYSTEM\\CurrentControlSet\\Services\\Tcpip6\\Linkage",
            "Bind",
        );
        let Some(list) = list else {
            return;
        };
        assert!(!list.is_empty(), "Bind list present but empty");
        for entry in &list {
            assert!(
                entry.starts_with("\\Device\\{") && entry.ends_with('}'),
                "unexpected bind entry: {entry}"
            );
        }
    }
}
