//! GEOIP / GEOSITE 数据（纯文本，无 protobuf 依赖）。
//!
//! - GeoIP 文件：每行一个 CIDR，`#` 开头为注释。
//! - GeoSite 文件：v2fly domain-list 文本格式，支持 `domain:` / `full:` /
//!   `keyword:` 前缀与行内 `#` 注释；`include:` 与 `regexp:` 暂不支持（跳过）。
//!
//! 当前只加载 CN 一个分类（用户订阅里最常见的 `GEOIP,CN` / `GEOSITE,cn`）。

use std::{
    collections::HashSet,
    net::IpAddr,
    path::{Path, PathBuf},
};

use anyhow::{Context, Result};
use ipnet::IpNet;

/// 把 IP 统一成 u128：IPv4 映射到 `::ffff:0:0/96`，与原生 IPv6 空间不重叠。
fn ip_to_u128(ip: IpAddr) -> u128 {
    match ip {
        IpAddr::V4(v4) => 0xffff_0000_0000u128 | u128::from(u32::from(v4)),
        IpAddr::V6(v6) => u128::from(v6),
    }
}

/// GeoIP 集合：加载时把 CIDR 展开为排序区间表，查询用二分（O(log n)）。
#[derive(Debug, Default, Clone)]
pub struct GeoIp {
    /// 按起点排序的闭区间 `[start, end]`（u128 统一地址空间）。
    ranges: Vec<(u128, u128)>,
    /// CIDR 条数（保留供观测上报）。
    len: usize,
}

impl GeoIp {
    /// 从文件加载。
    ///
    /// # Errors
    ///
    /// 文件读取失败时返回错误；非法行会被跳过。
    pub fn load(path: &Path) -> Result<Self> {
        let content = std::fs::read_to_string(path)
            .with_context(|| format!("read geoip {}", path.display()))?;
        Ok(Self::parse(&content))
    }

    /// 从文本解析。
    #[must_use]
    pub fn parse(content: &str) -> Self {
        let mut ranges: Vec<(u128, u128)> = Vec::new();
        let mut len = 0usize;
        for line in content.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let Ok(net) = line.parse::<IpNet>() else {
                continue;
            };
            len += 1;
            let (start, end) = match net {
                IpNet::V4(n) => {
                    let base = 0xffff_0000_0000u128;
                    (
                        base | u128::from(u32::from(n.network())),
                        base | u128::from(u32::from(n.broadcast())),
                    )
                }
                IpNet::V6(n) => (u128::from(n.network()), u128::from(n.broadcast())),
            };
            ranges.push((start, end));
        }
        ranges.sort_unstable();
        // 合并重叠/相邻区间为不相交集：CIDR 可能嵌套（如 /8 包含 /24），
        // 单区间二分要求区间不相交，否则窄区间会遮蔽宽区间导致漏判。
        let mut merged: Vec<(u128, u128)> = Vec::with_capacity(ranges.len());
        for (start, end) in ranges {
            if let Some(last) = merged.last_mut()
                && start <= last.1.saturating_add(1)
            {
                last.1 = last.1.max(end);
                continue;
            }
            merged.push((start, end));
        }
        Self {
            ranges: merged,
            len,
        }
    }

    /// 判断 IP 是否属于本集合（二分查找覆盖该地址的区间）。
    #[must_use]
    pub fn contains(&self, ip: IpAddr) -> bool {
        let addr = ip_to_u128(ip);
        // 找起点 <= addr 的最后一个区间，再判 addr 是否落在其终点内。
        let idx = self.ranges.partition_point(|&(start, _)| start <= addr);
        idx > 0 && self.ranges[idx - 1].1 >= addr
    }

    /// 集合大小（CIDR 条数）。
    #[must_use]
    pub fn len(&self) -> usize {
        self.len
    }

    /// 是否为空。
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }
}

/// GeoSite 集合：full/suffix 用哈希（O(标签数)），keyword 保留线性（数量少）。
#[derive(Debug, Default, Clone)]
pub struct GeoSite {
    full: HashSet<String>,
    suffix: HashSet<String>,
    keywords: Vec<String>,
    len: usize,
}

impl GeoSite {
    /// 从文件加载。
    ///
    /// # Errors
    ///
    /// 文件读取失败时返回错误；不支持的行会被跳过。
    pub fn load(path: &Path) -> Result<Self> {
        let content = std::fs::read_to_string(path)
            .with_context(|| format!("read geosite {}", path.display()))?;
        Ok(Self::parse(&content))
    }

    /// 从文本解析。
    #[must_use]
    pub fn parse(content: &str) -> Self {
        let mut full = HashSet::new();
        let mut suffix = HashSet::new();
        let mut keywords = Vec::new();
        let mut len = 0usize;
        for raw in content.lines() {
            let line = raw.split('#').next().unwrap_or("").trim();
            if line.is_empty() || line.starts_with("include:") || line.starts_with("regexp:") {
                continue;
            }
            len += 1;
            if let Some(rest) = line.strip_prefix("full:") {
                full.insert(rest.trim().to_ascii_lowercase());
            } else if let Some(rest) = line.strip_prefix("domain:") {
                suffix.insert(rest.trim().to_ascii_lowercase());
            } else if let Some(rest) = line.strip_prefix("keyword:") {
                keywords.push(rest.trim().to_ascii_lowercase());
            } else {
                suffix.insert(line.to_ascii_lowercase());
            }
        }
        Self {
            full,
            suffix,
            keywords,
            len,
        }
    }

    /// 判断域名是否属于本集合。
    ///
    /// full 精确哈希；suffix 沿标签祖先链查哈希（`a.b.com` 查
    /// `a.b.com`/`b.com`/`com`，等价于原 `domain == suffix || ends_with(".suffix")`）；
    /// keyword 子串线性匹配。
    #[must_use]
    pub fn contains(&self, domain: &str) -> bool {
        let lower = domain.to_ascii_lowercase();
        if self.full.contains(&lower) {
            return true;
        }
        // 祖先链：从整域开始，逐段去掉最左标签。
        let mut candidate = lower.as_str();
        loop {
            if self.suffix.contains(candidate) {
                return true;
            }
            match candidate.find('.') {
                Some(pos) => candidate = &candidate[pos + 1..],
                None => break,
            }
        }
        self.keywords.iter().any(|kw| lower.contains(kw.as_str()))
    }

    /// 集合大小（规则条数）。
    #[must_use]
    pub fn len(&self) -> usize {
        self.len
    }

    /// 是否为空。
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }
}

/// GEOIP / GEOSITE 数据容器。
#[derive(Debug, Default, Clone)]
pub struct GeoData {
    pub geoip_cn: Option<GeoIp>,
    pub geosite_cn: Option<GeoSite>,
}

impl GeoData {
    /// 按可选的路径加载数据。
    ///
    /// # Errors
    ///
    /// 任一路径读取失败时返回错误。
    pub fn load(geoip: Option<&PathBuf>, geosite: Option<&PathBuf>) -> Result<Self> {
        let mut data = Self::default();
        if let Some(path) = geoip {
            data.geoip_cn = Some(GeoIp::load(path)?);
        }
        if let Some(path) = geosite {
            data.geosite_cn = Some(GeoSite::load(path)?);
        }
        Ok(data)
    }
}

/// geo 目录候选顺序（已去重）。
///
/// 顺序即优先级：当前数据目录（`%ProgramData%\MClash\geo`）→ exe 同级
/// （安装包自带，新机器上 ProgramData 还没写入时唯一的来源）→ 绝对
/// `C:\ProgramData\MClash\geo`（宿主裁剪掉 `ProgramData` 变量时）→
/// 旧目录 `McloudClient`（升级迁移未完成时）。
///
/// 两个模式（app 的 `Config::build_geo` 与 flclash 的 `load_geo`）必须共用
/// 这一份顺序，否则会出现「GUI 起得来、app 模式起不来」的分叉。
#[must_use]
pub fn candidate_dirs() -> Vec<PathBuf> {
    let mut dirs: Vec<PathBuf> = Vec::new();
    let mut push = |dir: PathBuf| {
        if !dirs.contains(&dir) {
            dirs.push(dir);
        }
    };
    if let Some(parent) = crate::logging::default_dir().parent() {
        push(parent.join("geo"));
    }
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        push(dir.join("geo"));
    }
    push(PathBuf::from("C:\\ProgramData\\MClash\\geo"));
    push(PathBuf::from("C:\\ProgramData\\McloudClient\\geo"));
    dirs
}

/// 找到第一个同时含 `geoip-cn.txt` 与 `geosite-cn.txt` 的候选目录。
#[must_use]
pub fn find_geo_dir() -> Option<PathBuf> {
    candidate_dirs()
        .into_iter()
        .find(|dir| dir.join("geoip-cn.txt").is_file() && dir.join("geosite-cn.txt").is_file())
}

/// 按候选顺序加载 geo，返回数据与来源目录。
///
/// 全都没有时返回 `(GeoData::default(), PathBuf::new())`：保持「缺数据不报错、
/// 由规则校验兜底」的既有语义（`router::geo_rules_require_data` 会给出明确错误）。
///
/// # Errors
///
/// 找到文件但读取/解析失败时返回错误。
pub fn load_with_fallback() -> Result<(GeoData, PathBuf)> {
    let Some(dir) = find_geo_dir() else {
        return Ok((GeoData::default(), PathBuf::new()));
    };
    let geoip = dir.join("geoip-cn.txt");
    let geosite = dir.join("geosite-cn.txt");
    let data = GeoData::load(Some(&geoip), Some(&geosite))
        .with_context(|| format!("load geo data from {}", dir.display()))?;
    Ok((data, dir))
}

pub(crate) fn cidr_contains(net: &IpNet, ip: IpAddr) -> bool {
    match (net, ip) {
        (IpNet::V4(net), IpAddr::V4(ip)) => net.contains(&ip),
        (IpNet::V6(net), IpAddr::V6(ip)) => net.contains(&ip),
        _ => false,
    }
}

/// 无分配的后缀匹配：`domain == suffix` 或 `domain` 以 `.suffix` 结尾。
pub(crate) fn suffix_matches(domain: &str, suffix: &str) -> bool {
    if domain == suffix {
        return true;
    }
    domain.len() > suffix.len()
        && domain.ends_with(suffix)
        && domain.as_bytes()[domain.len() - suffix.len() - 1] == b'.'
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn geoip_matches_cidr() {
        let geo = GeoIp::parse("# comment\n10.0.0.0/8\n\n2001:db8::/32\nbad-line\n");
        assert_eq!(geo.len(), 2);
        assert!(geo.contains("10.1.2.3".parse().unwrap()));
        assert!(!geo.contains("11.0.0.1".parse().unwrap()));
        assert!(geo.contains("2001:db8::1".parse().unwrap()));
    }

    #[test]
    fn geosite_matches_suffix_full_keyword() {
        let site = GeoSite::parse(
            "# comment\ndomain:example.com\nfull:api.test\nkeyword:google\ncn\ntld.example # inline\nregexp:^ad\\.\ninclude:other\n",
        );
        assert!(site.contains("www.example.com"));
        assert!(site.contains("example.com"));
        assert!(site.contains("api.test"));
        assert!(!site.contains("www.api.test"));
        assert!(site.contains("www.google.com"));
        assert!(site.contains("www.tld.example"));
        assert!(!site.contains("example.com.evil"));
    }

    #[test]
    fn suffix_matches_is_boundary_safe() {
        assert!(suffix_matches("a.b.com", "b.com"));
        assert!(suffix_matches("b.com", "b.com"));
        assert!(!suffix_matches("notb.com", "b.com"));
        assert!(!suffix_matches("b.com.evil", "b.com"));
    }
}
