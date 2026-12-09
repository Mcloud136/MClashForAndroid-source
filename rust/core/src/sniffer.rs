//! 域名嗅探：从连接首包还原域名，让 IP 直连流量也能按域名规则分流。
//!
//! 仅实现 TLS（ClientHello SNI）与 HTTP/1（Host 头）两种，端口白名单
//! 默认 TLS 443 / HTTP 80。不做 HTTP/2 HPACK、QUIC（自家 vless+ws+tls 用不到）。
//!
//! 嗅探在代理入口对「只有 IP、fake-ip 反查不到」的目标进行：peek 首包不消费，
//! 嗅出域名后用于路由匹配；`override_destination` 为真时进一步把实际访问目标
//! 也改成域名（节点侧按域名解析）。首包仍原样转发，嗅探不修改流量。

/// 嗅探配置（从 overlay YAML `sniffer` 段读，缺省用默认）。
#[derive(Debug, Clone)]
pub struct Config {
    pub enable: bool,
    /// 嗅出域名后是否替换实际访问目标（默认 true，同 mihomo）。
    pub override_destination: bool,
    /// TLS 嗅探端口（默认 443）。
    pub tls_ports: Vec<u16>,
    /// HTTP 嗅探端口（默认 80）。
    pub http_ports: Vec<u16>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            enable: true,
            override_destination: true,
            tls_ports: vec![443],
            http_ports: vec![80],
        }
    }
}

impl Config {
    /// 从 overlay YAML 的 `sniffer` mapping 解析；缺字段用默认。
    #[must_use]
    pub fn from_yaml(value: &serde_yaml_ng::Value) -> Self {
        let mut cfg = Self::default();
        let Some(map) = value.as_mapping() else {
            return cfg;
        };
        if let Some(enable) = map.get("enable").and_then(|v| v.as_bool()) {
            cfg.enable = enable;
        }
        if let Some(ov) = map.get("override-destination").and_then(|v| v.as_bool()) {
            cfg.override_destination = ov;
        }
        if let Some(ports) = parse_ports(map.get("tls-ports")) {
            cfg.tls_ports = ports;
        }
        if let Some(ports) = parse_ports(map.get("http-ports")) {
            cfg.http_ports = ports;
        }
        cfg
    }

    /// 该端口是否应嗅探，返回对应协议。
    #[must_use]
    pub fn protocol_for_port(&self, port: u16) -> Option<Protocol> {
        if self.tls_ports.contains(&port) {
            return Some(Protocol::Tls);
        }
        if self.http_ports.contains(&port) {
            return Some(Protocol::Http);
        }
        None
    }
}

/// 解析端口列表（YAML 序列，元素为整数）。
fn parse_ports(value: Option<&serde_yaml_ng::Value>) -> Option<Vec<u16>> {
    let seq = value?.as_sequence()?;
    let ports: Vec<u16> = seq
        .iter()
        .filter_map(|v| v.as_u64().and_then(|p| u16::try_from(p).ok()))
        .collect();
    if ports.is_empty() { None } else { Some(ports) }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Protocol {
    Tls,
    Http,
}

/// 从首包嗅探域名；嗅不出返回 None（不报错，调用方按原目标继续）。
#[must_use]
pub fn sniff(protocol: Protocol, data: &[u8]) -> Option<String> {
    let host = match protocol {
        Protocol::Tls => sniff_tls_sni(data)?,
        Protocol::Http => sniff_http_host(data)?,
    };
    normalize_host(&host)
}

/// 规范化主机：去端口、去尾点、小写；纯 IP 返回 None（嗅探只为还原域名）。
fn normalize_host(host: &str) -> Option<String> {
    let mut h = host.trim();
    // 去端口（host:port）；IPv6 字面量带方括号。
    if let Some(stripped) = h.strip_prefix('[') {
        // [::1]:443 → 视为 IP，拒绝。
        let _ = stripped;
        return None;
    }
    if let Some((name, _port)) = h.rsplit_once(':')
        && !name.contains(':')
    {
        h = name;
    }
    let h = h.trim_end_matches('.').to_ascii_lowercase();
    if h.is_empty() || h.parse::<std::net::IpAddr>().is_ok() {
        return None;
    }
    Some(h)
}

/// 解析 TLS ClientHello 的 SNI（server_name 扩展）。
///
/// 结构：TLS record(5B) → handshake(4B) → ClientHello body →
/// legacy_version(2) random(32) session_id(1+n) cipher_suites(2+n)
/// compression(1+n) extensions(2+n) → 逐扩展找 type=0x0000 的 SNI。
fn sniff_tls_sni(data: &[u8]) -> Option<String> {
    // record header：type=0x16(handshake)、version major=3。
    if data.len() < 5 || data[0] != 0x16 || data[1] != 3 {
        return None;
    }
    let record_len = u16::from_be_bytes([data[3], data[4]]) as usize;
    if record_len == 0 || record_len > 1 << 14 {
        return None;
    }
    let body = data.get(5..)?;
    // handshake header：type=0x01(ClientHello) + 3B 长度。
    if body.len() < 4 || body[0] != 0x01 {
        return None;
    }
    let hs_len = u32::from_be_bytes([0, body[1], body[2], body[3]]) as usize;
    let hello = body.get(4..4 + hs_len.min(body.len() - 4))?;
    let mut pos = 0usize;
    // legacy_version(2) + random(32)。
    pos += 2 + 32;
    // session_id。
    let sid_len = *hello.get(pos)? as usize;
    pos += 1 + sid_len;
    // cipher_suites。
    let cs_len = u16::from_be_bytes([*hello.get(pos)?, *hello.get(pos + 1)?]) as usize;
    pos += 2 + cs_len;
    // compression_methods。
    let cm_len = *hello.get(pos)? as usize;
    pos += 1 + cm_len;
    // extensions。
    let ext_total = u16::from_be_bytes([*hello.get(pos)?, *hello.get(pos + 1)?]) as usize;
    pos += 2;
    let ext_end = (pos + ext_total).min(hello.len());
    while pos + 4 <= ext_end {
        let ext_type = u16::from_be_bytes([hello[pos], hello[pos + 1]]);
        let ext_len = u16::from_be_bytes([hello[pos + 2], hello[pos + 3]]) as usize;
        pos += 4;
        let ext_data = hello.get(pos..pos + ext_len)?;
        if ext_type == 0x0000 {
            // SNI：server_name_list(2B 总长) → 逐条 name_type(1) + len(2) + name。
            if ext_data.len() < 2 {
                return None;
            }
            let mut p = 2usize;
            while p + 3 <= ext_data.len() {
                let name_type = ext_data[p];
                let name_len = u16::from_be_bytes([ext_data[p + 1], ext_data[p + 2]]) as usize;
                p += 3;
                let name = ext_data.get(p..p + name_len)?;
                if name_type == 0 {
                    return std::str::from_utf8(name).ok().map(str::to_owned);
                }
                p += name_len;
            }
            return None;
        }
        pos += ext_len;
    }
    None
}

/// 解析 HTTP/1 请求的 Host 头。
fn sniff_http_host(data: &[u8]) -> Option<String> {
    // 只看请求头（到 \r\n\r\n），且必须是已知方法开头。
    let text = std::str::from_utf8(data).ok()?;
    let head = text.split("\r\n\r\n").next()?;
    let mut lines = head.split("\r\n");
    let request_line = lines.next()?;
    const METHODS: [&str; 9] = [
        "GET", "POST", "HEAD", "PUT", "DELETE", "OPTIONS", "CONNECT", "PATCH", "TRACE",
    ];
    if !METHODS
        .iter()
        .any(|m| request_line.starts_with(&format!("{m} ")))
    {
        return None;
    }
    for line in lines {
        if let Some((name, value)) = line.split_once(':')
            && name.eq_ignore_ascii_case("host")
        {
            return Some(value.trim().to_owned());
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 构造一个带 SNI 的最小 TLS ClientHello。
    fn client_hello(sni: &str) -> Vec<u8> {
        // SNI 扩展内容。
        let name = sni.as_bytes();
        let mut sni_ext = Vec::new();
        let list_len = (3 + name.len()) as u16;
        sni_ext.extend_from_slice(&list_len.to_be_bytes());
        sni_ext.push(0); // name_type=host_name
        sni_ext.extend_from_slice(&(name.len() as u16).to_be_bytes());
        sni_ext.extend_from_slice(name);
        // extensions：type=0 + len + data。
        let mut extensions = Vec::new();
        extensions.extend_from_slice(&0u16.to_be_bytes());
        extensions.extend_from_slice(&(sni_ext.len() as u16).to_be_bytes());
        extensions.extend_from_slice(&sni_ext);
        // ClientHello body。
        let mut hello = Vec::new();
        hello.extend_from_slice(&[0x03, 0x03]); // legacy_version
        hello.extend_from_slice(&[0u8; 32]); // random
        hello.push(0); // session_id len=0
        hello.extend_from_slice(&2u16.to_be_bytes()); // cipher_suites len
        hello.extend_from_slice(&[0x13, 0x01]); // TLS_AES_128_GCM
        hello.push(1); // compression len
        hello.push(0); // null
        hello.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
        hello.extend_from_slice(&extensions);
        // handshake header。
        let mut handshake = vec![0x01];
        let hs_len = hello.len() as u32;
        handshake.extend_from_slice(&hs_len.to_be_bytes()[1..]);
        handshake.extend_from_slice(&hello);
        // record header。
        let mut record = vec![0x16, 0x03, 0x01];
        record.extend_from_slice(&(handshake.len() as u16).to_be_bytes());
        record.extend_from_slice(&handshake);
        record
    }

    #[test]
    fn tls_sni_extracted() {
        let data = client_hello("www.google.com");
        assert_eq!(
            sniff(Protocol::Tls, &data).as_deref(),
            Some("www.google.com")
        );
    }

    #[test]
    fn tls_sni_with_port_and_case_normalized() {
        let data = client_hello("Example.COM");
        assert_eq!(sniff(Protocol::Tls, &data).as_deref(), Some("example.com"));
    }

    #[test]
    fn tls_non_hello_returns_none() {
        assert_eq!(sniff(Protocol::Tls, &[0x17, 0x03, 0x03, 0, 0]), None);
        assert_eq!(sniff(Protocol::Tls, &[]), None);
    }

    #[test]
    fn http_host_extracted() {
        let req = b"GET /path HTTP/1.1\r\nHost: www.example.com\r\nUser-Agent: x\r\n\r\n";
        assert_eq!(
            sniff(Protocol::Http, req).as_deref(),
            Some("www.example.com")
        );
    }

    #[test]
    fn http_host_with_port_stripped() {
        let req = b"GET / HTTP/1.1\r\nHost: example.com:8080\r\n\r\n";
        assert_eq!(sniff(Protocol::Http, req).as_deref(), Some("example.com"));
    }

    #[test]
    fn http_host_ip_rejected() {
        let req = b"GET / HTTP/1.1\r\nHost: 1.2.3.4\r\n\r\n";
        assert_eq!(sniff(Protocol::Http, req), None);
    }

    #[test]
    fn http_non_request_returns_none() {
        assert_eq!(sniff(Protocol::Http, b"HTTP/1.1 200 OK\r\n\r\n"), None);
    }

    #[test]
    fn port_whitelist_default() {
        let cfg = Config::default();
        assert_eq!(cfg.protocol_for_port(443), Some(Protocol::Tls));
        assert_eq!(cfg.protocol_for_port(80), Some(Protocol::Http));
        assert_eq!(cfg.protocol_for_port(8080), None);
    }

    #[test]
    fn config_from_yaml_overrides() {
        let yaml: serde_yaml_ng::Value = serde_yaml_ng::from_str(
            "enable: false\noverride-destination: false\ntls-ports: [443, 8443]\nhttp-ports: [80, 8080]\n",
        )
        .unwrap();
        let cfg = Config::from_yaml(&yaml);
        assert!(!cfg.enable);
        assert!(!cfg.override_destination);
        assert_eq!(cfg.protocol_for_port(8443), Some(Protocol::Tls));
        assert_eq!(cfg.protocol_for_port(8080), Some(Protocol::Http));
    }
}
