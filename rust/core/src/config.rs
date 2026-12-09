//! CLI 配置。
//!
//! 两种模式：
//! - `--profile <json>`：加载 Clash 风格 profile（由 `script/clash2profile.py` 从 YAML 转换）。
//! - `--server/--uuid`：单节点模式，内部合成一个只含 `MATCH` 规则的 profile。

use std::{collections::HashMap, net::SocketAddr, path::PathBuf};

use anyhow::{Context, Result, bail};
use clap::Parser;

use crate::{
    geo::GeoData,
    profile::{Profile, Proxy, WsOpts},
};

/// `--listen` 的默认值：`validate()` 需要用它判断「用户是否用了默认值」。
const DEFAULT_LISTEN: &str = "127.0.0.1:1080";

/// 最小 Rust 客户端数据面：SOCKS5 入站 -> 规则分流 -> VLESS/WS/TLS/mlkem 出站。
#[derive(Debug, Clone, Parser)]
#[command(name = "client-core", version, about)]
pub struct Config {
    /// 本地 SOCKS5 监听地址。
    #[arg(long, default_value = DEFAULT_LISTEN)]
    pub listen: String,

    /// 加载 Clash 风格 JSON profile。
    #[arg(long)]
    pub profile: Option<String>,

    /// 单节点模式：节点入口 `host:port`。
    #[arg(long, required_unless_present_any = ["profile", "profile_url", "managed", "flclash_pipe"])]
    pub server: Option<String>,

    /// VLESS 用户 UUID。
    #[arg(long, required_unless_present_any = ["profile", "profile_url", "managed", "flclash_pipe"])]
    pub uuid: Option<String>,

    /// 加密串，如 `mlkem768x25519plus.native.1rtt.<public>`；缺省为明文。
    #[arg(long)]
    pub encryption: Option<String>,

    /// WS 请求路径。
    #[arg(long, default_value = "/cdn-api")]
    pub path: String,

    /// WS Host 头；缺省取 server 的 host 部分。
    #[arg(long)]
    pub host: Option<String>,

    /// 跳过 TLS 证书校验（仅测试用）。
    #[arg(long, default_value_t = false)]
    pub insecure: bool,

    /// GeoIP CN 数据文件（每行一个 CIDR）。
    #[arg(long)]
    pub geoip: Option<PathBuf>,

    /// GeoSite CN 数据文件（v2fly domain-list 文本格式）。
    #[arg(long)]
    pub geosite: Option<PathBuf>,

    /// 启用 fake-ip DNS 服务（UDP），例如 `127.0.0.1:5353`。
    #[arg(long)]
    pub dns_listen: Option<String>,

    /// fake-ip 模式下 `DIRECT` 域名使用的上游 DNS。
    #[arg(long, default_value = "223.5.5.5:53")]
    pub dns_upstream: String,

    /// 订阅/配置 URL（须返回 JSON profile，YAML 需先经 clash2profile.py 转换）。
    #[arg(long)]
    pub profile_url: Option<String>,

    /// 配置热重载间隔（秒）；0 表示禁用。
    #[arg(long, default_value_t = 0)]
    pub reload_interval: u64,

    /// IPC 命名管道名（如 `\\.\pipe\mcloud-client`）；缺省不启用控制面接口。
    #[arg(long)]
    pub ipc_pipe: Option<String>,

    /// 日志目录；缺省为 `%ProgramData%\McloudClient\logs`。
    #[arg(long)]
    pub log_dir: Option<PathBuf>,

    /// 以 Windows 服务方式运行（由服务控制管理器启动）。
    #[arg(long, default_value_t = false)]
    pub service: bool,

    /// 托管模式：初始空配置（MATCH,DIRECT），等待 GUI 通过 apply_profile 注入。
    #[arg(long, default_value_t = false)]
    pub managed: bool,

    /// FlClash GUI 管道地址（如 `\\.\pipe\MclashCore`）。
    ///
    /// 指定时进入 FlClash 兼容模式：主动 dial GUI 的管道并讲 `area.verb` 协议。
    /// 服务模式配合 `--service` 使用时，进程常驻、GUI 启动后自动连上。
    #[arg(long)]
    pub flclash_pipe: Option<String>,
}

impl Config {
    /// 构造 profile：优先读文件，否则用单节点参数合成。
    ///
    /// # Errors
    ///
    /// profile 读取/解析失败，或单节点参数缺失/端口非法时返回错误。
    pub fn build_profile(&self) -> Result<Profile> {
        if let Some(path) = &self.profile {
            let data =
                std::fs::read_to_string(path).with_context(|| format!("read profile {path}"))?;
            let mut profile: Profile =
                serde_json::from_str(&data).with_context(|| format!("parse profile {path}"))?;
            let secrets = profile.take_capability_secrets()?;
            crate::capability::global().replace(secrets)?;
            return Ok(profile);
        }
        let server = self.server.as_deref().context("--server is required")?;
        let uuid = self.uuid.as_deref().context("--uuid is required")?;
        let (host, port) = split_host_port(server)?;
        let ws_host = self.host.clone().unwrap_or_else(|| host.clone());
        let proxy = Proxy {
            name: "default".to_owned(),
            kind: "vless".to_owned(),
            server: host,
            port,
            uuid: uuid.to_owned(),
            network: "ws".to_owned(),
            tls: true,
            servername: Some(ws_host.clone()),
            encryption: self.encryption.clone(),
            ws_opts: Some(WsOpts {
                path: self.path.clone(),
                headers: HashMap::from([("Host".to_owned(), ws_host)]),
            }),
            xhttp_opts: None,
            ech_opts: None,
            alpn: Vec::new(),
            require_alpn: false,
            happy_eyeballs: None,
            http_headers: Default::default(),
            capability: None,
            skip_cert_verify: self.insecure,
        };
        Ok(Profile {
            proxies: vec![proxy],
            proxy_groups: Vec::new(),
            rule_providers: HashMap::new(),
            rules: vec!["MATCH,default".to_owned()],
        })
    }

    /// 加载 GEOIP/GEOSITE 数据。
    ///
    /// 未显式指定路径时，按 [`crate::geo::candidate_dirs`] 的候选顺序回退
    /// （ProgramData → exe 同级 → 绝对路径 → 旧目录）：新机器上安装包自带的
    /// geo 在 exe 同级，只认 ProgramData 会让 app 模式直接起不来。
    /// 逐文件回退语义保留：只显式给了 `--geoip` 时，geosite 仍会去候选目录找。
    ///
    /// # Errors
    ///
    /// 显式指定的数据文件读取失败时返回错误。
    pub fn build_geo(&self) -> Result<GeoData> {
        // 与 flclash 模式共用同一份候选顺序（ProgramData → exe 同级 → 绝对路径
        // → 旧目录）：只认 ProgramData 会让「安装包自带 geo、但 ProgramData 尚未
        // 写入」的新机器起不来。逐文件回退语义保留。
        let fallback_dir = if self.geoip.is_none() || self.geosite.is_none() {
            crate::geo::find_geo_dir()
        } else {
            None
        };
        if let Some(dir) = &fallback_dir {
            let preferred = crate::geo::candidate_dirs().into_iter().next();
            if preferred.as_ref() != Some(dir) {
                tracing::warn!(dir = %dir.display(), "geo: loaded from non-preferred path");
            }
        }
        let geoip = self
            .geoip
            .clone()
            .or_else(|| fallback_dir.as_ref().map(|dir| dir.join("geoip-cn.txt")));
        let geosite = self
            .geosite
            .clone()
            .or_else(|| fallback_dir.as_ref().map(|dir| dir.join("geosite-cn.txt")));
        GeoData::load(geoip.as_ref(), geosite.as_ref())
    }

    /// 校验互斥/被忽略的参数组合。
    ///
    /// `--flclash-pipe` 命中后主导航直接进入兼容模式，其它模式参数会被静默丢弃：
    /// 与 `--ipc-pipe` 同时给出会让内核 Message server 与 GUI 抢同名管道
    /// （`os error 5`），因此这里把「静默丢弃」升级为启动期错误。
    ///
    /// # Errors
    ///
    /// 互斥参数同时出现时返回错误。
    pub fn validate(&self) -> Result<()> {
        if self.flclash_pipe.is_some() && self.ipc_pipe.is_some() {
            bail!(
                "--flclash-pipe 与 --ipc-pipe 互斥：前者使用 FlClash 兼容协议，后者是 Message 协议"
            );
        }
        if self.flclash_pipe.is_some() && (self.profile.is_some() || self.profile_url.is_some()) {
            bail!(
                "--flclash-pipe 下不能同时指定 --profile/--profile-url：profile 只能由 config.setup 的 base.path 注入"
            );
        }
        if self.profile.is_some() && self.profile_url.is_some() {
            bail!("--profile 与 --profile-url 互斥");
        }
        if self.flclash_pipe.is_some() && self.listen != DEFAULT_LISTEN {
            // listen 有默认值，无法区分用户是否显式给出，只能告警。
            tracing::warn!(
                listen = %self.listen,
                "--listen is ignored when --flclash-pipe is set"
            );
        }
        Ok(())
    }

    /// 解析上游 DNS 地址。
    ///
    /// # Errors
    ///
    /// `--dns-upstream` 不是合法的 `ip:port` 时返回错误。
    pub fn dns_upstream_addr(&self) -> Result<SocketAddr> {
        self.dns_upstream
            .parse()
            .with_context(|| format!("invalid --dns-upstream {}", self.dns_upstream))
    }
}

fn split_host_port(server: &str) -> Result<(String, u16)> {
    let rest = server
        .trim_start_matches("wss://")
        .trim_start_matches("ws://");
    let (host, port) = rest
        .rsplit_once(':')
        .context("--server must be host:port")?;
    let port: u16 = port.parse().context("invalid --server port")?;
    // IPv6 字面量形如 `[::1]:443`：方括号必须剥掉，否则会被当作 host 写进 DNS
    // 解析目标、TLS servername 与 Host 头，IPv6 单节点完全不可用。
    let host = host.trim_matches(['[', ']']);
    Ok((host.to_owned(), port))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config(server: &str) -> Config {
        Config {
            listen: "127.0.0.1:1080".to_owned(),
            profile: None,
            server: Some(server.to_owned()),
            uuid: Some("11111111-1111-1111-1111-111111111111".to_owned()),
            encryption: Some("mlkem768x25519plus.native.1rtt.abc".to_owned()),
            path: "/cdn-api".to_owned(),
            host: None,
            insecure: false,
            geoip: None,
            geosite: None,
            dns_listen: None,
            dns_upstream: "223.5.5.5:53".to_owned(),
            profile_url: None,
            reload_interval: 0,
            ipc_pipe: None,
            log_dir: None,
            service: false,
            managed: false,
            flclash_pipe: None,
        }
    }

    #[test]
    fn synthetic_profile_has_match_rule() {
        let profile = config("hk2.example.com:443").build_profile().unwrap();
        assert_eq!(profile.proxies.len(), 1);
        assert_eq!(profile.proxies[0].server, "hk2.example.com");
        assert_eq!(profile.proxies[0].port, 443);
        assert_eq!(profile.proxies[0].ws_path(), "/cdn-api");
        assert_eq!(profile.rules, vec!["MATCH,default".to_owned()]);
    }

    #[test]
    fn rejects_missing_port() {
        assert!(config("hk2.example.com").build_profile().is_err());
    }

    // ===== APP-4：CLI 契约（走 clap，不用结构体字面量）=====

    #[test]
    fn clap_requires_server_and_uuid_unless_exempt() {
        assert!(Config::try_parse_from(["x", "--server", "a:1"]).is_err());
        assert!(Config::try_parse_from(["x", "--uuid", "u"]).is_err());
    }

    #[test]
    fn clap_accepts_each_exempt_mode() {
        // 四条例外：profile / profile_url / managed / flclash_pipe。
        assert!(Config::try_parse_from(["x", "--profile", "p.json"]).is_ok());
        assert!(Config::try_parse_from(["x", "--profile-url", "https://a/b"]).is_ok());
        assert!(Config::try_parse_from(["x", "--managed"]).is_ok());
        assert!(Config::try_parse_from(["x", "--flclash-pipe", r"\\.\pipe\x"]).is_ok());
    }

    #[test]
    fn validate_rejects_mutually_exclusive_modes() {
        let conflict = Config::try_parse_from(["x", "--profile", "a", "--profile-url", "b"])
            .expect("clap should accept, validate should reject");
        assert!(conflict.validate().is_err());

        let pipes = Config::try_parse_from([
            "x",
            "--ipc-pipe",
            r"\\.\pipe\a",
            "--flclash-pipe",
            r"\\.\pipe\b",
        ])
        .expect("clap should accept, validate should reject");
        assert!(pipes.validate().is_err());

        let profile_with_pipe =
            Config::try_parse_from(["x", "--flclash-pipe", r"\\.\pipe\b", "--profile", "p.json"])
                .expect("clap should accept");
        assert!(profile_with_pipe.validate().is_err());
    }

    #[test]
    fn validate_accepts_single_node_and_warns_only_on_listen() {
        let ok = Config::try_parse_from(["x", "--server", "a:1", "--uuid", "u"]).expect("parse");
        assert!(ok.validate().is_ok());

        // flclash_pipe + 非默认 listen 只告警，不报错。
        let warn_only = Config::try_parse_from([
            "x",
            "--flclash-pipe",
            r"\\.\pipe\b",
            "--listen",
            "127.0.0.1:9999",
        ])
        .expect("parse");
        assert!(warn_only.validate().is_ok());
    }

    #[test]
    fn split_host_port_strips_ipv6_brackets() {
        assert_eq!(
            split_host_port("wss://[::1]:443").unwrap(),
            ("::1".to_owned(), 443)
        );
        assert_eq!(
            split_host_port("ws://a.com:80").unwrap(),
            ("a.com".to_owned(), 80)
        );
        assert_eq!(
            split_host_port("a.com:443").unwrap(),
            ("a.com".to_owned(), 443)
        );
    }
}
