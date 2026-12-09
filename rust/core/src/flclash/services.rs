//! FlClash 服务解锁探测（译自 core/service_rules.go / service_check.go）。
//!
//! 状态字符串为契约（Dart 按 id 映射本地化文案）；判定顺序与 Go 逐条对齐。

use std::{sync::Arc, time::Duration};

use serde_json::{Value, json};

use crate::profile::Proxy;

const UA: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36";
const SMALL: usize = 16 * 1024;
const HTML: usize = 512 * 1024;
const SCAN: usize = 8 * 1024 * 1024;

const DISNEY_AUTH: &str =
    "Bearer ZGlzbmV5JmJyb3dzZXImMS4wLjA.Cu56AgSfBTDag5NiRA81oLHkDZfu5L3CKadnefEAY84";

const CLAUDE_BLOCKED: [&str; 10] = ["AF", "BY", "CN", "CU", "HK", "IR", "KP", "MO", "RU", "SY"];
const GEMINI_BLOCKED: [&str; 9] = [
    "CHN", "RUS", "BLR", "CUB", "IRN", "PRK", "SYR", "HKG", "MAC",
];

/// 每条目 5 字节：alpha-3 + alpha-2，按 alpha-3 排序（同 Go iso3166Packed）。
const ISO3166_PACKED: &str = "ABWAWAFGAFAGOAOAIAAIALAAXALBALANDADAREAEARGARARMAMASMASATAAQATFTFATGAGAUSAUAUTATAZEAZBDIBIBELBEBENBJBESBQBFABFBGDBDBGRBGBHRBHBHSBSBIHBABLMBLBLRBYBLZBZBMUBMBOLBOBRABRBRBBBBRNBNBTNBTBVTBVBWABWCAFCFCANCACCKCCCHECHCHLCLCHNCNCIVCICMRCMCODCDCOGCGCOKCKCOLCOCOMKMCPVCVCRICRCUBCUCUWCWCXRCXCYMKYCYPCYCZECZDEUDEDJIDJDMADMDNKDKDOMDODZADZECUECEGYEGERIERESHEHESPESESTEEETHETFINFIFJIFJFLKFKFRAFRFROFOFSMFMGABGAGBRGBGEOGEGGYGGGHAGHGIBGIGINGNGLPGPGMBGMGNBGWGNQGQGRCGRGRDGDGRLGLGTMGTGUFGFGUMGUGUYGYHKGHKHMDHMHNDHNHRVHRHTIHTHUNHUIDNIDIMNIMINDINIOTIOIRLIEIRNIRIRQIQISLISISRILITAITJAMJMJEYJEJORJOJPNJPKAZKZKENKEKGZKGKHMKHKIRKIKNAKNKORKRKWTKWLAOLALBNLBLBRLRLBYLYLCALCLIELILKALKLSOLSLTULTLUXLULVALVMACMOMAFMFMARMAMCOMCMDAMDMDGMGMDVMVMEXMXMHLMHMKDMKMLIMLMLTMTMMRMMMNEMEMNGMNMNPMPMOZMZMRTMRMSRMSMTQMQMUSMUMWIMWMYSMYMYTYTNAMNANCLNCNERNENFKNFNGANGNICNINIUNUNLDNLNORNONPLNPNRUNRNZLNZOMNOMPAKPKPANPAPCNPNPERPEPHLPHPLWPWPNGPGPOLPLPRIPRPRKKPPRTPTPRYPYPSEPSPYFPFQATQAREUREROURORUSRURWARWSAUSASDNSDSENSNSGPSGSGSGSSHNSHSJMSJSLBSBSLESLSLVSVSMRSMSOMSOSPMPMSRBRSSSDSSSTPSTSURSRSVKSKSVNSISWESESWZSZSXMSXSYCSCSYRSYTCATCTCDTDTGOTGTHATHTJKTJTKLTKTKMTMTLSTLTONTOTTOTTTUNTNTURTRTUVTVTWNTWTZATZUGAUGUKRUAUMIUMURYUYUSAUSUZBUZVATVAVCTVCVENVEVGBVGVIRVIVNMVNVUTVUWLFWFWSMWSYEMYEZAFZAZMBZMZWEZW";

pub struct Outcome {
    pub status: &'static str,
    pub region: String,
}

impl Outcome {
    fn new(status: &'static str) -> Self {
        Self {
            status,
            region: String::new(),
        }
    }
    fn with_region(mut self, region: String) -> Self {
        self.region = region;
        self
    }
}

struct Resp {
    code: u16,
    body: String,
    location: String,
}

/// 探测环境：经指定节点（或直连）发请求，剩余预算逐请求递减。
///
/// `dials` 记录实际发起过的拨号目标 `host:port`（含失败尝试，同 Go
/// probeDialer.track 在拨号前登记）；应答落地时据此生成 route.check 的命中链。
pub struct Env<'a> {
    pub proxy: Option<&'a Proxy>,
    pub metrics: Arc<crate::metrics::KernelMetrics>,
    pub deadline: std::time::Instant,
    pub per_request: Duration,
    pub dials: std::sync::Mutex<Vec<String>>,
}

impl Env<'_> {
    /// 本次探测的命中链（同 Go probeDialer.hits）：每个拨号目标一条，
    /// 出口按「指定节点名优先，否则按路由规则」重解析；同 host 去重保序。
    pub async fn route_hits(
        &self,
        router: &crate::router::Router,
        resolver: &crate::resolver::Resolver,
        proxy_name: &str,
    ) -> Vec<Value> {
        super::methods::probe_hits(router, resolver, &self.dials, proxy_name).await
    }

    async fn send(
        &self,
        method: &str,
        url: &str,
        headers: &[(&str, &str)],
        body: Option<&[u8]>,
        max_body: usize,
        scan: bool,
        stop: impl Fn(&str) -> bool + Copy,
    ) -> Result<Resp, String> {
        let remaining = self
            .deadline
            .saturating_duration_since(std::time::Instant::now());
        if remaining.is_zero() {
            return Err("timeout".to_owned());
        }
        let limit = remaining.min(self.per_request);
        let (host, port, path, https) = super::methods::parse_probe_url(url)?;
        if let Ok(mut dials) = self.dials.lock() {
            dials.push(format!("{host}:{port}"));
        }
        let target = crate::socks5::Target {
            addr: crate::socks5::TargetAddr::Domain(host.clone()),
            port,
        };
        let mut all_headers: Vec<(&str, &str)> = vec![("user-agent", UA)];
        all_headers.extend_from_slice(headers);
        match self.proxy {
            Some(p) => {
                let (mut stream, pumps) = crate::outbound::connect_proxy_with_budget_and_metrics(
                    p,
                    &target,
                    limit,
                    Arc::clone(&self.metrics),
                )
                .await
                .map_err(|e| e.to_string())?;
                let result = super::methods::http_request(
                    &mut stream,
                    &host,
                    method,
                    &path,
                    &all_headers,
                    body,
                    https,
                    limit,
                    max_body,
                    scan,
                    stop,
                )
                .await;
                for h in pumps {
                    h.abort();
                }
                let (code, raw_body, location) = result?;
                Ok(Resp {
                    code,
                    body: raw_body,
                    location,
                })
            }
            None => {
                let mut stream = tokio::time::timeout(
                    limit,
                    tokio::net::TcpStream::connect(format!("{host}:{port}")),
                )
                .await
                .map_err(|_| "timeout".to_owned())?
                .map_err(|e| e.to_string())?;
                let (code, raw_body, location) = super::methods::http_request(
                    &mut stream,
                    &host,
                    method,
                    &path,
                    &all_headers,
                    body,
                    https,
                    limit,
                    max_body,
                    scan,
                    stop,
                )
                .await?;
                Ok(Resp {
                    code,
                    body: raw_body,
                    location,
                })
            }
        }
    }

    async fn get(&self, url: &str, max_body: usize) -> Result<Resp, String> {
        self.send("GET", url, &[], None, max_body, false, |_| false)
            .await
    }

    /// scan 探测（同 Go `serviceEnv.scan`）：8MB 上限，解码后 body 命中
    /// `until` 即提前停读。
    async fn scan(&self, url: &str, until: impl Fn(&str) -> bool + Copy) -> Result<Resp, String> {
        self.send("GET", url, &[], None, SCAN, true, until).await
    }
}

fn item_from(result: &Result<Resp, String>) -> Option<Outcome> {
    match result {
        Ok(_) => None,
        Err(e) if e.contains("timeout") => Some(Outcome::new("timeout")),
        Err(_) => Some(Outcome::new("failed")),
    }
}

fn resp_or_outcome(result: Result<Resp, String>) -> std::result::Result<Resp, Outcome> {
    result.map_err(|error| {
        if error.contains("timeout") {
            Outcome::new("timeout")
        } else {
            Outcome::new("failed")
        }
    })
}

pub fn status_from_code(code: u16) -> &'static str {
    if (200..300).contains(&code) {
        "available"
    } else if matches!(code, 401 | 403 | 429 | 451) {
        "restricted"
    } else {
        "unavailable"
    }
}

fn contains_any(lower: &str, needles: &[&str]) -> bool {
    needles.iter().any(|n| lower.contains(n))
}

/// 取 `"key"\s*:\s*"value"` 形式的第一个值。
fn json_str(body: &str, key: &str) -> String {
    let pat = format!("\"{key}\"");
    let Some(k) = body.find(&pat) else {
        return String::new();
    };
    let rest = &body[k + pat.len()..];
    let rest = rest.trim_start();
    let Some(rest) = rest.strip_prefix(':') else {
        return String::new();
    };
    let rest = rest.trim_start();
    let Some(rest) = rest.strip_prefix('"') else {
        return String::new();
    };
    match rest.find('"') {
        Some(end) => rest[..end].to_owned(),
        None => String::new(),
    }
}

fn trace_value(body: &str, key: &str) -> String {
    for line in body.lines() {
        if let Some(rest) = line.strip_prefix(&format!("{key}=")) {
            return rest.trim().to_owned();
        }
    }
    String::new()
}

fn is_ascii_upper(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_uppercase())
}

/// 国家码归一为 alpha-2（同 Go normalizeRegion）。
pub fn normalize_region(code: &str) -> String {
    let code = code.trim().to_ascii_uppercase();
    match code.len() {
        2 if is_ascii_upper(&code) => code,
        3 if is_ascii_upper(&code) => {
            let bytes = ISO3166_PACKED.as_bytes();
            let (mut low, mut high) = (0usize, bytes.len() / 5);
            while low < high {
                let mid = (low + high) / 2;
                let entry = &ISO3166_PACKED[mid * 5..mid * 5 + 3];
                match entry.cmp(code.as_str()) {
                    std::cmp::Ordering::Less => low = mid + 1,
                    std::cmp::Ordering::Greater => high = mid,
                    std::cmp::Ordering::Equal => {
                        return ISO3166_PACKED[mid * 5 + 3..mid * 5 + 5].to_owned();
                    }
                }
            }
            String::new()
        }
        _ => String::new(),
    }
}

fn youtube_region(body: &str) -> String {
    if let Some(k) = body
        .find("id=\"country-code\"")
        .or_else(|| body.find("id='country-code'"))
    {
        let rest = &body[k..];
        if let Some(gt) = rest.find('>') {
            let tail = rest[gt + 1..].trim_start();
            let code: String = tail
                .chars()
                .take_while(|c| c.is_ascii_alphabetic())
                .collect();
            if (2..=3).contains(&code.len()) {
                return code;
            }
        }
    }
    for key in ["GL", "countryCode", "country_code"] {
        let v = json_str(body, key);
        if v.len() == 2 {
            return v;
        }
    }
    String::new()
}

fn tiktok_region(body: &str) -> String {
    let Some(k) = body.find("\"webapp.app-context\"") else {
        return String::new();
    };
    let rest = &body[k..];
    let Some(open) = rest.find('{') else {
        return String::new();
    };
    let scope = match rest[open..].find('}') {
        Some(close) => &rest[open..open + close],
        None => &rest[open..],
    };
    json_str(scope, "region")
}

async fn check_reachable(env: &Env<'_>, url: &str) -> Outcome {
    let result = env.get(url, 0).await;
    if let Some(o) = item_from(&result) {
        return o;
    }
    let r = match resp_or_outcome(result) {
        Ok(r) => r,
        Err(o) => return o,
    };
    Outcome::new(status_from_code(r.code))
}

async fn check_youtube(env: &Env<'_>) -> Outcome {
    let result = env.get("https://www.youtube.com/premium?hl=en", HTML).await;
    if let Some(o) = item_from(&result) {
        return o;
    }
    let r = match resp_or_outcome(result) {
        Ok(r) => r,
        Err(o) => return o,
    };
    let lower = r.body.to_ascii_lowercase();
    let mut o = Outcome::new("available").with_region(normalize_region(&youtube_region(&r.body)));
    if contains_any(
        &lower,
        &[
            "youtube premium is not available in your country",
            "premium is not available in your country",
            "premium is not available in your region",
        ],
    ) {
        o.status = "unsupported-region";
    } else if (200..300).contains(&r.code)
        && contains_any(
            &lower,
            &["youtube premium", "ad-free", "\"browseid\":\"spunlimited\""],
        )
    {
        o.status = "available";
    } else {
        o.status = status_from_code(r.code);
    }
    o
}

async fn check_chatgpt(env: &Env<'_>) -> Outcome {
    let ios = env.get("https://ios.chat.openai.com/", SMALL).await;
    let mut o = match resp_or_outcome(ios) {
        Ok(r) => {
            let lower = r.body.to_ascii_lowercase();
            if lower.contains("you may be connected to a disallowed isp") {
                Outcome::new("disallowed-isp")
            } else if lower.contains("sorry, you have been blocked") {
                Outcome::new("blocked")
            } else if lower.contains("request is not allowed. please try again later.") {
                Outcome::new("available")
            } else {
                Outcome::new("failed")
            }
        }
        Err(o) => o,
    };
    if let Ok(trace) = env
        .get("https://chat.openai.com/cdn-cgi/trace", SMALL)
        .await
    {
        o.region = normalize_region(&trace_value(&trace.body, "loc"));
    }
    if let Ok(web) = env
        .get(
            "https://api.openai.com/compliance/cookie_requirements",
            SMALL,
        )
        .await
        && web
            .body
            .to_ascii_lowercase()
            .contains("unsupported_country")
    {
        o.status = "unsupported-region";
    }
    o
}

async fn check_claude(env: &Env<'_>) -> Outcome {
    let result = env.get("https://claude.ai/cdn-cgi/trace", SMALL).await;
    if let Some(o) = item_from(&result) {
        return o;
    }
    let r = match resp_or_outcome(result) {
        Ok(r) => r,
        Err(o) => return o,
    };
    let region = normalize_region(&trace_value(&r.body, "loc"));
    if region.is_empty() {
        return Outcome::new("failed");
    }
    let status = if CLAUDE_BLOCKED.contains(&region.as_str()) {
        "unsupported-region"
    } else {
        "available"
    };
    Outcome::new(status).with_region(region)
}

async fn check_gemini(env: &Env<'_>) -> Outcome {
    const MARKER: &str = ",2,1,200,\"";
    let result = env
        .scan("https://gemini.google.com", |tail| {
            tail.find(MARKER)
                .is_some_and(|i| i + MARKER.len() + 3 <= tail.len())
        })
        .await;
    if let Some(o) = item_from(&result) {
        return o;
    }
    let r = match resp_or_outcome(result) {
        Ok(r) => r,
        Err(o) => return o,
    };
    let Some(idx) = r.body.find(MARKER) else {
        return Outcome::new("failed");
    };
    let start = idx + MARKER.len();
    if start + 3 > r.body.len() {
        return Outcome::new("failed");
    }
    let code = &r.body[start..start + 3];
    if !is_ascii_upper(code) {
        return Outcome::new("failed");
    }
    let status = if GEMINI_BLOCKED.contains(&code) {
        "unsupported-region"
    } else {
        "available"
    };
    Outcome::new(status).with_region(normalize_region(code))
}

async fn check_netflix(env: &Env<'_>) -> Outcome {
    const CDN: &str = "https://api.fast.com/netflix/speedtest/v2?https=true&token=YXNkZmFzZGxmbnNkYWZoYXNkZmhrYWxm&urlCount=5";
    if let Ok(cdn) = env.get(CDN, SMALL).await {
        if cdn.code == 403 {
            return Outcome::new("blocked");
        }
        if (200..300).contains(&cdn.code)
            && let Ok(v) = serde_json::from_str::<Value>(&cdn.body)
            && let Some(country) = v
                .get("targets")
                .and_then(Value::as_array)
                .and_then(|a| a.first())
                .and_then(|t| t.get("location"))
                .and_then(|l| l.get("country"))
                .and_then(Value::as_str)
        {
            return Outcome::new("available").with_region(normalize_region(country));
        }
    }
    let first = env.get("https://www.netflix.com/title/81280792", 0).await;
    if let Some(o) = item_from(&first) {
        return o;
    }
    let second = env.get("https://www.netflix.com/title/70143836", 0).await;
    if let Some(o) = item_from(&second) {
        return o;
    }
    let (f, s) = match (resp_or_outcome(first), resp_or_outcome(second)) {
        (Ok(f), Ok(s)) => (f, s),
        (Err(o), _) | (_, Err(o)) => return o,
    };
    if f.code == 404 && s.code == 404 {
        return Outcome::new("originals-only");
    }
    if f.code == 403 || s.code == 403 {
        return Outcome::new("unsupported-region");
    }
    if matches!(f.code, 200 | 301) || matches!(s.code, 200 | 301) {
        let mut region = String::new();
        if let Ok(redir) = env.get("https://www.netflix.com/title/80018499", 0).await {
            let segments: Vec<&str> = redir.location.split('/').collect();
            if segments.len() >= 4 {
                region = normalize_region(segments[3].split('-').next().unwrap_or(""));
            }
        }
        return Outcome::new("available").with_region(region);
    }
    Outcome::new(status_from_code(f.code))
}

async fn check_disney(env: &Env<'_>) -> Outcome {
    let device = env
        .send(
            "POST",
            "https://disney.api.edge.bamgrid.com/devices",
            &[("authorization", DISNEY_AUTH), ("content-type", "application/json; charset=UTF-8")],
            Some(br#"{"deviceFamily":"browser","applicationRuntime":"chrome","deviceProfile":"windows","attributes":{}}"#),
            SMALL,
            false,
            |_| false,
        )
        .await;
    if let Some(o) = item_from(&device) {
        return o;
    }
    let d = match resp_or_outcome(device) {
        Ok(d) => d,
        Err(o) => return o,
    };
    if d.code == 403 {
        return Outcome::new("blocked");
    }
    let assertion = json_str(&d.body, "assertion");
    if assertion.is_empty() {
        return Outcome::new("failed");
    }
    let escaped: String = assertion
        .bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                (b as char).to_string()
            }
            _ => format!("%{b:02X}"),
        })
        .collect();
    let form = format!(
        "grant_type=urn:ietf:params:oauth:grant-type:token-exchange&latitude=0&longitude=0&platform=browser&subject_token={escaped}&subject_token_type=urn:bamtech:params:oauth:token-type:device"
    );
    let token = env
        .send(
            "POST",
            "https://disney.api.edge.bamgrid.com/token",
            &[
                ("authorization", DISNEY_AUTH),
                ("content-type", "application/x-www-form-urlencoded"),
            ],
            Some(form.as_bytes()),
            SMALL,
            false,
            |_| false,
        )
        .await;
    if let Some(o) = item_from(&token) {
        return o;
    }
    let t = match resp_or_outcome(token) {
        Ok(t) => t,
        Err(o) => return o,
    };
    if t.body.contains("forbidden-location") || t.body.contains("403 ERROR") {
        return Outcome::new("blocked");
    }
    let refresh = json_str(&t.body, "refresh_token");
    if refresh.is_empty() {
        return Outcome::new("failed");
    }
    let query = format!(
        "{{\"query\":\"mutation refreshToken($input: RefreshTokenInput!) {{ refreshToken(refreshToken: $input) {{ activeSession {{ sessionId }} }} }}\",\"variables\":{{\"input\":{{\"refreshToken\":\"{refresh}\"}}}}}}"
    );
    let session = env
        .send(
            "POST",
            "https://disney.api.edge.bamgrid.com/graph/v1/device/graphql",
            &[
                ("authorization", DISNEY_AUTH),
                ("content-type", "application/json"),
            ],
            Some(query.as_bytes()),
            SMALL,
            false,
            |_| false,
        )
        .await;
    if let Some(o) = item_from(&session) {
        return o;
    }
    let s = match resp_or_outcome(session) {
        Ok(s) => s,
        Err(o) => return o,
    };
    if s.body.is_empty() || s.code >= 400 {
        return Outcome::new("failed");
    }
    let region = normalize_region(&json_str(&s.body, "countryCode"));
    if region.is_empty() {
        return Outcome::new("unavailable");
    }
    let supported = if s.body.contains("\"inSupportedLocation\":true") {
        "available"
    } else if s.body.contains("\"inSupportedLocation\":false") {
        "coming-soon"
    } else {
        "failed"
    };
    Outcome::new(supported).with_region(region)
}

async fn check_prime(env: &Env<'_>) -> Outcome {
    let result = env
        .scan("https://www.primevideo.com", |tail| {
            tail.contains("isServiceRestricted") || !json_str(tail, "currentTerritory").is_empty()
        })
        .await;
    if let Some(o) = item_from(&result) {
        return o;
    }
    let r = match resp_or_outcome(result) {
        Ok(r) => r,
        Err(o) => return o,
    };
    if r.body.contains("isServiceRestricted") {
        return Outcome::new("unsupported-region");
    }
    let region = json_str(&r.body, "currentTerritory");
    if region.is_empty() {
        return Outcome::new("failed");
    }
    Outcome::new("available").with_region(normalize_region(&region))
}

async fn check_spotify(env: &Env<'_>) -> Outcome {
    let result = env
        .get(
            "https://www.spotify.com/api/content/v1/country-selector?platform=web&format=json",
            SMALL,
        )
        .await;
    if let Some(o) = item_from(&result) {
        return o;
    }
    let r = match resp_or_outcome(result) {
        Ok(r) => r,
        Err(o) => return o,
    };
    let mut o =
        Outcome::new("available").with_region(normalize_region(&json_str(&r.body, "countryCode")));
    let lower = r.body.to_ascii_lowercase();
    if r.code == 403 || r.code == 451 {
        o.status = "unsupported-region";
    } else if !(200..300).contains(&r.code) {
        o.status = status_from_code(r.code);
    } else if lower.contains("not available in your country") {
        o.status = "unsupported-region";
    }
    o
}

async fn check_tiktok(env: &Env<'_>) -> Outcome {
    let result = env
        .scan("https://www.tiktok.com/", |tail| {
            tail.find("\"webapp.app-context\"").is_some_and(|k| {
                let rest = &tail[k..];
                rest.find('{').is_some_and(|open| {
                    let scope = match rest[open..].find('}') {
                        Some(close) => &rest[open..open + close],
                        None => &rest[open..],
                    };
                    scope.contains("\"region\"")
                })
            })
        })
        .await;
    if let Some(o) = item_from(&result) {
        return o;
    }
    let r = match resp_or_outcome(result) {
        Ok(r) => r,
        Err(o) => return o,
    };
    let lower = r.body.to_ascii_lowercase();
    let status = if r.code == 403 || r.code == 451 {
        "unsupported-region"
    } else if !(200..300).contains(&r.code) {
        "failed"
    } else if contains_any(
        &lower,
        &[
            "access denied",
            "not available in your region",
            "tiktok is not available",
        ],
    ) {
        "unsupported-region"
    } else {
        "available"
    };
    Outcome::new(status).with_region(normalize_region(&tiktok_region(&r.body)))
}

async fn check_discord(env: &Env<'_>) -> Outcome {
    let result = env
        .get("https://discord.com/api/v9/auth/location-metadata", SMALL)
        .await;
    if let Some(o) = item_from(&result) {
        return o;
    }
    let r = match resp_or_outcome(result) {
        Ok(r) => r,
        Err(o) => return o,
    };
    let mut o = Outcome::new(status_from_code(r.code));
    if o.status == "available" {
        o.region = normalize_region(&json_str(&r.body, "country_code"));
    }
    o
}

async fn bilibili_episode(env: &Env<'_>, url: &str) -> Outcome {
    let result = env.get(url, SMALL).await;
    if let Some(o) = item_from(&result) {
        return o;
    }
    let r = match resp_or_outcome(result) {
        Ok(r) => r,
        Err(o) => return o,
    };
    let trimmed = r.body.trim_start();
    let code = trimmed
        .strip_prefix('{')
        .and_then(|s| s.trim_start().strip_prefix("\"code\""))
        .and_then(|s| s.trim_start().strip_prefix(':'))
        .map(|s| {
            let s = s.trim_start();
            let mut end = 0;
            for (i, c) in s.char_indices() {
                if c == '-' || c.is_ascii_digit() {
                    end = i + c.len_utf8();
                } else {
                    break;
                }
            }
            &s[..end]
        })
        .unwrap_or("");
    match code {
        "0" => Outcome::new("available"),
        "-10403" => Outcome::new("unsupported-region"),
        _ => Outcome::new("failed"),
    }
}

async fn check_bilibili(env: &Env<'_>) -> Outcome {
    const MAINLAND: &str = "https://api.bilibili.com/pgc/player/web/playurl?avid=82846771&qn=0&type=&otype=json&ep_id=307247&fourk=1&fnver=0&fnval=16&module=bangumi";
    const HMT: &str = "https://api.bilibili.com/pgc/player/web/playurl?avid=18281381&cid=29892777&qn=0&type=&otype=json&ep_id=183799&fourk=1&fnver=0&fnval=16&module=bangumi";
    let item = bilibili_episode(env, MAINLAND).await;
    match item.status {
        "available" => item.with_region("CN".to_owned()),
        "unsupported-region" => bilibili_episode(env, HMT).await,
        _ => item,
    }
}

/// 按名称分发（同 Go serviceCheckers 表）。
pub async fn check_service(name: &str, env: &Env<'_>) -> Outcome {
    match name {
        "google" => check_reachable(env, "https://www.google.com/generate_204").await,
        "github" => check_reachable(env, "https://github.com/").await,
        "youtube" => check_youtube(env).await,
        "chatgpt" => check_chatgpt(env).await,
        "claude" => check_claude(env).await,
        "gemini" => check_gemini(env).await,
        "netflix" => check_netflix(env).await,
        "disney-plus" => check_disney(env).await,
        "prime-video" => check_prime(env).await,
        "spotify" => check_spotify(env).await,
        "tiktok" => check_tiktok(env).await,
        "discord" => check_discord(env).await,
        "bilibili" => check_bilibili(env).await,
        _ => Outcome::new("failed"),
    }
}

/// 组装 FlClash ServiceCheckItem JSON。
pub fn item_json(
    name: &str,
    o: &Outcome,
    delay: i64,
    chain: &str,
    epoch: u64,
    version: u64,
    checked_at: i64,
    hits: Vec<Value>,
) -> Value {
    json!({
        "name": name,
        "status": o.status,
        "region": o.region,
        "delay": delay,
        "chains": [chain],
        "checked-at": checked_at,
        "core-epoch": epoch,
        "route-version": version,
        "hits": hits,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_region_folds_alpha3() {
        assert_eq!(normalize_region("HKG"), "HK");
        assert_eq!(normalize_region("USA"), "US");
        assert_eq!(normalize_region("hk"), "HK");
        assert_eq!(normalize_region("XYZ"), "");
        assert_eq!(normalize_region("H"), "");
    }

    #[test]
    fn json_str_extracts_values() {
        assert_eq!(
            json_str(r#"{"countryCode":"US","x":1}"#, "countryCode"),
            "US"
        );
        assert_eq!(json_str(r#"{"a": "b"}"#, "a"), "b");
        assert_eq!(json_str(r#"{"a":1}"#, "a"), "");
    }

    #[test]
    fn youtube_region_patterns() {
        assert_eq!(
            youtube_region(r#"<meta id="country-code" content="x"> US </meta>"#),
            "US"
        );
        assert_eq!(youtube_region(r#"xx "GL":"HK" yy"#), "HK");
    }

    #[test]
    fn status_mapping() {
        assert_eq!(status_from_code(204), "available");
        assert_eq!(status_from_code(403), "restricted");
        assert_eq!(status_from_code(500), "unavailable");
    }
}
