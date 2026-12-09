//! FlClash vless 分享链接编解码。
//!
//! 产品数据面只支持 VLESS+WS；其他代理类型在编码时返回空串、解码时返回空列表，
//! 由 UI 明确提示不可读，不做静默转换。

use std::collections::HashMap;

use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD},
};
use percent_encoding::percent_decode_str;
use serde_json::{Map, Value, json};
use url::Url;

type Object = Map<String, Value>;

/// 把 VLESS 代理映射编码成分享链接；非 VLESS 返回空串。
#[must_use]
pub fn encode_proxies(proxies: &[Value]) -> Vec<String> {
    proxies
        .iter()
        .map(|value| {
            value
                .as_object()
                .filter(|fields| field_str(fields, "type") == "vless")
                .map_or_else(String::new, encode_vless)
        })
        .collect()
}

/// 每条链接独立解码；非 VLESS 或无法解析的行返回空列表。
#[must_use]
pub fn decode_lines(lines: &[String]) -> Vec<Vec<Value>> {
    lines
        .iter()
        .map(|line| decode_text(line.as_bytes()))
        .collect()
}

/// 订阅文件转 VLESS 代理列表；非 VLESS 链接不进入结果。
#[must_use]
pub fn convert_document(bytes: &[u8]) -> Vec<Value> {
    decode_text(bytes)
}

fn decode_text(bytes: &[u8]) -> Vec<Value> {
    let decoded = decode_base64_document(bytes);
    let Ok(text) = String::from_utf8(decoded) else {
        return Vec::new();
    };
    let mut names = HashMap::new();
    let mut proxies = Vec::new();
    for raw in text.split('\n') {
        let line = raw.trim_end_matches([' ', '\r']);
        let Some((scheme, _)) = line.split_once("://") else {
            continue;
        };
        if scheme.eq_ignore_ascii_case("vless")
            && let Some(proxy) = decode_vless(line, &mut names)
        {
            proxies.push(Value::Object(proxy));
        }
    }
    proxies
}

fn decode_base64_document(bytes: &[u8]) -> Vec<u8> {
    let compact: String = bytes
        .iter()
        .filter(|byte| !matches!(byte, b'\r' | b'\n'))
        .map(|byte| char::from(*byte))
        .collect();
    for engine in [&STANDARD_NO_PAD, &STANDARD] {
        if let Ok(decoded) = engine.decode(compact.as_bytes()) {
            return decoded;
        }
    }
    bytes.to_vec()
}

fn unique_name(names: &mut HashMap<String, usize>, name: &str) -> String {
    match names.get_mut(name) {
        Some(index) => {
            *index += 1;
            format!("{name}-{:02}", *index)
        }
        None => {
            names.insert(name.to_owned(), 0);
            name.to_owned()
        }
    }
}

fn decode_vless(line: &str, names: &mut HashMap<String, usize>) -> Option<Object> {
    let mut url = Url::parse(line).ok()?;
    if let Some(decoded) = try_decode_base64_string(url.host_str().unwrap_or_default())
        && let Ok(text) = String::from_utf8(decoded)
        && let Ok(rebuilt) = Url::parse(&format!("vless://{text}"))
    {
        url = rebuilt;
    }
    let query: HashMap<String, String> = url
        .query_pairs()
        .map(|(key, value)| (key.into_owned(), value.into_owned()))
        .collect();
    let mut proxy = v_share_link(&url, query.clone(), names)?;
    if let Some(flow) = query.get("flow").filter(|value| !value.is_empty()) {
        proxy.insert("flow".into(), json!(flow.to_ascii_lowercase()));
    }
    if let Some(encryption) = query.get("encryption").filter(|value| !value.is_empty()) {
        proxy.insert("encryption".into(), json!(encryption));
    }
    Some(proxy)
}

fn v_share_link(
    url: &Url,
    mut query: HashMap<String, String>,
    names: &mut HashMap<String, usize>,
) -> Option<Object> {
    let mut proxy = Object::new();
    let name = url
        .fragment()
        .map(|value| percent_decode_str(value).decode_utf8_lossy().into_owned())
        .unwrap_or_default();
    proxy.insert("name".into(), json!(unique_name(names, &name)));
    let server = host_of(url)?;
    let port = url.port().map_or_else(String::new, |port| port.to_string());
    if port.is_empty() {
        return None;
    }
    proxy.insert("type".into(), json!("vless"));
    proxy.insert("server".into(), json!(server));
    proxy.insert("port".into(), json!(port));
    proxy.insert("uuid".into(), json!(decoded_user(url)));
    proxy.insert("udp".into(), json!(true));
    let security = query
        .get("security")
        .map(|value| value.to_ascii_lowercase())
        .unwrap_or_default();
    if security.ends_with("tls") || security == "reality" {
        proxy.insert("tls".into(), json!(true));
        let fingerprint = query
            .get("fp")
            .filter(|value| !value.is_empty())
            .cloned()
            .unwrap_or_else(|| "chrome".to_owned());
        proxy.insert("client-fingerprint".into(), json!(fingerprint));
        if let Some(alpn) = query.get("alpn").and_then(|value| alpn_array(value)) {
            proxy.insert("alpn".into(), alpn);
        }
        if let Some(value) = query.get("pcs").filter(|value| !value.is_empty()) {
            proxy.insert("fingerprint".into(), json!(value));
        }
    }
    if let Some(value) = query.get("sni").filter(|value| !value.is_empty()) {
        proxy.insert("servername".into(), json!(value));
    }
    if let Some(public_key) = query.get("pbk").filter(|value| !value.is_empty()) {
        let mut reality = Object::new();
        reality.insert("public-key".into(), json!(public_key));
        reality.insert(
            "short-id".into(),
            json!(query.get("sid").cloned().unwrap_or_default()),
        );
        if let Some(value) = query.get("support-x25519mlkem768")
            && let Ok(enabled) = value.parse::<bool>()
        {
            reality.insert("support-x25519mlkem768".into(), json!(enabled));
        }
        proxy.insert("reality-opts".into(), Value::Object(reality));
    }
    match query.get("packetEncoding").map(String::as_str) {
        Some("none") => {}
        Some("packet") => {
            proxy.insert("packet-addr".into(), json!(true));
        }
        _ => {
            proxy.insert("xudp".into(), json!(true));
        }
    }
    let mut network = query
        .get("type")
        .map(|value| value.to_ascii_lowercase())
        .unwrap_or_default();
    if network.is_empty() {
        network = "tcp".to_owned();
    }
    let header_type = query
        .get("headerType")
        .map(|value| value.to_ascii_lowercase())
        .unwrap_or_default();
    if network == "tcp" && header_type == "http" {
        network = "http".to_owned();
    } else if network == "http" {
        network = "h2".to_owned();
    }
    proxy.insert("network".into(), json!(network));
    let mut take = |key: &str| query.remove(key).unwrap_or_default();
    match network.as_str() {
        "tcp" => {}
        "http" => {
            let mut headers = Object::new();
            let host = take("host");
            if !host.is_empty() {
                headers.insert("Host".into(), json!([host]));
            }
            let mut opts = Object::new();
            opts.insert("path".into(), json!(["/"]));
            let method = take("method");
            if !method.is_empty() {
                opts.insert("method".into(), json!(method));
            }
            let path = take("path");
            if !path.is_empty() {
                opts.insert("path".into(), json!([path]));
            }
            opts.insert("headers".into(), Value::Object(headers));
            proxy.insert("http-opts".into(), Value::Object(opts));
        }
        "h2" => {
            let mut opts = Object::new();
            let path = take("path");
            opts.insert(
                "path".into(),
                json!(if path.is_empty() { "/" } else { path.as_str() }),
            );
            let host = take("host");
            if !host.is_empty() {
                opts.insert("host".into(), json!([host]));
            }
            proxy.insert("h2-opts".into(), Value::Object(opts));
        }
        "ws" | "httpupgrade" => {
            let mut headers = Object::new();
            headers.insert(
                "User-Agent".into(),
                json!("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"),
            );
            headers.insert("Host".into(), json!(take("host")));
            let mut opts = Object::new();
            opts.insert("path".into(), json!(take("path")));
            let early_data = take("ed");
            if !early_data.is_empty() {
                let size = early_data.parse::<i64>().ok()?;
                match network.as_str() {
                    "ws" => {
                        opts.insert("max-early-data".into(), json!(size));
                        opts.insert(
                            "early-data-header-name".into(),
                            json!("Sec-WebSocket-Protocol"),
                        );
                    }
                    "httpupgrade" => {
                        opts.insert("v2ray-http-upgrade-fast-open".into(), json!(true));
                    }
                    _ => {}
                }
            }
            let early_header = take("eh");
            if !early_header.is_empty() {
                opts.insert("early-data-header-name".into(), json!(early_header));
            }
            opts.insert("headers".into(), Value::Object(headers));
            proxy.insert("ws-opts".into(), Value::Object(opts));
        }
        "grpc" => {
            let mut opts = Object::new();
            opts.insert("grpc-service-name".into(), json!(take("serviceName")));
            proxy.insert("grpc-opts".into(), Value::Object(opts));
        }
        "xhttp" => {
            proxy.insert("network".into(), json!("xhttp"));
            let mut opts = Object::new();
            for (source, target) in [("path", "path"), ("host", "host"), ("mode", "mode")] {
                let value = take(source);
                if !value.is_empty() {
                    opts.insert(target.into(), json!(value));
                }
            }
            proxy.insert("xhttp-opts".into(), Value::Object(opts));
        }
        _ => {}
    }
    Some(proxy)
}

fn encode_vless(fields: &Object) -> String {
    let mut query = v_share_query(fields);
    push_pair(&mut query, "flow", &field_str(fields, "flow"));
    push_pair(&mut query, "encryption", &field_str(fields, "encryption"));
    share_url(
        "vless",
        field_str(fields, "uuid"),
        &host_port(fields),
        &query,
        &field_str(fields, "name"),
    )
}

fn v_share_query(fields: &Object) -> Vec<(String, String)> {
    let mut query = Vec::new();
    if field_bool(fields, "tls") {
        let reality = sub_field(fields, "reality-opts");
        if let Some(public_key) = reality
            .map(|value| field_str(value, "public-key"))
            .filter(|value| !value.is_empty())
        {
            push_pair(&mut query, "security", "reality");
            push_pair(&mut query, "pbk", &public_key);
            if let Some(reality) = reality {
                push_pair(&mut query, "sid", &field_str(reality, "short-id"));
                push_pair(
                    &mut query,
                    "support-x25519mlkem768",
                    &field_str(reality, "support-x25519mlkem768"),
                );
            }
        } else {
            push_pair(&mut query, "security", "tls");
        }
        push_pair(&mut query, "fp", &field_str(fields, "client-fingerprint"));
        push_pair(&mut query, "alpn", &field_list(fields, "alpn").join(","));
        push_pair(&mut query, "pcs", &field_str(fields, "fingerprint"));
    }
    push_pair(&mut query, "sni", &field_str(fields, "servername"));
    if field_bool(fields, "packet-addr") {
        push_pair(&mut query, "packetEncoding", "packet");
    } else if !field_bool(fields, "xudp") {
        push_pair(&mut query, "packetEncoding", "none");
    }
    let network = field_str(fields, "network");
    match network.as_str() {
        "" | "tcp" => {}
        "http" => {
            let options = sub_field(fields, "http-opts");
            push_pair(&mut query, "type", "tcp");
            push_pair(&mut query, "headerType", "http");
            if let Some(options) = options {
                push_pair(&mut query, "path", &first_field(options, "path"));
                push_pair(
                    &mut query,
                    "host",
                    &sub_field(options, "headers")
                        .map_or_else(String::new, |headers| first_field(headers, "Host")),
                );
                push_pair(&mut query, "method", &field_str(options, "method"));
            }
        }
        "h2" => {
            push_pair(&mut query, "type", "http");
            if let Some(options) = sub_field(fields, "h2-opts") {
                push_pair(&mut query, "path", &field_str(options, "path"));
                push_pair(&mut query, "host", &first_field(options, "host"));
            }
        }
        "ws" | "httpupgrade" => {
            push_pair(&mut query, "type", &network);
            if let Some(options) = sub_field(fields, "ws-opts") {
                push_pair(&mut query, "path", &field_str(options, "path"));
                push_pair(
                    &mut query,
                    "host",
                    &sub_field(options, "headers")
                        .map_or_else(String::new, |headers| field_str(headers, "Host")),
                );
                if network == "ws" {
                    let early_data = field_str(options, "max-early-data");
                    if !early_data.is_empty() && early_data != "0" {
                        push_pair(&mut query, "ed", &early_data);
                    }
                    let header = field_str(options, "early-data-header-name");
                    if !header.is_empty() && header != "Sec-WebSocket-Protocol" {
                        push_pair(&mut query, "eh", &header);
                    }
                } else if field_bool(options, "v2ray-http-upgrade-fast-open") {
                    push_pair(&mut query, "ed", "0");
                }
            }
        }
        "grpc" => {
            push_pair(&mut query, "type", "grpc");
            if let Some(options) = sub_field(fields, "grpc-opts") {
                push_pair(
                    &mut query,
                    "serviceName",
                    &field_str(options, "grpc-service-name"),
                );
            }
        }
        "xhttp" => {
            push_pair(&mut query, "type", "xhttp");
            if let Some(options) = sub_field(fields, "xhttp-opts") {
                push_pair(&mut query, "path", &field_str(options, "path"));
                push_pair(&mut query, "host", &field_str(options, "host"));
                push_pair(&mut query, "mode", &field_str(options, "mode"));
            }
        }
        other => push_pair(&mut query, "type", other),
    }
    query
}

fn share_url(
    scheme: &str,
    uuid: String,
    host: &str,
    query: &[(String, String)],
    name: &str,
) -> String {
    let mut output = String::new();
    output.push_str(scheme);
    output.push_str("://");
    output.push_str(&encode_component(&uuid, b"-._~"));
    output.push('@');
    output.push_str(host);
    if !query.is_empty() {
        let mut query = query.to_vec();
        query.sort_by(|a, b| a.0.cmp(&b.0));
        let mut serializer = url::form_urlencoded::Serializer::new(String::new());
        for (key, value) in &query {
            serializer.append_pair(key, value);
        }
        output.push('?');
        output.push_str(&serializer.finish());
    }
    if !name.is_empty() {
        output.push('#');
        output.push_str(&encode_component(name, b"-._~!$&'()*+,;=:@/?"));
    }
    output
}

fn encode_component(value: &str, safe: &[u8]) -> String {
    let mut output = String::with_capacity(value.len());
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || safe.contains(&byte) {
            output.push(char::from(byte));
        } else {
            output.push_str(&format!("%{byte:02X}"));
        }
    }
    output
}

fn host_port(fields: &Object) -> String {
    let server = field_str(fields, "server");
    let port = field_str(fields, "port");
    if server.contains(':') {
        format!("[{server}]:{port}")
    } else {
        format!("{server}:{port}")
    }
}

fn field_str(fields: &Object, key: &str) -> String {
    match fields.get(key) {
        Some(Value::String(value)) => value.clone(),
        Some(Value::Number(value)) => value.to_string(),
        Some(Value::Bool(value)) => value.to_string(),
        _ => String::new(),
    }
}

fn field_bool(fields: &Object, key: &str) -> bool {
    match fields.get(key) {
        Some(Value::Bool(value)) => *value,
        Some(Value::String(value)) => value == "true",
        _ => false,
    }
}

fn field_list(fields: &Object, key: &str) -> Vec<String> {
    match fields.get(key) {
        Some(Value::Array(values)) => values
            .iter()
            .map(|value| match value {
                Value::String(value) => value.clone(),
                Value::Number(value) => value.to_string(),
                Value::Bool(value) => value.to_string(),
                _ => String::new(),
            })
            .collect(),
        Some(Value::String(value)) if !value.is_empty() => vec![value.clone()],
        _ => Vec::new(),
    }
}

fn first_field(fields: &Object, key: &str) -> String {
    field_list(fields, key)
        .into_iter()
        .next()
        .unwrap_or_default()
}

fn sub_field<'a>(fields: &'a Object, key: &str) -> Option<&'a Object> {
    fields.get(key).and_then(Value::as_object)
}

fn push_pair(query: &mut Vec<(String, String)>, key: &str, value: &str) {
    if !value.is_empty() {
        query.push((key.to_owned(), value.to_owned()));
    }
}

fn decoded_user(url: &Url) -> String {
    percent_decode_str(url.username())
        .decode_utf8_lossy()
        .into_owned()
}

fn host_of(url: &Url) -> Option<String> {
    url.host().map(|host| match host {
        url::Host::Domain(domain) => domain.to_owned(),
        url::Host::Ipv4(address) => address.to_string(),
        url::Host::Ipv6(address) => address.to_string(),
    })
}

fn alpn_array(value: &str) -> Option<Value> {
    (!value.is_empty()).then(|| {
        Value::Array(
            value
                .split(',')
                .map(|part| Value::String(part.to_owned()))
                .collect(),
        )
    })
}

fn try_decode_base64_string(value: &str) -> Option<Vec<u8>> {
    for engine in [&STANDARD, &URL_SAFE, &STANDARD_NO_PAD, &URL_SAFE_NO_PAD] {
        if let Ok(decoded) = engine.decode(value) {
            return Some(decoded);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::{convert_document, decode_lines, encode_proxies};

    fn one(proxy: Value) -> (String, Value) {
        let link = encode_proxies(&[proxy])
            .into_iter()
            .next()
            .unwrap_or_default();
        let decoded = decode_lines(std::slice::from_ref(&link))
            .into_iter()
            .next()
            .unwrap_or_default();
        assert_eq!(decoded.len(), 1, "link {link} decoded as {decoded:?}");
        (link, decoded.into_iter().next().unwrap_or(Value::Null))
    }

    #[test]
    fn vless_ws_roundtrip_keeps_transport_fields() {
        let (link, proxy) = one(json!({
            "name":"vless","type":"vless","server":"d.example","port":443,
            "uuid":"11111111-1111-1111-1111-111111111111","tls":true,
            "servername":"sni.example","network":"ws",
            "ws-opts":{"path":"/ws","headers":{"Host":"host.example"}},"xudp":true
        }));
        assert!(link.starts_with("vless://11111111-1111-1111-1111-111111111111@d.example:443?"));
        assert_eq!(proxy["uuid"], "11111111-1111-1111-1111-111111111111");
        assert_eq!(proxy["tls"], true);
        assert_eq!(proxy["network"], "ws");
        assert_eq!(proxy.pointer("/ws-opts/path"), Some(&json!("/ws")));
        assert_eq!(
            proxy.pointer("/ws-opts/headers/Host"),
            Some(&json!("host.example"))
        );
    }

    #[test]
    fn vless_early_data_and_ipv6_roundtrip() {
        let (_, proxy) = one(json!({
            "name":"v6","type":"vless","server":"2001:db8::1","port":443,
            "uuid":"u","network":"ws",
            "ws-opts":{"path":"/ws","headers":{"Host":"host.example"},"max-early-data":2048}
        }));
        assert_eq!(proxy["server"], "2001:db8::1");
        assert_eq!(proxy.pointer("/ws-opts/max-early-data"), Some(&json!(2048)));
        assert_eq!(proxy.pointer("/ws-opts/path"), Some(&json!("/ws")));
    }

    #[test]
    fn non_vless_is_explicitly_empty() {
        let links = encode_proxies(&[
            json!({"name":"ss","type":"ss","server":"a","port":1,"cipher":"aes-128-gcm","password":"p"}),
            json!({"name":"vmess","type":"vmess","server":"a","port":1,"uuid":"u"}),
        ]);
        assert_eq!(links, vec![String::new(), String::new()]);
        let decoded = decode_lines(&[
            "ss://YWVzLTEyOC1nY206cGFzcw@example.com:8388#ss".to_owned(),
            "trojan://pw@a.example:443#t".to_owned(),
            "vless://u@a.example:443?type=ws#v".to_owned(),
        ]);
        assert!(decoded[0].is_empty());
        assert!(decoded[1].is_empty());
        assert_eq!(decoded[2].len(), 1);
    }

    #[test]
    fn convert_answers_only_vless_entries() {
        let text =
            "trojan://secret@example.com:443#first\nvless://u@example.com:443?type=ws#second\n";
        let encoded = base64_encode_document(text.as_bytes());
        let proxies = convert_document(&encoded);
        assert_eq!(proxies.len(), 1);
        assert_eq!(proxies[0]["name"], "second");
    }

    fn base64_encode_document(bytes: &[u8]) -> Vec<u8> {
        use base64::{Engine as _, engine::general_purpose::STANDARD};
        STANDARD.encode(bytes).into_bytes()
    }
}
