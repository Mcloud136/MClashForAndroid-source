//! `proxy.validate`：本产品只接受 VLESS+WS。
//!
//! 其他类型返回明确的 `{index, message}`，避免 UI 误以为可以保存并拨号。

use serde_json::{Value, json};

/// 返回 `{index, message}` 列表；合法项不出现。
#[must_use]
pub fn validate(proxies: &[Value]) -> Vec<Value> {
    proxies
        .iter()
        .enumerate()
        .filter_map(|(index, proxy)| {
            validate_one(proxy).map(|message| json!({"index": index, "message": message}))
        })
        .collect()
}

fn validate_one(value: &Value) -> Option<String> {
    let Some(proxy) = value.as_object() else {
        return Some("proxy must be an object".to_owned());
    };
    let Some(kind) = proxy
        .get("type")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|kind| !kind.is_empty())
    else {
        return Some("missing type".to_owned());
    };
    if kind != "vless" {
        return Some(format!(
            "unsupported proxy type: {kind} (client-core only supports vless)"
        ));
    }
    for key in ["server", "uuid"] {
        let Some(value) = proxy.get(key) else {
            return Some(format!("missing {key}"));
        };
        if value.is_null() || value.as_str().is_some_and(str::is_empty) {
            return Some(format!("missing {key}"));
        }
    }
    let Some(port) = proxy.get("port") else {
        return Some("missing port".to_owned());
    };
    if port.as_u64().is_none()
        && port
            .as_str()
            .is_none_or(|port| port.parse::<u16>().is_err())
    {
        return Some("invalid port".to_owned());
    }
    let network = proxy.get("network").and_then(Value::as_str).unwrap_or("");
    if network != "ws" {
        return Some(format!(
            "unsupported vless network: {network} (client-core only supports ws)"
        ));
    }
    None
}

#[cfg(test)]
mod tests {
    use super::validate;
    use serde_json::json;

    #[test]
    fn accepts_vless_ws_only() {
        let issues = validate(&[
            json!({"name":"ok","type":"vless","server":"a.example","port":443,
                "uuid":"u","network":"ws"}),
            json!({"name":"socks","type":"socks5","server":"127.0.0.1","port":1080}),
            json!({"name":"tcp","type":"vless","server":"a.example","port":443,
                "uuid":"u","network":"tcp"}),
            json!({"name":"untyped","server":"127.0.0.1","port":1080}),
        ]);
        assert_eq!(issues.len(), 3);
        assert_eq!(issues[0]["index"], 1);
        assert!(
            issues[0]["message"]
                .as_str()
                .is_some_and(|message| message.contains("unsupported proxy type"))
        );
        assert_eq!(issues[1]["index"], 2);
        assert!(
            issues[1]["message"]
                .as_str()
                .is_some_and(|message| message.contains("only supports ws"))
        );
        assert_eq!(issues[2]["index"], 3);
        assert!(
            issues[2]["message"]
                .as_str()
                .is_some_and(|message| message.contains("missing type"))
        );
    }

    #[test]
    fn reports_missing_vless_fields() {
        let issues = validate(&[
            json!({"name":"v","type":"vless","uuid":"u","port":443,"network":"ws"}),
            json!({"name":"v","type":"vless","server":"a","port":443,"network":"ws"}),
        ]);
        assert_eq!(issues.len(), 2);
        assert_eq!(issues[0]["message"], "missing server");
        assert_eq!(issues[1]["message"], "missing uuid");
    }
}
