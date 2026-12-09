//! `filter.validate`：按 mihomo 的反引号分段语义编译过滤器。
//!
//! mihomo 用 regexp2（.NET 兼容）；这里用 fancy-regex 覆盖 lookaround、
//! backref 等常用扩展，但不支持 .NET 的字符类减法（如 `[a-z-[aeiou]]`）。

use fancy_regex::Regex;
use serde_json::{Value, json};

/// 返回 `{index, message}` 列表；合法项不出现。
#[must_use]
pub fn validate(filters: &[String]) -> Vec<Value> {
    let mut issues = Vec::new();
    for (index, filter) in filters.iter().enumerate() {
        for part in filter.split('`') {
            if let Err(error) = Regex::new(part) {
                issues.push(json!({"index": index, "message": error.to_string()}));
                break;
            }
        }
    }
    issues
}

#[cfg(test)]
mod tests {
    use super::validate;

    #[test]
    fn accepts_default_presets_and_rejects_broken_parts() {
        let issues = validate(&[
            String::new(),
            r"(?i)🇭🇰|港|(?<![a-z])hk(?![a-z])|hong\s*kong".to_owned(),
            "hk`jp".to_owned(),
            "(abc".to_owned(),
            "hk`(".to_owned(),
        ]);
        assert_eq!(issues.len(), 2);
        assert_eq!(issues[0]["index"], 3);
        assert_eq!(issues[1]["index"], 4);
    }
}
