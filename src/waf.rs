//! Generic request matcher. It contains no signatures: every pattern arrives in the signed bundle.

use std::collections::HashMap;

use regex::Regex;
use serde_json::Value;

pub struct Request<'a> {
    pub path: &'a str,
    pub query: &'a str,
    pub user_agent: &'a str,
    pub referer: &'a str,
}

pub struct Rule {
    pub id: String,
    pub group: String,
    targets: Vec<String>,
    pattern: Regex,
}

#[derive(Debug, PartialEq)]
pub struct Hit {
    pub rule: String,
    pub group: String,
}

/// As long as the largest request head `kite serve` reads, so padding cannot push an attack out of view.
const MAX_INPUT: usize = 65536;

fn hex(b: u8) -> Option<u8> {
    (b as char).to_digit(16).map(|d| d as u8)
}

fn decode_once(s: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len());
    let mut i = 0;
    while i < s.len() {
        if s[i] == b'%' && i + 2 < s.len() {
            if let (Some(h), Some(l)) = (hex(s[i + 1]), hex(s[i + 2])) {
                out.push(h * 16 + l);
                i += 3;
                continue;
            }
        }
        out.push(s[i]);
        i += 1;
    }
    out
}

pub fn percent_decode(s: &str) -> String {
    String::from_utf8_lossy(&decode_once(s.as_bytes())).into_owned()
}

/// Percent-decode twice and lowercase, so encoded and double-encoded input looks the same to a pattern.
pub fn normalize(s: &str, is_query: bool) -> String {
    let s: String = s.chars().take(MAX_INPUT).collect();
    let s = if is_query { s.replace('+', " ") } else { s };
    String::from_utf8_lossy(&decode_once(&decode_once(s.as_bytes()))).to_lowercase()
}

/// Compile the bundle's shared rule list. A pattern this version cannot compile is reported and skipped.
pub fn compile(bundle: &Value) -> HashMap<String, Rule> {
    let mut out = HashMap::new();
    for r in bundle.get("waf_rules").and_then(|v| v.as_array()).into_iter().flatten() {
        let text = |k: &str| r.get(k).and_then(|v| v.as_str()).unwrap_or("").to_string();
        let id = text("id");
        match Regex::new(&text("pattern")) {
            Ok(pattern) if !id.is_empty() => {
                let targets = r.get("targets").and_then(|v| v.as_array()).map(|a| a.iter().filter_map(|t| t.as_str().map(String::from)).collect()).unwrap_or_default();
                out.insert(id.clone(), Rule { id, group: text("group"), targets, pattern });
            }
            Ok(_) => {}
            Err(_) => eprintln!("kite: firewall rule '{id}' skipped (pattern not supported by this version)"),
        }
    }
    out
}

/// The tenant's firewall mode: "off", "monitor" or "block".
pub fn mode(tenant: &Value) -> &str {
    match tenant.get("waf").and_then(|w| w.get("mode")).and_then(|v| v.as_str()) {
        Some(m @ ("monitor" | "block")) => m,
        _ => "off",
    }
}

/// First rule enabled for this tenant that matches the request.
pub fn inspect(rules: &HashMap<String, Rule>, tenant: &Value, req: &Request) -> Option<Hit> {
    if mode(tenant) == "off" {
        return None;
    }
    let ids = tenant.get("waf")?.get("rules")?.as_array()?;
    let path = normalize(req.path, false);
    let query = normalize(req.query, true);
    let user_agent = normalize(req.user_agent, false);
    let referer = normalize(req.referer, false);
    for rule in ids.iter().filter_map(|i| i.as_str()).filter_map(|i| rules.get(i)) {
        for t in &rule.targets {
            let input = match t.as_str() {
                "path" => &path,
                "query" => &query,
                "user_agent" => &user_agent,
                "referer" => &referer,
                _ => continue,
            };
            if rule.pattern.is_match(input) {
                return Some(Hit { rule: rule.id.clone(), group: rule.group.clone() });
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn bundle(mode: &str) -> Value {
        json!({
            "waf_rules": [
                {"id": "r1", "group": "demo", "targets": ["query"], "pattern": "\\bforbidden word\\b"},
                {"id": "bad", "group": "demo", "targets": ["query"], "pattern": "(?=x)"},
                {"id": "unused", "group": "demo", "targets": ["path"], "pattern": "/"}
            ],
            "tenants": [{"slug": "acme", "waf": {"mode": mode, "rules": ["r1", "bad", "missing"]}}]
        })
    }
    fn run(mode: &str, query: &str) -> Option<Hit> {
        let b = bundle(mode);
        inspect(&compile(&b), &b["tenants"][0], &Request { path: "/", query, user_agent: "", referer: "" })
    }

    #[test]
    fn matches_plain_and_encoded_input() {
        for q in ["q=forbidden word", "q=FORBIDDEN+Word", "q=forbidden%20word", "q=forbidden%2520word", "q=%66orbidden+word"] {
            assert_eq!(run("block", q).map(|h| h.rule).as_deref(), Some("r1"), "{q}");
        }
    }
    #[test]
    fn ignores_clean_requests_off_mode_and_rules_the_tenant_did_not_enable() {
        assert!(run("block", "q=hello").is_none());
        assert!(run("off", "q=forbidden word").is_none());
    }
    #[test]
    fn padding_does_not_hide_an_attack() {
        assert!(run("block", &format!("a={}&q=forbidden word", "x".repeat(20_000))).is_some());
    }
    #[test]
    fn malformed_encoding_is_kept_as_is() {
        assert_eq!(normalize("a%zz%4", false), "a%zz%4");
        assert_eq!(normalize("é%C3%A9", false), "éé");
    }
}
