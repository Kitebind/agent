//! Kitebind edge agent — `kite` CLI.
//!
//! Owns: ETag `/v1/bundle` client, Ed25519 signature verifier, public-key pinning, atomic cache with
//! rollback on invalid signature, and a local dry-run policy / rate-limit evaluator.
//!
//! No secrets, auth/admin code or private keys live in this crate by design.

use std::env;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use serde_json::Value;

const VERSION: &str = env!("CARGO_PKG_VERSION");
const DEFAULT_URL: &str = "http://127.0.0.1:9310";

// ------------------------------------------------------------------ config
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct Pin {
    #[serde(default)]
    key_id: Option<String>,
    pem: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct ConfigFile {
    #[serde(default)]
    url: Option<String>,
    #[serde(default)]
    cache: Option<String>,
    /// Pinned Ed25519 public key(s). A bundle is accepted only if it verifies against a pin
    /// (and, when the pin names a key_id, the bundle's key_id equals it).
    #[serde(default)]
    pins: Vec<Pin>,
    #[serde(default)]
    tenant: Option<String>,
}

#[derive(Debug, Clone)]
struct Ctx {
    url: String,
    cache: PathBuf,
    pins: Vec<Pin>,
    tenant: Option<String>,
}

fn home_dir() -> PathBuf {
    env::var("HOME").map(PathBuf::from).unwrap_or_else(|_| PathBuf::from("."))
}

fn default_config_path() -> PathBuf {
    env::var("KITEBIND_CONFIG").map(PathBuf::from).unwrap_or_else(|_| home_dir().join(".kitebind/config.json"))
}

fn load_config_file(path: &Path) -> ConfigFile {
    fs::read_to_string(path).ok().and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_default()
}

fn parse_flags(args: &[String]) -> (Vec<String>, std::collections::HashMap<String, String>) {
    let mut pos = Vec::new();
    let mut flags = std::collections::HashMap::new();
    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        if let Some(rest) = a.strip_prefix("--") {
            if let Some((k, v)) = rest.split_once('=') {
                flags.insert(k.to_string(), v.to_string());
            } else if matches!(rest, "force" | "json" | "verbose" | "help") {
                flags.insert(rest.to_string(), "true".into());
            } else if i + 1 < args.len() {
                flags.insert(rest.to_string(), args[i + 1].clone());
                i += 1;
            } else {
                flags.insert(rest.to_string(), "true".into());
            }
        } else {
            pos.push(a.clone());
        }
        i += 1;
    }
    (pos, flags)
}

fn resolve_ctx(flags: &std::collections::HashMap<String, String>) -> Ctx {
    let cfg_path = flags.get("config").map(PathBuf::from).unwrap_or_else(default_config_path);
    let cfg = load_config_file(&cfg_path);

    let url = flags.get("url").cloned()
        .or_else(|| env::var("KITEBIND_URL").ok())
        .or(cfg.url.clone())
        .unwrap_or_else(|| DEFAULT_URL.to_string());
    let url = url.trim_end_matches('/').to_string();

    let cache = flags.get("cache").cloned()
        .or_else(|| env::var("KITEBIND_CACHE").ok())
        .or(cfg.cache.clone())
        .map(PathBuf::from)
        .unwrap_or_else(|| home_dir().join(".kitebind/bundle.json"));

    let mut pins = cfg.pins.clone();
    if let Some(pk) = flags.get("pubkey").cloned().or_else(|| env::var("KITEBIND_PUBKEY").ok()) {
        // Accept either a PEM string or a path to a PEM file
        let pem = if pk.contains("BEGIN PUBLIC KEY") { pk } else { fs::read_to_string(&pk).unwrap_or(pk) };
        pins = vec![Pin { key_id: flags.get("key-id").cloned(), pem }];
    } else if let Some(pf) = flags.get("pubkey-file").cloned().or_else(|| env::var("KITEBIND_PUBKEY_FILE").ok()) {
        let pem = fs::read_to_string(&pf).unwrap_or_default();
        pins = vec![Pin { key_id: flags.get("key-id").cloned(), pem }];
    }
    let tenant = flags.get("tenant").cloned().or(cfg.tenant.clone());
    Ctx { url, cache, pins, tenant }
}

// ------------------------------------------------------------------ canonical JSON + Ed25519
/// Canonical JSON = serde_json Value serialisation with default (sorted, BTreeMap) maps and no whitespace.
/// Matches the control plane's `canonical()` for strings, integers, arrays and objects.
fn canonical(v: &Value) -> String {
    serde_json::to_string(v).expect("serialize canonical json")
}

fn bundle_payload_without_signature(bundle: &Value) -> Option<Value> {
    let obj = bundle.as_object()?;
    let mut m = obj.clone();
    m.remove("signature");
    Some(Value::Object(m))
}

fn pem_to_verifying_key(pem: &str) -> Result<VerifyingKey, String> {
    let b64: String = pem
        .lines()
        .filter(|l| !l.starts_with("-----") && !l.trim().is_empty())
        .collect::<Vec<_>>()
        .join("");
    let der = STANDARD.decode(b64.trim()).map_err(|e| format!("pem base64: {e}"))?;
    // SPKI for Ed25519: 12-byte header 30 2a 30 05 06 03 2b 65 70 03 21 00 + 32-byte key
    if der.len() < 32 {
        return Err("pem too short".into());
    }
    let raw: [u8; 32] = der[der.len() - 32..].try_into().map_err(|_| "pem key size".to_string())?;
    VerifyingKey::from_bytes(&raw).map_err(|e| format!("ed25519 key: {e}"))
}

#[derive(Debug)]
enum VerifyOutcome {
    Valid { key_id: String, matched_pin: String },
    Invalid(String),
}

fn verify_bundle(bundle: &Value, pins: &[Pin]) -> VerifyOutcome {
    let sig_b64 = match bundle.get("signature").and_then(|v| v.as_str()) {
        Some(s) => s,
        None => return VerifyOutcome::Invalid("bundle has no signature".into()),
    };
    let key_id = bundle.get("key_id").and_then(|v| v.as_str()).unwrap_or("").to_string();
    if key_id.is_empty() {
        return VerifyOutcome::Invalid("bundle has no key_id".into());
    }
    let payload = match bundle_payload_without_signature(bundle) {
        Some(p) => p,
        None => return VerifyOutcome::Invalid("bundle is not an object".into()),
    };
    let msg = canonical(&payload);

    let sig_bytes = URL_SAFE_NO_PAD
        .decode(sig_b64.trim_end_matches('='))
        .or_else(|_| STANDARD.decode(sig_b64))
        .map_err(|e| format!("signature base64: {e}"));
    let sig_arr: [u8; 64] = match sig_bytes {
        Ok(b) if b.len() == 64 => b.try_into().unwrap(),
        Ok(_) => return VerifyOutcome::Invalid("signature length != 64".into()),
        Err(e) => return VerifyOutcome::Invalid(e),
    };
    let sig = Signature::from_bytes(&sig_arr);

    if pins.is_empty() {
        return VerifyOutcome::Invalid("no pinned public key configured (refusing unsigned trust)".into());
    }
    let mut last_err = String::from("no pin matches bundle key_id");
    for pin in pins {
        if let Some(pin_id) = &pin.key_id {
            if !pin_id.is_empty() && pin_id != &key_id {
                last_err = format!("pin key_id {pin_id} != bundle key_id {key_id}");
                continue;
            }
        }
        match pem_to_verifying_key(&pin.pem) {
            Ok(vk) => {
                if vk.verify(msg.as_bytes(), &sig).is_ok() {
                    return VerifyOutcome::Valid {
                        key_id: key_id.clone(),
                        matched_pin: pin.key_id.clone().unwrap_or_else(|| key_id.clone()),
                    };
                }
                last_err = "signature does not verify against pinned key".into();
            }
            Err(e) => last_err = format!("bad pinned key: {e}"),
        }
    }
    VerifyOutcome::Invalid(last_err)
}

// ------------------------------------------------------------------ cache
#[derive(Debug, Serialize, Deserialize, Default)]
struct CacheMeta {
    etag: Option<String>,
    fetched_at: Option<String>,
    version: Option<u64>,
    key_id: Option<String>,
    url: Option<String>,
}

fn meta_path(cache: &Path) -> PathBuf {
    let mut p = cache.as_os_str().to_owned();
    p.push(".meta.json");
    PathBuf::from(p)
}

fn load_meta(cache: &Path) -> CacheMeta {
    fs::read_to_string(meta_path(cache)).ok().and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_default()
}

fn atomic_write(path: &Path, data: &[u8], mode: Option<u32>) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension(format!("tmp.{}", std::process::id()));
    {
        let mut f = fs::File::create(&tmp)?;
        f.write_all(data)?;
        f.sync_all()?;
    }
    #[cfg(unix)]
    if let Some(m) = mode {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(m));
    }
    fs::rename(&tmp, path)?;
    Ok(())
}

fn now_iso() -> String {
    // seconds since epoch -> RFC3339-ish UTC without external crates
    let secs = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    let days = secs / 86400;
    let rem = secs % 86400;
    let (h, mi, s) = (rem / 3600, (rem % 3600) / 60, rem % 60);
    // civil-from-days
    let z = days as i64 + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = (z - era * 146097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!("{y:04}-{m:02}-{d:02}T{h:02}:{mi:02}:{s:02}Z")
}

// ------------------------------------------------------------------ sync
fn cmd_sync(ctx: &Ctx, force: bool) -> ExitCode {
    let meta = load_meta(&ctx.cache);
    let have_cache = ctx.cache.exists() && !force;
    let client = match reqwest::blocking::Client::builder().timeout(Duration::from_secs(15)).build() {
        Ok(c) => c,
        Err(e) => { eprintln!("kite: http client error: {e}"); return ExitCode::from(2); }
    };
    let url = format!("{}/v1/bundle", ctx.url);
    let mut req = client.get(&url).header("accept", "application/json").header("user-agent", format!("kite/{VERSION}"));
    if have_cache {
        if let Some(etag) = &meta.etag {
            req = req.header("if-none-match", etag);
        }
    }
    let resp = match req.send() {
        Ok(r) => r,
        Err(e) => { eprintln!("kite: request to {url} failed: {e}"); return ExitCode::from(1); }
    };
    let status = resp.status();
    if status.as_u16() == 304 {
        println!("sync: 304 Not Modified — cache is current (etag {}, version {})",
            meta.etag.clone().unwrap_or_default(), meta.version.map(|v| v.to_string()).unwrap_or_default());
        return ExitCode::SUCCESS;
    }
    if !status.is_success() {
        eprintln!("kite: bundle request returned HTTP {}", status.as_u16());
        return ExitCode::from(1);
    }
    let etag = resp.headers().get("etag").and_then(|v| v.to_str().ok()).map(|s| s.to_string());
    let body = match resp.text() {
        Ok(t) => t,
        Err(e) => { eprintln!("kite: read body: {e}"); return ExitCode::from(1); }
    };
    let bundle: Value = match serde_json::from_str(&body) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("kite: bundle is not valid JSON ({e}) — keeping previous cache (rollback)");
            return ExitCode::from(2);
        }
    };
    match verify_bundle(&bundle, &ctx.pins) {
        VerifyOutcome::Valid { key_id, matched_pin } => {
            if let Err(e) = atomic_write(&ctx.cache, body.as_bytes(), None) {
                eprintln!("kite: cache write failed: {e}");
                return ExitCode::from(1);
            }
            let new_meta = CacheMeta {
                etag: etag.clone(),
                fetched_at: Some(now_iso()),
                version: bundle.get("version").and_then(|v| v.as_u64()),
                key_id: Some(key_id.clone()),
                url: Some(ctx.url.clone()),
            };
            let _ = atomic_write(&meta_path(&ctx.cache), serde_json::to_string_pretty(&new_meta).unwrap().as_bytes(), None);
            println!("sync: updated to bundle v{} (key {}, signature OK, pin {}) -> {}",
                new_meta.version.map(|v| v.to_string()).unwrap_or_default(), key_id, matched_pin, ctx.cache.display());
            if let Some(et) = etag { println!("sync: etag {}", et); }
            ExitCode::SUCCESS
        }
        VerifyOutcome::Invalid(why) => {
            eprintln!("kite: SIGNATURE VERIFICATION FAILED ({why}) — cache left untouched (rollback)");
            ExitCode::from(2)
        }
    }
}

// ------------------------------------------------------------------ verify
fn cmd_verify(ctx: &Ctx, bundle_path: Option<&str>) -> ExitCode {
    let path = bundle_path.map(PathBuf::from).unwrap_or_else(|| ctx.cache.clone());
    let text = match fs::read_to_string(&path) {
        Ok(t) => t,
        Err(e) => { eprintln!("kite: cannot read {}: {e}", path.display()); return ExitCode::from(1); }
    };
    let bundle: Value = match serde_json::from_str(&text) {
        Ok(v) => v,
        Err(e) => { eprintln!("kite: invalid JSON: {e}"); return ExitCode::from(2); }
    };
    match verify_bundle(&bundle, &ctx.pins) {
        VerifyOutcome::Valid { key_id, matched_pin } => {
            let tenants = bundle.get("tenants").and_then(|t| t.as_array()).map(|a| a.len()).unwrap_or(0);
            println!("verify: OK  key_id={key_id} pin={matched_pin} version={} issued_at={} ttl={}s tenants={tenants}",
                bundle.get("version").map(|v| v.to_string()).unwrap_or_default(),
                bundle.get("issued_at").and_then(|v| v.as_str()).unwrap_or(""),
                bundle.get("ttl_seconds").map(|v| v.to_string()).unwrap_or_default());
            ExitCode::SUCCESS
        }
        VerifyOutcome::Invalid(why) => {
            eprintln!("verify: FAILED — {why}");
            ExitCode::from(2)
        }
    }
}

// ------------------------------------------------------------------ check (dry-run evaluator)
fn pattern_match(pattern: &str, value: &str) -> bool {
    if pattern == "*" { return true; }
    if let Some(suffix) = pattern.strip_prefix("*.") {
        return value == suffix || value.ends_with(&format!(".{suffix}"));
    }
    if let Some(prefix) = pattern.strip_suffix('*') {
        return value.starts_with(prefix);
    }
    pattern == value
}

fn parse_target(raw: &str, method: &str) -> (String, String, String) {
    let m = method.to_uppercase();
    if raw.starts_with("http://") || raw.starts_with("https://") {
        let rest = raw.splitn(2, "://").nth(1).unwrap_or(raw);
        let (hostport, path) = match rest.find('/') {
            Some(i) => (&rest[..i], &rest[i..]),
            None => (rest, "/"),
        };
        let host = hostport.split(':').next().unwrap_or(hostport).to_lowercase();
        (m, host, path.to_string())
    } else if let Some(i) = raw.find('/') {
        (m, raw[..i].to_lowercase(), raw[i..].to_string())
    } else {
        (m, raw.to_lowercase(), "/".to_string())
    }
}

fn rule_matches(match_obj: &Value, method: &str, host: &str, path: &str) -> bool {
    let Some(m) = match_obj.as_object() else { return false };
    if let Some(h) = m.get("host").and_then(|v| v.as_str()) {
        if !pattern_match(h, host) { return false; }
    }
    if let Some(p) = m.get("path_prefix").and_then(|v| v.as_str()) {
        if !path.starts_with(p) { return false; }
    }
    if let Some(mm) = m.get("method").and_then(|v| v.as_str()) {
        let mm = mm.to_uppercase();
        if mm != "ANY" && mm != "*" && mm != method { return false; }
    }
    true
}

fn cmd_check(ctx: &Ctx, args: &[String], flags: &std::collections::HashMap<String, String>) -> ExitCode {
    // kite check <METHOD> <URL|host/path>   or   kite check <URL> [--method GET]
    let (method, raw) = if args.len() >= 2 {
        (args[0].clone(), args[1].clone())
    } else if args.len() == 1 {
        (flags.get("method").cloned().unwrap_or_else(|| "GET".into()), args[0].clone())
    } else {
        eprintln!("usage: kite check <METHOD> <URL|host/path> [--tenant slug] [--hits N]");
        return ExitCode::from(64);
    };
    let (method, host, path) = parse_target(&raw, &method);
    let text = match fs::read_to_string(&ctx.cache) {
        Ok(t) => t,
        Err(e) => { eprintln!("kite: no cached bundle at {} ({e}) — run `kite sync` first", ctx.cache.display()); return ExitCode::from(1); }
    };
    let bundle: Value = match serde_json::from_str(&text) { Ok(v) => v, Err(e) => { eprintln!("kite: cache is not JSON: {e}"); return ExitCode::from(2); } };
    if let VerifyOutcome::Invalid(why) = verify_bundle(&bundle, &ctx.pins) {
        eprintln!("kite: refusing to evaluate — cached bundle failed verification: {why}");
        return ExitCode::from(2);
    }
    let tenants = bundle.get("tenants").and_then(|t| t.as_array()).cloned().unwrap_or_default();
    let chosen: Vec<&Value> = match &ctx.tenant {
        Some(slug) => tenants.iter().filter(|t| t.get("slug").and_then(|s| s.as_str()) == Some(slug.as_str())).collect(),
        None => {
            // single tenant in bundle => use it; otherwise match tenants that have rules matching this request
            if tenants.len() == 1 { vec![&tenants[0]] } else { tenants.iter().collect() }
        }
    };
    if chosen.is_empty() {
        eprintln!("kite: tenant '{}' not found in bundle", ctx.tenant.clone().unwrap_or_default());
        return ExitCode::from(1);
    }
    let hits: u64 = flags.get("hits").and_then(|s| s.parse().ok()).unwrap_or(1);
    let verbose = flags.contains_key("verbose");

    println!("check: {method} {host}{path}  (bundle v{}, dry-run)", bundle.get("version").map(|v| v.to_string()).unwrap_or_default());
    let mut blocked = false;
    for t in chosen {
        let slug = t.get("slug").and_then(|v| v.as_str()).unwrap_or("?");
        let empty = vec![];
        // ---- policies (priority asc)
        let mut pols: Vec<&Value> = t.get("policies").and_then(|v| v.as_array()).unwrap_or(&empty).iter().collect();
        pols.sort_by_key(|p| p.get("priority").and_then(|v| v.as_i64()).unwrap_or(100));
        let mut decision = "allow";
        for p in &pols {
            let mt = p.get("match").cloned().unwrap_or(Value::Null);
            if rule_matches(&mt, &method, &host, &path) {
                let action = p.get("action").and_then(|v| v.as_str()).unwrap_or("block");
                let status = p.get("status").and_then(|v| v.as_i64()).unwrap_or(403);
                let name = p.get("name").and_then(|v| v.as_str()).unwrap_or("?");
                println!("  policy[{slug}]: HIT '{name}' -> {action} (status {status})");
                if action == "block" { decision = "block"; blocked = true; }
                else if action == "challenge" { decision = "challenge"; blocked = true; }
                else if action == "allow" { decision = "allow"; break; }
                // "log" continues to next rules
            } else if verbose {
                println!("  policy[{slug}]: miss '{}'", p.get("name").and_then(|v| v.as_str()).unwrap_or("?"));
            }
        }
        // ---- rate limits (simulated fixed window, single client)
        let rls = t.get("rate_limits").and_then(|v| v.as_array()).unwrap_or(&empty);
        for r in rls {
            let mt = r.get("match").cloned().unwrap_or(Value::Null);
            if rule_matches(&mt, &method, &host, &path) {
                let limit = r.get("limit").and_then(|v| v.as_u64()).unwrap_or(0);
                let win = r.get("window_seconds").and_then(|v| v.as_u64()).unwrap_or(60);
                let name = r.get("name").and_then(|v| v.as_str()).unwrap_or("?");
                if hits > limit {
                    println!("  rate_limit[{slug}]: HIT '{name}' -> {hits} hits in {win}s exceeds {limit} => 429 Too Many Requests");
                    blocked = true;
                    decision = "rate_limited";
                } else {
                    println!("  rate_limit[{slug}]: hit '{name}' -> {hits}/{limit} in {win}s (within limit)");
                }
            }
        }
        println!("  decision[{slug}]: {decision}");
    }
    if blocked {
        println!("check: BLOCKED (would be rejected at the edge)");
        ExitCode::from(3)
    } else {
        println!("check: ALLOW");
        ExitCode::SUCCESS
    }
}

// ------------------------------------------------------------------ status / init
fn cmd_status(ctx: &Ctx) -> ExitCode {
    let meta = load_meta(&ctx.cache);
    let exists = ctx.cache.exists();
    println!("status: url={} cache={} cached={}", ctx.url, ctx.cache.display(), exists);
    if exists {
        println!("status: etag={} version={} key_id={} fetched_at={}",
            meta.etag.unwrap_or_default(), meta.version.map(|v| v.to_string()).unwrap_or_default(),
            meta.key_id.unwrap_or_default(), meta.fetched_at.unwrap_or_default());
    }
    println!("status: pins={}", ctx.pins.len());
    ExitCode::SUCCESS
}

fn cmd_init(flags: &std::collections::HashMap<String, String>) -> ExitCode {
    let cfg_path = default_config_path();
    let mut cfg = load_config_file(&cfg_path);
    if let Some(u) = flags.get("url") { cfg.url = Some(u.trim_end_matches('/').to_string()); }
    if let Some(pf) = flags.get("pubkey-file") {
        match fs::read_to_string(pf) {
            Ok(pem) => cfg.pins = vec![Pin { key_id: flags.get("key-id").cloned(), pem }],
            Err(e) => { eprintln!("init: cannot read {pf}: {e}"); return ExitCode::from(1); }
        }
    } else if let Some(pem) = flags.get("pubkey") {
        cfg.pins = vec![Pin { key_id: flags.get("key-id").cloned(), pem: pem.clone() }];
    }
    if let Some(t) = flags.get("tenant") { cfg.tenant = Some(t.clone()); }
    match serde_json::to_string_pretty(&cfg).map(|s| atomic_write(&cfg_path, s.as_bytes(), Some(0o600))) {
        Ok(Ok(())) => { println!("init: wrote {}", cfg_path.display()); ExitCode::SUCCESS }
        _ => { eprintln!("init: write failed"); ExitCode::from(1) }
    }
}

// ------------------------------------------------------------------ CLI
fn usage() {
    println!(r#"kite {VERSION} — Kitebind edge agent

USAGE:
  kite sync   [--url URL] [--pubkey-file PEM|--pubkey PEM] [--key-id ID] [--cache PATH] [--force]
              Fetch /v1/bundle with If-None-Match (ETag), verify Ed25519 signature against the pinned
              public key, atomically update the cache; an invalid signature leaves the cache untouched.
  kite verify [--bundle PATH] [--pubkey-file PEM|--pubkey PEM] [--key-id ID]
              Offline signature verification of the cached (or given) bundle.
  kite check  <METHOD> <URL|host/path> [--tenant SLUG] [--hits N] [--verbose]
              Dry-run local policy + rate-limit evaluation against the cached bundle (exit 3 = blocked).
  kite status [--cache PATH]
  kite init   [--url URL] [--pubkey-file PATH] [--key-id ID] [--tenant SLUG]
              Write ~/.kitebind/config.json (0600) with URL + pinned public key.
  kite version

ENV: KITEBIND_URL, KITEBIND_CACHE, KITEBIND_PUBKEY, KITEBIND_PUBKEY_FILE, KITEBIND_CONFIG, KITEBIND_KEY_ID

Exit codes: 0 ok / allowed, 1 request or IO error, 2 verification failure, 3 blocked by local check, 64 usage.
"#);
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() { usage(); return ExitCode::from(64); }
    let cmd = args[0].clone();
    let (pos, flags) = parse_flags(&args[1..]);
    if flags.contains_key("help") { usage(); return ExitCode::SUCCESS; }
    let ctx = resolve_ctx(&flags);
    match cmd.as_str() {
        "sync" => cmd_sync(&ctx, flags.contains_key("force")),
        "verify" => cmd_verify(&ctx, flags.get("bundle").map(|s| s.as_str())),
        "check" => cmd_check(&ctx, &pos, &flags),
        "status" => cmd_status(&ctx),
        "init" => cmd_init(&flags),
        "version" | "--version" | "-V" => { println!("kite {VERSION}"); ExitCode::SUCCESS }
        "help" | "--help" | "-h" => { usage(); ExitCode::SUCCESS }
        other => { eprintln!("kite: unknown command '{other}'\n"); usage(); ExitCode::from(64) }
    }
}
