//! Kitebind edge agent — `kite` CLI.
//!
//! Owns: ETag `/v1/bundle` client, Ed25519 signature verifier, public-key pinning, atomic cache with
//! rollback on invalid signature, and a local dry-run policy / rate-limit evaluator.
//!
//! No secrets, auth/admin code or private keys live in this crate by design.

mod serve;
mod setup;
mod docker;
mod waf;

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
    /// Workspace key from the console (`kba_...`). Kept in the 0600 config file.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    agent_key: Option<String>,
}

#[derive(Clone)]
struct Ctx {
    url: String,
    cache: PathBuf,
    pins: Vec<Pin>,
    tenant: Option<String>,
    agent_key: Option<String>,
}

impl Ctx {
    /// Sign a control plane request with the agent key. The key never travels over plain HTTP, except to this machine.
    fn authorize(&self, url: &str, req: reqwest::blocking::RequestBuilder) -> Result<reqwest::blocking::RequestBuilder, String> {
        let Some(key) = &self.agent_key else {
            return Err("no agent key: create one in the console under Agents, then run `kite init --agent-key-file FILE`".into());
        };
        if !safe_for_secrets(url) { return Err(format!("refusing to send the agent key to {url}: use https (plain http works only for this machine or a private IP address)")); }
        Ok(req.bearer_auth(key))
    }
}

fn safe_for_secrets(url: &str) -> bool {
    let Ok(u) = reqwest::Url::parse(url) else { return false };
    match u.scheme() {
        "https" => true,
        // Plain HTTP only to this machine or a private network address, typed as an IP: a self-hosted core on your LAN.
        // Names stay HTTPS-only, because anyone who can answer DNS for a name could collect the key.
        "http" => match u.host_str().map(|h| h.trim_start_matches('[').trim_end_matches(']')) {
            Some("localhost") => true,
            Some(h) => match h.parse::<std::net::IpAddr>() {
                Ok(std::net::IpAddr::V4(ip)) => ip.is_loopback() || ip.is_private(),
                Ok(std::net::IpAddr::V6(ip)) => ip.is_loopback() || (ip.segments()[0] & 0xfe00) == 0xfc00,
                Err(_) => false,
            },
            None => false,
        },
        _ => false,
    }
}

/// Turn `--agent-key-file` (a path, or /dev/stdin) into a checked `agent-key` flag. Called once, because stdin can be read only once.
/// Files are preferred over `--agent-key`: arguments show up in `ps`.
fn read_agent_key(flags: &mut std::collections::HashMap<String, String>) -> Result<(), String> {
    let raw = match (flags.remove("agent-key-file"), flags.get("agent-key")) {
        (Some(f), _) => fs::read_to_string(&f).map_err(|e| format!("cannot read {f}: {e}"))?,
        (None, Some(k)) => k.clone(),
        _ => return Ok(()),
    };
    let key = clean_agent_key(&raw).ok_or("that is not an agent key (it starts with kba_)")?;
    flags.insert("agent-key".into(), key);
    Ok(())
}

fn clean_agent_key(raw: &str) -> Option<String> {
    let k = raw.trim();
    (k.starts_with("kba_") && k.len() > 20 && k.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')).then(|| k.to_string())
}

fn home_dir() -> PathBuf {
    if let Ok(h) = env::var("HOME") { if !h.is_empty() { return PathBuf::from(h); } }
    // services often start without HOME: look up our uid's home in /etc/passwd
    if let Ok(status) = fs::read_to_string("/proc/self/status") {
        if let Some(uid) = status.lines().find(|l| l.starts_with("Uid:")).and_then(|l| l.split_whitespace().nth(1)) {
            if let Ok(passwd) = fs::read_to_string("/etc/passwd") {
                for line in passwd.lines() {
                    let f: Vec<&str> = line.split(':').collect();
                    if f.len() >= 6 && f[2] == uid && !f[5].is_empty() { return PathBuf::from(f[5]); }
                }
            }
        }
    }
    PathBuf::from(".")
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
    let agent_key = flags.get("agent-key").cloned()
        .or_else(|| env::var("KITEBIND_AGENT_KEY").ok().and_then(|k| clean_agent_key(&k)))
        .or(cfg.agent_key.clone());
    Ctx { url, cache, pins, tenant, agent_key }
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

pub(crate) fn atomic_write(path: &Path, data: &[u8], mode: Option<u32>) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension(format!("tmp.{}", std::process::id()));
    {
        // created fresh with its final mode, so a secret is never readable by others, not even for a moment
        let _ = fs::remove_file(&tmp);
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        if let Some(m) = mode {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(m);
        }
        let mut f = opts.open(&tmp)?;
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

/// An old bundle is still correctly signed, so someone who can replay one could bring back weaker rules.
fn is_rollback(meta: &CacheMeta, url: &str, key_id: &str, version: Option<u64>) -> bool {
    meta.url.as_deref() == Some(url) && meta.key_id.as_deref() == Some(key_id) && version.unwrap_or(0) < meta.version.unwrap_or(0)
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
    let req = client.get(&url).header("accept", "application/json").header("user-agent", format!("kite/{VERSION}"));
    let mut req = match ctx.authorize(&url, req) {
        Ok(r) => r,
        Err(e) => { eprintln!("kite: {e}"); return ExitCode::from(1); }
    };
    if have_cache {
        if let Some(etag) = &meta.etag {
            req = req.header("if-none-match", etag);
        }
    }
    let resp = match req.send() {
        Ok(r) => r,
        Err(e) => {
            let meta = load_meta(&ctx.cache);
            if ctx.cache.exists() {
                eprintln!("kite: control plane unreachable ({e}) — offline mode: keeping cached bundle v{} ({}); `kite check` still evaluates it, buffer telemetry with `kite telemetry record`",
                    meta.version.map(|v| v.to_string()).unwrap_or_default(), ctx.cache.display());
            } else {
                eprintln!("kite: request to {url} failed: {e}");
            }
            return ExitCode::from(1);
        }
    };
    let status = resp.status();
    if status.as_u16() == 304 {
        println!("sync: 304 Not Modified — cache is current (etag {}, version {})",
            meta.etag.clone().unwrap_or_default(), meta.version.map(|v| v.to_string()).unwrap_or_default());
        return ExitCode::SUCCESS;
    }
    if !status.is_success() {
        match status.as_u16() {
            401 => eprintln!("kite: the control plane refused the agent key (HTTP 401). Create a new one in the console under Agents; the last verified rules stay active"),
            s => eprintln!("kite: bundle request returned HTTP {s}"),
        }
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
            let version = bundle.get("version").and_then(|v| v.as_u64());
            if have_cache && is_rollback(&meta, &ctx.url, &key_id, version) {
                eprintln!("kite: refused bundle v{}: older than the active v{} (possible replay; `kite sync --force` accepts it)", version.unwrap_or(0), meta.version.unwrap_or(0));
                return ExitCode::from(2);
            }
            if let Err(e) = atomic_write(&ctx.cache, body.as_bytes(), Some(0o600)) {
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
            let _ = atomic_write(&meta_path(&ctx.cache), serde_json::to_string_pretty(&new_meta).unwrap().as_bytes(), Some(0o600));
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

/// The path as an app is likely to read it: decoded, with "\\", "//", "." and ".." resolved.
/// Must stay identical to `cleanPath` in the control plane.
fn clean_path(p: &str) -> String {
    let decoded = waf::percent_decode(&waf::percent_decode(p)).replace('\\', "/");
    let mut out: Vec<&str> = Vec::new();
    for x in decoded.split('/') {
        match x { "" | "." => {} ".." => { out.pop(); } _ => out.push(x) }
    }
    let dir = !out.is_empty() && matches!(decoded.rsplit('/').next(), Some("" | "." | ".."));
    format!("/{}{}", out.join("/"), if dir { "/" } else { "" })
}

/// `strict` is for allow rules: the path must match both as sent and as resolved, so "/public/../admin" is not let through.
/// Every other rule matches on either form, in any letter case, so "/%61dmin" and "//Admin" do not slip past "/admin".
fn rule_matches(match_obj: &Value, method: &str, host: &str, path: &str, strict: bool) -> bool {
    let Some(m) = match_obj.as_object() else { return false };
    if let Some(h) = m.get("host").and_then(|v| v.as_str()) {
        if !pattern_match(&h.to_lowercase(), host.strip_suffix('.').unwrap_or(host)) { return false; }
    }
    if let Some(p) = m.get("path_prefix").and_then(|v| v.as_str()) {
        let raw = path.starts_with(p);
        let hit = if strict { raw && clean_path(path).starts_with(p) }
            else { raw || clean_path(path).to_lowercase().starts_with(&clean_path(p).to_lowercase()) };
        if !hit { return false; }
    }
    if let Some(mm) = m.get("method").and_then(|v| v.as_str()) {
        let mm = mm.to_uppercase();
        if mm != "ANY" && mm != "*" && mm != method { return false; }
    }
    true
}

use std::net::IpAddr;

// ------------------------------------------------------------------ LAN / private-IP + ingress helpers
fn classify_ip(ip: &IpAddr) -> &'static str {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            if v4.is_loopback() || v4.is_link_local() {
                "lan"
            } else if v4.is_private() || (o[0] == 100 && (o[1] & 0xC0) == 64) {
                "private" // RFC1918 + CGNAT 100.64.0.0/10
            } else {
                "public"
            }
        }
        IpAddr::V6(v6) => {
            if v6.is_loopback() || v6.is_unicast_link_local() {
                "lan"
            } else if v6.is_unique_local() {
                "private" // fc00::/7 ULA
            } else {
                "public"
            }
        }
    }
}

/// Rate-limit bucket: public IPv4 as-is, public IPv6 by /64 (one visitor owns the whole /64), private/LAN by /24 or /64.
fn bucket_scope_key(ip: &IpAddr) -> String {
    if classify_ip(ip) == "public" {
        return match ip {
            IpAddr::V4(v4) => v4.to_string(),
            IpAddr::V6(v6) => { let s = v6.segments(); format!("net64:{:x}:{:x}:{:x}:{:x}::/64", s[0], s[1], s[2], s[3]) }
        };
    }
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            format!("lan24:{}.{}.{}.0/24", o[0], o[1], o[2])
        }
        IpAddr::V6(v6) => {
            let s = v6.segments();
            format!("lan64:{:x}:{:x}:{:x}:{:x}::/64", s[0], s[1], s[2], s[3])
        }
    }
}

fn cidr_contains(cidr: &str, ip: &IpAddr) -> bool {
    let Some((base, len_s)) = cidr.split_once('/') else { return false };
    let Ok(len) = len_s.parse::<u32>() else { return false };
    match (base.parse::<IpAddr>(), ip) {
        (Ok(IpAddr::V4(b)), IpAddr::V4(x)) => {
            if len == 0 { return true; }
            let shift = 32u32.saturating_sub(len.min(32));
            (u32::from(b) >> shift) == (u32::from(*x) >> shift)
        }
        (Ok(IpAddr::V6(b)), IpAddr::V6(x)) => {
            if len == 0 { return true; }
            let shift = 128u32.saturating_sub(len.min(128));
            (u128::from(b) >> shift) == (u128::from(*x) >> shift)
        }
        _ => false,
    }
}

fn valid_private_mode(m: &str) -> bool {
    matches!(m, "bypass" | "audit" | "rate_limit_only" | "enforce_waf")
}

fn cmd_check(ctx: &Ctx, args: &[String], flags: &std::collections::HashMap<String, String>) -> ExitCode {
    // kite check <METHOD> <URL|host/path> [--tenant slug] [--ip ADDR] [--profile cloudflare|local_reverse_proxy|direct]
    //            [--connect-peer ADDR] [--cf-connecting-ip ADDR] [--hits N] [--verbose]
    let (method, raw) = if args.len() >= 2 {
        (args[0].clone(), args[1].clone())
    } else if args.len() == 1 {
        (flags.get("method").cloned().unwrap_or_else(|| "GET".into()), args[0].clone())
    } else {
        eprintln!("usage: kite check <METHOD> <URL|host/path> [--tenant slug] [--ip ADDR] [--hits N]");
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
    let verbose = flags.contains_key("verbose");

    // ---- ingress trust resolution (signed bundle metadata drives defaults)
    let ingress = bundle.get("ingress").cloned().unwrap_or(Value::Null);
    let profile_name = flags.get("profile").cloned()
        .or_else(|| ingress.get("default_profile").and_then(|v| v.as_str()).map(|s| s.to_string()))
        .unwrap_or_else(|| "direct".to_string());
    let default_pim = ingress.get("default_private_ip_mode").and_then(|v| v.as_str()).unwrap_or("audit").to_string();
    let cf_ranges: Vec<String> = ingress.get("profiles").and_then(|p| p.get("cloudflare")).and_then(|c| c.get("peer_ranges"))
        .and_then(|r| r.as_array()).map(|a| a.iter().filter_map(|x| x.as_str().map(|s| s.to_string())).collect())
        .unwrap_or_default();

    let mut ip_note = String::from("client_ip unknown (pass --ip)");
    let client_ip: Option<IpAddr> = if let Some(s) = flags.get("ip").or_else(|| flags.get("cf-connecting-ip")) {
        match s.parse::<IpAddr>() {
            Ok(ip) => {
                // spoof check: when acting as the cloudflare profile, only honour a CF header from a pinned CF peer
                let mut trusted = true;
                if flags.contains_key("cf-connecting-ip") && profile_name == "cloudflare" {
                    if let Some(peer_s) = flags.get("connect-peer") {
                        match peer_s.parse::<IpAddr>() {
                            Ok(peer) => {
                                let in_cf = cf_ranges.iter().any(|c| cidr_contains(c, &peer));
                                trusted = in_cf;
                                if !in_cf { ip_note = format!("connect-peer {peer} is NOT in pinned Cloudflare ranges — CF-Connecting-IP ignored"); }
                            }
                            Err(_) => { trusted = false; ip_note = "connect-peer invalid — CF-Connecting-IP ignored".into(); }
                        }
                    }
                }
                if trusted { Some(ip) } else { None }
            }
            Err(_) => { eprintln!("kite: invalid --ip value"); return ExitCode::from(64); }
        }
    } else { None };
    let scope = client_ip.map(|ip| classify_ip(&ip)).unwrap_or("public");
    if ip_note.starts_with("client_ip unknown") {
        if let Some(ip) = client_ip { ip_note = format!("client_ip {ip}"); }
    } else if let Some(ip) = client_ip {
        ip_note = format!("{ip_note}; client_ip {ip}");
    }

    let tenants = bundle.get("tenants").and_then(|t| t.as_array()).cloned().unwrap_or_default();
    let chosen: Vec<&Value> = match &ctx.tenant {
        Some(slug) => tenants.iter().filter(|t| t.get("slug").and_then(|s| s.as_str()) == Some(slug.as_str())).collect(),
        None => {
            if tenants.len() == 1 { vec![&tenants[0]] } else { tenants.iter().collect() }
        }
    };
    if chosen.is_empty() {
        eprintln!("kite: tenant '{}' not found in bundle", ctx.tenant.clone().unwrap_or_default());
        return ExitCode::from(1);
    }
    let hits: u64 = flags.get("hits").and_then(|s| s.parse().ok()).unwrap_or(1);
    let bucket = client_ip.map(|ip| bucket_scope_key(&ip)).unwrap_or_else(|| "unknown".to_string());

    println!("check: {method} {host}{path}  (bundle v{}, dry-run)", bundle.get("version").map(|v| v.to_string()).unwrap_or_default());
    println!("  ingress: profile={profile_name} scope={scope} {ip_note}");
    if scope != "public" {
        println!("  private-IP path: default_private_ip_mode={default_pim}");
    }

    let (path_only, query) = path.split_once('?').unwrap_or((&path, ""));
    let waf_rules = waf::compile(&bundle);
    let mut blocked = false;
    for t in chosen {
        let slug = t.get("slug").and_then(|v| v.as_str()).unwrap_or("?");
        let empty = vec![];
        // ---- policies (priority asc)
        let mut pols: Vec<&Value> = t.get("policies").and_then(|v| v.as_array()).unwrap_or(&empty).iter().collect();
        pols.sort_by_key(|p| p.get("priority").and_then(|v| v.as_i64()).unwrap_or(100));
        let mut decision = "allow";
        let mut allowed_by_rule = false;
        for p in &pols {
            let mt = p.get("match").cloned().unwrap_or(Value::Null);
            if !rule_matches(&mt, &method, &host, path_only, p.get("action").and_then(|v| v.as_str()) == Some("allow")) { continue; }
            // geo/asn matchers need geo data we do not have → safe fallback: non-match, never block
            if mt.get("geo").is_some() || mt.get("asn").is_some() {
                if verbose { println!("  policy[{slug}]: '{}' needs geo/ASN data (unavailable) — safe fallback: skipped", p.get("name").and_then(|v| v.as_str()).unwrap_or("?")); }
                continue;
            }
            let name = p.get("name").and_then(|v| v.as_str()).unwrap_or("?");
            let action = p.get("action").and_then(|v| v.as_str()).unwrap_or("block");
            let status = p.get("status").and_then(|v| v.as_i64()).unwrap_or(403);
            let mut mode = p.get("private_ip_mode").and_then(|v| v.as_str()).unwrap_or("inherit").to_string();
            if mode == "inherit" { mode = default_pim.clone(); }
            if !valid_private_mode(&mode) { mode = "audit".into(); }
            if scope != "public" && mode != "enforce_waf" {
                match mode.as_str() {
                    "bypass" => { println!("  policy[{slug}]: HIT '{name}' -> {action} but private_ip_mode=bypass → skipped"); continue; }
                    "audit" => { println!("  policy[{slug}]: HIT '{name}' -> {action} (status {status}) would apply, but private_ip_mode=audit → logged only, not blocked"); continue; }
                    "rate_limit_only" => { println!("  policy[{slug}]: HIT '{name}' -> {action} skipped (private_ip_mode=rate_limit_only — rate limits still apply)"); continue; }
                    _ => {}
                }
            }
            println!("  policy[{slug}]: HIT '{name}' -> {action} (status {status}, private_ip_mode={mode})");
            if action == "block" { decision = "block"; blocked = true; break; }
            else if action == "challenge" { decision = "challenge"; blocked = true; break; }
            else if action == "allow" { decision = "allow"; allowed_by_rule = true; break; }
        }
        // ---- firewall (patterns come from the signed bundle)
        let request = waf::Request { path: path_only, query, user_agent: flags.get("user-agent").map(|s| s.as_str()).unwrap_or(""), referer: "" };
        if allowed_by_rule || (scope != "public" && matches!(default_pim.as_str(), "bypass" | "rate_limit_only")) {
            if verbose { println!("  firewall[{slug}]: skipped"); }
        } else if let Some(hit) = waf::inspect(&waf_rules, t, &request) {
            if waf::mode(t) == "block" && (scope == "public" || default_pim == "enforce_waf") {
                println!("  firewall[{slug}]: HIT {} ({}) -> block", hit.rule, hit.group);
                decision = "block";
                blocked = true;
            } else {
                println!("  firewall[{slug}]: HIT {} ({}) -> logged only", hit.rule, hit.group);
            }
        }
        // ---- rate limits (fixed window simulation; NAT-safe bucket: tenant + rule + IP/subnet scope)
        let rls = t.get("rate_limits").and_then(|v| v.as_array()).unwrap_or(&empty);
        for r in rls {
            let mt = r.get("match").cloned().unwrap_or(Value::Null);
            if rule_matches(&mt, &method, &host, path_only, false) {
                let limit = r.get("limit").and_then(|v| v.as_u64()).unwrap_or(0);
                let win = r.get("window_seconds").and_then(|v| v.as_u64()).unwrap_or(60);
                let name = r.get("name").and_then(|v| v.as_str()).unwrap_or("?");
                let rule_id = r.get("id").and_then(|v| v.as_str()).unwrap_or(name);
                if hits > limit {
                    println!("  rate_limit[{slug}]: HIT '{name}' -> {hits} hits in {win}s exceeds {limit} => 429 (bucket {slug}|{rule_id}|{bucket})");
                    blocked = true;
                    decision = "rate_limited";
                } else {
                    println!("  rate_limit[{slug}]: hit '{name}' -> {hits}/{limit} in {win}s (bucket {slug}|{rule_id}|{bucket} — NAT-safe, tenant-scoped)");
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

// ------------------------------------------------------------------ telemetry ring buffer (offline-safe)
const TELEMETRY_CAP: usize = 500;

#[derive(Debug, Serialize, Deserialize, Clone)]
struct QueueEvent {
    k: String,
    v: f64,
    ts: String,
    #[serde(default)]
    tenant: Option<String>,
    #[serde(default)]
    scope: Option<String>,
}

fn queue_path(ctx: &Ctx) -> PathBuf {
    let mut p = ctx.cache.as_os_str().to_owned();
    p.push(".telemetry-queue.jsonl");
    PathBuf::from(p)
}

fn load_queue(path: &Path) -> Vec<QueueEvent> {
    let mut out: Vec<QueueEvent> = fs::read_to_string(path).ok().map(|s| {
        s.lines().filter_map(|l| serde_json::from_str::<QueueEvent>(l).ok()).collect()
    }).unwrap_or_default();
    if out.len() > TELEMETRY_CAP {
        out.drain(0..out.len() - TELEMETRY_CAP); // bounded ring: drop oldest
    }
    out
}

fn save_queue(path: &Path, q: &[QueueEvent]) -> std::io::Result<()> {
    let body: String = q.iter().filter_map(|e| serde_json::to_string(e).ok()).map(|s| s + "\n").collect();
    atomic_write(path, body.as_bytes(), Some(0o600))
}

fn infer_scope(ip: Option<&str>) -> Option<&'static str> {
    ip.and_then(|s| s.parse::<IpAddr>().ok()).map(|ip| classify_ip(&ip))
}

fn cmd_telemetry(ctx: &Ctx, args: &[String], flags: &std::collections::HashMap<String, String>) -> ExitCode {
    let path = queue_path(ctx);
    let sub = args.first().map(|s| s.as_str()).unwrap_or("status");
    match sub {
        "record" => {
            // kite telemetry record metric=value [metric=value ...] [--tenant slug] [--scope public|private|lan|auto] [--ip ADDR]
            let tenant = flags.get("tenant").cloned().or(ctx.tenant.clone());
            let scope = match flags.get("scope").map(|s| s.as_str()) {
                Some("public" | "private" | "lan") => flags.get("scope").cloned(),
                Some("auto") => infer_scope(flags.get("ip").map(|s| s.as_str())).map(|s| s.to_string()),
                _ => None,
            };
            let mut q = load_queue(&path);
            let mut n = 0;
            for kv in args.iter().skip(1) {
                if let Some((k, v)) = kv.split_once('=') {
                    if let Ok(v) = v.parse::<f64>() {
                        q.push(QueueEvent { k: k.to_string(), v, ts: now_iso(), tenant: tenant.clone(), scope: scope.clone() });
                        n += 1;
                    }
                }
            }
            if n == 0 { eprintln!("usage: kite telemetry record metric=value [...] [--tenant slug] [--scope auto|public|private|lan] [--ip ADDR]"); return ExitCode::from(64); }
            if q.len() > TELEMETRY_CAP { q.drain(0..q.len() - TELEMETRY_CAP); }
            if let Err(e) = save_queue(&path, &q) { eprintln!("telemetry: queue write failed: {e}"); return ExitCode::from(1); }
            println!("telemetry: recorded {n} event(s); queue {}/{} at {}", q.len(), TELEMETRY_CAP, path.display());
            ExitCode::SUCCESS
        }
        "flush" => {
            // kite telemetry flush [--url URL] [--batch 200] [--agent id]
            let mut q = load_queue(&path);
            if q.is_empty() { println!("telemetry: queue empty"); return ExitCode::SUCCESS; }
            let url = flags.get("url").cloned().unwrap_or_else(|| ctx.url.clone());
            let batch_size: usize = flags.get("batch").and_then(|s| s.parse().ok()).unwrap_or(200).max(1);
            let agent_id = flags.get("agent").cloned().unwrap_or_else(|| format!("kite-{}", std::env::var("HOSTNAME").unwrap_or_else(|_| "agent".into())));
            let client = match reqwest::blocking::Client::builder().timeout(Duration::from_secs(10)).build() {
                Ok(c) => c, Err(e) => { eprintln!("telemetry: client error: {e}"); return ExitCode::from(1); }
            };
            let mut sent = 0usize;
            while !q.is_empty() {
                let take = q.len().min(batch_size);
                let chunk: Vec<&QueueEvent> = q.iter().take(take).collect();
                let tenant = chunk.iter().find_map(|e| e.tenant.clone());
                let scope = chunk.iter().find_map(|e| e.scope.clone());
                let batch: Vec<Value> = chunk.iter().map(|e| serde_json::json!({"k": e.k, "v": e.v, "ts": e.ts})).collect();
                let body = serde_json::json!({"agent": agent_id, "tenant": tenant, "network_scope": scope, "batch": batch});
                let post = match ctx.authorize(&url, client.post(format!("{url}/v1/telemetry")).json(&body)) {
                    Ok(p) => p,
                    Err(e) => { eprintln!("telemetry: {e}"); return ExitCode::from(1); }
                };
                let resp = post.send();
                match resp {
                    Ok(r) if r.status().is_success() => {
                        q.drain(0..take);
                        sent += take;
                    }
                    Ok(r) => {
                        eprintln!("telemetry: control plane returned HTTP {} — keeping {} event(s) buffered", r.status().as_u16(), q.len());
                        let _ = save_queue(&path, &q);
                        return ExitCode::from(1);
                    }
                    Err(e) => {
                        eprintln!("telemetry: control plane unreachable ({e}) — keeping {} event(s) buffered (offline)", q.len());
                        let _ = save_queue(&path, &q);
                        return ExitCode::from(1);
                    }
                }
            }
            let _ = save_queue(&path, &q);
            println!("telemetry: flushed {sent} event(s) to {url}/v1/telemetry; queue now 0/{}", TELEMETRY_CAP);
            ExitCode::SUCCESS
        }
        "status" => {
            let q = load_queue(&path);
            println!("telemetry: queue {}/{} at {} (bounded ring buffer; oldest dropped on overflow)", q.len(), TELEMETRY_CAP, path.display());
            ExitCode::SUCCESS
        }
        _ => { eprintln!("usage: kite telemetry <record|flush|status>"); ExitCode::from(64) }
    }
}

// ------------------------------------------------------------------ status / init
/// Used by `kite setup` after configuring the host.
pub(crate) fn cmd_sync_quiet(ctx: &Ctx) { let _ = cmd_sync(ctx, false); }

fn cmd_status(ctx: &Ctx) -> ExitCode {
    let meta = load_meta(&ctx.cache);
    let exists = ctx.cache.exists();
    println!("status: url={} cache={} cached={}", ctx.url, ctx.cache.display(), exists);
    if exists {
        println!("status: etag={} version={} key_id={} fetched_at={}",
            meta.etag.unwrap_or_default(), meta.version.map(|v| v.to_string()).unwrap_or_default(),
            meta.key_id.unwrap_or_default(), meta.fetched_at.unwrap_or_default());
    }
    println!("status: pins={} agent_key={}", ctx.pins.len(), if ctx.agent_key.is_some() { "set" } else { "missing" });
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
    if let Some(k) = flags.get("agent-key") { cfg.agent_key = Some(k.clone()); }
    match serde_json::to_string_pretty(&cfg).map(|s| atomic_write(&cfg_path, s.as_bytes(), Some(0o600))) {
        Ok(Ok(())) => { println!("init: wrote {}", cfg_path.display()); ExitCode::SUCCESS }
        _ => { eprintln!("init: write failed"); ExitCode::from(1) }
    }
}

// ------------------------------------------------------------------ CLI
fn usage() {
    println!(r#"kite {VERSION} — Kitebind agent: runs and manages the Docker containers on this server, and protects its sites

USAGE:
  kite manage [--data-dir /var/lib/kitebind] [--proxy auto|host|container|off] [--once]
              The Docker manager (run by kite-manager.service). Polls the console for a signed plan, deploys
              its apps with Docker Compose (Dokploy templates work), routes their domains through Caddy (the
              host's, or a kite-proxy container on ports 80/443; KITE_PROXY or --proxy picks one), runs
              actions such as restart or logs, and
              reports this machine and every container on it. Apps live in DATA/apps/<name>/{{code,files}}.
  kite sync   [--url URL] [--pubkey-file PEM|--pubkey PEM] [--key-id ID] [--cache PATH] [--force]
              Fetch /v1/bundle with If-None-Match (ETag), verify Ed25519 signature against the pinned
              public key, atomically update the cache; invalid signature leaves the cache untouched.
              If the control plane is unreachable the last verified cache stays active (offline mode).
  kite verify [--bundle PATH] [--pubkey-file PEM|--pubkey PEM] [--key-id ID]
              Offline signature verification of the cached (or given) bundle.
  kite check  <METHOD> <URL|host/path> [--tenant SLUG] [--hits N] [--ip ADDR] [--profile PROFILE]
              [--connect-peer ADDR] [--cf-connecting-ip ADDR] [--user-agent TEXT] [--verbose]
              Dry-run local WAF/rate-limit evaluation against the cached bundle (exit 3 = blocked).
              PROFILE: cloudflare | local_reverse_proxy | direct (default from signed bundle ingress).
              Private/LAN client IPs follow the policy's private_ip_mode: bypass | audit |
              rate_limit_only | enforce_waf (default from bundle ingress.default_private_ip_mode).
  kite serve  [--tenant SLUG] [--listen 127.0.0.1:9320]
              Enforce rules, rate limits and the firewall for a reverse proxy (Caddy forward_auth).
              Set KITEBIND_CHALLENGE_SITE_KEY and KITEBIND_CHALLENGE_SECRET to use "challenge" rules.
  kite setup  [--site HOST[,HOST2]] [--upstream HOST:PORT] [--tenant SLUG] [--listen 127.0.0.1:9320]
              [--challenge-key kbs_... --challenge-secret kbsec_...] [--exempt /a,/b]
              [--caddyfile /etc/caddy/Caddyfile] [--snippets /etc/kitebind/agent] [--no-systemd] [--no-reload]
              Configure this server in one go: systemd units (kite-manager, kite-sync.timer, kite-serve), the challenge
              credentials file, and a Caddy site snippet with forward_auth in front of --site (validated,
              reloaded, rolled back if Caddy rejects it). Needs root.
  kite disable --site HOST[,HOST2]
              Remove the forward_auth snippet(s) again and reload Caddy.
  kite telemetry record metric=value [...] [--tenant SLUG] [--scope auto|public|private|lan] [--ip ADDR]
  kite telemetry flush [--url URL] [--batch N]
  kite telemetry status
              Compact telemetry buffered in a bounded ring buffer (500 events, oldest dropped) and
              flushed in batches with network_scope — safe during control-plane outages.
  kite status [--cache PATH]
  kite init   [--url URL] [--pubkey-file PATH] [--key-id ID] [--tenant SLUG] [--agent-key-file PATH]
              --agent-key-file holds the workspace key from the console (Agents); /dev/stdin works too.
  kite version

ENV: KITEBIND_URL, KITEBIND_CACHE, KITEBIND_PUBKEY, KITEBIND_PUBKEY_FILE, KITEBIND_CONFIG,
     KITEBIND_AGENT_KEY

Exit codes: 0 ok / allowed, 1 request or IO error, 2 verification failure, 3 blocked by local check, 64 usage.
"#);
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() { usage(); return ExitCode::from(64); }
    let cmd = args[0].clone();
    let (pos, mut flags) = parse_flags(&args[1..]);
    if flags.contains_key("help") { usage(); return ExitCode::SUCCESS; }
    if let Err(e) = read_agent_key(&mut flags) { eprintln!("kite: {e}"); return ExitCode::from(1); }
    let ctx = resolve_ctx(&flags);
    match cmd.as_str() {
        "sync" => cmd_sync(&ctx, flags.contains_key("force")),
        "verify" => cmd_verify(&ctx, flags.get("bundle").map(|s| s.as_str())),
        "check" => cmd_check(&ctx, &pos, &flags),
        "status" => cmd_status(&ctx),
        "serve" => match serve::cmd_serve(&ctx, &flags) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => { eprintln!("kite: {e}"); ExitCode::from(1) }
        },
        "setup" | "enable" => match setup::cmd_setup(ctx.tenant.clone(), &flags) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => { eprintln!("kite setup: {e}"); ExitCode::from(1) }
        },
        "disable" | "unsetup" => match setup::cmd_disable(&flags) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => { eprintln!("kite disable: {e}"); ExitCode::from(1) }
        },
        "manage" => match docker::cmd_manage(&ctx, &flags) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => { eprintln!("kite manage: {e}"); ExitCode::from(1) }
        },
        "telemetry" => cmd_telemetry(&ctx, &pos, &flags),
        "init" => cmd_init(&flags),
        "version" | "--version" | "-V" => { println!("kite {VERSION}"); ExitCode::SUCCESS }
        "help" | "--help" | "-h" => { usage(); ExitCode::SUCCESS }
        other => { eprintln!("kite: unknown command '{other}'\n"); usage(); ExitCode::from(64) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn disguised_paths_do_not_slip_past_a_rule() {
        let m = json!({"path_prefix": "/admin"});
        for p in ["/admin", "/%61dmin", "/%2561dmin", "//admin", "/./admin", "/x/../admin", "/ADMIN/users", "/\\admin", "/public/..%2fadmin"] {
            assert!(rule_matches(&m, "GET", "a.example", p, false), "{p}");
        }
        for p in ["/", "/x/admin", "/x/../public", "/public"] { assert!(!rule_matches(&m, "GET", "a.example", p, false), "{p}"); }
        assert!(rule_matches(&json!({"host": "a.example"}), "GET", "a.example.", "/", false), "trailing dot");
    }
    #[test]
    fn allow_rules_match_only_the_plain_path() {
        let m = json!({"path_prefix": "/public"});
        assert!(rule_matches(&m, "GET", "a", "/public/x", true));
        for p in ["/public/../admin", "/public/%2e%2e/admin", "/%70ublic", "/PUBLIC"] { assert!(!rule_matches(&m, "GET", "a", p, true), "{p}"); }
    }
    #[test]
    fn the_key_only_travels_encrypted() {
        for u in ["https://k.example", "http://127.0.0.1:9310", "http://localhost:1", "http://[::1]:1", "http://192.168.1.10:8080", "http://10.0.0.5", "http://172.20.0.2:8080", "http://[fd12::1]:8080"] { assert!(safe_for_secrets(u), "{u}"); }
        for u in ["http://k.example", "http://127.0.0.1.evil.example", "http://127.0.0.1@evil.example", "ftp://k.example", "k.example", "http://203.0.113.9", "http://172.32.0.1", "http://192.168.1.10.evil.example", "http://[2001:db8::1]"] { assert!(!safe_for_secrets(u), "{u}"); }
        assert!(clean_agent_key("  kba_abcdefghijklmnopqrstuvwxyz\n").is_some());
        assert!(clean_agent_key("kba_abcdefghijklmnopq\r\nX-Evil: 1").is_none() && clean_agent_key("other").is_none());
    }
    #[test]
    fn older_bundles_are_refused() {
        let meta = CacheMeta { version: Some(9), key_id: Some("k".into()), url: Some("https://a".into()), ..Default::default() };
        assert!(is_rollback(&meta, "https://a", "k", Some(8)) && is_rollback(&meta, "https://a", "k", None));
        assert!(!is_rollback(&meta, "https://a", "k", Some(9)) && !is_rollback(&meta, "https://a", "rotated", Some(1)) && !is_rollback(&meta, "https://b", "k", Some(1)));
    }
    #[test]
    fn ipv6_visitors_share_a_bucket_per_64() {
        let k = |s: &str| bucket_scope_key(&s.parse().unwrap());
        assert_eq!(k("2001:db8:1:2::1"), k("2001:db8:1:2:ffff::9"));
        assert_ne!(k("2001:db8:1:2::1"), k("2001:db8:1:3::1"));
    }
    #[test]
    fn secrets_are_written_private() {
        use std::os::unix::fs::PermissionsExt;
        let f = env::temp_dir().join(format!("kite-mode-{}.json", std::process::id()));
        atomic_write(&f, b"x", Some(0o600)).unwrap();
        assert_eq!(fs::metadata(&f).unwrap().permissions().mode() & 0o777, 0o600);
        let _ = fs::remove_file(&f);
    }
}
