//! `kite serve`: answers a reverse proxy's "may this request pass?" question (Caddy `forward_auth`).
//! Traffic itself never flows through here; only the request line and headers do.

use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{IpAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};
use std::{env, fs, thread};

use serde_json::{json, Value};

use crate::setup::{apply_managed_sites, Site};
use crate::{bucket_scope_key, cidr_contains, classify_ip, cmd_sync, now_iso, rule_matches, valid_private_mode, verify_bundle, waf, Ctx, VerifyOutcome, VERSION};

const DEFAULT_LISTEN: &str = "127.0.0.1:9320";
const MAX_CONNECTIONS: usize = 512;
const MAX_HEAD: u64 = 64 * 1024;
const MAX_TRACKED: usize = 100_000;
const PASS_SECONDS: u64 = 1800;
const VERIFY_PATH: &str = "/.kitebind/verify";

pub struct Policy {
    tenant: Value,
    rules: HashMap<String, waf::Rule>,
    cf_ranges: Vec<String>,
    private_mode: String,
    version: u64,
    /// Public bot-check site keys from the signed bundle: (site_key, allowed domains).
    challenge_sites: Vec<(String, Vec<String>)>,
    /// Sites (host + upstream) the console asked the agent to put behind forward_auth.
    sites: Vec<Site>,
}

impl Policy {
    fn from_bundle(bundle: &Value, slug: &str) -> Result<Policy, String> {
        let tenants = bundle.get("tenants").and_then(|t| t.as_array()).ok_or("bundle has no tenants")?;
        let tenant = tenants.iter().find(|t| t.get("slug").and_then(|s| s.as_str()) == Some(slug)).ok_or(format!("workspace '{slug}' is not in the bundle"))?;
        let ingress = bundle.get("ingress").cloned().unwrap_or(Value::Null);
        Ok(Policy {
            tenant: tenant.clone(),
            rules: waf::compile(bundle),
            cf_ranges: ingress["profiles"]["cloudflare"]["peer_ranges"].as_array().map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect()).unwrap_or_default(),
            private_mode: ingress["default_private_ip_mode"].as_str().unwrap_or("audit").to_string(),
            version: bundle["version"].as_u64().unwrap_or(0),
            challenge_sites: tenant.get("challenge_sites").and_then(|v| v.as_array()).map(|a| {
                a.iter().filter_map(|c| {
                    let key = c.get("site_key").and_then(|k| k.as_str()).unwrap_or("").to_string();
                    let domains: Vec<String> = c.get("domains").and_then(|d| d.as_array()).map(|d| d.iter().filter_map(|x| x.as_str().map(|s| s.to_lowercase())).collect()).unwrap_or_default();
                    (!key.is_empty() && !domains.is_empty()).then_some((key, domains))
                }).collect()
            }).unwrap_or_default(),
            sites: tenant.get("sites").and_then(|v| v.as_array()).map(|a| {
                a.iter().filter_map(|x| {
                    Some(Site {
                        host: x.get("host")?.as_str()?.to_string(),
                        upstream: x.get("upstream")?.as_str()?.to_string(),
                        exempt: x.get("exempt").and_then(|e| e.as_array()).map(|e| e.iter().filter_map(|p| p.as_str().map(String::from)).collect()).unwrap_or_default(),
                        listen: x.get("listen").and_then(|l| l.as_str()).unwrap_or("127.0.0.1:9320").to_string(),
                    })
                }).collect()
            }).unwrap_or_default(),
        })
    }

    /// First bot-check site (from the signed bundle) whose domains cover `host`.
    fn site_key_for(&self, host: &str) -> Option<String> {
        let h = host.to_lowercase();
        self.challenge_sites.iter().find(|(_, domains)| domains.iter().any(|d| h == *d || h.ends_with(&format!(".{d}"))))
            .map(|(k, _)| k.clone())
    }

    fn load(ctx: &Ctx, slug: &str) -> Result<Policy, String> {
        let text = fs::read_to_string(&ctx.cache).map_err(|e| format!("no cached bundle at {} ({e}); run `kite sync`", ctx.cache.display()))?;
        let bundle: Value = serde_json::from_str(&text).map_err(|e| format!("cache is not JSON: {e}"))?;
        if let VerifyOutcome::Invalid(why) = verify_bundle(&bundle, &ctx.pins) {
            return Err(format!("cached bundle failed verification: {why}"));
        }
        Policy::from_bundle(&bundle, slug)
    }
}

struct Req {
    method: String,
    host: String,
    path: String,
    query: String,
    ip: Option<IpAddr>,
    https: bool,
    headers: HashMap<String, String>,
}

impl Req {
    fn header(&self, k: &str) -> &str {
        self.headers.get(k).map(|s| s.as_str()).unwrap_or("")
    }

    fn from_headers(line_method: &str, line_target: &str, headers: HashMap<String, String>, cf_ranges: &[String]) -> Req {
        let get = |k: &str| headers.get(k).map(|s| s.as_str()).unwrap_or("");
        let target = [get("x-forwarded-uri"), get("x-original-uri"), line_target].into_iter().find(|s| !s.is_empty()).unwrap_or("/").to_string();
        let method = [get("x-forwarded-method"), get("x-original-method"), line_method].into_iter().find(|s| !s.is_empty()).unwrap_or("GET").to_uppercase();
        let host = [get("x-forwarded-host"), get("host")].into_iter().find(|s| !s.is_empty()).unwrap_or("");
        let (path, query) = target.split_once('?').unwrap_or((&target, ""));
        Req {
            method,
            host: host.split(':').next().unwrap_or("").trim_end_matches('.').to_lowercase(),
            path: path.to_string(),
            query: query.to_string(),
            ip: client_ip(get("x-forwarded-for"), get("cf-connecting-ip"), cf_ranges),
            https: get("x-forwarded-proto") == "https",
            headers,
        }
    }
}

/// The last X-Forwarded-For entry is the one the local proxy wrote; earlier ones may come from the visitor.
/// CF-Connecting-IP counts only when that peer is a Cloudflare address.
fn client_ip(xff: &str, cf: &str, cf_ranges: &[String]) -> Option<IpAddr> {
    let peer: IpAddr = xff.rsplit(',').next()?.trim().parse().ok()?;
    if cf_ranges.iter().any(|c| cidr_contains(c, &peer)) {
        if let Ok(ip) = cf.trim().parse() {
            return Some(ip);
        }
    }
    Some(peer)
}

#[derive(Debug, PartialEq)]
enum Verdict {
    Allow,
    Block(u16),
    Challenge(u16),
    Limited(u64),
}

#[derive(Default)]
struct Limiter(HashMap<String, (Instant, u64)>);

impl Limiter {
    /// Count one request; returns seconds to wait when it is over the limit.
    fn hit(&mut self, key: String, limit: u64, window: u64) -> Option<u64> {
        let now = Instant::now();
        if self.0.len() >= MAX_TRACKED {
            self.0.retain(|_, (t, _)| now.duration_since(*t).as_secs() < 3600);
            if self.0.len() >= MAX_TRACKED { self.0.clear(); }
        }
        let e = self.0.entry(key).or_insert((now, 0));
        if now.duration_since(e.0).as_secs() >= window { *e = (now, 0); }
        e.1 += 1;
        (e.1 > limit).then(|| window.saturating_sub(now.duration_since(e.0).as_secs()).max(1))
    }
}

struct State {
    ctx: Ctx,
    slug: String,
    policy: RwLock<Arc<Policy>>,
    limiter: Mutex<Limiter>,
    passes: Mutex<HashMap<String, (Instant, IpAddr)>>,
    counts: Mutex<HashMap<String, f64>>,
    site_key: String,
    secret: String,
}

impl State {
    fn count(&self, k: &str) {
        *self.counts.lock().unwrap().entry(k.to_string()).or_insert(0.0) += 1.0;
    }

    fn has_pass(&self, req: &Req) -> bool {
        let Some(ip) = req.ip else { return false };
        let passes = self.passes.lock().unwrap();
        req.header("cookie").split(';').filter_map(|c| c.trim().strip_prefix("kb_pass=")).any(|v| {
            passes.get(v).map(|(t, owner)| *owner == ip && t.elapsed().as_secs() < PASS_SECONDS).unwrap_or(false)
        })
    }

    fn decide(&self, p: &Policy, req: &Req) -> Verdict {
        let empty = vec![];
        let private = req.ip.map(|ip| classify_ip(&ip) != "public").unwrap_or(false);
        let who = req.ip.map(|ip| ip.to_string()).unwrap_or_else(|| "unknown".into());
        let list = |k: &str| p.tenant.get(k).and_then(|v| v.as_array()).unwrap_or(&empty);

        // 1. access rules: the first block, challenge or allow decides
        let mut policies: Vec<&Value> = list("policies").iter().collect();
        policies.sort_by_key(|x| x["priority"].as_i64().unwrap_or(100));
        let mut allowed = false;
        for rule in policies {
            let m = &rule["match"];
            if m.get("geo").is_some() || m.get("asn").is_some() || !rule_matches(m, &req.method, &req.host, &req.path, rule["action"] == "allow") { continue; }
            let name = rule["name"].as_str().unwrap_or("?");
            let action = rule["action"].as_str().unwrap_or("block");
            if private {
                let own = rule["private_ip_mode"].as_str().unwrap_or("inherit");
                let mode = if own == "inherit" { p.private_mode.as_str() } else { own };
                if mode != "enforce_waf" {
                    if mode == "audit" || !valid_private_mode(mode) { eprintln!("kite: rule '{name}' would {action} {who} {} (private address, log only)", req.path); }
                    continue;
                }
            }
            let status = rule["status"].as_u64().filter(|s| (400..600).contains(s)).unwrap_or(403) as u16;
            match action {
                "allow" => { allowed = true; break; }
                "log" => eprintln!("kite: rule '{name}' logged {who} {} {}", req.method, req.path),
                "challenge" => {
                    if self.has_pass(req) { continue; }
                    eprintln!("kite: rule '{name}' challenged {who} {} {}", req.method, req.path);
                    return Verdict::Challenge(status);
                }
                _ => {
                    eprintln!("kite: rule '{name}' blocked {who} {} {}", req.method, req.path);
                    return Verdict::Block(status);
                }
            }
        }

        // 2. rate limits
        for rule in list("rate_limits") {
            if !rule_matches(&rule["match"], &req.method, &req.host, &req.path, false) { continue; }
            let (Some(limit), Some(window)) = (rule["limit"].as_u64(), rule["window_seconds"].as_u64()) else { continue };
            let scope = req.ip.map(|ip| bucket_scope_key(&ip)).unwrap_or_else(|| "unknown".into());
            let key = format!("{}|{scope}", rule["id"].as_str().unwrap_or("?"));
            if let Some(wait) = self.limiter.lock().unwrap().hit(key, limit, window) {
                eprintln!("kite: limit '{}' reached by {who}", rule["name"].as_str().unwrap_or("?"));
                return Verdict::Limited(wait);
            }
        }

        // 3. firewall, unless an allow rule already let the request through
        if !allowed && !(private && matches!(p.private_mode.as_str(), "bypass" | "rate_limit_only")) {
            let r = waf::Request { path: &req.path, query: &req.query, user_agent: req.header("user-agent"), referer: req.header("referer") };
            if let Some(hit) = waf::inspect(&p.rules, &p.tenant, &r) {
                let enforce = waf::mode(&p.tenant) == "block" && (!private || p.private_mode == "enforce_waf");
                self.count(&format!("waf.hit.{}", hit.group));
                // the query may hold personal data, so only the path is logged
                eprintln!("kite: firewall {} {who} {} {} ({})", if enforce { "blocked" } else { "saw" }, req.method, req.path, hit.rule);
                if enforce { return Verdict::Block(403); }
                self.count("waf.watched");
            }
        }
        Verdict::Allow
    }

    /// Trade a solved bot check for a cookie that lasts 30 minutes and works from one address.
    fn verify_pass(&self, req: &Req, policy: &Policy) -> Response {
        let param = |k: &str| req.query.split('&').filter_map(|kv| kv.split_once('=')).find(|(n, _)| *n == k).map(|(_, v)| waf::percent_decode(v)).unwrap_or_default();
        let Some(ip) = req.ip else { return Response::text(403, "Address unknown.") };
        if self.limiter.lock().unwrap().hit(format!("verify|{}", bucket_scope_key(&ip)), 20, 60).is_some() {
            return Response::text(429, "Too many attempts. Wait a minute.");
        }
        let client = reqwest::blocking::Client::builder().timeout(Duration::from_secs(10)).build().ok();
        let token = param("token");
        // Preferred: the site key from the signed bundle + /v1/challenge/redeem (no secret needs to live on this host).
        let mut ok = match (policy.site_key_for(&req.host), &client) {
            (Some(key), Some(c)) => c.post(format!("{}/v1/challenge/redeem", self.ctx.url))
                .json(&json!({"site_key": key, "token": token, "hostname": req.host}))
                .send().ok().and_then(|r| r.json::<Value>().ok())
                .map(|v| v["ok"] == true && v["hostname"].as_str().map(|h| h.eq_ignore_ascii_case(&req.host)).unwrap_or(false))
                .unwrap_or(false),
            _ => false,
        };
        // Fallback: explicit env site key + secret via siteverify (older setups / manual overrides).
        if !ok && !self.secret.is_empty() && !self.site_key.is_empty() {
            ok = client.as_ref()
                .and_then(|c| c.post(format!("{}/v1/challenge/siteverify", self.ctx.url)).json(&json!({"secret": self.secret, "response": token})).send().ok())
                .and_then(|r| r.json::<Value>().ok())
                .map(|v| v["success"] == true && v["hostname"].as_str() == Some(req.host.as_str()))
                .unwrap_or(false);
        }
        if !ok { return Response::text(403, "The check could not be confirmed. Go back and try again."); }
        let Some(id) = random_id() else { return Response::text(500, "Try again.") };
        let mut passes = self.passes.lock().unwrap();
        if passes.len() >= MAX_TRACKED { passes.clear(); }
        passes.retain(|_, (t, _)| t.elapsed().as_secs() < PASS_SECONDS);
        passes.insert(id.clone(), (Instant::now(), ip));
        let mut r = Response::text(303, "");
        r.headers.push(("Location".into(), safe_target(&param("to"))));
        r.headers.push(("Set-Cookie".into(), format!("kb_pass={id}; Path=/; HttpOnly; SameSite=Lax; Max-Age={PASS_SECONDS}{}", if req.https { "; Secure" } else { "" })));
        r
    }

    fn respond(&self, req: &Req) -> Response {
        let policy = self.policy.read().unwrap().clone();
        if req.path == VERIFY_PATH && (!self.secret.is_empty() || !policy.challenge_sites.is_empty()) { return self.verify_pass(req, &policy); }
        let verdict = self.decide(&policy, req);
        self.count("req.total");
        if verdict != Verdict::Allow { self.count("req.blocked"); }
        match verdict {
            Verdict::Allow => Response::text(200, ""),
            Verdict::Block(s) => blocked_response(req, s),
            Verdict::Limited(wait) => {
                let mut r = if wants_html(req) {
                    let host = safe_host(&req.host);
                    Response {
                        status: 429,
                        headers: vec![
                            ("Cache-Control".into(), "no-store".into()),
                            ("X-Content-Type-Options".into(), "nosniff".into()),
                        ],
                        kind: "text/html; charset=utf-8",
                        body: info_page("Too many requests", &host, "You are sending requests faster than this site allows.", &format!("Try again in about {wait} second{}.", if wait == 1 { "" } else { "s" })),
                    }
                } else {
                    Response::text(429, "Too many requests. Try again shortly.")
                };
                r.headers.push(("Retry-After".into(), wait.to_string()));
                r
            }
            Verdict::Challenge(s) => {
                // No local config needed: the site key comes from the signed bundle for this host.
                let site_key = policy.site_key_for(&req.host).unwrap_or_else(|| self.site_key.clone());
                if site_key.is_empty() || req.method != "GET" { return Response::text(s, "This request needs a bot check."); }
                let host: String = req.host.chars().filter(|c| c.is_ascii_alphanumeric() || ".-:".contains(*c)).take(80).collect();
                Response {
                    status: 403,
                    headers: vec![
                        ("Cache-Control".into(), "no-store".into()),
                        ("X-Content-Type-Options".into(), "nosniff".into()),
                        ("X-Kitebind-Challenge".into(), "1".into()),
                    ],
                    kind: "text/html; charset=utf-8",
                    body: challenge_page(&self.ctx.url, &site_key, &host),
                }
            }
        }
    }
}

/// Only paths on the same site; "//host" and "/\host" would leave it, and control characters could split headers.
fn safe_target(to: &str) -> String {
    let ok = to.starts_with('/') && !to.starts_with("//") && !to.contains('\\') && to.bytes().all(|b| (0x21..0x7f).contains(&b));
    if ok { to.to_string() } else { "/".to_string() }
}

fn random_id() -> Option<String> {
    let mut b = [0u8; 24];
    fs::File::open("/dev/urandom").ok()?.read_exact(&mut b).ok()?;
    Some(b.iter().map(|x| format!("{x:02x}")).collect())
}

fn challenge_page(url: &str, site_key: &str, host: &str) -> String {
    // Cloudflare-style interstitial: a spinning "checking your browser" screen that solves the
    // proof-of-work automatically and forwards to the site; the tick box appears only if it stalls.
    let esc = |v: &str| v.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;");
    format!(r##"<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex,nofollow"><title>Checking your browser…</title>
<style>
:root{{color-scheme:light dark}}
*{{box-sizing:border-box}}
body{{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;background:#fff;color:#0d1117;font:15px/1.5 system-ui,-apple-system,"Segoe UI",sans-serif}}
main{{width:100%;max-width:420px;padding:32px 24px;text-align:center}}
.spin{{width:44px;height:44px;margin:0 auto 22px;border:4px solid rgba(140,148,166,.28);border-top-color:#0c5c33;border-radius:50%;animation:spin .9s linear infinite}}
@keyframes spin{{to{{transform:rotate(360deg)}}}}
h1{{font-size:20px;font-weight:600;margin:0 0 8px}}
.host{{font-weight:500;margin-bottom:14px;font-size:14px;overflow-wrap:anywhere}}
p{{margin:0;color:#525c6b;font-size:14px}}
#c{{display:none;margin-top:18px;justify-content:center}}
#c.show{{display:flex}}
noscript{{display:block;margin-top:16px;color:#99210f;font-size:14px}}
footer{{margin-top:26px;color:#8a94a6;font-size:12px}}
@media (prefers-color-scheme:dark){{body{{background:#0d1117;color:#e6edf3}}.host{{color:#e6edf3}}p{{color:#8b949e}}.spin{{border-color:rgba(139,148,158,.25);border-top-color:#3fb950}}footer{{color:#6e7681}}}}
</style></head>
<body><main>
<div class="spin" role="progressbar" aria-label="Checking your browser"></div>
<h1>Checking your browser</h1>
<div class="host">{host}</div>
<p id="sub">Verifying you are human. This may take a few seconds.</p>
<div id="c" aria-live="polite"></div>
<noscript>Turn on JavaScript to continue.</noscript>
<footer>Kitebind · security check</footer>
</main>
<script src="{url}/challenge/v1/api.js"></script>
<script>
(function () {{
  var done = false, box = document.getElementById("c"), sub = document.getElementById("sub");
  var to = encodeURIComponent(location.pathname + location.search);
  function finish(t) {{ if (!t || done) return; done = true; location.replace("{verify}?token=" + encodeURIComponent(t) + "&to=" + to); }}
  kitebind.render("#c", {{ sitekey: "{site_key}", action: "gate", auto: true, callback: finish }});
  setTimeout(function () {{ if (done) return; box.classList.add("show"); sub.textContent = "The check is taking longer than usual. Tick the box below to continue."; }}, 7000);
}})();
</script></body></html>"##, host = esc(host), url = esc(url), site_key = esc(site_key), verify = VERIFY_PATH)
}


struct Response {
    status: u16,
    headers: Vec<(String, String)>,
    kind: &'static str,
    body: String,
}

impl Response {
    fn text(status: u16, body: &str) -> Response {
        Response { status, headers: vec![], kind: "text/plain; charset=utf-8", body: body.to_string() }
    }
    fn write(&self, out: &mut TcpStream, head_only: bool) -> std::io::Result<()> {
        let mut s = format!("HTTP/1.1 {} kite\r\nContent-Type: {}\r\nContent-Length: {}\r\nCache-Control: no-store\r\n", self.status, self.kind, self.body.len());
        for (k, v) in &self.headers { s.push_str(&format!("{k}: {v}\r\n")); }
        s.push_str("\r\n");
        if !head_only { s.push_str(&self.body); }
        out.write_all(s.as_bytes())
    }
}

/// Read one request head. None means the peer closed the connection or sent something that is not HTTP.
fn read_head(r: &mut BufReader<TcpStream>) -> Option<(String, String, HashMap<String, String>)> {
    let mut left = MAX_HEAD;
    let mut line = |left: &mut u64| -> Option<String> {
        let mut buf = Vec::new();
        let n = r.by_ref().take(*left).read_until(b'\n', &mut buf).ok()?;
        if n == 0 || buf.last() != Some(&b'\n') { return None; }
        *left -= n as u64;
        Some(String::from_utf8_lossy(&buf).trim_end_matches(['\r', '\n']).to_string())
    };
    let first = line(&mut left)?;
    let mut parts = first.split(' ');
    let (method, target) = (parts.next()?.to_string(), parts.next()?.to_string());
    if !parts.next()?.starts_with("HTTP/1.") { return None; }
    let mut headers: HashMap<String, String> = HashMap::new();
    loop {
        let l = line(&mut left)?;
        if l.is_empty() { return Some((method, target, headers)); }
        let (k, v) = l.split_once(':')?;
        let k = k.trim().to_ascii_lowercase();
        let v = v.trim();
        let sep = if k == "cookie" { "; " } else { ", " };
        headers.entry(k).and_modify(|old| { old.push_str(sep); old.push_str(v); }).or_insert_with(|| v.to_string());
    }
}

fn handle(state: &State, stream: TcpStream) -> Option<()> {
    stream.set_read_timeout(Some(Duration::from_secs(60))).ok()?;
    stream.set_write_timeout(Some(Duration::from_secs(10))).ok()?;
    let mut out = stream.try_clone().ok()?;
    let mut reader = BufReader::new(stream);
    loop {
        let (method, target, headers) = read_head(&mut reader)?;
        let close = headers.get("connection").map(|c| c.eq_ignore_ascii_case("close")).unwrap_or(false);
        // a forward-auth call carries no body; if one is announced, answer and drop the connection
        let body = headers.contains_key("transfer-encoding") || headers.get("content-length").map(|l| l != "0").unwrap_or(false);
        let ranges = state.policy.read().unwrap().cf_ranges.clone();
        let req = Req::from_headers(&method, &target, headers, &ranges);
        state.respond(&req).write(&mut out, method == "HEAD").ok()?;
        if close || body { return None; }
    }
}

/// Send counters to the control plane. On failure they are kept and added to the next report.
fn report(state: &State, client: &reqwest::blocking::Client) {
    let counts = std::mem::take(&mut *state.counts.lock().unwrap());
    let ts = now_iso();
    let mut batch: Vec<Value> = counts.iter().map(|(k, v)| json!({"k": k, "v": v, "ts": ts})).collect();
    batch.push(json!({"k": "agent.up", "v": 1, "ts": ts}));
    let agent = format!("kite-{}", env::var("HOSTNAME").unwrap_or_else(|_| "agent".into()));
    let post = client.post(format!("{}/v1/telemetry", state.ctx.url)).json(&json!({"agent": agent, "tenant": state.slug, "network_scope": "public", "batch": batch}));
    let sent = state.ctx.authorize(&state.ctx.url, post).ok().and_then(|p| p.send().ok());
    if !sent.map(|r| r.status().is_success()).unwrap_or(false) {
        let mut now = state.counts.lock().unwrap();
        for (k, v) in counts { *now.entry(k).or_insert(0.0) += v; }
    }
}

pub fn cmd_serve(ctx: &Ctx, flags: &HashMap<String, String>) -> Result<(), String> {
    let slug = ctx.tenant.clone().ok_or("choose a workspace with --tenant SLUG (or `kite init --tenant SLUG`)")?;
    let listen = flags.get("listen").cloned().unwrap_or_else(|| DEFAULT_LISTEN.to_string());
    let policy = Policy::load(ctx, &slug)?;
    let listener = TcpListener::bind(&listen).map_err(|e| format!("cannot listen on {listen}: {e}"))?;
    if !listener.local_addr().map(|a| a.ip().is_loopback()).unwrap_or(false) {
        eprintln!("kite: warning: {listen} is reachable from other machines, which could then forge visitor addresses. Allow only your proxy.");
    }
    let caddyfile = flags.get("caddyfile").cloned().or_else(|| env::var("KITEBIND_CADDYFILE").ok()).unwrap_or_else(|| "/etc/caddy/Caddyfile".to_string());
    let snippets = flags.get("snippets").cloned().or_else(|| env::var("KITEBIND_SNIPPETS").ok()).unwrap_or_else(|| "/etc/kitebind/agent".to_string());
    let manage_caddy = !flags.contains_key("no-caddy");
    let state = Arc::new(State {
        ctx: ctx.clone(),
        slug: slug.clone(),
        policy: RwLock::new(Arc::new(policy)),
        limiter: Mutex::default(),
        passes: Mutex::default(),
        counts: Mutex::default(),
        site_key: env::var("KITEBIND_CHALLENGE_SITE_KEY").unwrap_or_default().chars().filter(|c| c.is_ascii_alphanumeric() || *c == '_').collect(),
        secret: env::var("KITEBIND_CHALLENGE_SECRET").unwrap_or_default(),
    });
    println!("kite {VERSION}: protecting '{slug}' on http://{listen}");

    let bg = state.clone();
    thread::spawn(move || {
        let Ok(client) = reqwest::blocking::Client::builder().timeout(Duration::from_secs(10)).build() else { return };
        let mut applied = 0u64;
        let mut last_sites = String::from("\u{0}");
        let mut reported = Instant::now();
        loop {
            // cheap conditional GET (ETag): a 304 costs nothing; a change is picked up on the next pass
            let _ = cmd_sync(&bg.ctx, false);
            // a bad or missing bundle never replaces the one in use
            match Policy::load(&bg.ctx, &bg.slug) {
                Ok(p) => {
                    if p.version != applied {
                        if applied != 0 { eprintln!("kite: bundle v{} applied (was v{})", p.version, applied); }
                        applied = p.version;
                        let sites = p.sites.clone();
                        *bg.policy.write().unwrap() = Arc::new(p);
                        if manage_caddy {
                            let key = serde_json::to_string(&sites).unwrap_or_default();
                            if key != last_sites {
                                last_sites = key;
                                match apply_managed_sites(&sites, &caddyfile, &snippets, false) {
                                    Ok(notes) => for n in notes { eprintln!("kite: proxy config: {n}"); },
                                    Err(e) => eprintln!("kite: proxy config: {e}"),
                                }
                            }
                        }
                    }
                }
                Err(e) => eprintln!("kite: keeping the current rules: {e}"),
            }
            if reported.elapsed().as_secs() >= 60 { report(&bg, &client); reported = Instant::now(); }
            thread::sleep(Duration::from_secs(5));
        }
    });

    let open = Arc::new(AtomicUsize::new(0));
    for stream in listener.incoming().flatten() {
        if open.load(Ordering::Relaxed) >= MAX_CONNECTIONS { continue; }
        open.fetch_add(1, Ordering::Relaxed);
        let (state, open) = (state.clone(), open.clone());
        thread::spawn(move || {
            let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| handle(&state, stream)));
            open.fetch_sub(1, Ordering::Relaxed);
        });
    }
    Ok(())
}


fn wants_html(req: &Req) -> bool {
    req.method == "GET" && req.header("accept").to_ascii_lowercase().contains("text/html")
}

fn safe_host(h: &str) -> String {
    h.chars().filter(|c| c.is_ascii_alphanumeric() || ".-:".contains(*c)).take(80).collect()
}

fn esc_html(v: &str) -> String {
    v.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;")
}

/// Blocked: a readable page for browsers, plain text for scripts/APIs.
fn blocked_response(req: &Req, status: u16) -> Response {
    if wants_html(req) {
        let host = safe_host(&req.host);
        let title = if status == 404 { "Not found" } else if status == 403 { "You don't have access to this page" } else { "This request was blocked" };
        return Response {
            status,
            headers: vec![
                ("Cache-Control".into(), "no-store".into()),
                ("X-Content-Type-Options".into(), "nosniff".into()),
                ("Referrer-Policy".into(), "no-referrer".into()),
            ],
            kind: "text/html; charset=utf-8",
            body: info_page(title, &host, "The site's security rules stopped this request before it reached the app.", &format!("Status {status} · If you think this is a mistake, contact the site owner.")),
        };
    }
    let mut r = Response::text(status, "This request was blocked.");
    r.headers.push(("Cache-Control".into(), "no-store".into()));
    r
}

/// Small self-contained status page (no scripts, no external assets) for blocks and rate limits.
fn info_page(title: &str, host: &str, message: &str, note: &str) -> String {
    format!(r##"<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex,nofollow"><title>{title} · {host}</title>
<style>
:root{{color-scheme:light dark}}
*{{box-sizing:border-box}}
body{{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;background:#f6f5f1;color:#12161a;font:15px/1.55 system-ui,-apple-system,"Segoe UI",sans-serif}}
main{{width:100%;max-width:460px;padding:34px 26px;text-align:left}}
.mark{{display:inline-flex;align-items:center;gap:9px;font-weight:700;letter-spacing:-.02em;font-size:14px;color:#0d5c3a;margin-bottom:26px}}
.mark i{{display:inline-block;width:11px;height:15px;background:currentColor;clip-path:polygon(50% 0,100% 38%,50% 100%,0 38%)}}
h1{{font-size:22px;line-height:1.2;letter-spacing:-.02em;margin:0 0 10px}}
.host{{font-weight:600;margin:0 0 6px;overflow-wrap:anywhere}}
p{{margin:0 0 8px;color:#5b6470}}
.hair{{height:1px;background:#d9d4c8;margin:22px 0 16px}}
footer{{color:#8a8f96;font-size:12.5px}}
@media (prefers-color-scheme:dark){{body{{background:#0f1213;color:#e9edf0}}.mark{{color:#4cc38a}}p{{color:#99a4ac}}.hair{{background:#242c30}}footer{{color:#6b757c}}}}
</style></head>
<body><main>
<div class="mark"><i></i>Kitebind</div>
<h1>{title}</h1>
<div class="host">{host}</div>
<p>{message}</p>
<div class="hair"></div>
<p style="font-size:13px">{note}</p>
<footer>Protected by Kitebind</footer>
</main></body></html>"##, title = esc_html(title), host = esc_html(host), message = esc_html(message), note = esc_html(note))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn state(mode: &str, private: &str) -> State {
        let bundle = json!({
            "ttl_seconds": 300,
            "ingress": {"default_private_ip_mode": private, "profiles": {"cloudflare": {"peer_ranges": ["173.245.48.0/20"]}}},
            "waf_rules": [{"id": "r1", "group": "demo", "targets": ["query"], "pattern": "badword"}],
            "tenants": [{"slug": "acme",
                "policies": [
                    {"id": "a", "name": "partner", "priority": 1, "match": {"path_prefix": "/partner"}, "action": "allow", "status": 403},
                    {"id": "b", "name": "admin", "priority": 2, "match": {"path_prefix": "/admin"}, "action": "block", "status": 403},
                    {"id": "c", "name": "signup", "priority": 3, "match": {"path_prefix": "/signup"}, "action": "challenge", "status": 403}],
                "rate_limits": [{"id": "l", "name": "login", "match": {"path_prefix": "/login"}, "limit": 2, "window_seconds": 60}],
                "waf": {"mode": mode, "rules": ["r1"]}}]
        });
        State {
            ctx: Ctx { url: "http://127.0.0.1:9".into(), cache: "/nonexistent".into(), pins: vec![], tenant: Some("acme".into()), agent_key: None },
            slug: "acme".into(), policy: RwLock::new(Arc::new(Policy::from_bundle(&bundle, "acme").unwrap())),
            limiter: Mutex::default(), passes: Mutex::default(), counts: Mutex::default(), site_key: "k".into(), secret: "s".into(),
        }
    }
    fn req(uri: &str, ip: &str, extra: &[(&str, &str)]) -> Req {
        let mut h: HashMap<String, String> = [("x-forwarded-uri", uri), ("x-forwarded-for", ip), ("x-forwarded-host", "acme.example")].iter().chain(extra).map(|(k, v)| (k.to_string(), v.to_string())).collect();
        h.insert("x-forwarded-method".into(), "GET".into());
        Req::from_headers("GET", "/", h, &["173.245.48.0/20".to_string()])
    }
    fn decide(s: &State, r: &Req) -> Verdict { let p = s.policy.read().unwrap().clone(); s.decide(&p, r) }

    #[test]
    fn rules_then_firewall() {
        let s = state("block", "audit");
        assert_eq!(decide(&s, &req("/", "203.0.113.5", &[])), Verdict::Allow);
        for p in ["/admin/x", "/%61dmin/x", "//admin", "/partner/../admin", "/partner/%2e%2e/admin", "/Admin"] {
            assert_eq!(decide(&s, &req(p, "203.0.113.5", &[])), Verdict::Block(403), "{p}");
        }
        assert_eq!(decide(&s, &req("/?q=badword", "203.0.113.5", &[])), Verdict::Block(403));
        assert_eq!(decide(&s, &req("/partner?q=badword", "203.0.113.5", &[])), Verdict::Allow);
        assert_eq!(decide(&state("monitor", "audit"), &req("/?q=badword", "203.0.113.5", &[])), Verdict::Allow);
    }
    #[test]
    fn private_addresses_follow_the_default_mode() {
        assert_eq!(decide(&state("block", "audit"), &req("/admin?q=badword", "10.0.0.4", &[])), Verdict::Allow);
        assert_eq!(decide(&state("block", "enforce_waf"), &req("/?q=badword", "10.0.0.4", &[])), Verdict::Block(403));
    }
    #[test]
    fn limits_count_per_visitor() {
        let s = state("off", "audit");
        for _ in 0..2 { assert_eq!(decide(&s, &req("/login", "203.0.113.5", &[])), Verdict::Allow); }
        assert!(matches!(decide(&s, &req("/login", "203.0.113.5", &[])), Verdict::Limited(_)));
        assert_eq!(decide(&s, &req("/login", "203.0.113.6", &[])), Verdict::Allow);
    }
    #[test]
    fn spoofed_addresses_are_ignored() {
        let ip = |r: Req| r.ip.unwrap().to_string();
        assert_eq!(ip(req("/", "1.1.1.1, 203.0.113.5", &[])), "203.0.113.5");
        assert_eq!(ip(req("/", "203.0.113.5", &[("cf-connecting-ip", "1.1.1.1")])), "203.0.113.5");
        assert_eq!(ip(req("/", "1.1.1.1, 173.245.48.9", &[("cf-connecting-ip", "198.51.100.7")])), "198.51.100.7");
    }
    #[test]
    fn pass_works_only_for_its_own_address() {
        let s = state("off", "audit");
        assert_eq!(decide(&s, &req("/signup", "203.0.113.5", &[])), Verdict::Challenge(403));
        s.passes.lock().unwrap().insert("abc".into(), (Instant::now(), "203.0.113.5".parse().unwrap()));
        assert_eq!(decide(&s, &req("/signup", "203.0.113.5", &[("cookie", "x=1; kb_pass=abc")])), Verdict::Allow);
        assert_eq!(decide(&s, &req("/signup", "203.0.113.6", &[("cookie", "kb_pass=abc")])), Verdict::Challenge(403));
    }
    #[test]
    fn blocks_are_pages_for_browsers_and_text_for_scripts() {
        let browser = req("/admin/x", "203.0.113.5", &[("accept", "text/html,application/xhtml+xml")]);
        let r = blocked_response(&browser, 403);
        assert_eq!(r.status, 403);
        assert!(r.kind.starts_with("text/html"));
        assert!(r.body.contains("security rules stopped this request") && r.body.contains("Protected by Kitebind"));
        assert!(r.headers.iter().any(|(k, v)| k == "X-Content-Type-Options" && v == "nosniff"));
        let api = req("/admin/x", "203.0.113.5", &[("accept", "application/json")]);
        let r2 = blocked_response(&api, 403);
        assert_eq!(r2.kind, "text/plain; charset=utf-8");
        assert!(r2.body.contains("blocked"));
        let e = req("/x", "203.0.113.5", &[("accept", "text/html"), ("x-forwarded-host", "<script>alert(1)</script>")]);
        let r3 = blocked_response(&e, 403);
        assert!(!r3.body.contains("<script>") && r3.body.contains("scriptalert"), "host is sanitised");
    }
    #[test]
    fn challenge_page_is_a_self_solving_interstitial() {
        let page = challenge_page("https://staging.kitebind.dev", "kbs_demo", "acme.example");
        assert!(page.contains("Checking your browser") && page.contains("@keyframes spin"), "spinner interstitial");
        assert!(page.contains("auto: true"), "solves automatically without a click");
        assert!(page.contains("&lt;script&gt;") == false && page.contains("acme.example"), "host shown");
        assert!(page.contains("/challenge/v1/api.js") && page.contains("verify?token="), "widget + verify redirect");
        let evil = challenge_page("https://k.test", "kbs_demo", "<b>x</b>");
        assert!(!evil.contains("<b>x</b>"), "host is escaped");
    }
    #[test]
    fn challenge_site_key_comes_from_the_bundle() {
        let bundle = json!({
            "version": 7, "ttl_seconds": 300,
            "ingress": {"default_private_ip_mode": "audit"},
            "waf_rules": [],
            "tenants": [{"slug": "acme", "policies": [], "rate_limits": [],
                "challenge_sites": [{"site_key": "kbs_demo123", "domains": ["demo.example", "example.org"]}]}]
        });
        let p = Policy::from_bundle(&bundle, "acme").unwrap();
        assert_eq!(p.version, 7);
        assert_eq!(p.site_key_for("demo.example").as_deref(), Some("kbs_demo123"));
        assert_eq!(p.site_key_for("sub.demo.example").as_deref(), Some("kbs_demo123"));
        assert_eq!(p.site_key_for("example.org").as_deref(), Some("kbs_demo123"));
        assert_eq!(p.site_key_for("evil.example.net"), None);
        assert_eq!(p.site_key_for("notdemo.example"), None);
    }
    #[test]
    fn sites_come_from_the_bundle() {
        let bundle = json!({
            "version": 9, "ttl_seconds": 300, "ingress": {"default_private_ip_mode": "audit"}, "waf_rules": [],
            "tenants": [{"slug": "acme", "policies": [], "rate_limits": [],
                "sites": [{"host": "shop.example", "upstream": "127.0.0.1:3000", "exempt": ["/healthz"], "listen": "127.0.0.1:9320"}]}]
        });
        let p = Policy::from_bundle(&bundle, "acme").unwrap();
        assert_eq!(p.sites.len(), 1);
        assert_eq!(p.sites[0].host, "shop.example");
        assert_eq!(p.sites[0].upstream, "127.0.0.1:3000");
        assert_eq!(p.sites[0].exempt, vec!["/healthz".to_string()]);
    }
    #[test]
    fn redirects_stay_on_the_site() {
        assert_eq!(safe_target("/a?b=1"), "/a?b=1");
        for bad in ["//evil.example", "https://evil.example", "/\\evil.example", "/a\r\nSet-Cookie: x=1", ""] { assert_eq!(safe_target(bad), "/"); }
    }
}
