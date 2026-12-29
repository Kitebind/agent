//! `kite manage`: kite as the Docker manager of its server.
//!
//! It polls the console for a signed plan (the apps this server should run and one-off actions such as "restart this
//! container"), applies it with Docker Compose, routes the apps' domains through Caddy, and reports the machine, every
//! container on it (managed by kite or not) and the result of each action. The console never connects to the server.
//!
//! A plan is accepted only if it is signed by a pinned key, was made for this agent's key, and is not older than the
//! last plan applied. Nothing in a plan runs on the host except through `docker` and `docker compose`.
//!
//! An app runs on Docker's default runtime (runc) unless its plan names another one Docker on this server knows, such
//! as Drift, Kitebind's runtime based on youki (`kitebind-install drift` adds it). kite never installs a runtime itself:
//! it only asks Docker for one.

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::thread::sleep;
use std::time::{Duration, Instant};

use crate::{atomic_write, verify_bundle, Ctx, VerifyOutcome};

const POLL: Duration = Duration::from_secs(5);
const REPORT_EVERY: Duration = Duration::from_secs(20);
const RETRY_FAILED: Duration = Duration::from_secs(60);
const PROXY_NAME: &str = "kite-proxy";
const PROXY_IMAGE: &str = "caddy:2-alpine";
const HOST_CADDYFILE: &str = "/etc/caddy/Caddyfile";
const HOST_APPS_FILE: &str = "/etc/caddy/kitebind-apps.caddy";
const MAX_OUTPUT: usize = 256 * 1024;
/// Container runtimes an app may ask for, besides Docker's default.
// youki: what consoles before Drift asked for, still run if the server's Docker has it
const RUNTIMES: &[&str] = &["runc", "drift", "youki"];

// ------------------------------------------------------------------ the plan
#[derive(Debug, Clone, Deserialize, PartialEq)]
pub struct Route {
    pub host: String,
    #[serde(default = "root")]
    pub path: String,
    #[serde(default)]
    pub strip_path: bool,
    #[serde(default = "yes")]
    pub https: bool,
    pub service: String,
    pub port: u16,
    pub host_port: u16,
}
fn root() -> String { "/".into() }
fn yes() -> bool { true }

#[derive(Debug, Clone, Deserialize)]
pub struct FileSpec { pub path: String, pub content: String }

#[derive(Debug, Clone, Deserialize)]
pub struct AppSpec {
    pub slug: String,
    pub generation: u64,
    pub desired: String,
    pub compose: String,
    #[serde(default)]
    pub env: String,
    #[serde(default)]
    pub files: Vec<FileSpec>,
    #[serde(default)]
    pub routes: Vec<Route>,
    /// The OCI runtime for every container of the app: empty for Docker's default, or one of RUNTIMES.
    #[serde(default)]
    pub runtime: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct CommandSpec {
    pub id: u64,
    pub kind: String,
    #[serde(default)]
    pub target: String,
    #[serde(default)]
    pub args: Value,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Plan {
    pub agent: String,
    pub issued_at: String,
    #[serde(default)]
    pub apps: Vec<AppSpec>,
    #[serde(default)]
    pub commands: Vec<CommandSpec>,
}

/// Check a plan as it came from the console: signature, format, for whom, and not a replay of an older one.
pub fn accept_plan(raw: &Value, ctx: &Ctx, last_issued: Option<&str>) -> Result<Plan, String> {
    if raw.get("format").and_then(Value::as_str) != Some("kitebind.plan/1") { return Err("not a kite plan".into()); }
    match verify_bundle(raw, &ctx.pins) {
        VerifyOutcome::Valid { .. } => {}
        VerifyOutcome::Invalid(e) => return Err(format!("plan signature: {e}")),
    }
    let plan: Plan = serde_json::from_value(raw.clone()).map_err(|e| format!("plan: {e}"))?;
    let key = ctx.agent_key.as_deref().unwrap_or_default();
    if plan.agent != hex(&Sha256::digest(key.as_bytes())) { return Err("this plan was made for another agent".into()); }
    if let Some(last) = last_issued {
        if plan.issued_at.as_str() < last { return Err("refusing a plan older than the one already applied".into()); }
    }
    for a in &plan.apps {
        if !valid_slug(&a.slug) { return Err(format!("bad app name {:?}", a.slug)); }
        if !a.runtime.is_empty() && !RUNTIMES.contains(&a.runtime.as_str()) { return Err(format!("unknown container runtime {:?}", a.runtime)); }
        for f in &a.files { safe_rel_path(&f.path)?; }
        for r in &a.routes { if !valid_host(&r.host) || !r.path.starts_with('/') || r.path.contains(char::is_whitespace) || r.path.contains(['{', '}']) { return Err(format!("bad route {} {}", r.host, r.path)); } }
    }
    Ok(plan)
}

fn hex(b: &[u8]) -> String { b.iter().map(|x| format!("{x:02x}")).collect() }
fn valid_slug(s: &str) -> bool { !s.is_empty() && s.len() <= 48 && s.bytes().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-') && !s.starts_with('-') }
fn valid_target(s: &str) -> bool { !s.is_empty() && s.len() <= 128 && s.bytes().all(|c| c.is_ascii_alphanumeric() || b"_.-".contains(&c)) && !s.starts_with('-') }
fn valid_host(h: &str) -> bool {
    h.len() <= 253 && h.contains('.') && h.split('.').all(|l| !l.is_empty() && l.len() <= 63 && !l.starts_with('-') && !l.ends_with('-') && l.bytes().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-'))
}
/// A path inside the app's files folder.
pub fn safe_rel_path(p: &str) -> Result<PathBuf, String> {
    let parts: Vec<&str> = p.split('/').filter(|x| !x.is_empty() && *x != ".").collect();
    if parts.is_empty() || parts.iter().any(|x| *x == ".." || x.contains('\0') || x.contains('\\')) { return Err(format!("file path not allowed: {p}")); }
    Ok(parts.iter().collect())
}

// ------------------------------------------------------------------ local state
#[derive(Debug, Default, Serialize, Deserialize)]
struct Applied { generation: u64, desired: String, ok: bool, message: String, #[serde(default)] at: u64 }

#[derive(Debug, Default, Serialize, Deserialize)]
struct State {
    #[serde(default)]
    last_issued: Option<String>,
    #[serde(default)]
    etag: Option<String>,
    #[serde(default)]
    done: Vec<u64>,
    #[serde(default)]
    apps: BTreeMap<String, Applied>,
    #[serde(default)]
    proxy_hash: Option<String>,
}

pub struct Manager {
    ctx: Ctx,
    data: PathBuf,
    state: State,
    plan: Option<Plan>,
    results: Vec<Value>,
    proxy: (String, Option<String>),
    proxy_mode: String,
    last_report: Option<Instant>,
}

fn now() -> u64 { std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0) }
fn log(msg: &str) { eprintln!("kite manage: {msg}"); }

impl Manager {
    pub fn new(ctx: Ctx, data: PathBuf) -> Self {
        let state = fs::read_to_string(data.join("manager.json")).ok().and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_default();
        Manager { ctx, data, state, plan: None, results: vec![], proxy: ("off".into(), None), proxy_mode: "auto".into(), last_report: None }
    }
    fn save(&self) {
        if let Ok(s) = serde_json::to_vec_pretty(&self.state) { let _ = atomic_write(&self.data.join("manager.json"), &s, Some(0o600)); }
    }
    fn app_dir(&self, slug: &str) -> PathBuf { self.data.join("apps").join(slug) }

    /// One round: fetch the plan, apply it, run actions, report.
    pub fn tick(&mut self) {
        match self.fetch() {
            Ok(Some(p)) => { self.state.last_issued = Some(p.issued_at.clone()); self.plan = Some(p); }
            Ok(None) => {}
            Err(e) => log(&e),
        }
        if self.plan.is_none() { return; }
        let docker_ok = docker_available().is_ok();
        let mut changed = false;
        if docker_ok {
            let apps = self.plan.as_ref().map(|p| p.apps.clone()).unwrap_or_default();
            for a in &apps { changed |= self.reconcile(a); }
            self.proxy = self.apply_proxy(&apps);
            let cmds = self.plan.as_ref().map(|p| p.commands.clone()).unwrap_or_default();
            for c in cmds {
                if self.state.done.contains(&c.id) { continue; }
                let (ok, output) = self.run_command(&c);
                log(&format!("action {} {} {}: {}", c.id, c.kind, c.target, if ok { "done" } else { "failed" }));
                self.results.push(json!({ "id": c.id, "ok": ok, "output": cap(&output) }));
                self.state.done.push(c.id);
                changed = true;
            }
            let n = self.state.done.len();
            if n > 1000 { self.state.done.drain(..n - 1000); }
        }
        if changed { self.save(); }
        if changed || !self.results.is_empty() || self.last_report.map(|t| t.elapsed() >= REPORT_EVERY).unwrap_or(true) {
            match self.report() {
                Ok(()) => { self.results.clear(); self.last_report = Some(Instant::now()); }
                Err(e) => log(&format!("report: {e}")),
            }
        }
    }

    fn fetch(&mut self) -> Result<Option<Plan>, String> {
        let url = format!("{}/v1/agent/plan", self.ctx.url);
        let client = http()?;
        let mut req = self.ctx.authorize(&url, client.get(&url))?;
        if let (Some(e), true) = (&self.state.etag, self.plan.is_some()) { req = req.header("If-None-Match", e); }
        let resp = req.send().map_err(|e| format!("cannot reach the console: {e}"))?;
        if resp.status().as_u16() == 304 { return Ok(None); }
        if !resp.status().is_success() { return Err(format!("plan: HTTP {}", resp.status())); }
        let etag = resp.headers().get("etag").and_then(|v| v.to_str().ok()).map(str::to_string);
        let raw: Value = resp.json().map_err(|e| format!("plan: {e}"))?;
        let plan = accept_plan(&raw, &self.ctx, self.state.last_issued.as_deref())?;
        self.state.etag = etag;
        Ok(Some(plan))
    }

    // -------------------------------------------------------------- apps
    fn compose(&self, slug: &str) -> Command {
        let dir = self.app_dir(slug).join("code");
        let mut c = Command::new("docker");
        c.current_dir(&dir).args(["compose", "-p", &project(slug), "-f", "docker-compose.yml"]);
        if dir.join("docker-compose.kitebind.json").exists() { c.args(["-f", "docker-compose.kitebind.json"]); }
        if dir.join(".env").exists() { c.args(["--env-file", ".env"]); }
        c
    }

    /// Write the app's files in the layout Dokploy templates expect: code/docker-compose.yml, code/.env and files/.
    fn write_app(&self, a: &AppSpec) -> Result<(), String> {
        let dir = self.app_dir(&a.slug);
        let code = dir.join("code");
        fs::create_dir_all(&code).map_err(|e| format!("create {}: {e}", code.display()))?;
        put(&code.join("docker-compose.yml"), &a.compose, 0o644)?;
        put(&code.join(".env"), &format!("{}\n", a.env.trim_end()), 0o600)?;
        for f in &a.files {
            let p = dir.join("files").join(safe_rel_path(&f.path)?);
            put(&p, &f.content, 0o644)?;
        }
        let services = if a.runtime.is_empty() { vec![] } else {
            if !docker_runtimes().1.iter().any(|r| r == &a.runtime) {
                return Err(format!("this app is set to run on {}, which Docker on this server doesn't have. Add it with `sudo kitebind-install {}` on this server, or switch the app back to Docker's default runtime in the console.", a.runtime, a.runtime));
            }
            self.compose_services(&a.slug)?
        };
        let over = code.join("docker-compose.kitebind.json");
        match override_file(&a.routes, &a.runtime, &services) {
            Some(text) => put(&over, &text, 0o644)?,
            None => { let _ = fs::remove_file(&over); }
        }
        Ok(())
    }

    /// The services of the app's own compose file, without kite's override.
    fn compose_services(&self, slug: &str) -> Result<Vec<String>, String> {
        let dir = self.app_dir(slug).join("code");
        let mut c = Command::new("docker");
        c.current_dir(&dir).args(["compose", "-p", &project(slug), "-f", "docker-compose.yml", "--env-file", ".env", "config", "--services"]);
        let out = crate::setup::run(&mut c).map_err(|e| format!("cannot read the compose file: {}", last_lines(&e, 5)))?;
        Ok(out.lines().map(str::trim).filter(|s| valid_target(s)).map(str::to_string).collect())
    }

    /// Bring one app to what the plan says. Returns true when something was done.
    fn reconcile(&mut self, a: &AppSpec) -> bool {
        let cur = self.state.apps.get(&a.slug);
        let same = cur.map(|c| c.generation == a.generation && c.desired == a.desired).unwrap_or(false);
        let retry = cur.map(|c| !c.ok && now().saturating_sub(c.at) >= RETRY_FAILED.as_secs()).unwrap_or(false);
        if same && !retry { return false; }
        log(&format!("{} {} (generation {})", if a.desired == "stopped" { "stopping" } else { "deploying" }, a.slug, a.generation));
        let res = self.write_app(a).and_then(|_| {
            if a.desired == "stopped" { crate::setup::run(self.compose(&a.slug).arg("stop")) }
            else { crate::setup::run(self.compose(&a.slug).args(["up", "-d", "--remove-orphans"])) }
        });
        let (ok, message) = match res { Ok(out) => (true, last_lines(&quiet(&out), 20)), Err(e) => (false, last_lines(&quiet(&e), 40)) };
        if !ok { log(&format!("{}: {message}", a.slug)); }
        self.state.apps.insert(a.slug.clone(), Applied { generation: a.generation, desired: a.desired.clone(), ok, message, at: now() });
        true
    }

    fn app_status(&self, a: &AppSpec, containers: &[Value]) -> Value {
        let mine: Vec<&Value> = containers.iter().filter(|c| c["project"] == project(&a.slug)).collect();
        let services: Vec<Value> = mine.iter().map(|c| json!({ "service": c["service"], "state": c["state"], "health": health_of(c["status"].as_str().unwrap_or("")), "container": c["name"] })).collect();
        let applied = self.state.apps.get(&a.slug);
        let running = mine.iter().filter(|c| c["state"] == "running").count();
        // a container in a restart loop shows "running" between attempts; its status says "Restarting" or "Up 2 seconds" after a restart count
        let crashing = mine.iter().any(|c| c["state"] == "restarting" || c["status"].as_str().map(|s| s.starts_with("Restarting")).unwrap_or(false));
        let state = match applied {
            None => "pending",
            Some(x) if x.generation != a.generation || x.desired != a.desired => "deploying",
            Some(x) if !x.ok => "failed",
            _ if a.desired == "stopped" => "stopped",
            _ if crashing => "restarting",
            _ if mine.is_empty() || running == 0 => "stopped",
            _ if running < mine.len() => "partial",
            _ => "running",
        };
        json!({ "slug": a.slug, "generation": applied.map(|x| x.generation), "state": state, "message": applied.map(|x| x.message.clone()).unwrap_or_default(), "services": services })
    }

    // -------------------------------------------------------------- actions
    fn run_command(&mut self, c: &CommandSpec) -> (bool, String) {
        let tail = c.args.get("tail").and_then(Value::as_u64).unwrap_or(200).clamp(1, 2000).to_string();
        let r = if let Some(verb) = c.kind.strip_prefix("container.") {
            if !valid_target(&c.target) { return (false, "bad container name".into()); }
            match verb {
                "start" | "stop" | "restart" => crate::setup::run(Command::new("docker").args([verb, &c.target])),
                "remove" => crate::setup::run(Command::new("docker").args(["rm", "-f", &c.target])),
                "logs" => crate::setup::run(Command::new("docker").args(["logs", "--tail", &tail, "--timestamps", &c.target])),
                _ => Err(format!("unknown action {}", c.kind)),
            }
        } else if let Some(verb) = c.kind.strip_prefix("app.") {
            if !valid_slug(&c.target) { return (false, "bad app name".into()); }
            let spec = self.plan.as_ref().and_then(|p| p.apps.iter().find(|a| a.slug == c.target)).cloned();
            let known = self.app_dir(&c.target).join("code/docker-compose.yml").exists();
            match verb {
                "redeploy" => match spec {
                    Some(a) => self.write_app(&a)
                        .and_then(|_| crate::setup::run(self.compose(&a.slug).args(["pull", "--ignore-pull-failures"])))
                        .and_then(|p| crate::setup::run(self.compose(&a.slug).args(["up", "-d", "--remove-orphans", "--force-recreate"])).map(|u| format!("{p}\n{u}"))),
                    None => Err("this server does not run that app".into()),
                },
                "restart" if known => crate::setup::run(self.compose(&c.target).arg("restart")),
                "logs" if known => {
                    let mut cmd = self.compose(&c.target);
                    cmd.args(["logs", "--no-color", "--timestamps", "--tail", &tail]);
                    if let Some(s) = c.args.get("service").and_then(Value::as_str).filter(|s| valid_target(s)) { cmd.arg(s); }
                    crate::setup::run(&mut cmd)
                }
                "remove" => {
                    if spec.is_some() { return (false, "the app is still in the plan; not removing it".into()); }
                    let mut cmd = if known { self.compose(&c.target) } else { let mut x = Command::new("docker"); x.args(["compose", "-p", &project(&c.target)]); x };
                    cmd.args(["down", "--remove-orphans"]);
                    if c.args.get("volumes").and_then(Value::as_bool).unwrap_or(false) { cmd.arg("--volumes"); }
                    let r = crate::setup::run(&mut cmd);
                    if r.is_ok() { let _ = fs::remove_dir_all(self.app_dir(&c.target)); self.state.apps.remove(&c.target); }
                    r
                }
                _ if !known => Err("this server has no files for that app yet".into()),
                _ => Err(format!("unknown action {}", c.kind)),
            }
        } else {
            Err(format!("unknown action {}", c.kind))
        };
        match r { Ok(o) => (true, o), Err(e) => (false, e) }
    }

    // -------------------------------------------------------------- proxy
    /// Route every running app's domains. With Caddy installed on the host, kite writes /etc/caddy/kitebind-apps.caddy
    /// and reloads it; otherwise it runs Caddy itself as the `kite-proxy` container (host network, ports 80 and 443).
    fn apply_proxy(&mut self, apps: &[AppSpec]) -> (String, Option<String>) {
        let routes: Vec<Route> = apps.iter().filter(|a| a.desired != "stopped").flat_map(|a| a.routes.clone()).collect();
        let sites_dir = self.data.join("proxy/sites");
        let extra = fs::read_dir(&sites_dir).map(|d| d.filter_map(|e| e.ok()).any(|e| e.path().extension().map(|x| x == "caddy").unwrap_or(false))).unwrap_or(false);
        if self.proxy_mode == "off" { return ("off".into(), None); }
        // the host's own Caddy, if it has one and kite was not told otherwise; it is left alone until an app has a domain
        let host_caddy = match self.proxy_mode.as_str() {
            "host" => true,
            "container" => false,
            _ => Path::new(HOST_CADDYFILE).exists() && which("caddy"),
        };
        if host_caddy && routes.is_empty() && !extra && !Path::new(HOST_APPS_FILE).exists() { return ("host".into(), None); }
        let body = caddy_sites(&routes);
        let hash = hex(&Sha256::digest(format!("{host_caddy}{extra}{body}").as_bytes()));
        let fresh = self.state.proxy_hash.as_deref() != Some(hash.as_str());
        if host_caddy {
            if !fresh { return ("host".into(), self.proxy.1.clone()); }
            let sites = if extra { format!("import {}/*.caddy\n", sites_dir.display()) } else { String::new() };
            let res = self.apply_host_caddy(&format!("{sites}{body}"));
            if res.is_ok() { self.state.proxy_hash = Some(hash); self.save(); }
            return ("host".into(), res.err());
        }
        if routes.is_empty() && !extra { return ("off".into(), None); }
        let running = crate::setup::run(Command::new("docker").args(["inspect", "-f", "{{.State.Running}}", PROXY_NAME])).map(|s| s.trim() == "true").unwrap_or(false);
        if !fresh && running { return ("container".into(), self.proxy.1.clone()); }
        let res = self.apply_proxy_container(&body, extra, running);
        if res.is_ok() { self.state.proxy_hash = Some(hash); self.save(); }
        ("container".into(), res.err())
    }

    fn apply_host_caddy(&self, body: &str) -> Result<(), String> {
        let original = fs::read_to_string(HOST_CADDYFILE).map_err(|e| format!("read {HOST_CADDYFILE}: {e}"))?;
        let import = format!("import {HOST_APPS_FILE}");
        let previous = fs::read_to_string(HOST_APPS_FILE).ok();
        put(Path::new(HOST_APPS_FILE), &format!("# Written by kite manage: the domains of apps deployed from the Kitebind console.\n{body}"), 0o644)?;
        if !original.lines().any(|l| l.trim() == import) {
            let mut t = original.clone();
            if !t.ends_with('\n') { t.push('\n'); }
            t.push_str(&import);
            t.push('\n');
            fs::write(HOST_CADDYFILE, t).map_err(|e| format!("write {HOST_CADDYFILE}: {e}"))?;
        }
        if let Err(e) = crate::setup::run(Command::new("caddy").args(["validate", "--config", HOST_CADDYFILE, "--adapter", "caddyfile"])) {
            match previous { Some(p) => { let _ = fs::write(HOST_APPS_FILE, p); } None => { let _ = fs::write(HOST_APPS_FILE, "# Written by kite manage.\n"); } }
            return Err(format!("Caddy refused the app domains (kept the old ones): {}", last_lines(&e, 5)));
        }
        let msg = crate::setup::reload_caddy(HOST_CADDYFILE);
        if msg.starts_with("caddy reload failed") { Err(msg) } else { Ok(()) }
    }

    fn apply_proxy_container(&self, body: &str, extra: bool, running: bool) -> Result<(), String> {
        let dir = self.data.join("proxy");
        let mut text = String::from("# Written by kite manage. Your own sites go in sites/*.caddy next to this file.\n");
        if extra { text.push_str("import sites/*.caddy\n"); }
        text.push_str(body);
        let file = dir.join("Caddyfile");
        let previous = fs::read_to_string(&file).ok();
        fs::create_dir_all(dir.join("sites")).map_err(|e| format!("create {}: {e}", dir.display()))?;
        put(&file, &text, 0o644)?;
        if !running {
            let _ = crate::setup::run(Command::new("docker").args(["rm", "-f", PROXY_NAME]));
            let mount = format!("{}:/etc/caddy:ro", dir.display());
            crate::setup::run(Command::new("docker").args([
                "run", "-d", "--name", PROXY_NAME, "--restart", "unless-stopped", "--network", "host",
                "--label", "io.kitebind.role=proxy", "-v", &mount, "-v", "kite-proxy-data:/data", "-v", "kite-proxy-config:/config", PROXY_IMAGE,
            ])).map_err(|e| format!("could not start the proxy (are ports 80 and 443 free?): {}", last_lines(&e, 5)))?;
            return Ok(());
        }
        let check = crate::setup::run(Command::new("docker").args(["exec", PROXY_NAME, "caddy", "validate", "--config", "/etc/caddy/Caddyfile", "--adapter", "caddyfile"]));
        if let Err(e) = check {
            if let Some(p) = previous { let _ = fs::write(&file, p); }
            return Err(format!("Caddy refused the app domains (kept the old ones): {}", last_lines(&e, 5)));
        }
        crate::setup::run(Command::new("docker").args(["exec", PROXY_NAME, "caddy", "reload", "--config", "/etc/caddy/Caddyfile", "--adapter", "caddyfile"]))
            .map(|_| ()).map_err(|e| format!("proxy reload failed: {}", last_lines(&e, 5)))
    }

    // -------------------------------------------------------------- report
    fn report(&mut self) -> Result<(), String> {
        let (containers, docker_error) = match docker_available() {
            Ok(()) => (inventory(), None),
            Err(e) => (vec![], Some(e)),
        };
        let apps: Vec<Value> = self.plan.as_ref().map(|p| p.apps.iter().map(|a| self.app_status(a, &containers)).collect()).unwrap_or_default();
        let mut machine = machine();
        machine["proxy"] = json!(self.proxy.0);
        machine["proxy_error"] = json!(self.proxy.1);
        machine["docker_error"] = json!(docker_error);
        let body = json!({ "machine": machine, "containers": containers, "apps": apps, "results": self.results });
        let url = format!("{}/v1/agent/report", self.ctx.url);
        let resp = self.ctx.authorize(&url, http()?.post(&url))?.json(&body).send().map_err(|e| format!("cannot reach the console: {e}"))?;
        if !resp.status().is_success() { return Err(format!("HTTP {}", resp.status())); }
        Ok(())
    }
}

// ------------------------------------------------------------------ pieces
fn project(slug: &str) -> String { format!("kb-{slug}") }
fn http() -> Result<reqwest::blocking::Client, String> {
    reqwest::blocking::Client::builder().timeout(Duration::from_secs(30)).user_agent(concat!("kite/", env!("CARGO_PKG_VERSION"))).build().map_err(|e| e.to_string())
}
fn put(path: &Path, content: &str, mode: u32) -> Result<(), String> { crate::setup::write_if_changed(path, content, Some(mode)).map(|_| ()) }
fn cap(s: &str) -> String {
    if s.len() <= MAX_OUTPUT { return s.to_string(); }
    let mut start = s.len() - MAX_OUTPUT;
    while !s.is_char_boundary(start) { start += 1; }
    format!("…\n{}", &s[start..])
}
fn last_lines(s: &str, n: usize) -> String { let l: Vec<&str> = s.lines().collect(); l[l.len().saturating_sub(n)..].join("\n") }
/// Compose output without the image download progress lines.
fn quiet(s: &str) -> String {
    const NOISE: [&str; 8] = ["Extracting", "Downloading", "Pull complete", "Waiting", "Verifying Checksum", "Download complete", "Already exists", "Pulling fs layer"];
    s.lines().filter(|l| !NOISE.iter().any(|n| l.contains(n))).collect::<Vec<_>>().join("\n")
}
fn which(prog: &str) -> bool { std::env::var_os("PATH").map(|p| std::env::split_paths(&p).any(|d| d.join(prog).is_file())).unwrap_or(false) }
fn health_of(status: &str) -> &'static str {
    if status.contains("(healthy)") { "healthy" } else if status.contains("(unhealthy)") { "unhealthy" } else if status.contains("health: starting") { "starting" } else { "" }
}

/// kite's additions to the app's compose file: each routed service published on 127.0.0.1 only, where the proxy
/// reaches it, and with a runtime, that runtime for every service. JSON is valid YAML for Compose.
pub fn override_file(routes: &[Route], runtime: &str, services: &[String]) -> Option<String> {
    let mut out: BTreeMap<String, serde_json::Map<String, Value>> = BTreeMap::new();
    let mut seen = HashSet::new();
    for r in routes {
        if !seen.insert((r.service.clone(), r.port)) { continue; }
        let ports = out.entry(r.service.clone()).or_default().entry("ports").or_insert_with(|| json!([]));
        if let Some(p) = ports.as_array_mut() { p.push(json!(format!("127.0.0.1:{}:{}", r.host_port, r.port))); }
    }
    if !runtime.is_empty() {
        for s in services { out.entry(s.clone()).or_default().insert("runtime".into(), json!(runtime)); }
    }
    if out.is_empty() { return None; }
    Some(serde_json::to_string_pretty(&json!({ "services": out })).unwrap())
}

/// Docker's default runtime and every runtime it knows (runc, and drift once added), from `docker info`.
fn docker_runtimes() -> (String, Vec<String>) {
    let out = crate::setup::run(Command::new("docker").args(["info", "--format", "{{.DefaultRuntime}} {{range $k, $v := .Runtimes}}{{$k}} {{end}}"])).unwrap_or_default();
    parse_runtimes(&out)
}
fn parse_runtimes(out: &str) -> (String, Vec<String>) {
    let mut words = out.split_whitespace().filter(|w| w.chars().all(|c| c.is_ascii_alphanumeric() || "._-".contains(c)));
    let default = words.next().unwrap_or_default().to_string();
    let mut all: Vec<String> = words.map(str::to_string).collect();
    all.sort();
    all.dedup();
    (default, all)
}

/// Caddy site blocks for the app routes, grouped by host, longest path first.
pub fn caddy_sites(routes: &[Route]) -> String {
    let mut by_host: BTreeMap<(String, bool), Vec<&Route>> = BTreeMap::new();
    for r in routes { by_host.entry((r.host.clone(), r.https)).or_default().push(r); }
    let mut out = String::new();
    for ((host, https), mut rs) in by_host {
        rs.sort_by(|a, b| b.path.len().cmp(&a.path.len()).then(a.path.cmp(&b.path)));
        out.push_str(&format!("\n{}{host} {{\n", if https { "" } else { "http://" }));
        let has_root = rs.iter().any(|r| r.path.trim_end_matches('/').is_empty());
        for r in rs {
            let to = format!("reverse_proxy 127.0.0.1:{}", r.host_port);
            let p = r.path.trim_end_matches('/');
            if p.is_empty() { out.push_str(&format!("\thandle {{\n\t\t{to}\n\t}}\n")); }
            else if r.strip_path { out.push_str(&format!("\thandle_path {p}* {{\n\t\t{to}\n\t}}\n")); }
            else { out.push_str(&format!("\thandle {p}* {{\n\t\t{to}\n\t}}\n")); }
        }
        if !has_root { out.push_str("\thandle {\n\t\trespond 404\n\t}\n"); }
        out.push_str("}\n");
    }
    out
}

fn docker_available() -> Result<(), String> {
    if !which("docker") { return Err("Docker is not installed on this server".into()); }
    crate::setup::run(Command::new("docker").args(["version", "--format", "{{.Server.Version}}"])).map(|_| ()).map_err(|e| format!("Docker is not running: {}", last_lines(&e, 2)))
}

/// Every container on the machine, with its compose project and service, and CPU and memory of the running ones.
fn inventory() -> Vec<Value> {
    let Ok(out) = crate::setup::run(Command::new("docker").args(["ps", "-a", "--no-trunc", "--format", "{{json .}}"])) else { return vec![] };
    let mut stats: HashMap<String, (f64, u64)> = HashMap::new();
    if let Ok(s) = crate::setup::run(Command::new("docker").args(["stats", "--no-stream", "--no-trunc", "--format", "{{json .}}"])) {
        for l in s.lines() {
            let Ok(v) = serde_json::from_str::<Value>(l) else { continue };
            let id = v["ID"].as_str().unwrap_or("").to_string();
            let cpu = v["CPUPerc"].as_str().unwrap_or("").trim_end_matches('%').parse().unwrap_or(0.0);
            let mem = v["MemUsage"].as_str().unwrap_or("").split('/').next().map(parse_size).unwrap_or(0);
            stats.insert(id, (cpu, mem));
        }
    }
    out.lines().filter_map(|l| serde_json::from_str::<Value>(l).ok()).map(|v| {
        let labels: HashMap<&str, &str> = v["Labels"].as_str().unwrap_or("").split(',').filter_map(|kv| kv.split_once('=')).collect();
        let id = v["ID"].as_str().unwrap_or("");
        let project = labels.get("com.docker.compose.project").copied().unwrap_or("");
        let st = stats.iter().find(|(k, _)| id.starts_with(k.as_str()) || k.starts_with(id)).map(|(_, s)| *s);
        json!({
            "id": id.chars().take(64).collect::<String>(),
            "name": v["Names"], "image": v["Image"], "state": v["State"], "status": v["Status"], "ports": v["Ports"], "created": v["CreatedAt"],
            "project": project, "service": labels.get("com.docker.compose.service").copied().unwrap_or(""),
            "app": project.strip_prefix("kb-").unwrap_or(""),
            "cpu": st.map(|s| s.0), "memory_bytes": st.map(|s| s.1),
        })
    }).collect()
}

fn parse_size(s: &str) -> u64 {
    let s = s.trim();
    let i = s.find(|c: char| c.is_ascii_alphabetic()).unwrap_or(s.len());
    let n: f64 = s[..i].trim().parse().unwrap_or(0.0);
    let m = match s[i..].trim() { "KiB" | "kB" | "KB" => 1024.0, "MiB" | "MB" => 1048576.0, "GiB" | "GB" => 1073741824.0, "TiB" | "TB" => 1099511627776.0, _ => 1.0 };
    (n * m) as u64
}

fn machine() -> Value {
    let read = |p: &str| fs::read_to_string(p).unwrap_or_default();
    let os = read("/etc/os-release").lines().find_map(|l| l.strip_prefix("PRETTY_NAME=")).map(|s| s.trim_matches('"').to_string()).unwrap_or_else(|| std::env::consts::OS.into());
    let meminfo = read("/proc/meminfo");
    let kb = |k: &str| meminfo.lines().find(|l| l.starts_with(k)).and_then(|l| l.split_whitespace().nth(1)).and_then(|n| n.parse::<u64>().ok()).unwrap_or(0) * 1024;
    let (total, avail) = (kb("MemTotal:"), kb("MemAvailable:"));
    let disk = crate::setup::run(Command::new("df").args(["-B1", "--output=size,used", if Path::new("/var/lib/docker").exists() { "/var/lib/docker" } else { "/" }])).ok()
        .and_then(|o| o.lines().nth(1).map(|l| l.split_whitespace().filter_map(|x| x.parse::<u64>().ok()).collect::<Vec<_>>()))
        .unwrap_or_default();
    let ver = |args: &[&str]| crate::setup::run(Command::new("docker").args(args)).ok().map(|s| s.lines().next().unwrap_or("").trim().to_string());
    let (default_runtime, runtimes) = if which("docker") { docker_runtimes() } else { (String::new(), vec![]) };
    json!({
        "hostname": read("/proc/sys/kernel/hostname").trim(),
        "os": os, "arch": std::env::consts::ARCH, "kernel": read("/proc/sys/kernel/osrelease").trim(),
        "kite": env!("CARGO_PKG_VERSION"),
        "docker": if which("docker") { ver(&["version", "--format", "{{.Server.Version}}"]) } else { None },
        "compose": if which("docker") { ver(&["compose", "version", "--short"]) } else { None },
        "runtimes": runtimes, "default_runtime": default_runtime,
        "cpus": std::thread::available_parallelism().map(|n| n.get()).unwrap_or(1),
        "memory_bytes": total, "memory_used_bytes": total.saturating_sub(avail),
        "disk_bytes": disk.first(), "disk_used_bytes": disk.get(1),
        "load": read("/proc/loadavg").split_whitespace().take(3).filter_map(|x| x.parse::<f64>().ok()).collect::<Vec<_>>(),
        "uptime_s": read("/proc/uptime").split_whitespace().next().and_then(|x| x.parse::<f64>().ok()).map(|x| x as u64),
        "ip": local_ip(),
    })
}

/// The address this server uses to go out: what generated sslip.io domains point at.
fn local_ip() -> Option<String> {
    let s = std::net::UdpSocket::bind("0.0.0.0:0").ok()?;
    s.connect("192.0.2.1:9").ok()?; // TEST-NET: no packet is sent, the kernel only picks a route
    Some(s.local_addr().ok()?.ip().to_string())
}

pub fn default_data_dir() -> PathBuf {
    let root = crate::setup::run(Command::new("id").arg("-u")).map(|s| s.trim() == "0").unwrap_or(false);
    if root { PathBuf::from("/var/lib/kitebind") } else { crate::home_dir().join(".kitebind/manager") }
}

/// `kite manage [--data-dir DIR] [--proxy auto|host|container|off] [--once]`
pub fn cmd_manage(ctx: &Ctx, flags: &HashMap<String, String>) -> Result<(), String> {
    if ctx.agent_key.is_none() { return Err("no agent key: run `kite init --agent-key-file FILE` first".into()); }
    if ctx.pins.is_empty() { return Err("no pinned console key: run `kite init --pubkey-file FILE` first".into()); }
    let data = flags.get("data-dir").map(PathBuf::from).unwrap_or_else(default_data_dir);
    fs::create_dir_all(&data).map_err(|e| format!("create {}: {e}", data.display()))?;
    let mut m = Manager::new(ctx.clone(), data.clone());
    m.proxy_mode = flags.get("proxy").cloned().or_else(|| std::env::var("KITE_PROXY").ok()).unwrap_or_else(|| "auto".into());
    if !["auto", "host", "container", "off"].contains(&m.proxy_mode.as_str()) { return Err("--proxy is auto, host, container or off".into()); }
    if let Err(e) = docker_available() { log(&e); }
    log(&format!("managing Docker for {} (files in {})", ctx.url, data.display()));
    loop {
        m.tick();
        if flags.contains_key("once") { return Ok(()); }
        sleep(POLL);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn route(host: &str, path: &str, strip: bool, https: bool, svc: &str, port: u16, hp: u16) -> Route {
        Route { host: host.into(), path: path.into(), strip_path: strip, https, service: svc.into(), port, host_port: hp }
    }
    #[test]
    fn files_stay_inside_the_app() {
        assert_eq!(safe_rel_path("/clickhouse/config.xml").unwrap(), PathBuf::from("clickhouse/config.xml"));
        assert_eq!(safe_rel_path("a/./b").unwrap(), PathBuf::from("a/b"));
        for bad in ["", "/", "../x", "a/../../etc/passwd", "a\\..\\b", "a/\0"] { assert!(safe_rel_path(bad).is_err(), "{bad:?}"); }
    }
    #[test]
    fn names_are_checked() {
        assert!(valid_slug("grafana-2") && !valid_slug("-x") && !valid_slug("Grafana") && !valid_slug("a/b") && !valid_slug(""));
        assert!(valid_target("kb-grafana-grafana-1") && valid_target("3f2a9c") && !valid_target("--privileged") && !valid_target("a b") && !valid_target("a;b"));
        assert!(valid_host("app.example.com") && valid_host("x-1a2b3c-203-0-113-10.sslip.io") && !valid_host("localhost") && !valid_host("a..b") && !valid_host("A.com") && !valid_host("a.com\n{"));
    }
    #[test]
    fn routes_become_caddy_sites() {
        let t = caddy_sites(&[route("a.example.com", "/", false, true, "web", 80, 20000), route("a.example.com", "/api", true, true, "api", 3000, 20001), route("x-203-0-113-1.sslip.io", "/", false, false, "web", 80, 20002)]);
        assert!(t.contains("a.example.com {\n\thandle_path /api* {\n\t\treverse_proxy 127.0.0.1:20001\n\t}\n\thandle {\n\t\treverse_proxy 127.0.0.1:20000\n\t}\n}"), "{t}");
        assert!(t.contains("http://x-203-0-113-1.sslip.io {"), "{t}");
        let only = caddy_sites(&[route("b.example.com", "/docs", true, true, "web", 80, 20003)]);
        assert!(only.contains("handle {\n\t\trespond 404"), "{only}");
    }
    #[test]
    fn routed_services_are_published_on_localhost_only() {
        let o = override_file(&[route("a.example.com", "/", false, true, "web", 80, 20000), route("b.example.com", "/", false, true, "web", 80, 20000)], "", &["web".into(), "db".into()]).unwrap();
        let v: Value = serde_json::from_str(&o).unwrap();
        assert_eq!(v, json!({ "services": { "web": { "ports": ["127.0.0.1:20000:80"] } } }));
        assert!(override_file(&[], "", &[]).is_none());
    }
    #[test]
    fn a_runtime_applies_to_every_service() {
        let o = override_file(&[route("a.example.com", "/", false, true, "web", 80, 20000)], "drift", &["db".into(), "web".into()]).unwrap();
        let v: Value = serde_json::from_str(&o).unwrap();
        assert_eq!(v, json!({ "services": { "db": { "runtime": "drift" }, "web": { "ports": ["127.0.0.1:20000:80"], "runtime": "drift" } } }));
        let only = override_file(&[], "drift", &["worker".into()]).unwrap();
        assert_eq!(serde_json::from_str::<Value>(&only).unwrap(), json!({ "services": { "worker": { "runtime": "drift" } } }));
    }
    #[test]
    fn runtimes_from_docker_info() {
        assert_eq!(parse_runtimes("runc io.containerd.runc.v2 runc drift \n"), ("runc".into(), vec!["drift".into(), "io.containerd.runc.v2".into(), "runc".into()]));
        assert_eq!(parse_runtimes(""), (String::new(), vec![]));
        assert_eq!(parse_runtimes("runc runc {{bad}} drift").1, vec!["drift".to_string(), "runc".to_string()]);
    }
    #[test]
    fn only_signed_plans_for_this_agent_are_accepted() {
        use base64::{engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD}, Engine};
        use ed25519_dalek::{Signer, SigningKey};
        let sk = SigningKey::from_bytes(&[7u8; 32]);
        let mut spki = vec![0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00];
        spki.extend_from_slice(sk.verifying_key().as_bytes());
        let pem = format!("-----BEGIN PUBLIC KEY-----\n{}\n-----END PUBLIC KEY-----\n", STANDARD.encode(&spki));
        let key = "kba_test-key";
        let ctx = Ctx { url: "https://k.example".into(), cache: PathBuf::from("/tmp/x"), pins: vec![crate::Pin { key_id: None, pem }], tenant: None, agent_key: Some(key.into()) };
        let sign = |v: Value| { let mut v = v; let sig = sk.sign(crate::canonical(&v).as_bytes()); v["signature"] = json!(URL_SAFE_NO_PAD.encode(sig.to_bytes())); v };
        let body = |agent: &str, at: &str| json!({ "format": "kitebind.plan/1", "key_id": "kb-1", "agent": agent, "issued_at": at, "commands": [],
            "apps": [{ "slug": "web", "generation": 1, "desired": "running", "compose": "services: {}", "env": "", "files": [], "routes": [] }] });
        let me = hex(&Sha256::digest(key.as_bytes()));
        assert!(accept_plan(&sign(body(&me, "2026-12-28T10:00:00.000Z")), &ctx, None).is_ok());
        let mut tampered = sign(body(&me, "2026-12-28T10:00:00.000Z"));
        tampered["apps"][0]["compose"] = json!("services: {evil: {image: x, privileged: true}}");
        assert!(accept_plan(&tampered, &ctx, None).unwrap_err().contains("signature"));
        assert!(accept_plan(&sign(body(&hex(&Sha256::digest(b"other")), "2026-12-28T10:00:00.000Z")), &ctx, None).unwrap_err().contains("another agent"));
        assert!(accept_plan(&sign(body(&me, "2026-12-28T09:00:00.000Z")), &ctx, Some("2026-12-28T10:00:00.000Z")).unwrap_err().contains("older"));
        let mut bad = body(&me, "2026-12-28T10:00:00.000Z");
        bad["apps"][0]["files"] = json!([{ "path": "../../etc/cron.d/x", "content": "" }]);
        assert!(accept_plan(&sign(bad), &ctx, None).is_err());
        let mut drift = body(&me, "2026-12-28T10:00:00.000Z");
        drift["apps"][0]["runtime"] = json!("drift");
        assert_eq!(accept_plan(&sign(drift.clone()), &ctx, None).unwrap().apps[0].runtime, "drift");
        drift["apps"][0]["runtime"] = json!("youki");
        assert_eq!(accept_plan(&sign(drift), &ctx, None).unwrap().apps[0].runtime, "youki", "an older console's youki still runs");
        let mut odd = body(&me, "2026-12-28T10:00:00.000Z");
        odd["apps"][0]["runtime"] = json!("/tmp/evil");
        assert!(accept_plan(&sign(odd), &ctx, None).unwrap_err().contains("runtime"));
    }
    #[test]
    fn sizes_from_docker_stats() {
        assert_eq!(parse_size("1.5MiB"), 1572864);
        assert_eq!(parse_size("512KiB "), 524288);
        assert_eq!(parse_size("0B"), 0);
    }
}
