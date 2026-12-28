//! `kite setup` / `kite disable` — configure the host for the Kitebind WAF without hand editing files.
//!
//! `kite setup` writes (or refreshes):
//!   * a Caddy snippet with `forward_auth` in front of one site, imported by the main Caddyfile,
//!   * the systemd units `kite-sync` (timer) and `kite-serve`,
//!   * `/etc/kitebind/kite-serve.env` when challenge site credentials are passed,
//! then validates and reloads Caddy and (re)starts the agent services.
//! `kite disable` removes the snippet again and reloads Caddy.

use std::collections::HashMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

const DEFAULT_LISTEN: &str = "127.0.0.1:9320";
const DEFAULT_CADVYFILE: &str = "/etc/caddy/Caddyfile";
const DEFAULT_SNIPPETS: &str = "/etc/kitebind/agent";
const DEFAULT_ENV_FILE: &str = "/etc/kitebind/kite-serve.env";

fn flag(flags: &HashMap<String, String>, k: &str) -> Option<String> {
    flags.get(k).map(|s| s.trim().to_string()).filter(|s| !s.is_empty())
}

/// Host must look like a hostname (optionally with :port) — never whitespace or brace characters.
fn clean_host(h: &str) -> Option<String> {
    let t = h.trim();
    if t.is_empty() || t.len() > 253 || t.contains(|c: char| c.is_whitespace() || "{}#;\n\r\t\"'".contains(c)) { return None; }
    if !t.chars().all(|c| c.is_ascii_alphanumeric() || ".-:_*".contains(c)) { return None; }
    Some(t.to_string())
}

/// `host:port` of the app behind the proxy.
fn clean_upstream(u: &str) -> Option<String> {
    let t = u.trim().trim_start_matches("http://").trim_start_matches("https://").trim_end_matches('/');
    let (host, port) = t.rsplit_once(':')?;
    if host.is_empty() || port.parse::<u16>().is_err() || !host.chars().all(|c| c.is_ascii_alphanumeric() || ".-[]_".contains(c)) { return None; }
    Some(t.to_string())
}

pub(crate) fn clean_paths(csv: &str) -> Vec<String> {
    csv.split(',').map(|s| s.trim()).filter(|s| s.starts_with('/') && s.len() > 1 && s.chars().all(|c| c.is_ascii_graphic() && !"\"`\\{}#;".contains(c))).map(|s| s.to_string()).collect()
}

pub(crate) fn render_snippet(host: &str, upstream: &str, listen: &str, exempt: &[String]) -> String {
    let mut out = format!("# Managed by `kite setup` — Kitebind WAF / bot check in front of {host}.\n{host} {{\n");
    if exempt.is_empty() {
        out.push_str(&format!("\tforward_auth {listen} {{\n\t\turi /\n\t}}\n"));
    } else {
        out.push_str(&format!("\t@kb_needs_auth not path {}\n", exempt.join(" ")));
        out.push_str(&format!("\tforward_auth @kb_needs_auth {listen} {{\n\t\turi /\n\t}}\n"));
    }
    out.push_str(&format!("\treverse_proxy {upstream}\n"));
    out.push_str("\theader {\n\t\tStrict-Transport-Security \"max-age=31536000; includeSubDomains\"\n\t\tX-Content-Type-Options nosniff\n\t\tReferrer-Policy strict-origin-when-cross-origin\n\t\t-Server\n\t}\n");
    out.push_str("}\n");
    out
}

pub(crate) fn caddyfile_defines_site(text: &str, host: &str) -> bool {
    let bare = host.split(':').next().unwrap_or(host);
    for line in text.lines() {
        let l = line.trim_start();
        if l.starts_with('#') { continue; }
        if let Some(rest) = l.strip_prefix(host).or_else(|| l.strip_prefix(bare)) {
            let r = rest.trim_start();
            if r.starts_with('{') || r.starts_with(',') { return true; }
        }
    }
    false
}

pub(crate) fn import_line(dir: &str) -> String {
    format!("import {}/*.caddy", dir.trim_end_matches('/'))
}

pub(crate) fn run(cmd: &mut Command) -> Result<String, String> {
    let out = cmd.output().map_err(|e| format!("{cmd:?}: {e}"))?;
    let mut s = String::from_utf8_lossy(&out.stdout).to_string();
    s.push_str(&String::from_utf8_lossy(&out.stderr));
    if out.status.success() { Ok(s.trim().to_string()) } else { Err(format!("{} (exit {:?})", s.trim(), out.status.code())) }
}

pub(crate) fn write_if_changed(path: &Path, content: &str, mode: Option<u32>) -> Result<bool, String> {
    if let Ok(old) = fs::read_to_string(path) {
        if old == content {
            if let Some(m) = mode { let _ = fs::set_permissions(path, fs::Permissions::from_mode(m)); }
            return Ok(false);
        }
    }
    if let Some(parent) = path.parent() { fs::create_dir_all(parent).map_err(|e| format!("create {}: {e}", parent.display()))?; }
    match mode {
        Some(m) => crate::atomic_write(path, content.as_bytes(), Some(m)),
        None => fs::write(path, content), // someone else's file (the Caddyfile): keep its owner and mode
    }.map_err(|e| format!("write {}: {e}", path.display()))?;
    Ok(true)
}

fn have_systemd() -> bool { Path::new("/run/systemd/system").exists() }

/// The services need root to write the proxy config, but nothing beyond that.
const HARDENING: &str = "NoNewPrivileges=true\nPrivateTmp=true\nProtectSystem=true\nProtectKernelTunables=true\nProtectKernelModules=true\nProtectControlGroups=true\nRestrictSUIDSGID=true\nLockPersonality=true\n";

fn sync_unit() -> String {
    let home = std::env::var("HOME").ok().filter(|h| !h.is_empty()).unwrap_or_else(|| "/root".into());
    format!("[Unit]\nDescription=Kitebind edge agent — sync signed policy bundle\nWants=network-online.target\nAfter=network-online.target\n\n[Service]\nType=oneshot\nEnvironment=HOME={home}\nExecStart=/usr/local/bin/kite sync\n{HARDENING}\n[Install]\nWantedBy=multi-user.target\n")
}

fn sync_timer() -> String {
    "[Unit]\nDescription=Kitebind edge agent — bundle sync every 5 minutes\n\n[Timer]\nOnBootSec=30s\nOnUnitActiveSec=5min\nRandomizedDelaySec=20s\nPersistent=true\nUnit=kite-sync.service\n\n[Install]\nWantedBy=timers.target\n".to_string()
}

fn serve_unit(tenant: &str, listen: &str, env_file: &str) -> String {
    let home = std::env::var("HOME").ok().filter(|h| !h.is_empty()).unwrap_or_else(|| "/root".into());
    format!(
        "[Unit]\nDescription=Kitebind edge agent — forward-auth WAF/bot check (kite serve)\nWants=network-online.target kite-sync.service\nAfter=network-online.target\n\n[Service]\nType=simple\nEnvironment=HOME={home}\nEnvironmentFile=-{env_file}\nExecStart=/usr/local/bin/kite serve --tenant {tenant} --listen {listen}\nRestart=always\nRestartSec=2\n{HARDENING}\n[Install]\nWantedBy=multi-user.target\n"
    )
}

/// The Docker manager runs as root: it drives Docker, which is root-equivalent anyway.
fn manager_unit() -> String {
    let home = std::env::var("HOME").ok().filter(|h| !h.is_empty()).unwrap_or_else(|| "/root".into());
    format!("[Unit]\nDescription=Kitebind agent — Docker manager (kite manage)\nWants=network-online.target docker.service\nAfter=network-online.target docker.service\n\n[Service]\nType=simple\nEnvironment=HOME={home}\nExecStart=/usr/local/bin/kite manage\nRestart=always\nRestartSec=5\nNoNewPrivileges=true\nPrivateTmp=true\n\n[Install]\nWantedBy=multi-user.target\n")
}

fn upsert_env_keys(path: &Path, pairs: &[(&str, String)]) -> Result<(), String> {
    let mut lines: Vec<String> = fs::read_to_string(path).unwrap_or_default().lines().map(|s| s.to_string()).collect();
    for (k, v) in pairs {
        let prefix = format!("{k}=");
        if let Some(l) = lines.iter_mut().find(|l| l.starts_with(&prefix)) { *l = format!("{k}={v}"); }
        else { lines.push(format!("{k}={v}")); }
    }
    let content = format!("{}\n", lines.join("\n"));
    write_if_changed(path, &content, Some(0o600)).map(|_| ())
}

pub(crate) fn reload_caddy(caddyfile: &str) -> String {
    let active = Command::new("systemctl").args(["is-active", "--quiet", "caddy"]).status().map(|s| s.success()).unwrap_or(false);
    let res = if active {
        run(Command::new("systemctl").args(["reload", "caddy"]))
    } else {
        run(Command::new("caddy").args(["reload", "--config", caddyfile, "--adapter", "caddyfile"]))
    };
    match res { Ok(_) => "caddy reloaded".into(), Err(e) => format!("caddy reload failed: {e}") }
}

/// `kite setup` — one command to put the Kitebind WAF in front of a site and keep it running.
pub fn cmd_setup(tenant_default: Option<String>, flags: &HashMap<String, String>) -> Result<(), String> {
    let tenant = flag(flags, "tenant").or(tenant_default).ok_or("choose the workspace: --tenant SLUG (or run `kite init --tenant SLUG` first)")?;
    let listen = flag(flags, "listen").unwrap_or_else(|| DEFAULT_LISTEN.to_string());
    let caddyfile = flag(flags, "caddyfile").unwrap_or_else(|| DEFAULT_CADVYFILE.to_string());
    let snippets = flag(flags, "snippets").unwrap_or_else(|| DEFAULT_SNIPPETS.to_string());
    let env_file = flag(flags, "env-file").unwrap_or_else(|| DEFAULT_ENV_FILE.to_string());
    let no_systemd = flags.contains_key("no-systemd");
    let no_reload = flags.contains_key("no-reload");

    let upstream = flag(flags, "upstream").and_then(|u| clean_upstream(&u));
    let sites: Vec<String> = flag(flags, "site").map(|s| s.split(',').filter_map(|h| clean_host(h)).collect()).unwrap_or_default();
    if flag(flags, "site").is_some() && sites.is_empty() { return Err("--site must be a hostname such as example.com".into()); }
    if !sites.is_empty() && upstream.is_none() { return Err("--upstream HOST:PORT is required with --site (where the proxy should send allowed requests)".into()); }
    let exempt = flag(flags, "exempt").map(|s| clean_paths(&s)).unwrap_or_default();

    let mut done: Vec<String> = Vec::new();

    // 1) challenge credentials for `kite serve` (optional)
    if let (Some(k), Some(s)) = (flag(flags, "challenge-key"), flag(flags, "challenge-secret")) {
        upsert_env_keys(Path::new(&env_file), &[("KITEBIND_CHALLENGE_SITE_KEY", k), ("KITEBIND_CHALLENGE_SECRET", s)])?;
        done.push(format!("wrote challenge credentials to {env_file} (0600)"));
    } else if flag(flags, "challenge-key").is_some() || flag(flags, "challenge-secret").is_some() {
        return Err("pass both --challenge-key and --challenge-secret (from Console → Bots)".into());
    }

    // 2) systemd units: sync timer, forward-auth server and Docker manager — all enabled and started here,
    //    so nobody has to start them by hand or remember to do it after a reboot
    if have_systemd() && !no_systemd {
        let us = Path::new("/etc/systemd/system");
        write_if_changed(&us.join("kite-sync.service"), &sync_unit(), Some(0o644))?;
        write_if_changed(&us.join("kite-sync.timer"), &sync_timer(), Some(0o644))?;
        write_if_changed(&us.join("kite-serve.service"), &serve_unit(&tenant, &listen, &env_file), Some(0o644))?;
        write_if_changed(&us.join("kite-manager.service"), &manager_unit(), Some(0o644))?;
        run(Command::new("systemctl").arg("daemon-reload"))?;
        let units = ["kite-sync.timer", "kite-serve.service", "kite-manager.service"];
        for unit in units {
            run(Command::new("systemctl").args(["enable", unit]))?;
        }
        // restart so new unit files, binaries and settings are picked up, and they are running now
        run(Command::new("systemctl").args(["restart", "kite-sync.timer", "kite-serve.service", "kite-manager.service"]))?;
        // never report success for a dead unit: check each one after systemd had a moment to start it
        std::thread::sleep(std::time::Duration::from_millis(400));
        let mut dead: Vec<&str> = Vec::new();
        for unit in units {
            let ok = Command::new("systemctl").args(["is-active", "--quiet", unit]).status().map(|s| s.success()).unwrap_or(false);
            if !ok { dead.push(unit); }
        }
        // the Docker manager can only run where Docker is; installing Docker is the installer's job,
        // so warn about it here instead of failing the rest of setup
        let docker = Path::new("/var/run/docker.sock").exists();
        let (fatal, warned): (Vec<&str>, Vec<&str>) = dead.iter().partition(|u| docker || **u != "kite-manager.service");
        if !fatal.is_empty() {
            let mut detail = String::new();
            for unit in &dead {
                if let Ok(s) = run(Command::new("systemctl").args(["status", "--no-pager", "-n", "6", unit])) {
                    detail.push_str(&format!("\n--- {unit}\n{s}"));
                }
            }
            return Err(format!("systemd services did not stay running: {}{detail}", fatal.join(", ")));
        }
        for unit in warned {
            done.push(format!("{unit} enabled (starts once Docker is running: install Docker Engine, then `systemctl restart {unit}`)"));
        }
        done.push("systemd: kite-manager.service (Docker), kite-sync.timer and kite-serve.service enabled and running".into());
    } else if !no_systemd {
        done.push("no systemd on this host — start `kite serve` and `kite sync` from your init system".into());
    }

    // 3) Caddy snippet(s) + import
    if !sites.is_empty() {
        let upstream = upstream.unwrap();
        let snippet_dir = Path::new(&snippets);
        fs::create_dir_all(snippet_dir).map_err(|e| format!("create {}: {e}", snippet_dir.display()))?;
        let _ = fs::set_permissions(snippet_dir, fs::Permissions::from_mode(0o755));
        let caddy_path = Path::new(&caddyfile);
        let original = fs::read_to_string(caddy_path).map_err(|e| format!("read Caddyfile {caddyfile}: {e}"))?;
        for host in &sites {
            if caddyfile_defines_site(&original, host) {
                return Err(format!("{caddyfile} already defines a site for {host}. Remove that block (kite setup writes its own) or point --caddyfile elsewhere."));
            }
        }
        let import = import_line(&snippets);
        let mut caddy_new = original.clone();
        if !caddy_new.lines().any(|l| l.trim() == import) {
            if !caddy_new.ends_with('\n') { caddy_new.push('\n'); }
            caddy_new.push_str(&import);
            caddy_new.push('\n');
        }
        // write snippets first, then the import, then validate; roll back everything if Caddy rejects the result
        let mut written: Vec<(PathBuf, Option<String>)> = Vec::new();
        for host in &sites {
            let file = snippet_dir.join(format!("{host}.caddy"));
            let prev = fs::read_to_string(&file).ok();
            write_if_changed(&file, &render_snippet(host, &upstream, &listen, &exempt), Some(0o644))?;
            written.push((file, prev));
        }
        let rollback = |written: &Vec<(PathBuf, Option<String>)>, restore_caddy: bool| {
            for (f, prev) in written {
                match prev { Some(p) => { let _ = fs::write(f, p); } None => { let _ = fs::remove_file(f); } }
            }
            if restore_caddy { let _ = fs::write(caddy_path, &original); }
        };
        if let Err(e) = write_if_changed(caddy_path, &caddy_new, None) {
            rollback(&written, false);
            return Err(e);
        }
        if !no_reload {
            let check = run(Command::new("caddy").args(["validate", "--config", &caddyfile, "--adapter", "caddyfile"]));
            if let Err(e) = check {
                rollback(&written, true);
                return Err(format!("caddy rejected the new config, rolled back: {e}"));
            }
            let msg = reload_caddy(&caddyfile);
            if msg.starts_with("caddy reload failed") {
                rollback(&written, true);
                let _ = reload_caddy(&caddyfile);
                return Err(format!("{msg} — rolled back"));
            }
            done.push(format!("caddy: forward_auth -> {listen} in front of {} (upstream {upstream})", sites.join(", ")));
            done.push(msg);
        } else {
            done.push(format!("caddy: snippet(s) written for {} (not validated/reloaded: --no-reload)", sites.join(", ")));
        }
        done.push(format!("snippets: {} (imported by {caddyfile})", snippet_dir.display()));
    } else if upstream.is_none() {
        done.push("no --site given: Caddy was not touched".into());
    }

    // 4) make sure this host has a verified bundle to work from
    let _ = crate::cmd_sync_quiet(&crate::resolve_ctx(flags));

    println!("kite setup: done");
    for d in done { println!("  - {d}"); }
    if !sites.is_empty() {
        println!("next: add a `challenge` rule in Console → Rules for that host, then `kite sync`.");
    }
    Ok(())
}

/// `kite disable --site HOST` — take the forward_auth snippet out again.
pub fn cmd_disable(flags: &HashMap<String, String>) -> Result<(), String> {
    let caddyfile = flag(flags, "caddyfile").unwrap_or_else(|| DEFAULT_CADVYFILE.to_string());
    let snippets = flag(flags, "snippets").unwrap_or_else(|| DEFAULT_SNIPPETS.to_string());
    let hosts: Vec<String> = flag(flags, "site").map(|s| s.split(',').filter_map(|h| clean_host(h)).collect()).unwrap_or_default();
    if hosts.is_empty() { return Err("--site HOST required".into()); }
    for host in &hosts {
        let f = Path::new(&snippets).join(format!("{host}.caddy"));
        match fs::remove_file(&f) {
            Ok(_) => println!("kite disable: removed {}", f.display()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => println!("kite disable: no snippet for {host}"),
            Err(e) => return Err(format!("remove {}: {e}", f.display())),
        }
    }
    if !flags.contains_key("no-reload") {
        if have_systemd() {
            match run(Command::new("caddy").args(["validate", "--config", &caddyfile, "--adapter", "caddyfile"])) {
                Ok(_) => println!("kite disable: {}", reload_caddy(&caddyfile)),
                Err(e) => eprintln!("kite disable: caddyfile did not validate after removal: {e}"),
            }
        }
    }
    Ok(())
}



/// Resolve simple `import` globs from a Caddyfile (e.g. `/etc/kitebind/caddy/*.caddy`) to files.
fn imported_files(caddy_text: &str) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for line in caddy_text.lines() {
        let l = line.trim();
        let Some(pattern) = l.strip_prefix("import ").map(|p| p.trim()) else { continue };
        if pattern.starts_with('(') || pattern.is_empty() { continue; }
        if let Some((dir, file_pat)) = pattern.rsplit_once('/') {
            if !file_pat.contains('*') { let p = PathBuf::from(pattern); if p.is_file() { out.push(p); } continue; }
            let (pre, post) = file_pat.split_once('*').unwrap_or((file_pat, ""));
            if let Ok(rd) = fs::read_dir(dir) {
                for e in rd.flatten() {
                    let name = e.file_name().to_string_lossy().to_string();
                    if name.starts_with(pre.trim_start_matches('*')) && name.ends_with(post) { out.push(e.path()); }
                }
            }
        }
    }
    out
}

/// `Some(where)` when the host already has a site block — in the Caddyfile itself or in any imported snippet.
pub(crate) fn host_defined_elsewhere(caddyfile: &str, caddy_text: &str, host: &str, own_dir: &str) -> Option<String> {
    if caddyfile_defines_site(caddy_text, host) { return Some(caddyfile.to_string()); }
    let own = Path::new(own_dir);
    for f in imported_files(caddy_text) {
        if f.parent() == Some(own) { continue; } // our own managed snippets are not "elsewhere"
        if let Ok(text) = fs::read_to_string(&f) {
            if caddyfile_defines_site(&text, host) { return Some(f.display().to_string()); }
        }
    }
    None
}

/// One site the console wants behind the Kitebind check (comes from the signed bundle).
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct Site {
    pub host: String,
    pub upstream: String,
    pub exempt: Vec<String>,
    pub listen: String,
}

fn managed_manifest(snippets: &Path) -> Vec<String> {
    fs::read_to_string(snippets.join(".managed.json")).ok()
        .and_then(|s| serde_json::from_str::<Vec<String>>(&s).ok()).unwrap_or_default()
}

/// Keep Caddy in sync with the sites from the signed bundle: write/refresh a `forward_auth` snippet per
/// host, drop snippets for hosts that are gone, keep the `import` line, then validate + reload Caddy.
/// Everything is rolled back if Caddy rejects the result. Hosts already defined in the Caddyfile itself
/// are left alone (reported, not touched).
pub fn apply_managed_sites(sites: &[Site], caddyfile: &str, snippets: &str, dry: bool) -> Result<Vec<String>, String> {
    let snippets_dir = Path::new(snippets);
    let caddy_path = Path::new(caddyfile);
    let mut notes: Vec<String> = Vec::new();
    let managed = managed_manifest(snippets_dir);
    if sites.is_empty() && managed.is_empty() { return Ok(notes); }
    if !caddy_path.exists() {
        if sites.is_empty() { return Ok(notes); }
        return Err(format!("no Caddyfile at {caddyfile} (set KITEBIND_CADDYFILE or pass --caddyfile)"));
    }
    fs::create_dir_all(snippets_dir).map_err(|e| format!("create {}: {e}", snippets_dir.display()))?;
    let original_caddy = fs::read_to_string(caddy_path).map_err(|e| format!("read {caddyfile}: {e}"))?;
    let mut wanted: Vec<(String, String)> = Vec::new(); // (host, content)
    for site in sites {
        let host = match clean_host(&site.host) { Some(h) => h, None => { notes.push(format!("skipped '{}': not a valid host", site.host)); continue; } };
        let upstream = match clean_upstream(&site.upstream) { Some(u) => u, None => { notes.push(format!("skipped {host}: upstream '{}' is not HOST:PORT", site.upstream)); continue; } };
        let listen = clean_upstream(&site.listen).unwrap_or_else(|| DEFAULT_LISTEN.to_string());
        if let Some(where_) = host_defined_elsewhere(caddyfile, &original_caddy, &host, snippets) { notes.push(format!("{host} is already defined in {where_} — left alone")); continue; }
        let file = snippets_dir.join(format!("{host}.caddy"));
        // never overwrite a snippet we did not write (not in the manifest)
        if file.exists() && !managed.contains(&host) {
            notes.push(format!("{host} has a snippet not managed by the agent — left alone"));
            continue;
        }
        let exempt = clean_paths(&site.exempt.join(","));
        wanted.push((host.clone(), render_snippet(&host, &upstream, &listen, &exempt)));
    }

    // backups for rollback
    let mut backups: Vec<(PathBuf, Option<String>)> = Vec::new();
    let mut changed = false;

    // remove snippets for hosts no longer wanted / no longer managed
    let wanted_hosts: Vec<String> = wanted.iter().map(|(h, _)| h.clone()).collect();
    for host in &managed {
        if !wanted_hosts.contains(host) {
            let f = snippets_dir.join(format!("{host}.caddy"));
            if let Ok(prev) = fs::read_to_string(&f) {
                backups.push((f.clone(), Some(prev)));
                if !dry { let _ = fs::remove_file(&f); }
                changed = true;
                notes.push(format!("{host}: protection removed"));
            }
        }
    }
    // write/refresh wanted snippets
    for (host, content) in &wanted {
        let f = snippets_dir.join(format!("{host}.caddy"));
        let prev = fs::read_to_string(&f).ok();
        if prev.as_deref() == Some(content.as_str()) { continue; }
        backups.push((f.clone(), prev));
        if !dry {
            write_if_changed(&f, content, Some(0o644)).map_err(|e| format!("write {}: {e}", f.display()))?;
        }
        changed = true;
        notes.push(format!("{host}: protection {} (upstream in snippet)", if backups.len() == 0 { "updated" } else { "written" }));
    }
    if changed {
        // keep the import line
        let import = import_line(snippets);
        let mut new_caddy = original_caddy.clone();
        if !new_caddy.lines().any(|l| l.trim() == import) {
            if !new_caddy.ends_with('\n') { new_caddy.push('\n'); }
            new_caddy.push_str(&import);
            new_caddy.push('\n');
            if !dry { write_if_changed(caddy_path, &new_caddy, None)?; }
            notes.push(format!("added `{import}` to {caddyfile}"));
        }
        let rollback = |backups: &Vec<(PathBuf, Option<String>)>| {
            for (f, prev) in backups { match prev { Some(p) => { let _ = fs::write(f, p); } None => { let _ = fs::remove_file(f); } } }
            let _ = fs::write(caddy_path, &original_caddy);
        };
        if !dry {
            if let Err(e) = run(Command::new("caddy").args(["validate", "--config", caddyfile, "--adapter", "caddyfile"])) {
                rollback(&backups);
                return Err(format!("caddy rejected the new config, rolled back: {e}"));
            }
            let msg = reload_caddy(caddyfile);
            if msg.starts_with("caddy reload failed") {
                rollback(&backups);
                let _ = reload_caddy(caddyfile);
                return Err(format!("{msg} — rolled back"));
            }
            notes.push(msg);
        }
    }
    if !dry {
        let manifest = serde_json::to_string(&wanted_hosts).unwrap_or_else(|_| "[]".into());
        let _ = write_if_changed(&snippets_dir.join(".managed.json"), &manifest, Some(0o644));
    }
    Ok(notes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snippet_has_forward_auth_and_upstream() {
        let s = render_snippet("example.com", "127.0.0.1:3000", "127.0.0.1:9320", &[]);
        assert!(s.contains("example.com {"));
        assert!(s.contains("forward_auth 127.0.0.1:9320 {"));
        assert!(s.contains("reverse_proxy 127.0.0.1:3000"));
        assert!(!s.contains("@kb_needs_auth"));
    }

    #[test]
    fn extra_paths_are_exempted_with_not_path() {
        let ex = clean_paths("/challenge/v1/api.js,/v1/bundle");
        let s = render_snippet("kitebind.example.com", "127.0.0.1:9310", "127.0.0.1:9320", &ex);
        assert!(s.contains("@kb_needs_auth not path /challenge/v1/api.js /v1/bundle"));
        assert!(s.contains("forward_auth @kb_needs_auth 127.0.0.1:9320"));
        assert!(clean_paths("evil;rm,relative,/a`b,/a\\b").is_empty());
    }

    #[test]
    fn host_and_upstream_are_sanitised() {
        assert_eq!(clean_host("example.com").as_deref(), Some("example.com"));
        assert!(clean_host("exa mple.com").is_none());
        assert!(clean_host("example.com { }").is_none());
        assert_eq!(clean_upstream("http://127.0.0.1:3000/").as_deref(), Some("127.0.0.1:3000"));
        assert!(clean_upstream("127.0.0.1").is_none());
        assert!(clean_upstream("host:notaport").is_none());
    }

    #[test]
    fn detects_existing_site_blocks() {
        let text = "{\n\temail me@example.com\n}\n\nexample.com {\n\troot * /srv\n}\n";
        assert!(caddyfile_defines_site(text, "example.com"));
        assert!(caddyfile_defines_site(text, "example.com:443"));
        assert!(!caddyfile_defines_site(text, "other.example"));
        assert!(!caddyfile_defines_site("# example.com {\n", "example.com"));
    }

    #[test]
    fn managed_sites_are_written_and_removed_from_the_bundle_list() {
        let dir = std::env::temp_dir().join(format!("kite-sites-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let caddy = dir.join("Caddyfile");
        fs::write(&caddy, ":9999 {\n\trespond \"x\"\n}\n").unwrap();
        let snip = dir.join("agent");
        let site = |host: &str| Site { host: host.into(), upstream: "127.0.0.1:3000".into(), exempt: vec![], listen: "127.0.0.1:9320".into() };
        let notes = apply_managed_sites(&[site("one.example")], caddy.to_str().unwrap(), snip.to_str().unwrap(), true).unwrap();
        assert!(notes.iter().any(|n| n.contains("one.example")));
        // dry run leaves the disk untouched
        assert!(!snip.join("one.example.caddy").exists());
        assert!(!fs::read_to_string(&caddy).unwrap().contains("import"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn hosts_defined_in_the_caddyfile_are_left_alone() {
        let dir = std::env::temp_dir().join(format!("kite-sites-test2-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let caddy = dir.join("Caddyfile");
        fs::write(&caddy, "mine.example {\n\treverse_proxy 127.0.0.1:1\n}\n").unwrap();
        let snip = dir.join("agent");
        let s = Site { host: "mine.example".into(), upstream: "127.0.0.1:3000".into(), exempt: vec![], listen: "127.0.0.1:9320".into() };
        let notes = apply_managed_sites(&[s], caddy.to_str().unwrap(), snip.to_str().unwrap(), true).unwrap();
        assert!(notes.iter().any(|n| n.contains("already defined")), "{notes:?}");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn snippet_has_baseline_headers_and_imports_are_scanned_for_duplicates() {
        let s = render_snippet("h.example", "127.0.0.1:3000", "127.0.0.1:9320", &[]);
        assert!(s.contains("Strict-Transport-Security") && s.contains("-Server"));
        let dir = std::env::temp_dir().join(format!("kite-dup-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("site")).unwrap();
        fs::write(dir.join("site").join("o.caddy"), "other.example {\n\treverse_proxy 127.0.0.1:1\n}\n").unwrap();
        let text = format!("import {}/*.caddy\n", dir.join("site").display());
        assert!(host_defined_elsewhere("/etc/caddy/Caddyfile", &text, "other.example", "/tmp/not-ours").is_some());
        assert!(host_defined_elsewhere("/etc/caddy/Caddyfile", &text, "new.example", "/tmp/not-ours").is_none());
        assert!(host_defined_elsewhere("/etc/caddy/Caddyfile", &text, "other.example", dir.join("site").to_str().unwrap()).is_none(), "own managed snippets do not count as elsewhere");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn env_file_keeps_other_keys() {
        let p = std::env::temp_dir().join(format!("kite-env-test-{}", std::process::id()));
        fs::write(&p, "OTHER=1\nKITEBIND_CHALLENGE_SITE_KEY=old\n").unwrap();
        upsert_env_keys(&p, &[("KITEBIND_CHALLENGE_SITE_KEY", "new".into()), ("KITEBIND_CHALLENGE_SECRET", "sec".into())]).unwrap();
        let got = fs::read_to_string(&p).unwrap();
        assert!(got.contains("OTHER=1") && got.contains("KITEBIND_CHALLENGE_SITE_KEY=new") && got.contains("KITEBIND_CHALLENGE_SECRET=sec"));
        assert_eq!(fs::metadata(&p).unwrap().permissions().mode() & 0o777, 0o600);
        let _ = fs::remove_file(&p);
    }
}
