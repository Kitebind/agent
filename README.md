# Kitebind agent (`kite` CLI)

> This repository is published automatically from Kitebind's main repository. Changes pushed here directly are not kept;
> issues and pull requests are welcome and are applied upstream.

The agent that runs your server, written in **Rust (Cargo)**, source-available under the Kitebind License. No Go, no
secrets, no admin code.

`kite` is first of all the **Docker manager** of its machine. It deploys the apps you choose in the console, keeps them
running, routes their domains through Caddy, and reports every container on the machine, the ones you started yourself
included, so you can start, stop, restart, remove them and read their logs from the console. It also protects the
server's sites with the firewall and bot check.

## Docker management (`kite manage`)

```bash
sudo kite manage                     # what the kite-manager service runs
kite manage --once                   # one round, then exit
kite manage --proxy container        # auto (default), host, container or off; or KITE_PROXY
kite manage --data-dir /srv/kite     # default /var/lib/kitebind as root, else ~/.kitebind/manager
```

Every 5 seconds it fetches `GET /v1/agent/plan` (with `If-None-Match`) and acts on it:

- **The plan is signed and bound to this server.** It is checked against the pinned key, like the rules bundle, and
  must name this agent (the SHA-256 of its key) and be newer than the last one applied. Anything else is refused and
  nothing changes. The server never connects to the agent: there is no port to open.
- **Apps** are Docker Compose projects named `kb-<app>`, kept in `<data>/apps/<app>/`: `code/docker-compose.yml`, `.env`
  next to it, and `files/` for the files a template mounts (referenced as `../files/...`, as Dokploy does). A path that
  leaves the app's folder is refused. A new version of an app means `docker compose up -d --remove-orphans`; a stopped
  app means `docker compose stop`. A failed deploy is retried after a minute and its output goes to the console.
- **Container runtime**: an app runs on Docker's default runtime unless its plan names `"runtime": "drift"` (or
  `"runc"`, or `"youki"` from consoles before Drift; nothing else is accepted). kite then sets `runtime:` on every
  service of the app in its override, after checking that Docker on this server lists that runtime (`docker info`); if
  it doesn't, the deploy fails with a message and the running containers are left alone. kite never installs a
  runtime: `kitebind-install drift` adds [Drift](https://github.com/Kitebind/drift) to Docker.
- **Domains**: each routed service is published on `127.0.0.1:<port>` only (`docker-compose.kitebind.json`, an override
  next to the compose file, which also carries the runtime) and Caddy proxies the domain to it, with a certificate for real domains and plain HTTP for
  `*.sslip.io` names. With Caddy on the host, kite writes `/etc/caddy/kitebind-apps.caddy` and imports it, once there is
  a route; otherwise it runs Caddy itself as the `kite-proxy` container (host network). Extra sites can go in
  `<data>/proxy/sites/*.caddy` (the installer puts the console there in an all-in-one install).
- **Actions** from the console come in the plan once, expire after 10 minutes, and run as plain `docker` and
  `docker compose` commands with checked names: start, stop, restart, remove and logs for any container; redeploy
  (pull and recreate), restart, logs and remove for apps. An app leaves the server only by an explicit remove; one that
  just disappears from the plan is left running.
- **Reports** (`POST /v1/agent/report`): the machine (OS, CPU, memory, disk, Docker and Compose versions, Docker's
  runtimes and its default one, IP), every
  container with its CPU and memory, the state of each app, and the results of actions.

State lives in `<data>/manager.json`. kite needs to reach the Docker socket, so it runs as root, like Docker itself:
whoever controls your console controls the containers on your servers.

## Commands

- `kite sync` — ETag `/v1/bundle` client: sends `If-None-Match`, handles `304 Not Modified`, verifies the
  Ed25519 signature against the **pinned** public key (and optional `key_id` pin), then atomically
  replaces the local cache. An invalid signature leaves the previous cache intact (rollback).
- `kite verify` — offline signature verification of the cached/given bundle.
- `kite serve` — enforces rules, rate limits and the firewall for a reverse proxy, on `127.0.0.1:9320`.
- `kite check` — local dry-run policy + rate-limit + firewall evaluator (exit 3 when the request would be blocked).
- `kite manage` — the Docker manager (above).
- `kite setup` / `kite disable` — one command to configure the host: systemd units (`kite-manager`, `kite-sync.timer`, `kite-serve`), a Caddy `forward_auth`
  snippet for `--site` (validated and rolled back on error), reload. No hand-editing units or Caddyfiles.
- `kite status` / `kite init` / `kite version`.

## Build

```bash
cargo build --release          # -> target/release/kite
```

Dependencies: `reqwest` (rustls), `serde`/`serde_json`, `ed25519-dalek`, `base64`, `regex`. No OpenSSL needed.

`--url` is your own Kitebind core server. The agent sends its key over HTTPS, or over plain HTTP only to this machine
or a private network address typed as an IP (for example `http://192.168.1.10:8080` on a home network).

## Install on this host

```bash
cargo build --release
install -m 0755 target/release/kite /usr/local/bin/kite
sudo kite init --url https://kitebind.example.com --pubkey-file kitebind-pubkey.pem --agent-key-file /dev/stdin   # paste the key, Enter, Ctrl+D
install -m 0644 deploy/kite-sync.service deploy/kite-sync.timer /etc/systemd/system/
systemctl daemon-reload && systemctl enable --now kite-sync.timer                 # sync every 5 min
```

`kite serve` is not enabled by default: it only makes sense once a Caddy site uses `forward_auth 127.0.0.1:9320` (see below).

## Quick start

```bash
# 1) Pin the control plane URL and its public key, and save this server's agent key (console, Agents)
kite init --url https://kitebind.example.com --pubkey-file kitebind-pubkey.pem --agent-key-file agent.key

# 2) Fetch + verify
kite sync
kite sync            # -> 304 Not Modified, cache already current
kite verify

# 3) Dry-run a request against the cached policy bundle
kite check GET https://acme.example/admin/settings --tenant acme
kite check POST https://acme.example/api/login --hits 25
```

Config lives at `~/.kitebind/config.json` (0600): `url`, `cache`, `pins[{key_id?, pem}]`, `tenant`, `agent_key`.
Flags/env override it: `--url`, `--pubkey[-file]`, `--key-id`, `--cache`, `--tenant`, `--agent-key-file`,
`KITEBIND_AGENT_KEY`, `KITEBIND_URL`, `KITEBIND_CACHE`, `KITEBIND_PUBKEY_FILE`, `KITEBIND_KEY_ID`.

## Agent key

The control plane gives rules to, and takes reports from, agents that sign in with a workspace key (`kba_...`). The key is sent only over
HTTPS, or to this machine. Without a valid key the agent keeps enforcing its last verified rules, but gets no changes. Prefer
`--agent-key-file` (or `/dev/stdin`) over `--agent-key`: command arguments are visible to other users in `ps`.

A bundle older than the active one is refused even when its signature is valid. `kite sync --force` accepts it.

## Enforce on your server (`kite serve`)

Your proxy asks the agent about each request and forwards only those that pass. Request bodies never reach the agent.

```caddyfile
example.com {
  forward_auth 127.0.0.1:9320 {
    uri /
  }
  reverse_proxy 127.0.0.1:3000
}
```

```bash
kite sync && kite serve --tenant acme
```

- Order: access rules, then rate limits, then the firewall. An `allow` rule also skips the firewall.
- Browsers that are blocked (or rate limited) get a small branded HTML page; APIs and non-GET requests get plain text. The bot check page
  shows a spinner and solves itself.
- Rules refresh in the background at the bundle's `ttl_seconds`. A bundle that fails verification never replaces the one in use.
- If the agent is down, Caddy answers 502 instead of letting requests through, so run it as a service.
- The visitor's address is the last `X-Forwarded-For` entry, the one your proxy wrote. `CF-Connecting-IP` counts only when that entry is a
  Cloudflare address from the signed bundle. Keep the port private: anyone who can reach it can claim any address.
- Rate limits and bot check passes are kept in memory, per agent.
- For rules with the action `challenge`, visitors see a Cloudflare-style "Checking your browser" interstitial: a spinner while the
  proof-of-work solves itself (no click needed), then a 30-minute pass tied to their address. If it stalls (slow device, old browser) a
  tick box appears after 7 seconds. **No local config is needed**: the agent takes the public site key for the host from the signed bundle
  (tenant `challenge_sites`, managed in the console's Bots page) and redeems the token with `POST /v1/challenge/redeem`. The old
  `KITEBIND_CHALLENGE_SITE_KEY` / `KITEBIND_CHALLENGE_SECRET` env pair still works as a manual override. `kite serve` re-syncs the bundle
  every ~5 s (conditional ETag), so console changes (rules, firewall mode, site keys) apply within seconds.
- Counters (`req.total`, `req.blocked`, `waf.hit.<group>`) go to the control plane every minute. Logs contain addresses and paths, never queries.

This repository holds no firewall patterns: they arrive in the signed bundle as `waf_rules`, and `tenants[].waf` selects the ones to use.

## Bundle verification (wire format)

```
bundle = { key_id, version, issued_at, ttl_seconds, tenants[], waf_rules[], signature }
message = canonical JSON of bundle minus `signature`   (keys sorted recursively, no whitespace)
signature = base64url( ed25519( message ) )            (64 bytes, unpadded)
```

The pinned key is the SPKI PEM (`-----BEGIN PUBLIC KEY-----`) printed by the control plane. The agent
refuses to trust a bundle when no pin is configured.

## Ingress trust, private-IP modes & offline telemetry

`kite check` takes `--ip ADDR` (client IP), `--profile cloudflare|local_reverse_proxy|direct` (default from the signed
bundle `ingress.default_profile`), `--connect-peer ADDR` and `--cf-connecting-ip ADDR`. With the `cloudflare` profile a
`CF-Connecting-IP` value is honoured only when `--connect-peer` falls inside the bundle's pinned Cloudflare ranges;
otherwise it is ignored and reported. Private/LAN client IPs (RFC1918, CGNAT 100.64/10, IPv6 ULA, loopback, link-local)
follow the matching policy's `private_ip_mode`:

- `bypass` — skip the policy; `audit` — log only, never block; `rate_limit_only` — skip WAF, keep rate limits;
- `enforce_waf` — enforce normally. `inherit` uses `ingress.default_private_ip_mode` (default `audit`).
- Rate-limit buckets print as `tenant|rule|bucket` where private/LAN IPs collapse to `/24` (v4) or `/64` (v6), so NAT
  clients share a bucket and tenants never collide on the same LAN IP.
- Policies with `geo`/`asn` match keys are skipped safely when no geo data is available (never a false block).

Offline: when the control plane is unreachable, `kite sync` keeps the last Ed25519-verified cache and exits 1; `kite check`
and `kite verify` keep working from the cache. Telemetry is buffered in a bounded ring buffer (500 events, oldest dropped):

```bash
kite telemetry record req.total=10 req.blocked=2 --tenant acme --scope auto --ip 192.168.1.20
kite telemetry flush --url https://kitebind.example.com      # compact batches, keeps buffer on failure
kite telemetry status
```

## Exit codes

`0` ok/allowed · `1` network/IO error · `2` verification failure · `3` blocked by `kite check` · `64` usage.

## Evaluator semantics (matches the bundle compiler in Kitebind/server)

- Policies: ascending `priority`; `match` keys `host` (exact or `*.domain` / `prefix*`), `path_prefix`,
  `method` (`ANY` ignores). A path matches as sent or as an app would read it (decoded, `//` and `..` resolved, any letter case), so
  `/%61dmin` does not slip past `/admin`. An `allow` rule needs both forms to match exactly. First `block`/`challenge` wins; `allow` short-circuits; `log` continues.
- Firewall: path, query, user agent and referrer are percent-decoded twice, lowercased and matched. `monitor` logs, `block` refuses.
- Rate limits: `limit` per `window_seconds`; `--hits N` simulates the burst size; `N > limit` ⇒ 429.

## License

[Kitebind License 1.0](LICENSE): free for personal and business use, including in production. Not for military
use, and not to be sold as a hosted service. Source-available, not open source.
