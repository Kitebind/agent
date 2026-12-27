# Kitebind agent (`kite` CLI)

Open-source-ready edge agent written in **Rust (Cargo)**. No Go, no secrets, no auth/admin code.

## What it owns

- `kite sync` — ETag `/v1/bundle` client: sends `If-None-Match`, handles `304 Not Modified`, verifies the
  Ed25519 signature against the **pinned** public key (and optional `key_id` pin), then atomically
  replaces the local cache. An invalid signature leaves the previous cache intact (rollback).
- `kite verify` — offline signature verification of the cached/given bundle.
- `kite check` — local dry-run policy + rate-limit evaluator (exit 3 when the request would be blocked).
- `kite status` / `kite init` / `kite version`.

## Build

```bash
cargo build --release          # -> target/release/kite
```

Dependencies: `reqwest` (rustls), `serde`/`serde_json`, `ed25519-dalek`, `base64`. No OpenSSL needed.

## Quick start

```bash
# 1) Pin the control plane URL and its Ed25519 public key (PEM from Admin → Signing keys)
kite init --url https://staging.kitebind.dev --pubkey-file kitebind-pubkey.pem

# 2) Fetch + verify
kite sync
kite sync            # -> 304 Not Modified, cache already current
kite verify

# 3) Dry-run a request against the cached policy bundle
kite check GET https://acme.example/admin/settings --tenant acme
kite check POST https://acme.example/api/login --hits 25
```

Config lives at `~/.kitebind/config.json` (0600): `url`, `cache`, `pins[{key_id?, pem}]`, `tenant`.
Flags/env override it: `--url`, `--pubkey[-file]`, `--key-id`, `--cache`, `--tenant`,
`KITEBIND_URL`, `KITEBIND_CACHE`, `KITEBIND_PUBKEY_FILE`, `KITEBIND_KEY_ID`.

## Bundle verification (wire format)

```
bundle = { key_id, version, issued_at, ttl_seconds, tenants[], signature }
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
kite telemetry flush --url https://staging.kitebind.dev      # compact batches, keeps buffer on failure
kite telemetry status
```

## Exit codes

`0` ok/allowed · `1` network/IO error · `2` verification failure · `3` blocked by `kite check` · `64` usage.

## Evaluator semantics (matches `Kitebind/core` bundle compiler)

- Policies: ascending `priority`; `match` keys `host` (exact or `*.domain` / `prefix*`), `path_prefix`,
  `method` (`ANY` ignores). First `block`/`challenge` wins; `allow` short-circuits; `log` continues.
- Rate limits: `limit` per `window_seconds`; `--hits N` simulates the burst size; `N > limit` ⇒ 429.
