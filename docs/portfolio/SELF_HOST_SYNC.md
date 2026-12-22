# Self-hosting the sync server

`sync-server/` is a standalone Go implementation of Chromium's protobuf sync
endpoint (`Commit`, `GetUpdates`, and `ClearServerData`). It requires no
database, no external accounts, and no paid hosting: one static binary and a
local directory are enough to run it on any small VPS or home server.

Status note: stock Boring Browser does not phone home to any hosted sync
service, and Chromium 159's upstream Google `SyncService` stays disabled
(`BuildSyncService()` returns `nullptr`, so passing `--sync-url` does not
resurrect Google Sync). Instead, Boring Browser includes an optional, off-by-default
**Self-hosted sync** panel in **Settings -> Profile** (`chrome://settings/people`)
that encrypts your bookmarks, settings, and site rules locally with `BSYNC01`
(`folder_sync_crypto`) and talks directly to your own `sync-server/` instance
only when you click **Test connection**, **Push encrypted vault**, or
**Pull encrypted vault**.

## Connecting Boring Browser (Settings -> Profile)

1. Start `sync-server/` using Docker Compose or the bare-metal binary below.
2. Generate a high-entropy bearer token of at least 16 characters (32 random
   bytes encoded as hex or base64url is recommended).
3. Open **Settings -> Profile** (`chrome://settings/people`) in a normal
   (non-private) Boring Browser window and scroll to **Self-hosted sync**.
4. Enter your server URL:
   - Remote servers require `https://` (for example `https://sync.example.com`).
   - Local testing allows `http://127.0.0.1` or `http://[::1]` (loopback only).
   - Userinfo (`user@host`), query strings, fragments, control characters, and
     Google endpoints (`*.google.com`, `*.googleapis.com`) are rejected.
5. Paste your bearer token and click **Save settings**.
   - On Windows, the bearer token is encrypted locally with Windows DPAPI
     (`CryptProtectData` with `CRYPTPROTECT_UI_FORBIDDEN`) and stored in
     `<Profile>/boring-sync-token.bin`.
   - The raw token is never written to `Preferences`, never logged, and never
     echoed back to Settings UI JavaScript; temporary memory buffers are
     cleansed with `OPENSSL_cleanse`.
   - Self-hosted sync is disabled in private / Incognito windows.
6. Click **Test connection** to run an explicit `GET <server>/healthz` probe
   (no cookies, no referrer, no redirects, no cache) and confirm `200 OK`
   `{"status":"ok"}`.
7. Enter your vault passphrase and click **Push encrypted vault** (encrypts
   local bookmarks, settings, and site rules into a `BSYNC01` blob and uploads
   it via `POST <server>/v1/command/` with `Authorization: Bearer <token>`) or
   **Pull encrypted vault** (fetches and decrypts the latest remote `BSYNC01`
   blob into your profile). No background or unsolicited sync requests are made.

## How it works

- Each sync chain is identified by a shared bearer token sent in
  `Authorization: Bearer <token>` (minimum 16 characters). Tokens in URL query
  parameters are rejected.
- The server hashes the token with SHA-256 and uses the 64-character hex digest
  as the chain identifier and file name (`<digest>.json`). The raw token is
  never written to disk or exposed in metrics.
- Payloads inside `EntitySpecifics.encrypted` (`key_name: "BSYNC01"`) are
  treated as opaque bytes encrypted on the client with your vault passphrase
  before upload.
- Every chain is saved atomically: the server writes a `.tmp` file with mode
  `0600`, calls `fsync`, closes it, and renames it into place.

## Quick start

### Option 1: Docker Compose with automatic TLS (recommended)

Point a DNS `A`/`AAAA` record (for example `sync.example.com`) at your host,
open ports `80` and `443`, and run from `sync-server/`:

```sh
SYNC_DOMAIN=sync.example.com docker compose --profile tls up -d
```

This starts two containers:

1. `sync-server`: a scratch-based static binary running as non-root UID `65532`
   with a read-only root filesystem, all Linux capabilities dropped, a named
   volume mounted at `/data`, and a built-in `/sync-server --healthcheck`
   probe. Its host port is bound only to `127.0.0.1:8295`.
2. `caddy`: terminates HTTPS with automatic Let's Encrypt certificates using
   `sync-server/Caddyfile`, forwards `/v1/*` and `/healthz` to
   `sync-server:8295`, and returns `404` on `/metrics` so operational counters
   stay private.

Check container health:

```sh
docker compose ps
curl -s http://127.0.0.1:8295/healthz
```

### Option 2: Docker Compose behind your own reverse proxy

If you already run nginx, Traefik, HAProxy, or Caddy on the host, omit the
`tls` profile:

```sh
docker compose up -d
```

`sync-server` listens on `127.0.0.1:8295` on the host. Proxy `/v1/` and
`/healthz` over HTTPS from your existing proxy, keep `/metrics` internal, and
set `SYNC_TRUSTED_PROXIES` to the exact CIDR or IP of your proxy.

### Option 3: Bare-metal binary (no Docker)

Build a static binary with Go 1.24+:

```sh
cd sync-server
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o sync-server .
```

Run locally on loopback for testing:

```sh
./sync-server --data ./data
```

Or serve other machines directly with TLS:

```sh
./sync-server \
  --addr :8295 \
  --data /var/lib/boring-sync \
  --tls-cert /etc/letsencrypt/live/sync.example.com/fullchain.pem \
  --tls-key /etc/letsencrypt/live/sync.example.com/privkey.pem
```

Then configure `https://sync.example.com` (or `http://127.0.0.1:8295` for local
loopback testing) in Boring Browser under **Settings -> Profile -> Self-hosted
sync**.

## TLS and reverse-proxy rules

Every sync request carries the bearer token that guards a chain. By default,
`sync-server` refuses to bind any non-loopback address unless both `--tls-cert`
and `--tls-key` are supplied.

- **Direct TLS**: enforces TLS 1.2 minimum (`tls.VersionTLS12`). Passing only
  one of `--tls-cert` or `--tls-key` is a startup error.
- **Reverse-proxy TLS**: pass `--insecure` (or `SYNC_INSECURE=true`) only when
  a reverse proxy terminates TLS in front of the server and the cleartext port
  is not exposed to untrusted networks.
- **Forwarded IP headers**: `X-Forwarded-For` and `X-Real-IP` are ignored by
  default (`--trust-proxy-headers=false`) so direct clients cannot forge
  headers to bypass per-IP rate limiting. When running behind a reverse proxy,
  enable `--trust-proxy-headers` and set `--trusted-proxies` to the proxy's IP
  or CIDR. The server parses `X-Forwarded-For` from right to left and selects
  the rightmost untrusted address.

## Configuration (flags and environment variables)

Every runtime setting can be passed as a CLI flag or a `SYNC_*` environment
variable. CLI flags override environment variables, and invalid values fail at
startup instead of falling back silently.

| CLI flag | Environment variable | Default | Purpose |
| --- | --- | --- | --- |
| `--addr` | `SYNC_ADDR` | `127.0.0.1:8295` | Listen address |
| `--data` | `SYNC_DATA_DIR` | `data` | Directory storing encrypted `<sha256>.json` chain files |
| `--tls-cert` | `SYNC_TLS_CERT` | `""` | Path to PEM TLS certificate (must pair with `--tls-key`) |
| `--tls-key` | `SYNC_TLS_KEY` | `""` | Path to PEM TLS private key (must pair with `--tls-cert`) |
| `--insecure` | `SYNC_INSECURE` | `false` | Permit cleartext on non-loopback addresses (reverse proxy only) |
| `--max-body-bytes` | `SYNC_MAX_BODY_BYTES` | `4194304` (4 MiB) | Strict `http.MaxBytesReader` request cap; larger bodies return `413` |
| `--rate-limit` | `SYNC_RATE_LIMIT` | `10` | Per-IP token-bucket refill rate in requests/sec (`0` disables) |
| `--rate-burst` | `SYNC_RATE_BURST` | `30` | Per-IP token-bucket burst capacity |
| `--rate-max-entries` | `SYNC_RATE_MAX_ENTRIES` | `10000` | Hard upper bound on tracked client IP buckets in memory (LRU cap) |
| `--rate-idle-ttl` | `SYNC_RATE_IDLE_TTL` | `10m` | Evict idle client IP buckets after this duration |
| `--trust-proxy-headers` | `SYNC_TRUST_PROXY_HEADERS` | `false` | Honor `X-Forwarded-For` / `X-Real-IP` from trusted proxies |
| `--trusted-proxies` | `SYNC_TRUSTED_PROXIES` | `""` | Comma-separated proxy IPs or CIDRs allowed to supply forwarded headers |
| `--read-header-timeout` | `SYNC_READ_HEADER_TIMEOUT` | `10s` | `http.Server.ReadHeaderTimeout` |
| `--read-timeout` | `SYNC_READ_TIMEOUT` | `30s` | `http.Server.ReadTimeout` |
| `--write-timeout` | `SYNC_WRITE_TIMEOUT` | `30s` | `http.Server.WriteTimeout` |
| `--idle-timeout` | `SYNC_IDLE_TIMEOUT` | `120s` | `http.Server.IdleTimeout` |
| `--shutdown-timeout` | `SYNC_SHUTDOWN_TIMEOUT` | `15s` | Maximum drain window on `SIGINT`/`SIGTERM` before closing the store |
| `--metrics` | `SYNC_METRICS` | `true` | Serve Prometheus text metrics on `/metrics` |
| `--healthcheck` | (CLI only) | `false` | Probe `/healthz` on the configured address and exit `0` or `1` |
| `--healthcheck-url` | `SYNC_HEALTHCHECK_URL` | `""` | Override URL used by `--healthcheck` |

## Hardening, health checks, and metrics

### Security headers

Every response (including `401`, `404`, `405`, `413`, `429`, and `503` errors)
carries:

- `Cache-Control: no-store`
- `X-Content-Type-Options: nosniff`
- `X-Frame-Options: DENY`
- `Referrer-Policy: no-referrer`

### Readiness and liveness (`/healthz`)

`GET` or `HEAD` `/healthz` verifies that the store is open and its backing
directory is reachable and writable (creating and removing a temporary probe
file under the store lock). It returns `200 OK` (`{"status":"ok"}`) when ready
and `503 Service Unavailable` (`{"status":"unavailable"}`) if the store is
closed or storage fails, without leaking host filesystem paths in the response.
`/v1/health` remains available as a plain-text alias (`ok` / `unavailable`).

### Prometheus metrics (`/metrics`)

`GET /metrics` serves standard Prometheus text exposition format
(`text/plain; version=0.0.4; charset=utf-8`) using fixed, static label values:

- `boring_sync_http_requests_total{route,method}` (`route` in `command`, `healthz`, `health`, `metrics`, `other`; `method` in `GET`, `POST`, `HEAD`, `OTHER`)
- `boring_sync_http_responses_total{status_class}` (`2xx`, `3xx`, `4xx`, `5xx`)
- `boring_sync_rate_limited_total`
- `boring_sync_body_too_large_total`
- `boring_sync_auth_rejected_total`
- `boring_sync_operations_total{op,result}` (`commit`, `get_updates`, `clear_server_data`, `birthday_mismatch`, `unknown`)
- `boring_sync_items_committed_total`
- `boring_sync_items_sent_total`
- `boring_sync_in_flight_requests`

No bearer tokens, SHA-256 chain digests, client IP addresses, item names, or
unmatched URL paths are ever recorded or emitted. Even so, keep `/metrics` off
the public internet (the bundled `Caddyfile` returns `404` for `/metrics`, or
pass `--metrics=false` if you do not scrape it).

### Graceful shutdown

On `SIGINT` or `SIGTERM`, the server stops accepting new connections, drains
active HTTP requests up to `--shutdown-timeout` (default `15s`), waits for the
listener goroutine to finish, and closes the store cleanly so no write is torn
mid-flush.

## Backups and restore

All persistent state lives in the data directory (`/data` in Docker, or
`--data` on bare metal) as one JSON file per chain (`<sha256>.json`, mode
`0600`). Because writes use temp-file + `fsync` + atomic rename, individual
files are never half-written, though stopping the service or taking a copy-on-write
filesystem snapshot guarantees cross-chain point-in-time consistency.

### Backing up the Docker volume

```sh
docker compose stop sync-server
docker run --rm \
  -v "$(basename "$PWD")_sync-data:/data:ro" \
  -v "$PWD/backups:/backup" \
  alpine tar czf "/backup/sync-data-$(date -u +%Y%m%dT%H%M%SZ).tar.gz" -C /data .
docker compose start sync-server
```

Encrypt the archive (for example with `age` or `gpg`) before copying it to
off-site storage. Even though item specifics are client-encrypted, chain files
still contain sync metadata (see the threat model below).

### Restoring from backup

1. Stop `sync-server` (`docker compose stop sync-server`).
2. Extract the backup archive into `/data` preserving `65532:65532` ownership
   and `0700` directory / `0600` file permissions.
3. Start `sync-server` (`docker compose start sync-server`) and confirm
   `GET /healthz` returns `200`.

If you want to wipe a chain cleanly without touching other chains, trigger a
sync reset (`ClearServerData`) from a device holding that chain's token, or
stop the server and delete its `<sha256>.json` file.

## Honest threat model

### What `sync-server` defends against

- **Network eavesdropping on bearer tokens**: direct TLS 1.2+ or mandatory
  reverse-proxy termination; non-loopback cleartext fails closed unless
  `--insecure` is explicitly passed. Boring Browser enforces `https://` for
  all non-loopback URLs, sends `CredentialsMode::kOmit`, `NO_REFERRER`,
  `LOAD_DISABLE_CACHE`, and `RedirectMode::kError`.
- **Plaintext bearer token exposure on disk**: Boring Browser stores the bearer
  token encrypted with Windows DPAPI (`<Profile>/boring-sync-token.bin`), never
  writes it to `Preferences`, never echoes it back to Settings UI JavaScript,
  and scrubs temporary memory buffers with `OPENSSL_cleanse`.
- **Cross-chain leakage**: every distinct bearer token hashes with SHA-256 to
  its own isolated chain; missing or short (<16 char) tokens and query-string
  tokens are rejected with `401`.
- **Single-request memory exhaustion and slow-client attacks**: strict
  `http.MaxBytesReader` cap (`413`), `64 KiB` header cap, and explicit
  `ReadHeaderTimeout`, `ReadTimeout`, `WriteTimeout`, and `IdleTimeout`.
- **Rate-limiter memory growth under spoofed-IP floods**: the per-IP token
  bucket uses a bounded LRU map (`--rate-max-entries`) plus idle TTL eviction
  (`--rate-idle-ttl`), and ignores `X-Forwarded-For` unless explicitly trusted.
- **Telemetry / metrics leakage**: `/metrics` uses fixed static counters with
  zero PII, tokens, chain digests, or client IPs.
- **Container breakout surface**: multi-stage `scratch` image, static binary,
  no shell or package manager, non-root UID `65532`, read-only rootfs, and
  dropped capabilities in `docker-compose.yml`.

### What `sync-server` does NOT defend against

- **Weak or leaked bearer tokens**: the bearer token is the sole authenticator
  for a chain. Generate high-entropy tokens (at least 32 random bytes encoded as
  hex or base64url) and guard them like passwords. Anyone who obtains a token
  can read, overwrite, or clear that chain.
- **Unencrypted sync metadata**: Boring Browser encrypts the vault payload
  inside `EntitySpecifics.encrypted` (`BSYNC01`) with your passphrase before
  upload, so the server cannot read bookmarks, settings, or site rules. Outer
  protocol fields such as item IDs, data type IDs, version counters, payload
  sizes, timestamps, and request timing remain visible to the server and are
  stored in `<sha256>.json`. Protect the host and encrypt backups at rest.
- **Unauthenticated client-side plaintext**: if a third-party client sends
  unencrypted specifics, the server cannot tell and will store them as
  received. End-to-end confidentiality depends on client-side encryption before
  upload.
- **Open multi-tenant abuse and disk quotas**: any caller who invents a random
  16+ character bearer token can create a new chain file unless you restrict
  access at the firewall, VPN (for example WireGuard or Tailscale), or reverse
  proxy. There is no built-in user registry or per-chain disk quota.
- **Volumetric / distributed DDoS**: the in-process per-IP rate limiter stops
  single-host floods and bounds its own RAM, not large botnets saturating your
  VPS bandwidth. Put private deployments behind a VPN or upstream firewall if
  you do not need public exposure.
- **High-scale multi-node clustering**: all chains are loaded into memory and
  persisted as one JSON file per chain on a single host. This is well suited
  for personal or family self-hosting, not thousands of concurrent users.
- **Compromised host OS or reverse proxy**: an attacker with root on the host
  or access to the TLS-terminating proxy can capture bearer tokens in flight
  and tamper with stored chain files.
