# NKS WDC Catalog API

[![CI](https://github.com/nks-hub/wdc-catalog-api/actions/workflows/ci.yml/badge.svg)](https://github.com/nks-hub/wdc-catalog-api/actions/workflows/ci.yml)
[![Latest Release](https://img.shields.io/github/v/release/nks-hub/wdc-catalog-api?label=release)](https://github.com/nks-hub/wdc-catalog-api/releases)
[![License](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![Python](https://img.shields.io/badge/python-%3E%3D3.11-3776AB.svg)](https://python.org/)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.168%2B-009688)](https://fastapi.tiangolo.com/)
[![Docker](https://img.shields.io/badge/docker-compose-2496ED)](docker-compose.yml)

> Binary catalog and per-device config sync service for [NKS WebDev Console](https://github.com/nks-hub/webdev-console). The C# daemon pulls release metadata (Apache, PHP, MySQL, Redis, Caddy, cloudflared, …) from this service and backs up local site and service configuration, so a fresh install restores from the last snapshot.

## Features

- 📦 **Public JSON catalog** - `/api/v1/catalog` in the shape `CatalogClient.cs` expects; the daemon refreshes it on startup
- 🖥️ **HTML admin panel** - dashboard, user management (role + suspend + reset password), audit log + CSV export, invites (mint + redemption history), device browser, snapshot history with RFC 6902 diff, backup import / ZIP export, retention policy, global settings, revoked-token viewer
- 👥 **RBAC with six roles** - owner → admin → operator → support → user → readonly; account-level login lockout after 5 failed attempts
- 🔐 **Envelope-encrypted snapshots** - AES-256-GCM with optional Variant B (passphrase-derived KEK for zero-knowledge mode)
- ⚙️ **URL auto-generators** - read upstream release listings every night, store the published SHA-256 of each file and report upstreams that failed
- 🔄 **Config sync** - per-device JSON upload/download keyed by device ID, used to restore settings after a re-install
- 📊 **Observability** - `/healthz` (liveness), `/readyz` (DB + S3 deps), `/metrics` (Prometheus; local clients or a bearer token); structured JSON logs via `python-json-logger` with `X-Request-ID` round-trip
- 📜 **OpenAPI 3.1** - generated spec at `/openapi.json`; drift checker (`scripts/check-catalog-drift.mjs`) validates `CatalogClient.cs` against the published contract
- 🗄️ **SQLite by default** - Postgres via `DATABASE_URL`
- 🐳 **Docker Compose** - builds the image from this repository and keeps state in a named volume

## Requirements

- Python 3.11 or higher (tested on 3.11, 3.12 and 3.15)
- SQLite 3.35+ (included with Python) or PostgreSQL 14+ for production
- Docker 24+ (optional, for containerised deployment)

## Installation

### Local development

```cmd
run.cmd
```

Creates a venv in `.venv/`, installs dependencies, and starts uvicorn on `http://127.0.0.1:8765` with hot-reload. First run bootstraps an `admin` / `admin` account (dev mode: the script sets `NKS_WDC_CATALOG_DEV=1`).

POSIX / macOS:

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
NKS_WDC_CATALOG_DEV=1 uvicorn app.main:app --host 127.0.0.1 --port 8765
```

### Docker

```bash
docker compose up -d
```

Service listens on `http://localhost:8765`. The JSON files in `app/data/apps` fill an empty database on the first start; after that the catalog is edited in the admin UI.

## Configuration

### Environment variables

| Variable | Default | Description |
| --- | --- | --- |
| `DATABASE_URL` | `sqlite:///state/catalog.db` | SQLAlchemy connection string |
| `NKS_WDC_CATALOG_STATE_DIR` | `./state` | Where SQLite + uploads live |
| `NKS_WDC_CATALOG_ADMIN_USER` | `admin` | Bootstrap admin username |
| `NKS_WDC_CATALOG_ADMIN_PASS` | _required in prod_ | Bootstrap admin password (dev fallback: `admin`) |
| `NKS_WDC_CATALOG_DEV` | - | `1` enables `admin`/`admin` fallback + verbose logs + ephemeral keys |
| `NKS_WDC_JWT_SECRET` | _required in prod_ | HS256 signing key for desktop-client JWTs |
| `NKS_WDC_SESSION_SECRET` | _required in prod_ | `itsdangerous` signer key for admin UI session cookies |
| `NKS_WDC_CATALOG_SECRET` | - | Legacy combined secret, fallback for both dedicated vars (deprecated) |
| `NKS_WDC_CATALOG_ALLOW_CORS` | - | `1` emits permissive CORS headers |
| `NKS_WDC_TRUSTED_PROXIES` | - | Comma-separated CIDRs of your reverse proxies. The client address is the last `X-Forwarded-For` entry that is not one of them. |
| `NKS_WDC_METRICS_TOKEN` | - | Bearer token for `/metrics`. Without it only loopback and private-network clients get an answer, others get 404. |
| `NKS_WDC_CATALOG_AUTOGEN_CRON` | `15 4 * * *` | When the nightly catalog refresh runs (UTC). `NKS_WDC_DISABLE_CATALOG_AUTOGEN=1` turns it off. |
| `NKS_WDC_PLUGINS_GITHUB_TOKEN` | - | Optional GitHub token for the plugin catalog's releases request. Raises the GitHub API limit from 60 to 5000 requests per hour. Needs no scopes for a public repo. |

The plugin catalog (`/api/v1/plugins/catalog`) keeps the last good GitHub response in memory and in `plugins-releases.json` in the state dir. When GitHub fails (rate limit, 5xx, network), it serves that copy with `"stale": true` and the time of the fetch in `generated_at`. If GitHub fails and no copy exists yet, the endpoints return `503` with `Retry-After` instead of an empty catalog.

In production **the secret env vars must be set** to independent random 32+ byte values (`openssl rand -base64 48`). The service refuses to start otherwise. Setting `NKS_WDC_CATALOG_DEV=1` overrides the check and generates ephemeral random keys; use it only for local development.

### Pointing NKS WDC at this service

In NKS WebDev Console, **Settings → Advanced**:

- **Catalog URL**: `http://127.0.0.1:8765` (local) or `https://wdc.nks-hub.cz` (public NKS instance)

Or via env var when launching the daemon:

```
NKS_WDC_CATALOG_URL=http://127.0.0.1:8765
```

The daemon's `CatalogClient` fetches `/api/v1/catalog` on startup and caches the full release list in memory for the session. Use `POST /api/binaries/catalog/refresh` (authenticated) to pull a newer version without restarting the daemon.

## API

### Catalog (public)

```
GET  /healthz
GET  /readyz
GET  /metrics
GET  /api/v1/catalog
GET  /api/v1/catalog/{app_name}
GET  /api/v1/plugins/catalog
```

### Accounts

```
POST /api/v1/auth/register               403 when registration is switched off
POST /api/v1/auth/login                  body: { email, password, totp_code? }
GET  /api/v1/auth/me
POST /api/v1/auth/logout
```

An account with two-factor authentication gets `401` with `Two-factor code required` until `totp_code` is sent. Suspended and read-only accounts get `403`, also with a token issued earlier.

### Config sync and devices (bearer token)

```
POST   /api/v1/sync/config              body: { device_id, payload }
GET    /api/v1/sync/config/{device_id}
GET    /api/v1/sync/config/{device_id}/exists
DELETE /api/v1/sync/config/{device_id}
GET    /api/v1/devices
POST   /api/v1/devices/{device_id}/heartbeat   updates last_seen only
POST   /api/v1/devices/{device_id}/push-config
```

### Admin UI (session cookie auth)

```
GET  /login                              POST /login                     POST /logout

# Overview
GET  /admin                              dashboard (live counters)

# Catalog
GET  /admin/catalog                      apps list
GET  /admin/new                          new-app form
GET  /admin/apps/{app_id}                app + releases
POST /admin/apps/{app_id}/edit           POST /admin/apps/{app_id}/delete
POST /admin/apps/{app_id}/releases       add release (manual)
POST /admin/apps/{app_id}/auto-generate  scrape upstream + insert
POST /admin/releases/{id}/delete
POST /admin/releases/{id}/downloads      add download URL
POST /admin/downloads/{id}/delete

# Users + auth
GET  /admin/users[?q=…&role=…]           filterable list
GET  /admin/users/{id}                   detail
POST /admin/users/{id}/role              change role (+ token version bump)
POST /admin/users/{id}/suspend           POST /admin/users/{id}/resume
POST /admin/users/{id}/reset-password    renders new password once
POST /admin/users/{id}/revoke-tokens     POST /admin/users/{id}/delete

# Invites
GET  /admin/invites                      mint form
POST /admin/invites
GET  /admin/invites/history              consumed nonces

# Devices + snapshots
GET  /admin/devices                      devices of every account
GET  /admin/devices/{id}                 metadata + current payload
POST /admin/devices/{id}/delete
GET  /admin/devices/{id}/snapshots       browser w/ kind + label filter
GET  /admin/devices/{id}/snapshots/{sid} detail + diff vs HEAD
POST /admin/devices/{id}/snapshots/{sid}/restore
GET  /admin/devices/{id}/snapshots/export.zip
POST /admin/devices/{id}/import

# Operations
GET  /admin/audit                        filterable log
GET  /admin/audit.csv                    CSV export (same filters)
GET  /admin/revoked-tokens               JWT denylist
GET  /admin/retention                    policy editor
POST /admin/retention/policy             POST /admin/retention/run-now
GET  /admin/settings                     GlobalPolicy editor
POST /admin/settings
GET  /admin/account                      self-service page
POST /admin/account/password
```

## Supported auto-generators

| App         | Source                                              |
| ----------- | --------------------------------------------------- |
| cloudflared | `github.com/cloudflare/cloudflared` releases        |
| mailpit     | `github.com/axllent/mailpit` releases               |
| caddy       | `github.com/caddyserver/caddy` releases             |
| redis       | `github.com/redis-windows/redis-windows` releases   |
| php         | `windows.php.net/downloads/releases/` HTML listing  |
| apache      | `nks-hub/webdev-console-binaries` releases (mirror only) |
| nginx       | `nginx.org/en/download.html` HTML listing           |
| mariadb     | `downloads.mariadb.org` REST API (stable versions only), files from `archive.mariadb.org` |
| mysql       | `nks-hub/webdev-console-binaries` releases (mirror only) |
| postgresql  | `nks-hub/webdev-console-binaries` releases |
| mkcert      | `github.com/FiloSottile/mkcert` releases            |
| node        | `nodejs.org/dist/index.json`                        |
| composer    | `github.com/composer/composer` releases, files from `getcomposer.org` |

apache and mysql are served from the mirror only: ApacheLounge answers 200 with an HTML page for builds that rotated off disk and `dev.mysql.com` answers 403 to non-browser clients. The public catalog drops any download of these apps that is not a mirrored release asset, and any asset whose recorded size is below 100 KB.

## Development

### Tests

```bash
pytest -n auto --dist loadfile  # 800+ tests
pytest --cov=app          # with coverage report
pytest --run-integration  # also run tests that need the live network
ruff format app/ tests/   # format
ruff check app/ tests/    # lint
```

CI runs `pytest + ruff + postgres compatibility` on every push.

### Production deployment

1. Set `NKS_WDC_CATALOG_ADMIN_PASS`, `NKS_WDC_JWT_SECRET`, `NKS_WDC_SESSION_SECRET` to independent 32+ byte random values
2. Run behind a TLS-terminating reverse proxy (Caddy, Traefik, nginx)
3. Mount `/state` as a persistent volume so SQLite DB + config snapshots survive container restarts
4. Set `NKS_WDC_TRUSTED_PROXIES` to the address of the proxy, otherwise rate limits and the audit log see one client
5. Scrape `/metrics` into Prometheus; ingest JSON logs with correlation IDs via your log aggregator

## Contributing

Contributions are welcome! For major changes, please open an issue first. Keep `pytest`, `ruff check` and `ruff format --check` green.

1. Fork the repository
2. Create your feature branch (`git checkout -b feature/amazing-feature`)
3. Commit your changes (`git commit -m 'feat: description'`)
4. Push to the branch (`git push origin feature/amazing-feature`)
5. Open a Pull Request

## Support

- 📧 **Email:** dev@nks-hub.cz
- 🐛 **Bug reports:** [GitHub Issues](https://github.com/nks-hub/wdc-catalog-api/issues)
- 🔗 **Main project:** [nks-hub/webdev-console](https://github.com/nks-hub/webdev-console)

## License

MIT License — see [LICENSE](LICENSE) for details.

---

<p align="center">
  Made with ❤️ by <a href="https://github.com/nks-hub">NKS Hub</a>
</p>
