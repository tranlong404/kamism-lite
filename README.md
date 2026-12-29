# KamiSM Lite

Single-binary, single-owner license key management server and dashboard (**Rust + Axum + SQLite + embedded React SPA**), stripped of multi-tenant, merchant, payment, Redis, RabbitMQ, PostgreSQL, and Tauri bloat so it runs cleanly on **Botkeep** (~15–25 MB RAM, ~20 MB disk, 0 external databases).

---

## Features

- **Single Static Binary**: Embedded React dashboard served alongside `/api/*` on `PORT`.
- **SQLite (WAL Mode)**: Auto-migrates on boot, atomic `.db` backup download (`VACUUM INTO`), auto-pruned audit logs.
- **Apps & Encrypted Payloads**: Per-app `api_key` (AES-256-GCM at rest), key rotation, pause/resume toggle, HMAC-SHA256 webhooks with SSRF guard, and disk-backed encrypted payload uploads (`64 KiB` chunked AES-256-GCM) streamed runtime-only (`O(1)` RAM, `Cache-Control: no-store`).
- **License Keys**: Batch generator (1–1000 keys, custom prefix & segments, seconds/presets/lifetime, 1–100 max devices, notes), bulk extend/shorten/disable/delete, freeze/unfreeze countdown, TXT/CSV export.
- **Devices & Blacklist**: View bound HWIDs, 1-click unbind or reset all HWIDs, IP & Device/HWID blacklists, in-memory rate limiting (`TRUSTED_PROXIES` aware), global maintenance mode.
- **Drop-in Public API**: `POST /api/v1/activate`, `POST /api/v1/verify`, `POST /api/v1/unbind`, `GET /api/health`.

---

## Deploying to Botkeep (Prebuilt Linux Binary)

### Recommended Slot Allocation
- **RAM**: `128 MB` (runtime uses ~15–25 MB)
- **CPU**: `25%`
- **Storage**: `256 MB`

### Required Environment Variables
Set these in Botkeep's environment / secrets panel:

| Variable | Required | Default | Notes |
|---|---|---|---|
| `ADMIN_PASSWORD` | Yes | — | Min 12 characters |
| `JWT_SECRET` | Yes | — | Min 32 random chars (`openssl rand -hex 32`) |
| `ADMIN_USERNAME` | No | `admin` | Admin login username |
| `DB_PATH` | No | `./data/kamism.db` | SQLite file path |
| `PAYLOAD_DIR` | No | `./data/payloads` | Encrypted payload storage folder |
| `MAX_PAYLOAD_MB` | No | `32` | Max uploaded payload size in MB (`1..512`) |
| `PORT` | No | `3000` | Injected automatically by Botkeep |
| `MASTER_KEY` | No | Derived from `JWT_SECRET` | Optional 64-hex-char AES-256-GCM key |
| `TRUSTED_PROXIES` | No | empty | Comma-separated proxy IPs/CIDRs |

### Option A — Auto-fetch via `start.sh` (Recommended)
1. Connect `https://github.com/tranlong404/kamism-lite` in Botkeep.
2. Set the startup command to:
   ```sh
   sh start.sh
   ```
   `start.sh` downloads `kamism-lite-linux-x86_64` from GitHub Releases on first boot (set `KAMISM_AUTO_UPDATE=1` to pull latest on every restart) and executes it directly—no Rust compilation on Botkeep.

### Option B — Direct Binary Upload
1. Download `kamism-lite-linux-x86_64` from [Releases](https://github.com/tranlong404/kamism-lite/releases/latest).
2. Upload it (or zip it) to Botkeep and set the startup command to:
   ```sh
   chmod +x ./kamism-lite-linux-x86_64 && ./kamism-lite-linux-x86_64
   ```

---

## Public API Quickstart

### `POST /api/v1/activate`
```json
{
  "app_id": "<APP_ID>",
  "api_key": "<API_KEY>",
  "card_code": "KAMI-XXXX-XXXX-XXXX-XXXX",
  "device_id": "hwid-12345",
  "device_name": "Workstation-01"
}
```

### `POST /api/v1/verify`
```json
{
  "app_id": "<APP_ID>",
  "api_key": "<API_KEY>",
  "card_code": "KAMI-XXXX-XXXX-XXXX-XXXX",
  "device_id": "hwid-12345"
}
```

### `POST /api/v1/unbind`
```json
{
  "app_id": "<APP_ID>",
  "api_key": "<API_KEY>",
  "card_code": "KAMI-XXXX-XXXX-XXXX-XXXX",
  "device_id": "hwid-12345"
}
```

### `POST /api/v1/payload/meta` & `POST /api/v1/payload/stream`
```json
{
  "app_id": "<APP_ID>",
  "api_key": "<API_KEY>",
  "card_code": "KAMI-XXXX-XXXX-XXXX-XXXX",
  "device_id": "hwid-12345",
  "auto_activate": true,
  "encrypted": false
}
```
- `Cache-Control: no-store` enforced on all payload streams (runtime-only delivery).
- Set `"encrypted": true` for per-request chunked AES-256-GCM transport (`X-Payload-Nonce`, key `SHA-256(api_key:card_code:device_id:nonce)`).
