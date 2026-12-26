# Fly.io Tailscale Exit-Node Control Panel

Single-file, zero-dependency Cloudflare Worker (`src/index.js`) with a mobile-friendly HTML UI to view live status and start/stop your `tailscale-01` Fly.io exit-node machines.

## Managed Machines

| Region | Location | Machine ID | Notes |
| --- | --- | --- | --- |
| `fra` | Frankfurt (DE) | `28745944b4ed78` | Primary |
| `lhr` | London (GB) | `781119e3f1ee28` | Primary |
| `iad` | Ashburn, US East (US) | `d8d97e64f73958` | Seldom used — keep stopped to stay under $5/mo |

Only these 3 machine IDs are allowlisted server-side. `FLY_API_TOKEN` is never sent to the browser.

## Setup & Deploy

### 1. Create an app-scoped Fly.io deploy token (optional if you already have one)

```bash
fly tokens create deploy -a tailscale-01
```

### 2. Set Cloudflare Worker secrets

```bash
npx wrangler secret put FLY_API_TOKEN
npx wrangler secret put ACCESS_PASSPHRASE
```

- `FLY_API_TOKEN`: your app-scoped Fly deploy token for `tailscale-01`
- `ACCESS_PASSPHRASE`: a passphrase or PIN required to unlock the UI (stored as a signed `HttpOnly`, `SameSite=Strict` cookie for 24 hours; rotating the secret invalidates active sessions)

### 3. Deploy

```bash
npx wrangler deploy
```

## Local Development (optional)

Create a `.dev.vars` file in this folder (already ignored by `.gitignore`):

```dotenv
FLY_API_TOKEN=your-fly-token
ACCESS_PASSPHRASE=your-local-passphrase
```

Run locally:

```bash
npx wrangler dev
```

## Security Notes

- Passphrases are compared via SHA-256 + constant-time XOR.
- Sessions use HMAC-SHA256-signed `HttpOnly` cookies (`Secure` on HTTPS).
- Mutating endpoints require `POST`, valid session cookie, and same-origin headers.
- Responses include `Cache-Control: no-store` and a per-request CSP nonce.
