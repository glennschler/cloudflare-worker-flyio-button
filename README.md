# Fly.io Machines Control Panel

Single-file, zero-dependency Cloudflare Worker (`src/index.js`) with a mobile-friendly HTML UI to view live status and start/stop your Fly.io app's machines.

## Managed Machines

| Region | Location | Machine ID | Notes |
| --- | --- | --- | --- |

Only these machine IDs are allowlisted server-side. `FLY_API_TOKEN` is never sent to the browser. Server side worker will query the machine names from the app

## Setup & Deploy

### 1. Create an app-scoped Fly.io deploy token. Be sure to Scope it to only the one app

```bash
# find the fly app name
fly status
fly tokens create deploy -a <app name> --name "fly-app-start-stop-button"
```

### 2. Set Cloudflare Worker secrets

```bash
npx wrangler secret put FLY_API_TOKEN
npx wrangler secret put FLY_APP_NAME
npx wrangler secret put ACCESS_PASSPHRASE
```

- `FLY_API_TOKEN`: your app-scoped Fly deploy token for app
- `FLY_APP_NAME`: the Fly app name
- `ACCESS_PASSPHRASE`: a passphrase or PIN required to unlock the UI (stored as a signed `HttpOnly`, `SameSite=Strict` cookie for 24 hours; rotating the secret invalidates active sessions)

### 3. Deploy

```bash
npx wrangler deploy
```

## Local Development (optional)

Create a `.dev.vars` file in this folder (already ignored by `.gitignore`):

```dotenv
FLY_API_TOKEN=your-fly-token
FLY_APP_NAME=app-name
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
