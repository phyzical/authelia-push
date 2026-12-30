# duo-shim

A self-hosted, Duo-compatible API shim that lets **Authelia** send mobile
push notifications through your own app instead of Duo's cloud service.

Authelia's only mobile-push second factor is Duo. This project implements the
subset of the Duo Admin API that Authelia's Duo client uses
(`/auth/v2/ping`, `/auth/v2/check`, `/auth/v2/preauth`, `/auth/v2/auth`,
`/auth/v2/log`, `/tokens/v2/mobile_device`) with real Duo request signing
(HMAC-SHA512), so Authelia talks to your server instead of Duo.

Push delivery uses **Web Push (VAPID)**: no app store, no Google services.
Users enroll a browser device (works on Android Chrome and iOS 16.4+ Safari
when installed as a PWA) and get an Approve/Deny notification when they try
to log in.

## High-level architecture

```mermaid
flowchart LR
    subgraph Internet
        B[User browser]
    end
    subgraph "Your server"
        RP[Reverse proxy<br/>TLS for public hostnames]
        S[duo-shim]
        ST[(JSON store<br/>devices + secrets)]
    end
    subgraph Internal
        A[Authelia]
    end
    PS[Push service<br/>FCM / Mozilla / Apple]

    B -->|portal: enroll, approve| RP --> S
    A -->|"Duo API (HMAC-signed)<br/>internal network only"| S
    S --> ST
    S -->|VAPID web push| PS -->|notification| B
```

Two traffic paths share one process:

- **Duo API** (`/auth/v2/*`, `/tokens/v2/*`) — called only by Authelia over
  the internal network. Guarded by HMAC request signing and optionally
  `DUO_API_TRUSTED_PROXIES`.
- **Portal** (`/enroll`, `/api/*`) — reachable by users (e.g.
  `push.example.com`). Guarded by enrollment codes and per-device secrets.

## Enrollment flow (once per device)

```mermaid
sequenceDiagram
    participant O as Operator
    participant S as duo-shim
    participant U as User browser
    participant P as Push service

    O->>S: POST /api/enroll-code (ENROLL_TOKEN)
    S-->>O: code (10 min TTL, single use, username-bound)
    O->>U: share code (out of band)
    U->>S: POST /api/enroll (username + code)
    S->>S: verify code, consume it
    S-->>U: device secret (shown once)
    U->>P: subscribe (service worker)
    P-->>U: push endpoint + keys
    U->>S: store subscription + secret hash
    Note over U: device enrolled — no code needed again
```

## How the login flow works

```mermaid
sequenceDiagram
    participant U as User browser
    participant A as Authelia
    participant S as duo-shim
    participant P as Push service (FCM/Mozilla)
    participant D as User device

    U->>A: password OK, needs 2nd factor
    A->>S: POST /auth/v2/preauth (signed)
    S-->>A: enrolled devices [push]
    A->>S: POST /auth/v2/auth (signed)
    S->>P: web push (txid, username, ip, device name)
    S-->>A: (request held open, up to 2 min)
    P->>D: notification: Approve / Deny
    D->>S: POST /api/decide (device secret)
    S-->>A: result=allow / deny
    A-->>U: session created / rejected
```

## Security properties

- **Duo API auth**: every Duo endpoint (except ping) requires a valid
  HMAC-SHA512 signature and a timestamp within a 5-minute window. Authelia's
  Duo Basic signature has no nonce, so a captured signed request can be
  replayed within that window; use TLS and restrict network access. The
  legacy nonce-based format additionally rejects reused nonces.
- **Per-device secrets**: each enrolled device gets its own random secret at
  enrollment (shown once, stored only as a SHA-256 hash). Approve/deny requires
  the target device's secret, and a device may only decide transactions pushed
  to *it*. Device listing and revocation require an enrolled device's secret.
  An enrolled device may
  list and revoke other devices belonging to the same username, but cannot
  manage another user's devices. A leaked secret can approve logins sent to
  that device and revoke that user's devices; revoke the compromised device
  from another enrolled device.
- **Enrollment codes**: enrollment is not open to the internet. An operator
  (or a script) mints a short-lived, single-use, username-bound code via
  `POST /api/enroll-code` with the shared `ENROLL_TOKEN`; the user redeems
  that code at `/enroll`. Codes expire after 10 minutes, can only be used
  once, and are bound to the username they were issued for — a leaked or
  guessed code cannot be used to enroll a device for a different account.
- **2-minute window**: decisions must arrive within the transaction window.
- **TLS required in production**: Authelia's Duo client refuses plain HTTP in
  non-dev builds. Terminate TLS at your reverse proxy (or set `TLS_CERT` /
  `TLS_KEY`) and make sure the certificate is valid for `DUO_HOSTNAME`.
- **Duo API is internal-only**: set `DUO_API_TRUSTED_PROXIES` to a
  comma-separated list of IPs/CIDRs allowed to call `/auth/v2/*` and
  `/tokens/v2/*` (e.g. the Docker bridge subnet, or your reverse proxy's
  internal address). Requests to those paths from anywhere else get a 403,
  even if the instance is also exposed publicly for the portal.
- The shared `ENROLL_TOKEN` is only used to mint enrollment codes; it never
  appears in the enrollment form and is not needed by end users. If you need
  stronger isolation, put the portal behind your own IdP or a VPN.

## Setup

```bash
npm install
npm run genkeys        # prints VAPID_PUBLIC_KEY / VAPID_PRIVATE_KEY
```

Create a `.env` (or `config.json`) with:

```bash
PORT=8200
DUO_HOSTNAME=duo-shim.local        # hostname Authelia will call
DUO_INTEGRATION_KEY=<random string>
DUO_SECRET_KEY=<random string>     # keep secret; shared with Authelia
ENROLL_TOKEN=<long random string>
VAPID_PUBLIC_KEY=<from genkeys>
VAPID_PRIVATE_KEY=<from genkeys>
VAPID_SUBJECT=mailto:you@example.com
# Optional: restrict the Duo API to internal callers (recommended when the
# portal is also exposed publicly). Comma-separated IPs or CIDRs.
DUO_API_TRUSTED_PROXIES=172.16.0.0/12,127.0.0.1
```

### Auto-generating secrets

Instead of generating values by hand, set `GENERATE_SECRETS=true` and start
the app. Any secret that is not already provided (via env or `config.json`)
is generated on first boot, printed to the log once, and saved to the config
file (`CONFIG_FILE`, default `./config.json`; the Docker image defaults it to
`/data/config.json`). Existing values are never overwritten — regenerating
VAPID keys would break enrolled devices.

```bash
GENERATE_SECRETS=true npm start
```

> Note: in Docker, make sure the config file lives on a persistent volume
> (the image already defaults `CONFIG_FILE=/data/config.json`), otherwise
> new secrets are generated on every container recreation.

Run:

```bash
npm run dev          # development (tsx watch)
npm run build && npm start
```

## Authelia configuration

```yaml
duo_api:
  hostname: duo-shim.local
  integration_key: <DUO_INTEGRATION_KEY>
  secret_key: <DUO_SECRET_KEY>
  enable_self_enrollment: false
```

`duo-shim.local` must resolve to the shim (e.g. via Docker network,
`extra_hosts`, or your DNS) and must serve valid TLS for that name.

## Device enrollment

1. An operator mints a one-time enrollment code for the user. With a `.env`
   containing `ENROLL_TOKEN` (and optionally `SHIM_BASE_URL`):

   ```bash
   make enroll-code USERNAME=alice
   # or: npm run enroll-code -- alice --base-url https://<shim-host>
   ```

   Or call the API directly:

   ```bash
   curl -s https://<shim-host>/api/enroll-code \
     -H 'content-type: application/json' \
     -d '{"username":"alice","token":"<ENROLL_TOKEN>"}'
   # -> {"code":"AbC123..."}   (valid 10 minutes, single use)
   ```

   The `make`/npm script prints the ready-to-open enroll URL.

2. The user opens `https://<shim-host>/enroll`, enters their Authelia
   username, a device name, and the code, and grants notification permission.
3. The browser subscribes to the push service; the device appears in the
   Authelia 2FA device picker on next login.

Devices can be renamed later from the enroll page ("My devices"): edit the
name and press Rename. The new name shows in Authelia's device picker on the
next login.

All of a username's devices can be managed from any browser: enter the
username and any enrolled device's secret (the one shown once at that
device's enrollment) in the "Device secret" field and press Load. On the
device you enrolled with, this happens automatically.

On Android the notification arrives as a system notification with
Approve/Deny actions. On iOS the site must be added to the Home Screen
(PWA) for push to work.

After updating the shim, open the portal once in the enrolled browser to
update its service worker and persist the existing device credentials.
Notification actions then work even after the worker restarts with no
portal tab open. Clicking the notification body opens the portal; it does
not approve or deny the login.

If a decision fails, the worker displays an error notification rather than
silently discarding it. The portal and `/api/*` must be accessible before
Authelia second-factor authentication completes: exclude this hostname
from an Authelia forward-auth requirement at your reverse proxy to avoid
a circular login dependency. The approval endpoint still requires the
target device's secret.

### Troubleshooting an approval that does not finish login

The Authelia message `Starting Duo Auth attempt` only confirms that Authelia
started the request. Check the **duo-shim container logs** for the same attempt:

```bash
docker compose logs --since 5m duo-shim
```

Follow the shared `txid` through `Duo push started`, `Duo push accepted by push
service`, `Push decision processed`, `Duo push completed`, and `Duo auth response
sent`. Push-service acceptance does not confirm delivery to the browser.
`Push decision rejected` includes the rejection reason without logging the
device secret. If no decision entry appears, the request has not reached the
shim's approval handler. `Duo auth connection closed before response` indicates
that Authelia or an intervening proxy disconnected before the response finished.
Transactions are in-memory, so all requests for an attempt must reach the same
shim process, without a restart between push and approval.

## Docker

A prebuilt image is published to GitHub Container Registry on every push to
`main` (and on `v*` tags):

```bash
docker pull ghcr.io/phyzical/authelia-push:latest
```

Run it with the bundled compose file (edit the environment values first):

```bash
docker compose up -d
```

The compose file binds the shim to `127.0.0.1:8200`; put your reverse proxy
(Traefik/Caddy/nginx) in front with TLS for `DUO_HOSTNAME`. To build locally
instead of pulling, uncomment the `build: .` line in `docker-compose.yml`.

## Tests

```bash
npm test
```

Covers Duo request signing, header parsing (including commas in dates),
replay/nonce rejection, preauth device listing, the blocking auth flow with
approve/deny, per-device secret enforcement, and the enrollment-code flow.

## Limitations

- No OTP/passcode support (push only) — Authelia is configured for push-only
  anyway (`PossibleMethods = [Push]`).
- The JSON-file store is fine for a handful of users; swap in SQLite/Postgres
  if you scale.
- Transactions are in-memory; a restart drops pending approvals (users just
  retry their login).
- Enrollment codes must be minted by an operator (or a script with the
  `ENROLL_TOKEN`). If you want fully automated enrollment, wire
  `/api/enroll-code` into your provisioning flow or put the portal behind
  your IdP.