# authelia-push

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

## Limitations

Read these before you start — the first one can make the whole setup fail.

- **Requires an Authelia `master` build.** The Duo client in an
  extended/stable Authelia version does not work against a self-hosted shim,
  so run `master`. See [Authelia configuration](#authelia-configuration).
- **Push only.** If the user types a passcode instead of tapping the push,
  the request is rejected (`Passcodes are not supported by this shim`).
  Authelia is configured for push-only anyway (`PossibleMethods = [Push]`).
- The JSON-file store is fine for a handful of users; swap in SQLite/Postgres
  if you scale.
- Transactions are in-memory; a restart drops pending approvals (users just
  retry their login).
- Enrollment codes must be minted with the `ENROLL_TOKEN` — by an operator,
  a script, or the enroll page's "Generate my own code" form. If you want
  fully automated enrollment, wire `/api/enroll-code` into your provisioning
  flow or put the portal behind your IdP.

## High-level architecture

```mermaid
flowchart LR
    subgraph Internet
        B[User browser]
    end
    subgraph "Your server"
        RP[Reverse proxy<br/>TLS for public hostnames]
        S[authelia-push]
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
    participant S as authelia-push
    participant U as User browser
    participant P as Push service

    O->>S: POST /api/enroll-code (ENROLL_TOKEN)
    S-->>O: code (10 min TTL, single use, username-bound)
    O->>U: share code (out of band)
    Note over U: or the user mints their own code<br/>at /enroll with the ENROLL_TOKEN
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
    participant S as authelia-push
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
- **Enrollment codes**: enrollment requires a code. An operator (or a script,
  or the enroll page's token form) mints a short-lived, single-use,
  username-bound code via `POST /api/enroll-code` with the shared
  `ENROLL_TOKEN`; the user redeems that code at `/enroll`. Codes expire after
  10 minutes, can only be used once, and are bound to the username they were
  issued for — a leaked or guessed code cannot be used to enroll a device for
  a different account. The `/enroll` page itself is reachable by anyone who
  can reach the portal; the code (or the token) is what gates enrollment.
- **2-minute window**: decisions must arrive within the transaction window.
- **TLS required in production**: Authelia's Duo client refuses plain HTTP in
  non-dev builds. Terminate TLS at your reverse proxy (or set `TLS_CERT` /
  `TLS_KEY`) and make sure the certificate is valid for `DUO_HOSTNAME` and
  trusted by Authelia — see
  [TLS for the Duo hostname](#tls-for-the-duo-hostname).
- **Duo API is internal-only**: set `DUO_API_TRUSTED_PROXIES` to a
  comma-separated list of IPs/CIDRs allowed to call `/auth/v2/*` and
  `/tokens/v2/*` (e.g. the Docker bridge subnet, or your reverse proxy's
  internal address). Requests to those paths from anywhere else get a 403,
  even if the instance is also exposed publicly for the portal. When your
  reverse proxy must bypass forward-auth for those prefixes (see
  [Reverse proxy](#reverse-proxy-bypassing-forward-auth-for-auth-and-tokens)),
  keep this guard on so the bypass does not open the Duo API to the internet.
  The guard runs before the Duo router, so it also applies to correctly
  signed requests arriving from an untrusted address.
- The shared `ENROLL_TOKEN` is only used to mint enrollment codes, and
  `POST /api/enroll-code` is reachable by anyone who can reach the portal —
  the token is the only thing guarding it. The enroll page's "Generate my own
  code" field does not widen that: it calls the same endpoint, and the token
  is never stored in the browser. Anyone who already holds the token could
  mint codes for any username with `curl` regardless, so treat it as an admin
  credential and, if you need stronger isolation, put the portal behind your
  own IdP or a VPN.

## Setup

```bash
npm install
npm run genkeys        # prints VAPID_PUBLIC_KEY / VAPID_PRIVATE_KEY
```

Create a `.env` (or `config.json`) with:

```bash
PORT=8200
DUO_HOSTNAME=authelia-push.local   # hostname Authelia will call
DUO_INTEGRATION_KEY=<random string>
DUO_SECRET_KEY=<random string>     # keep secret; shared with Authelia
ENROLL_TOKEN=<long random string>
VAPID_PUBLIC_KEY=<from genkeys>
VAPID_PRIVATE_KEY=<from genkeys>
VAPID_SUBJECT=mailto:you@example.com
# Optional: restrict the Duo API to internal callers (recommended when the
# portal is also exposed publicly). Comma-separated IPs or CIDRs.
DUO_API_TRUSTED_PROXIES=172.16.0.0/12,127.0.0.1

# Optional
# DATA_FILE=./data/store.json      # where enrolled devices are persisted
# TLS_CERT=/path/to/cert.pem       # serve HTTPS directly instead of via proxy
# TLS_KEY=/path/to/key.pem
# CONFIG_FILE=./config.json        # where GENERATE_SECRETS persists secrets
# SHIM_BASE_URL=https://<host>     # used by `make enroll-code` to build the URL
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

> **Requires an Authelia build from `master`.** The Duo client in an
> extended/stable Authelia version does not work against a self-hosted shim,
> so use `authelia/authelia:master` or build from source. See
> [TLS for the Duo hostname](#tls-for-the-duo-hostname).

```yaml
duo_api:
  hostname: authelia-push.local
  integration_key: <DUO_INTEGRATION_KEY>
  secret_key: <DUO_SECRET_KEY>
  enable_self_enrollment: true
```

Set `enable_self_enrollment: true` to show a "Register device" link on the
Authelia login portal when the user has no enrolled devices. The link points
at the shim's enrollment portal (`/enroll`). With `false`, users without a
device only see "Contact your administrator to register a device".

`authelia-push.local` must resolve to the shim (e.g. via Docker network,
`extra_hosts`, or your DNS) and must serve valid TLS for that name.

### TLS for the Duo hostname

Authelia verifies the certificate it is given for `duo_api.hostname` and there
is no "skip TLS verify" option for the Duo client, so the name must have a
certificate Authelia trusts:

- **Public name** (simplest): point `duo_api.hostname` at a real DNS name in
  front of your reverse proxy and let the proxy terminate Let's Encrypt TLS
  for it. The [reverse proxy section](#reverse-proxy-bypassing-forward-auth-for-auth-and-tokens)
  covers the forward-auth bypass needed on that hostname.
- **Internal-only name** (`authelia-push.local`): the shim can serve TLS itself
  with `TLS_CERT` / `TLS_KEY`, but Authelia must trust the issuing CA. Issue
  the cert from your own CA (or an internal ACME) and mount the CA bundle
  into the Authelia container, or use a mesh/VPN that provides internal TLS.
  A self-signed cert that Authelia does not trust will fail every Duo call
  with a TLS verification error in the Authelia logs.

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

   The enroll page also has a **"Generate my own code"** form, which is just
   a convenience wrapper around the same `curl` call: someone who already
   holds `ENROLL_TOKEN` can paste it there and the page mints a code for the
   username in the form above and fills the code field automatically. The
   token is sent to the server only and is never stored in the browser.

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

Mobile browsers cache `portal.js` and `sw.js` aggressively, and a stale copy
breaks enrollment or approve/deny in ways that are hard to recover from. The
shim therefore serves the portal HTML with `Cache-Control: no-cache` and
references its assets with a `?v=` token derived from their contents
(`/portal.js?v=…`), which `portal.js` also passes to
`navigator.serviceWorker.register`. Any deploy that changes an asset yields a
new URL, so the browser must refetch it; unchanged assets keep their URL and
stay cacheable. If your reverse proxy adds its own caching or long
`Cache-Control` headers for these paths, make sure it honours the shim's
`no-cache` on the HTML — otherwise the cached page keeps pointing at the
previous deploy's asset URLs.

If a decision fails, the worker displays an error notification rather than
silently discarding it. The portal and `/api/*` must be accessible before
Authelia second-factor authentication completes: exclude this hostname
from an Authelia forward-auth requirement at your reverse proxy to avoid
a circular login dependency. The approval endpoint still requires the
target device's secret.

### Reverse proxy: bypassing forward-auth for Duo API endpoints

The shim serves the portal and the Duo API on the same hostname, and the
Duo API calls use these exact paths:

- `GET /auth/v2/ping` — connectivity check; allowing only this may let
  Authelia's startup check pass, but **push logins will not work**.
- `GET /auth/v2/check`, `POST /auth/v2/preauth`, and `POST /auth/v2/auth` —
  required for the Duo authentication flow.
- `POST /auth/v2/log` — Duo API logging endpoint.
- `POST /tokens/v2/mobile_device` — only needed for Authelia self-enrollment.

If your reverse proxy applies an Authelia forward-auth rule to the whole
hostname, those API calls would be redirected to the login page and every
push would fail. Bypass forward-auth for the exact paths you use, and let the
shim's own HMAC signing (plus `DUO_API_TRUSTED_PROXIES`, if set) guard them.
All endpoints except ping require a valid HMAC signature. Restrict their
network access to Authelia where possible; bypassing forward-auth does not
make them private.

- Traefik (label on the router):

  ```yaml
  labels:
    - traefik.http.middlewares.authelia.basicauth(...)  # your forward-auth middleware
    # exclude the exact Duo API endpoints from forward-auth:
    - traefik.http.routers.authelia-push.rule=Host(`push.example.com`) && !Path(`/auth/v2/ping`) && !Path(`/auth/v2/check`) && !Path(`/auth/v2/preauth`) && !Path(`/auth/v2/auth`) && !Path(`/auth/v2/log`) && !Path(`/tokens/v2/mobile_device`)
  ```

  (or attach a second, unauthenticated router/service for those paths)

- Caddy:

  ```caddyfile
  @duoapi path /auth/v2/ping /auth/v2/check /auth/v2/preauth /auth/v2/auth /auth/v2/log /tokens/v2/mobile_device
  handle @duoapi {
      reverse_proxy authelia-push:8200
  }
  handle {
      forward_auth authelia:9091 { ... }
      reverse_proxy authelia-push:8200
  }
  ```

- nginx (full server block, Authelia forward-auth via `auth_request`):

  ```nginx
  server {
      listen 443 ssl;
      server_name push.example.com;

      ssl_certificate     /etc/nginx/certs/push.example.com.crt;
      ssl_certificate_key /etc/nginx/certs/push.example.com.key;

      # Duo API: Authelia calls these directly with an HMAC-signed request.
      # No forward-auth here — it would redirect the API calls to the login
      # page and every push would fail.
      location ~ ^/(auth/v2/(ping|check|preauth|auth|log)|tokens/v2/mobile_device)$ {
          proxy_pass http://127.0.0.1:8200;
          proxy_set_header Host              $host;
          proxy_set_header X-Real-IP         $remote_addr;
          proxy_set_header X-Forwarded-For   $proxy_add_x_forwarded_for;
          proxy_set_header X-Forwarded-Proto $scheme;
      }

      # Portal, service worker, and /api/*: require an authenticated session.
      location / {
          auth_request /_authelia;
          error_page 401 =302 https://auth.example.com/?rd=$scheme://$host$request_uri;

          proxy_pass http://127.0.0.1:8200;
          proxy_set_header Host              $host;
          proxy_set_header X-Real-IP         $remote_addr;
          proxy_set_header X-Forwarded-For   $proxy_add_x_forwarded_for;
          proxy_set_header X-Forwarded-Proto $scheme;
      }

      # Internal endpoint Authelia's forward-auth calls to check the session.
      location = /_authelia {
          internal;
          proxy_pass              http://127.0.0.1:9091/api/verify;
          proxy_pass_request_body off;
          proxy_set_header        Content-Length "";
          proxy_set_header        X-Original-URL $scheme://$host$request_uri;
          proxy_set_header        X-Forwarded-User "";
      }
  }
  ```

- SWAG (LinuxServer.io): save as
  `/config/nginx/proxy-confs/authelia-push.subdomain.conf`. Make sure the SWAG
  container shares a Docker network with `authelia-push`, and adjust the upstream
  name/port if needed:

  ```nginx
  server {
      listen 443 ssl;
      listen [::]:443 ssl;
      server_name push.*;

      include /config/nginx/ssl.conf;
      client_max_body_size 0;

      # SWAG's Authelia server-side setup (includes the internal verify route).
      include /config/nginx/authelia-server.conf;

      # These exact API paths bypass browser forward-auth.
      # Keep /tokens/v2/mobile_device only if self-enrollment is enabled.
      location ~ ^/(auth/v2/(ping|check|preauth|auth|log)|tokens/v2/mobile_device)$ {
          include /config/nginx/proxy.conf;
          resolver 127.0.0.11 valid=30s;
          set $upstream_app authelia-push;
          set $upstream_port 8200;
          set $upstream_proto http;
          proxy_pass $upstream_proto://$upstream_app:$upstream_port;
      }

      # Protect the portal and other non-Duo paths with Authelia.
      location / {
          include /config/nginx/authelia-location.conf;
          include /config/nginx/proxy.conf;
          resolver 127.0.0.11 valid=30s;
          set $upstream_app authelia-push;
          set $upstream_port 8200;
          set $upstream_proto http;
          proxy_pass $upstream_proto://$upstream_app:$upstream_port;
      }
  }
  ```

  In the standalone Nginx example, adjust the Authelia URL in the `error_page`
  redirect and the `/_authelia` upstream to match your setup. For SWAG, make
  sure its `/config/nginx/authelia-server.conf` and
  `/config/nginx/authelia-location.conf` includes are configured for your
  Authelia host. If you run Authelia as a Traefik/Caddy forward-auth plugin
  instead, bypass it for these exact API paths and keep the rest of the site
  behind forward-auth.

These exact path matches avoid bypassing forward-auth for unrelated paths
under `/auth` or `/tokens`. The bypass only skips the *forward-auth* layer;
Authelia's signed API calls still need to reach the shim.

### Troubleshooting an approval that does not finish login

The Authelia message `Starting Duo Auth attempt` only confirms that Authelia
started the request. Check the **authelia-push container logs** for the same attempt:

```bash
docker compose logs --since 5m authelia-push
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

The `authelia-push-data` volume holds both the device store (`/data/store.json`)
and the generated secrets (`/data/config.json`). **Back it up** — losing it
means every enrolled device must re-enroll.

The bundled compose file pins Authelia to `authelia/authelia:latest`, which
does **not** include the Duo second factor. Change it to `master` (or your
own build) as described in [Authelia configuration](#authelia-configuration).

## Tests

```bash
npm test
```

Covers Duo request signing, header parsing (including commas in dates),
replay/nonce rejection, preauth device listing, the blocking auth flow with
approve/deny, per-device secret enforcement, the enrollment-code flow, device
naming and cross-device management in the portal, and the service worker's
approve/deny handling after a worker restart.

