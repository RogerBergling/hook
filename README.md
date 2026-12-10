# hook

**A big hole that swallows every HTTP request.** `hook` is a self-hosted capture
server for troubleshooting OneGate/SSO flows, HAProxy, webhooks, and anything
else that can speak HTTP. Send it a request and it keeps the method, URL,
headers, cookies, client IP, raw body, parsed forms, uploads, and timing. A
separate internal admin listener lets you search, sort, mark, export, delete,
and purge what was captured.

> **Sensitive by design.** Captured SSO traffic routinely contains passwords,
> session cookies, bearer tokens, SAML assertions, and personal data. There is
> no automatic redaction. Run this on infrastructure you control, terminate
> TLS in front of it, keep the admin listener private, and purge test data when
> you are done.

<img src="docs/hook.svg" alt="hook icon" width="96" height="96">

[![blog.bergling.net](https://img.shields.io/badge/blog-blog.bergling.net-21759b?logo=wordpress&logoColor=white)](https://blog.bergling.net)

## What it does

- Accepts **any method** (`GET`, `POST`, `PUT`, `PATCH`, `DELETE`, `OPTIONS`,
  `HEAD`, `TRACE`, custom verbs) on **any path**.
- Stores the raw body up to `MAX_BODY_BYTES`, plus parsed query parameters,
  URL-encoded forms, multipart fields and file metadata, JSON fields, cookies,
  headers (with duplicates), and a SHA-256 of the captured body.
- Resolves the client IP from `X-Forwarded-For` only when the immediate peer is
  an explicitly trusted proxy.
- Groups requests into sessions by client IP + user agent with an inactivity
  gap.
- Full-text search over method, URL, client IP, headers, fields, cookies, and a
  configurable prefix of each body. Notes and tags are searchable too.
- Admin dashboard with activity chart, top clients, top paths, recent requests,
  storage use, and live capture notifications.
- Request detail with tabs for headers, params, body, decoded JWTs/SAML/Basic
  credentials, curl replay, raw `.http` download, and exact body download.
- Star, note, tag, bulk select, delete, and purge by age, client IP, or
  everything. Admin mutations are recorded in an audit log.
- Automatic retention by age and database size. SQLite WAL, FTS5 trigram
  index, incremental vacuum.
- Two listeners: public capture and authenticated admin.
- Public landing page shows **no captured data** — only usage instructions and
  a harmless test form.
- Container runs as non-root with a read-only root filesystem, dropped
  capabilities, and a persistent `/data` volume.

## Architecture

```
                         TLS / reverse proxy
 Internet / OneGate / Burp          │
                │                   │
                ▼                   ▼
       :8080 public capture    :9090 admin (private)
       any method, any path    Web login + passkeys + CIDR
                │                   │
                └─────────┬─────────┘
                          ▼
                   SQLite (WAL, FTS5)
                        /data/hook.db
```

TLS is intentionally terminated by your reverse proxy. `hook` speaks plain HTTP
on both listeners, matching the intended deployment on a web server with
HAProxy/Caddy/nginx/Traefik in front.

## Quick start

### 1. Configure

```bash
cp .env.example .env
openssl rand -base64 32
# put the generated value in ADMIN_PASSWORD in .env
```

`ADMIN_PASSWORD` is required and must be at least 12 characters. The process
refuses to start without it, rather than exposing an unprotected admin port.

### 2. Run

```bash
docker compose up -d --build
# or, if the GHCR image is already available:
docker compose pull && docker compose up -d
```

By default:

- capture: `http://<server>:8080`
- admin: `http://127.0.0.1:9090` on the host (bound to loopback by Compose)
- data: Docker volume `hook_hook-data`

Open the public page at `http://<server>:8080/` (or your public URL). The old `/_hook/` alias still works.
Reach the admin UI through an SSH tunnel or VPN:

```bash
ssh -L 9090:127.0.0.1:9090 user@your-server
# then open http://127.0.0.1:9090
```

The admin username defaults to `admin`; the password is the value in `.env`.
Use the public HTTPS admin origin if you want to use passkeys; an SSH tunnel to
`127.0.0.1` is password-only unless you configure a local WebAuthn RP ID.

### 3. Send it something

```bash
# Any method, any path
curl -X POST 'http://localhost:8080/onegate/acs' \
  -H 'Content-Type: application/x-www-form-urlencoded' \
  --data-urlencode 'SAMLResponse=PHNhbWw+...'

# Burp Suite webhook / JSON
curl -X POST 'http://localhost:8080/webhook/burp' \
  -H 'Content-Type: application/json' \
  -d '{"tool":"burp","alert":"interesting"}'

# Binary or unknown content type
curl -X PATCH 'http://localhost:8080/whatever?x=1' \
  -H 'X-Debug: yes' --data-binary @payload.bin
```

Every response includes `X-Hook-Request-Id` and `X-Hook-Stored: true`. The
default response is `200` with `ok`; configure `CAPTURE_STATUS`,
`CAPTURE_BODY`, `CAPTURE_CONTENT_TYPE`, and `CAPTURE_LOCATION` if a sender
expects something else. `OPTIONS` defaults to `204` with permissive CORS
headers.

### Landing page and reserved paths

A browser opening `GET /` with no query string gets the public landing page. That
visit is still captured first, but the response is the guide instead of `ok`.
Every other method/path, and any root request with a query string or a
non-HTML `Accept` header, is captured and answered normally. This keeps SSO
callbacks and webhooks on `/` working while giving humans a page at the root.

`/_hook/` and everything below it belongs to the service itself:

| Path | Purpose |
| --- | --- |
| `GET /` | public landing page for browser navigations (also captured) |
| `GET /_hook/` | alias for the landing page (not captured) |
| `GET /_hook/cookie-audit` | cookie exposure audit page (not captured) |
| `GET /_hook/healthz` | public liveness/readiness check |
| `GET /_hook/static/*` | public CSS/JS/favicon |

All other paths are captured, including `/`.

## OneGate / SSO testing

Use the capture URL wherever the flow sends its callback, ACS, redirect URI, or
form post. Examples:

- SAML HTTP-POST ACS: point the SP's ACS URL at `https://hook.example.com/onegate/acs`.
  The admin detail view decodes `SAMLRequest`/`SAMLResponse`, pretty-prints the
  XML, and shows every form field.
- OIDC redirect: register `https://hook.example.com/callback` as the redirect
  URI. The `code`, `state`, cookies, and ambient headers are captured.
- Form fill / login post: post to any path; URL-encoded and multipart fields are
  parsed and searchable.
- JWT tokens in `Authorization: Bearer ...`, form fields, JSON, or body text
  are decoded (header/payload/signature presence) for inspection. **Signatures
  are not verified.**

### Browser cookies: what is and is not possible

The server already logs the incoming `Cookie` header on every request. That is
the reliable way to see cookies for the hook origin, including `HttpOnly`
cookies.

JavaScript on the public page **cannot** read cookies for another domain
(OneGate, the SP, your IdP) because of the browser same-origin policy. It also
cannot read `HttpOnly` cookies at all. The optional checkbox on the demo form
only adds `document.cookie` — non-`HttpOnly` values for the hook origin — and
is user-initiated. Cross-site cookie collection would require a browser
extension, a debugging proxy, or cooperation from the application that owns the
cookie; hook cannot pull those values out of a visitor's browser.

To capture an OneGate session cookie during a test, make the browser send the
request through hook (form post, redirect, or proxy), or export the cookie from
your own browser/devtools and replay it to a hook URL.

The admin request detail always shows the incoming `Cookie` header or states
that no cookie header was sent to that origin. That is the reliable source for
cookies; there is no hidden cookie store.

### Public login form

The upper-right of the public start page has an inline **username / password /
login** form. It posts to the public capture endpoint at `/login`. The username,
password, headers, cookies, and client details are captured and tagged `login`:

```text
/requests?tag=login
```

This is a capture test, not admin authentication and not an account system. It
does not create a user or grant access. The popover says so explicitly. Do not
use real credentials here unless you are authorized to capture them; the admin
login is on the separate private listener.

### Browser context reports

The public start page automatically sends a browser-context report when it
loads. It is not displayed to the visitor; only the authenticated admin can
read it. The report contains what the browser exposes to that page:

- browser and OS hints, including User-Agent Client Hints (`platformVersion`,
  architecture, bitness, model, full version list) where supported
- screen, viewport, pixel ratio, color depth, timezone, languages
- hardware concurrency, device memory, touch points
- WebGL vendor/renderer and media preferences
- storage estimate, local/session storage keys
- `Cookie` names and JavaScript-visible values

The report is stored as a normal request with the `browser-context` tag:
`/requests?tag=browser-context`. Raw JS-visible cookie values are controlled by
`CLIENT_AUDIT_INCLUDE_RAW_COOKIES` (`false` by default) and are never shown on
the public page. The server already records the incoming `Cookie` header on
every request. Cross-origin and `HttpOnly` cookies remain inaccessible to the
page.

If no `browser-context` report appears:

1. Confirm the running container was rebuilt/pulled after the automatic-collection
   change:
   ```bash
   docker compose pull
   docker compose up -d --force-recreate
   ```
2. Hard-refresh the public page once to discard any old cached
   `browser-context.js`; subsequent loads use `Cache-Control: no-cache`.
3. Check **Exclusions** in the admin. If the resolved client IP is excluded, the
   page and its context report are not stored.
4. Open the browser Network panel and confirm `POST /browser-context` returns
   200, or check the console for a JavaScript error.
5. Look at `/requests?tag=browser-context`. The `CLIENT_AUDIT_INCLUDE_RAW_COOKIES`
   setting only adds raw cookie values; it does not enable the automatic report.

### Client audit snippet for authorized origins

The **Authorized client audit** section is on the public start page:
`https://hook.example.com/#client-audit`. It provides a copyable JavaScript
snippet for running on an application you own or are authorized to test. It
reports:

- browser/OS hints and User-Agent Client Hints (including OS/platform version
  where the browser exposes it)
- screen, viewport, timezone, languages
- CPU/memory/touch hints, network, WebGL
- storage estimate and storage keys
- cookie names and value lengths

Raw JS-visible cookie values are controlled by the server setting:

```dotenv
CLIENT_AUDIT_INCLUDE_RAW_COOKIES=false
```

When `true`, both the automatic page-load report and the generated start-page snippet include raw JS-visible cookie values.
The default is `false`; change it only with authorization because raw values can
be live session tokens. The snippet's own `INCLUDE_RAW_COOKIES` constant is still
available for a one-off change. The report is posted to `/browser-context` and
tagged `browser-context` in the admin. JavaScript still cannot read `HttpOnly`
cookies, cookie flags, or another origin's cookies. Use the cookie analyzer for
`Set-Cookie` flags.

The separate **collect & send browser context** button always asks the visitor
with its own “Include raw JS-visible cookie values” checkbox; the server setting
only controls the generated client-audit snippet.

### Cookie security analyzer

Open **Cookie audit** in the admin navigation. Paste `Set-Cookie` response
headers from Burp, DevTools, or your proxy — one header per line. The analyzer
grades the cookie flags that neither a request log nor JavaScript can show:

- missing `HttpOnly`
- missing `Secure`
- missing or weak `SameSite` (including `None` without `Secure`)
- broad `Domain` / narrow `Path`
- long expiry
- `__Host-` / `__Secure-` prefix violations
- session-like cookie names

Each finding includes a severity and a concrete fix. Raw pasted values are used
only for analysis and are not stored in SQLite. This is the correct way to
prove that a customer application is issuing insecure session cookies.

Use this together with the browser context/cookie audit: the browser report
shows which cookies JavaScript can read, while the header analyzer proves the
flags on the `Set-Cookie` response. A request `Cookie` header alone only proves
which cookie values were sent; it does not reveal the attributes.

![Cookie security analyzer](docs/screenshots/cookie-security.png)

### Cookie exposure audit

Open `https://hook.example.com/_hook/cookie-audit`. The page lists every cookie
JavaScript can read on the hook origin, highlights session-like names, and lets
you send a **metadata-only** report: cookie names, value lengths, and SHA-256
hashes. Raw cookie values are shown only in the browser and are never sent to
hook.

To audit a customer application, use the copyable snippet on the page and run it
on the customer's origin (console or a page you host there) with written
authorization. That is the only way to see that origin's non-`HttpOnly` cookies.
Reports are tagged `cookie-audit` and are visible at
`/requests?tag=cookie-audit` in the admin UI.

`HttpOnly` cookies are deliberately invisible to JavaScript. `Secure`,
`SameSite`, `Domain`, `Path`, and expiry cannot be read from `document.cookie`
either; inspect the `Set-Cookie` response headers with Burp or your proxy for
those. The audit proves JavaScript readability, not every cookie flag.

The snippet posts cross-origin to the audit endpoint. Keep
`CORS_ALLOW_ORIGIN=*` or add the customer origin explicitly. Raw values are
intentionally never transmitted; use the browser-only reveal or a
`Set-Cookie`/proxy capture when you need to discuss a specific value.

### Returning a redirect instead of `200`

For flows that expect the callback to bounce somewhere, set a fixed redirect:

```dotenv
CAPTURE_STATUS=302
CAPTURE_LOCATION=https://app.example.test/after-login
```

Or enable per-request overrides (this creates an open redirect on the capture
host, so keep it off in production unless you need it):

```dotenv
ALLOW_RESPONSE_OVERRIDES=true
```

```text
https://hook.example.com/callback?__hook_status=302&__hook_location=https://app.example.test/after-login
```

Only `http`, `https`, and absolute local paths are accepted for redirects.

## Email notifications

`hook` can send an email for every stored request. This is disabled by default.
The intended setup is an internal SMTP relay on port 25:

```dotenv
SMTP_ENABLED=true
SMTP_HOST=smtp.internal.example
SMTP_PORT=25
SMTP_FROM=hook@example.com
SMTP_TO=ops@example.com,oncall@example.com
SMTP_TLS=none
SMTP_ADMIN_URL=https://admin.example.com
```

Delivery is asynchronous, so SMTP latency never blocks the capture response.
If the queue fills, emails are dropped and a warning is logged. Excluded requests
do not generate email.

By default the message contains only metadata: method, URL, client IP, status,
duration, body size, user agent, session, tags, note, request ID, and an optional
admin link. Headers and body are **not** sent unless explicitly enabled:

```dotenv
SMTP_INCLUDE_HEADERS=false
SMTP_INCLUDE_BODY=false
```

Those options can email cookies, authorization headers, SAML assertions, and
form values. Enable them only if that is acceptable for the mailbox and its
retention policy. Body emails are capped at 64 KiB.

`SMTP_TLS` modes:

- `auto` — use STARTTLS when the relay advertises it, otherwise plain
- `starttls` — require STARTTLS
- `none` — plain SMTP, typical for an internal port 25 relay

`SMTP_TLS_INSECURE=true` is available for a self-signed internal certificate,
but should be avoided. SMTP AUTH is optional via `SMTP_USERNAME` /
`SMTP_PASSWORD`; plain auth generally requires TLS or localhost.

## Excluding monitoring systems

Manage exclusions in the admin UI under **Exclusions**: add an IP or CIDR, add a
note, and remove entries later. Changes take effect immediately and are stored
in SQLite. This is the primary way to keep monitoring/probe traffic out of the
capture database.

`EXCLUDE_IPS` remains available as an optional environment baseline. It is
combined with the admin-managed list and is read-only in the GUI:

```dotenv
EXCLUDE_IPS=192.0.2.10,10.0.0.0/8,2001:db8::/32
```

The match is against the **resolved client IP** — the same value shown in the
admin. Excluded requests still receive the normal configured response, but they
produce no database row, session, SSE event, or request ID. The response carries:

```text
X-Hook-Excluded: true
X-Hook-Stored: false
```

Behind a trusted reverse proxy, set `TRUST_PROXY=true` and the appropriate
`TRUSTED_PROXY_CIDRS` so the resolved client IP is correct. This is a noise
filter, not an authentication or access-control mechanism.

![Admin exclusions page](docs/screenshots/admin-exclusions.png)

## Burp Suite webhooks

Configure the Burp extension/webhook URL to any path on the capture listener,
for example `https://hook.example.com/webhook/burp`. JSON, form, multipart, and
arbitrary byte payloads are accepted. The response is configurable and defaults
to `200 ok`, which most webhook senders treat as success.

This service captures HTTP(S) only. It is not a DNS/SMTP Collaborator.

## Reverse proxy

Terminate TLS at your proxy and forward to `127.0.0.1:8080` (or the container
port). If the proxy is the immediate peer, enable trusted forwarding:

```dotenv
TRUST_PROXY=true
TRUSTED_PROXY_CIDRS=127.0.0.0/8,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16
```

### HAProxy

```haproxy
frontend fe_https
    bind *:443 ssl crt /etc/ssl/private/hook.pem
    acl host_hook hdr(host) -i hook.example.com
    use_backend be_hook if host_hook

backend be_hook
    server hook 127.0.0.1:8080
    option forwardfor
    http-request set-header X-Forwarded-Proto https if { ssl_fc }
    http-request set-header X-Forwarded-Host %[req.hdr(Host)]
```

### nginx

```nginx
location / {
    proxy_pass http://127.0.0.1:8080;
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_set_header X-Forwarded-Proto $scheme;
    proxy_set_header X-Forwarded-Host $host;
    client_max_body_size 12m;
}
```

### Admin exposure

Keep port `9090` off the public interface. Compose binds it to `127.0.0.1` by
default. If your reverse proxy is another container, set
`ADMIN_BIND_IP=0.0.0.0` only on an internal Docker network and enforce access at
the proxy. The admin listener also enforces `ADMIN_ALLOWED_CIDRS` against the
**socket peer**; it never trusts `X-Forwarded-For` for that decision. A public
reverse proxy in front of the admin port will therefore appear as a private
proxy IP and pass the allowlist — restrict the route at the proxy as well.

## Admin web login and passkeys

The admin listener no longer uses HTTP Basic authentication. Open the admin URL
in a browser and sign in with `ADMIN_USER` / `ADMIN_PASSWORD`. The server creates
an opaque, `HttpOnly`, `SameSite=Lax` session cookie and stores only its SHA-256
hash in SQLite. Sessions expire after `ADMIN_SESSION_TTL` and are deleted on
logout. Mutations use a per-session CSRF token.

Passkeys (WebAuthn) are optional. Password login remains available as a fallback:

1. Set `WEBAUTHN_RPID` to the bare admin hostname (for example
   `admin.example.com`).
2. Set `WEBAUTHN_ORIGINS` to the exact public admin origin (for example
   `https://admin.example.com`; include a non-default port if used).
3. Terminate TLS at the reverse proxy, set `TRUST_PROXY=true` when the proxy is
   the immediate peer, and restart hook.
4. Sign in with your password, open **Security**, and add a passkey.
5. Sign out and use **Sign in with a passkey** on the login page.

Passkeys are bound to the origin. An SSH tunnel to `http://127.0.0.1:9090`
will not match a public RP ID; use password login for that path, or configure a
local WebAuthn RP ID for local development.

| Login | Passkey management |
| --- | --- |
| ![hook admin login](docs/screenshots/admin-login.png) | ![Passkey management in the security page](docs/screenshots/security-passkeys.png) |

![hook admin dashboard with demo traffic](internal/webui/public/admin-dashboard.png)

*Screenshots use a local demo instance and documentation IP addresses only.*

### Trusted proxy SSO (OneGate)

If an SSO reverse proxy such as OneGate has already authenticated the user, hook
can accept that identity and skip its own login page. This is opt-in and is only
trusted when **all** of these are true:

1. The socket peer is in `ADMIN_TRUSTED_CIDRS`.
2. The request carries the configured user header with a value listed in
   `ADMIN_TRUSTED_USERS`.
3. The request carries the shared-secret header and it matches
   `ADMIN_TRUSTED_SECRET` in constant time.

`ADMIN_ALLOWED_CIDRS` still applies first. Without the trusted headers, the
normal password/passkey login remains available as a fallback.

```dotenv
ADMIN_TRUSTED_HEADER=X-OneGate-User
ADMIN_TRUSTED_USERS=roger@example.com
ADMIN_TRUSTED_SECRET_HEADER=X-Hook-Proxy-Secret
ADMIN_TRUSTED_SECRET=<openssl rand -base64 48>
ADMIN_TRUSTED_CIDRS=192.0.2.10/32
```

Configure OneGate to send both headers on requests forwarded to the admin
listener:

```text
X-OneGate-User: roger@example.com
X-Hook-Proxy-Secret: <same ADMIN_TRUSTED_SECRET>
```

Points to get right:

- `ADMIN_TRUSTED_CIDRS` must contain the **proxy's** source IP, not the client
  IP. For OneGate at `192.168.4.10`, use `192.168.4.10/32`.
- The proxy must strip or overwrite any client-supplied `X-OneGate-User` and
  `X-Hook-Proxy-Secret` headers. Otherwise a client could forge them.
- Hook creates a normal server-side session on the first trusted request. The
  UI hides **sign out** because signing out of hook would not end the OneGate
  session.
- Trusted sessions use CSRF-protected short POST polling for live
  notifications instead of `EventSource`. Some SSO proxies reject same-origin
  GET requests that have no `Origin` header (they see `Origin: null`), which
  breaks SSE; the POST poll avoids that. It must return immediately because
  such proxies can process requests per resource serially, so a long-held
  connection would delay every page load. Normal password sessions still use
  SSE, with an automatic polling fallback if EventSource fails.
- Header names must start with `X-`; the user and secret header names must
  differ.
- If the secret is wrong or the user is not listed, hook returns `403`; it does
  not silently fall back to password login for that request.
- Keep `ADMIN_TRUSTED_SECRET` out of source control and rotate it if the proxy
  configuration is exposed.

## Admin application

- **Dashboard**: totals, 24-hour activity, top clients/paths, storage, retention.
- **Requests**: search, filter by IP/method/status/path/tag/time/star/body,
  sort by newest/oldest/IP/size/duration, paginate, bulk star/delete, export.
- **Request detail**: overview, headers, params, body, decoded tokens, raw,
  notes/tags, replay curl, downloads.
- **Sessions**: IP + user-agent flows, labels, notes, stars, session delete.
- **Security**: current login session, password fallback, add/remove passkeys.
- **Exclusions**: admin-managed IP/CIDR noise filter, applied immediately.
- **Audit log**: admin mutations (star, note, delete, purge, passkey and exclusion changes).
- **Purge**: all data, older than N days, or one client IP, with optional audit
  wipe and typed confirmation.
- **Metrics**: Prometheus text at `/metrics` (authenticated).
- **Health**: `/healthz` and `/readyz` (allowlist applies, no auth).

### API / automation

Set `ADMIN_API_TOKEN` (minimum 24 chars) and use:

```bash
curl -H 'Authorization: Bearer <token>' https://admin.internal/metrics
curl -H 'Authorization: Bearer <token>' 'https://admin.internal/export?format=json&ip=203.0.113.9'
```

Bearer requests skip CSRF and are only accepted for `/metrics`, `/export`, and
`/events`. The admin UI itself uses the browser session from the web login.

## Configuration

All settings are environment variables; see [`.env.example`](.env.example) for
the complete annotated set. The most important:

| Variable | Default | Description |
| --- | --- | --- |
| `ADMIN_PASSWORD` | **required** | Web login password, min 12 chars. `ADMIN_PASSWORD_FILE` is also supported. |
| `ADMIN_USER` | `admin` | Web login username. |
| `ADMIN_SESSION_TTL` | `12h` | Browser session lifetime. |
| `ADMIN_COOKIE_SECURE` | `auto` | `auto`, `true`, or `false` for the session cookie `Secure` flag. |
| `ADMIN_LOGIN_MAX_FAILURES` | `10` | Failed password/passkey attempts per socket peer before throttling. |
| `ADMIN_LOGIN_WINDOW` | `15m` | Failure window for the login limiter. |
| `ADMIN_API_TOKEN` | empty | Optional bearer token for metrics/export/events only. |
| `ADMIN_ALLOWED_CIDRS` | loopback + private | Socket-peer allowlist for the admin listener. Empty = allow all. |
| `ADMIN_TRUSTED_HEADER` | empty | Enables trusted proxy SSO; must start with `X-`. |
| `ADMIN_TRUSTED_USERS` | empty | Comma-separated identities accepted from the proxy. |
| `ADMIN_TRUSTED_SECRET` | empty | Shared secret, min 24 chars; required when SSO is enabled. |
| `ADMIN_TRUSTED_SECRET_HEADER` | `X-Hook-Proxy-Secret` | Header carrying the shared secret. |
| `ADMIN_TRUSTED_CIDRS` | empty | Proxy source addresses; required when SSO is enabled. |
| `WEBAUTHN_RPID` | empty | Bare admin hostname; empty disables passkeys. |
| `WEBAUTHN_RP_NAME` | `hook admin` | Name shown by authenticators. |
| `WEBAUTHN_ORIGINS` | empty | Comma-separated public HTTPS admin origins. |
| `CAPTURE_ADDR` | `:8080` | Public capture listener. |
| `ADMIN_ADDR` | `:9090` | Admin listener. |
| `DB_PATH` | `./data/hook.db` | SQLite path (Compose sets `/data/hook.db`). |
| `MAX_BODY_BYTES` | `10485760` | Captured body cap; larger bodies are truncated and flagged. |
| `MAX_HEADER_BYTES` | `1048576` | HTTP header cap enforced by the server. |
| `PREVIEW_BYTES` | `262144` | Admin body preview cap; full body remains downloadable. |
| `SEARCH_INDEX_BYTES` | `32768` | Body prefix indexed/searchable. |
| `CAPTURE_STATUS` | `200` | Default response after storing. |
| `CAPTURE_BODY` | `ok` | Default response body. |
| `CAPTURE_CONTENT_TYPE` | `text/plain; charset=utf-8` | Default response content type. |
| `CAPTURE_LOCATION` | empty | Optional fixed redirect for every capture. |
| `CAPTURE_OPTIONS_STATUS` | `204` | Response to `OPTIONS`. |
| `ALLOW_RESPONSE_OVERRIDES` | `false` | Allow `__hook_*` query overrides. |
| `CORS_ALLOW_ORIGIN` | `*` | CORS origin or comma-separated list; empty disables. |
| `CLIENT_AUDIT_INCLUDE_RAW_COOKIES` | `false` | Raw cookies in the automatic browser-context report and client-audit snippet. |
| `EXCLUDE_IPS` | empty | Optional read-only baseline; admin Exclusions adds more. |
| `SMTP_ENABLED` | `false` | Send an email for every stored request. |
| `SMTP_HOST` / `SMTP_PORT` | empty / `25` | Internal SMTP relay. |
| `SMTP_FROM` / `SMTP_TO` | empty | Sender and comma-separated recipients. |
| `SMTP_TLS` | `auto` | `auto`, `starttls`, or `none`. |
| `SMTP_INCLUDE_HEADERS` | `false` | Email captured headers (sensitive). |
| `SMTP_INCLUDE_BODY` | `false` | Email body text up to 64 KiB (sensitive). |
| `SMTP_ADMIN_URL` | empty | Admin base URL for request links. |
| `TRUST_PROXY` | `false` | Honor forwarding headers from trusted peers. |
| `TRUSTED_PROXY_CIDRS` | loopback + private | Peers allowed to supply forwarding headers. |
| `RETENTION_DAYS` | `30` | Age retention; `0` disables. |
| `MAX_DB_MB` | `5120` | Live database cap; `0` disables. |
| `RETENTION_INTERVAL` | `10m` | Janitor cadence. |
| `SESSION_GAP` | `30m` | Inactivity gap for session grouping. |
| `READ_HEADER_TIMEOUT` | `10s` | Slowloris protection. |
| `READ_TIMEOUT` | `60s` | Full request read deadline. |
| `WRITE_TIMEOUT` | `60s` | Capture response deadline. |
| `IDLE_TIMEOUT` | `120s` | Keep-alive idle deadline. |
| `SHUTDOWN_TIMEOUT` | `15s` | Graceful shutdown budget. |
| `MAX_ADMIN_BODY_BYTES` | `1048576` | Admin form body cap. |
| `LOG_LEVEL` | `info` | `debug`, `info`, `warn`, or `error`. |

## Security model

- The public capture listener is **open by design**. Anyone who can reach it
  can store requests until the retention cap removes old data. Protect it with
  network policy/WAF/rate limiting if it is internet-facing, and keep the
  database cap conservative.
- The admin listener uses a web login with a constant-time password check,
  server-side sessions (only token hashes stored), optional passkeys, a
  socket-peer CIDR allowlist, per-session CSRF tokens, same-origin form posts,
  strict security headers, and a restrictive CSP. Use TLS in front of it or
  access it over a tunnel.
- All captured values are untrusted and HTML-escaped by `html/template`.
  Captured scripts are never executed in the admin UI.
- The SQLite file is created `0600` in a `0700` directory. Volume/disk
  encryption is your responsibility.
- There is no automatic redaction of `Authorization`, `Cookie`, SAML, or form
  values. Purge test data and rotate any live tokens afterward.
- SAML/JWT displays are **decoded, not verified**. Do not treat them as proof of
  identity.
- The container runs as UID `10001`, has no Linux capabilities, and uses a
  read-only root filesystem in Compose.

See [`SECURITY.md`](SECURITY.md) for the threat model and reporting guidance.

## Data, retention, and backups

- SQLite with WAL, `synchronous=NORMAL`, FTS5 trigram search, incremental
  auto-vacuum.
- Default retention: 30 days and a 5 GiB live database cap. Oldest requests are
  deleted first when over the cap. Both rules are configurable.
- Manual purge supports all data, older than N days, and a single client IP.
  Sessions and the search index are updated automatically.
- Admin **export** (`/export?format=json|csv`) streams request metadata, notes,
  tags, and session IDs; it does not embed bodies. Use the per-request raw/body
  downloads for exact payloads.
- For a full database backup, stop the container and copy the volume, or use
  `sqlite3 /data/hook.db ".backup '/backup/hook.db'"` from an image that
  includes the SQLite CLI. Backups contain the same sensitive data.

## Image builds (GHCR)

`.github/workflows/container.yml` builds multi-architecture images
(`linux/amd64`, `linux/arm64`) and pushes:

- `latest` on `main`
- `sha-<short>` on every main push
- semver tags for `v*` tags
- build provenance and SBOM

Image: `ghcr.io/rogerbergling/hook`.

GitHub Container Registry packages from a new repository may default to
**private**. If you want a public image, change the package visibility in the
repository's package settings (or use GitHub Actions with an appropriate
token). Pulling a private image on the server requires
`docker login ghcr.io -u <user> --password-stdin`.

## Development

Requires Go 1.27.4+.

```bash
make test          # go test ./...
make race          # go test -race ./...
make vet           # go vet ./...
make build         # bin/hook
```

Run locally:

```bash
export ADMIN_PASSWORD='local-dev-password-123'
export DB_PATH=/tmp/hook.db
export ADMIN_ALLOWED_CIDRS=127.0.0.0/8
go run .
# public:  http://localhost:8080/  (guide at /; capture anywhere)
# admin:   http://localhost:9090/  (admin / local-dev-password-123)
```

Project layout:

```
main.go                     startup, listeners, retention loop
internal/config             environment parsing and validation
internal/store              SQLite schema, requests, sessions, audit, retention
internal/capture            public capture handler, parsers, landing page
internal/admin              auth, dashboard, list/detail, purge, export, SSE
internal/events             in-process live-update hub
internal/webui              embedded templates and static assets
```

## Limitations

- No TLS listener; use a reverse proxy.
- Captures HTTP requests only — not DNS, SMTP, WebSocket frames, or upstream
  responses. A WebSocket upgrade is captured as an HTTP request.
- Bodies are capped and may be truncated; the truncation flag is shown.
- Search indexes a configurable prefix of large bodies, not necessarily every
  byte; the raw body is still stored and downloadable.
- There is no multi-user account system. The admin listener has one set of
  credentials and optionally one bearer token.
- No automatic redaction or encryption at rest.
