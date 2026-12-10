# Security policy

`hook` is a deliberately sensitive service: it records complete HTTP requests,
including credentials, cookies, bearer tokens, SAML assertions, and personal
data. Treat the host, database volume, backups, and admin listener as
production secrets.

## Reporting a vulnerability

Please use GitHub's **private vulnerability reporting** for this repository
(Security → Report a vulnerability). Do not open a public issue with exploit
details or captured secrets. Include:

- affected version/commit,
- a minimal reproduction,
- impact,
- any suggested fix.

This is a personal troubleshooting tool, not a commercial product; there is no
bug bounty or guaranteed response SLA. Reports will be reviewed as time allows.

## Threat model

### In scope

- The public capture listener is **unauthenticated and intentionally accepts
  anything**. An attacker who can reach it can store requests, fill the
  database up to the retention cap, and cause old data to be deleted. This is
  an accepted design trade-off; use network controls or a WAF in front if the
  endpoint is exposed to the internet.
- `EXCLUDE_IPS` and the admin **Exclusions** page are monitoring-noise filters,
  not access control. They do not authenticate clients and must not be used to
  protect the admin listener.
- The admin listener is the sensitive boundary. It must not be reachable from
  untrusted networks. It uses a web login with server-side sessions, optional
  passkeys, a socket-peer CIDR allowlist, per-session CSRF tokens, security
  headers, and escaped output.
- Captured data is untrusted. Stored XSS, SQL injection, header injection, and
  path traversal are treated as vulnerabilities. The admin app uses
  parameterized queries, `html/template` escaping, strict CSP, and DB-backed
  downloads by numeric ID.
- Reverse-proxy header handling: forwarding headers are ignored unless the
  immediate peer is in `TRUSTED_PROXY_CIDRS`. The admin allowlist checks the
  socket peer only.
- Trusted proxy SSO accepts an upstream identity only when the socket peer is
  in `ADMIN_TRUSTED_CIDRS`, the shared secret matches in constant time, and the
  user is listed in `ADMIN_TRUSTED_USERS`. The proxy must overwrite or strip
  client-supplied identity/secret headers; otherwise the trust boundary is
  broken. With no trusted headers present, the normal login flow applies.
- Destructive actions require an authenticated session and its CSRF token.
  Bearer API tokens are accepted only for metrics/export/events and skip CSRF
  because browsers do not attach bearer tokens automatically.
- The container runs as non-root, drops all capabilities, and Compose mounts a
  read-only root filesystem with a writable `/data` volume.

### Out of scope / accepted risks

- A compromised host, Docker daemon, reverse proxy, or database volume.
- Exposure caused by publishing the admin port or putting it behind a public
  proxy without additional access control.
- A trusted proxy that forwards client-supplied `ADMIN_TRUSTED_HEADER` or
  `ADMIN_TRUSTED_SECRET_HEADER` values instead of replacing them. Hook cannot
  distinguish a forged header from one added by the proxy; configure the proxy
  to strip those headers from inbound requests.
- SSO session lifetime at the proxy. Hook's own session expiry does not end the
  OneGate login, and signing out of hook does not sign out of OneGate.
- Data retention or leakage through **backups**.
- Lack of automatic redaction for secrets in captured traffic.
- No cross-site cookie harvesting. Browser same-origin policy and `HttpOnly`
  prevent it; hook logs cookies only from requests actually sent to it.
- Denial of service against a deliberately open capture endpoint.
- SAML/JWT signatures are not verified; decoded values are informational only.
- Email notifications leave the hook host. The internal SMTP relay, mailbox,
  mailbox retention, and any forwarding rules are outside hook's control.
  Headers/body are not emailed unless explicitly enabled.
- TLS is terminated by the operator's reverse proxy. Running the admin login
  over plaintext HTTP exposes passwords and session cookies to the local
  network. Set `ADMIN_COOKIE_SECURE=auto` and `TRUST_PROXY=true` behind HTTPS.
- Passkeys are bound to the configured RP ID/origin. A mismatch (for example an
  SSH tunnel to `127.0.0.1`) simply disables passkey use; it does not weaken
  password login. Account recovery is limited to the admin password.
- No multi-tenant authorization: one admin credential set controls all data.
- No at-rest encryption. Use encrypted disks/volumes if required.
- GitHub Container Registry package visibility is controlled in GitHub
  settings, outside this codebase.

## Hardening checklist

- [ ] Set a long random `ADMIN_PASSWORD` (or `ADMIN_PASSWORD_FILE`) and a long
      random `ADMIN_API_TOKEN` only if automation needs it.
- [ ] Keep `ADMIN_ALLOWED_CIDRS` as narrow as possible; do not set it empty on a
      public host.
- [ ] Add at least one passkey on the public HTTPS admin origin, test login and
      removal, and keep the password fallback available.
- [ ] Bind the admin port to loopback or a private interface. Use an SSH tunnel
      or VPN for access.
- [ ] If enabling trusted proxy SSO, restrict `ADMIN_TRUSTED_CIDRS` to the
      proxy address, use a random 32+ character `ADMIN_TRUSTED_SECRET`, list
      only the required identities, and make the proxy overwrite both headers
      on every request.
- [ ] Terminate TLS at the reverse proxy, set `TRUST_PROXY=true` only when the
      proxy is trusted, and keep `ADMIN_COOKIE_SECURE=auto` (or `true`).
- [ ] If enabling passkeys, set `WEBAUTHN_RPID` and `WEBAUTHN_ORIGINS` to the
      exact public HTTPS admin origin; test registration and login on that origin.
- [ ] Restrict the admin route at the proxy as well; the container's allowlist
      sees the proxy's private IP, not the original client.
- [ ] Set a conservative `MAX_BODY_BYTES`, `MAX_DB_MB`, and `RETENTION_DAYS`.
- [ ] Do not enable `ALLOW_RESPONSE_OVERRIDES` on a public host unless you
      accept that the capture URL becomes an open redirect.
- [ ] Protect the `/data` volume and any backups; they contain everything that
      was captured.
- [ ] Purge test data and rotate any live tokens/passwords after an SSO
      troubleshooting session.
- [ ] Keep SMTP on a trusted internal relay, leave body/header emailing off by
      default, and apply the mailbox's retention policy to notifications.
- [ ] Review the audit log after shared access or incident response.
- [ ] Keep the image and Go dependencies updated (CI runs `govulncheck`).
- [ ] Pin the container image by digest for production if you need reproducible
      deployments.

## Security-relevant configuration

| Control | Default | Notes |
| --- | --- | --- |
| `ADMIN_PASSWORD` | required | Min 12 chars; startup fails otherwise. |
| `ADMIN_SESSION_TTL` | 12h | Server-side session lifetime. |
| `ADMIN_COOKIE_SECURE` | auto | Secure cookie flag; auto uses TLS / trusted XFP. |
| `ADMIN_LOGIN_MAX_FAILURES` | 10 | Failed attempts per socket peer. |
| `ADMIN_ALLOWED_CIDRS` | loopback/private | Socket peer only. Empty = allow all. |
| `ADMIN_TRUSTED_HEADER` | empty | Enables trusted proxy SSO when set. Must start with `X-`. |
| `ADMIN_TRUSTED_USERS` | empty | Allowed identities from the trusted proxy. |
| `ADMIN_TRUSTED_SECRET` | empty | Min 24 chars; required when trusted SSO is enabled. |
| `ADMIN_TRUSTED_CIDRS` | empty | Proxy source addresses; required when trusted SSO is enabled. |
| `WEBAUTHN_RPID` | empty | Bare hostname; empty disables passkeys. |
| `WEBAUTHN_ORIGINS` | empty | Exact public HTTPS admin origins. |
| `EXCLUDE_IPS` | empty | Env baseline; admin Exclusions adds more. Noise filter only. |
| `CLIENT_AUDIT_INCLUDE_RAW_COOKIES` | false | Raw cookies in automatic report and copied snippet. |
| `SMTP_ENABLED` | false | Email every stored request; queue overflow drops mail. |
| `SMTP_TLS` | auto | Use `starttls` or `none` deliberately for port 25 relays. |
| `SMTP_INCLUDE_HEADERS` | false | Sends captured headers, including cookies/tokens. |
| `SMTP_INCLUDE_BODY` | false | Sends captured body text up to 64 KiB. |
| `TRUST_PROXY` | false | Never trust XFF from arbitrary peers. |
| `ADMIN_API_TOKEN` | empty | Min 24 chars; metrics/export/events only; bypasses CSRF. |
| `ALLOW_RESPONSE_OVERRIDES` | false | Enables open redirects when on. |
| `MAX_BODY_BYTES` | 10 MiB | Truncation is flagged. |
| `MAX_DB_MB` | 5120 | Oldest data is deleted over the cap. |
| `RETENTION_DAYS` | 30 | `0` disables. |
| `ADMIN_BIND_IP` (Compose) | `127.0.0.1` | Host-side admin mapping. |

## Data handling

- The SQLite file is created with mode `0600` inside a `0700` directory.
- Passkeys store the WebAuthn credential public key, transports, and signature
  counter. Biometric data never leaves the authenticator.
- Admin exports contain metadata, notes, tags, and session IDs. Per-request raw
  downloads contain the complete captured request, including secrets.
- The public landing page never displays captured data. It accepts a demo form
  post and automatically sends a browser-context report on load (UA/OS hints,
  screen, timezone, WebGL, storage keys, and JS-visible cookie metadata). Raw
  cookie values are controlled by `CLIENT_AUDIT_INCLUDE_RAW_COOKIES` and are
  off by default. It cannot access cross-site or `HttpOnly` cookies.
  Browser-context reports are tagged `browser-context` and may be
  privacy-sensitive; purge them with the rest of the test data.
- The cookie exposure audit (`/_hook/cookie-audit`) reads `document.cookie` on
  the hook origin and sends only cookie names, lengths, and SHA-256 hashes.
  Raw values are not transmitted. Running the copyable snippet on a customer
  origin requires written authorization and that origin's cooperation; the
  hook page cannot reach it directly.
- The admin UI displays a warning that captured values are sensitive and
  decoded tokens are unverified.
- The cookie security analyzer is admin-only, CSRF-protected, and processes
  pasted `Set-Cookie` headers in memory. It does not persist the raw header
  values; only the findings are rendered in the response.
- The public start page's **Authorized client audit** section is a copyable diagnostic snippet. It
  must be used only on authorized origins. It collects browser/OS metadata and
  JS-visible cookie names; raw values are controlled by
  `CLIENT_AUDIT_INCLUDE_RAW_COOKIES` (default false) and the snippet's explicit
  `INCLUDE_RAW_COOKIES` switch. Reports are tagged `browser-context` and should
  be purged after the assessment.

## Dependency and supply-chain notes

- Pure-Go SQLite (`modernc.org/sqlite`) means no CGO and a static binary.
- CI runs formatting, `go vet`, race-enabled tests, a build, and
  `govulncheck`.
- The container workflow publishes multi-arch images with provenance and SBOM
  attestations to GHCR.
- Dependencies are intentionally minimal; review `go.mod` before adding more.
