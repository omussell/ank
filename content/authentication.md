# Authentication

Each company runs its own [Authelia](https://www.authelia.com/) instance and NGINX reverse proxy in front of its ANK server. The proxy performs [forward authentication](https://www.authelia.com/integration/proxies/nginx/) with NGINX `auth_request`: every request is checked against Authelia before it reaches the ANK server.

The model is email-like: each company's ANK server is its mail server. Inbound delivery (`POST /messages`) is open — an Authelia `bypass` rule lets anyone drop encrypted mail for a registered recipient without an account — while mailbox reads and registration require Authelia. Authentication happens at the proxy layer, but the ANK server also enforces per-user mailbox isolation on reads using the authenticated identity (see below). KT servers stay public directories (their security model is key pinning, not user auth) and are also served unauthenticated through the proxy (`/keys`, `/key`).

## Ports

| Service                  | company1 | company2 |
| ------------------------ | -------- | -------- |
| ANK server (direct)      | 8000     | 9000     |
| KT server (direct)       | 8001     | 9001     |
| Protected app (NGINX)    | 8443     | 9443     |
| Authelia portal          | 9091     | 9092     |

Everything is reached over `https://127.0.0.1:<port>`. Authelia requires cookie domains to contain a period or be an IP address, so bare `localhost` is not usable as the session cookie domain; `127.0.0.1` is.

## Users and authorization

Users live in per-company YAML files (`authelia/<company>/users_database.yml`, file backend) and all share the test password `ank-test-password`:

| Company  | User  | Groups           | Access            |
| -------- | ----- | ---------------- | ----------------- |
| company1 | alice | company1-users   | allowed           |
| company1 | eve   | company1-users   | allowed           |
| company2 | bob   | company2-users   | allowed           |

Access control defaults to deny. Each company has two rules on the `127.0.0.1` cookie domain: a `bypass` for `POST /messages` (open inbound delivery) and a `two_factor` rule for the company's users group covering everything else — every protected route requires password plus a second factor (TOTP, enabled by default). The two Authelia instances are fully separate: accounts, sessions (distinct cookie names `authelia_session_c1` / `authelia_session_c2`), and groups do not cross companies.

## Flow

1. Unauthenticated request to the protected port → `302` to the Authelia portal with an `rd` return URL.
2. Login at the portal → session cookie set for `127.0.0.1` (HttpOnly, Secure, SameSite=Lax).
3. Authenticated request → NGINX subrequest to Authelia's `/api/authz/auth-request`; on success the request is proxied to the ANK server with `Remote-User` / `Remote-Groups` / `Remote-Email` headers injected.
4. Authenticated but not in the company's users group → `403` at the proxy.

### Per-user mailbox isolation

Authelia authorizes *access to the service*; the ANK server enforces *whose mailbox*: `GET /messages/{hash}` only returns messages when `blake3(Remote-Email)` equals `{hash}` (`401` without the header, `403` on mismatch). Alice and Eve are both valid company1 users, but Eve requesting Alice's hash gets `403`. Behind the proxy the header is Authelia's (NGINX overwrites anything a client sends); on the direct ports the CLI sends its own email, so the check holds on both paths.

```bash
# Unauthenticated: redirect to the portal
curl -sk -o /dev/null -w '%{http_code} %{redirect_url}\n' https://127.0.0.1:8443/users/x

# Log in, then call the ANK API through the proxy
curl -sk -c /tmp/jar -o /dev/null -X POST https://127.0.0.1:9091/api/firstfactor \
  -H 'Content-Type: application/json' \
  -d '{"username":"alice","password":"ank-test-password","keepMeSignedIn":true}'
curl -sk -b /tmp/jar https://127.0.0.1:8443/users/<email_hash>
```

### CLI login

The ANK CLI logs in against the same portal API (`POST /api/firstfactor`, username derived from the config email, prompted for, or passed with `--username`) and stores the session cookie per company and user:

```bash
ank -config ~/.ank/config.json login   # username taken from the config email
ank login                              # prompts for Username when no config email
ank login --username alice --password ank-test-password   # non-interactive
ank -config ~/.ank/config.json read    # cookie attached automatically
```

Sessions live in `~/.ank/sessions/<domain>/<username>.json`. `~/.ank/domains.json` points each domain at the protected app (`server`: `https://127.0.0.1:8443` / `:9443`), the Authelia portal (`authelia`), and the public KT (`kt`). Redirects are not followed — a `302`/`401` becomes "not authenticated — run: ank login", `403` becomes "access denied by authorization policy".

### Second factor (TOTP)

The access policy is `two_factor`, so accounts with TOTP enrolled must complete the second factor; the CLI does this itself after the password step (it probes `GET /api/secondfactor/totp` and, when enrolled, submits a code via `POST /api/secondfactor/totp`):

```bash
ank login --username alice --password ank-test-password            # prompts for the TOTP code
ank login --username alice --password ank-test-password --totp 123456   # non-interactive
```

Enrollment happens at the portal (QR code) or from the CLI. Authelia requires an *elevated* session for enrollment, which itself needs a one-time code delivered to the user's identity channel (in this stack, the filesystem notifier writes it to `authelia/<company>/data/notification.txt`):

```bash
ank enroll-totp --username alice            # prints base32 secret + otpauth URL; prompts for the identity code
ank enroll-totp --otc CODE                  # identity code from the email/notification
ank enroll-verify --code 123456             # confirms the pending registration with an authenticator code
```

Codes rotate every 30s and cannot be reused (Authelia's reuse policy), so the integration test computes them with the `ank/bin/totp` helper (`cd ank && go build -o bin/totp ./cmd/totp`, stdlib-only RFC 6238) — the registration code is burned, and login uses the next step's code. Accounts without any second factor enrolled cannot pass the `two_factor` policy; enroll before first login (the portal forces the flow interactively).

## TLS and local state

- Certificates are generated with [mkcert](https://mkcert.dev/) for `localhost`, `127.0.0.1`, `::1` into `certs/` (gitignored) and used by both NGINX and Authelia (`server.tls`). Run `mkcert -install` once so browsers trust the local CA.
- Authelia state (SQLite database, notification file) lives in `authelia/<company>/data/` (gitignored). Sessions are in-memory; restarting Authelia logs everyone out.
- All secrets in `authelia/<company>/configuration.yml` (session, JWT, storage encryption) are throwaway dev values.
- The ANK CLI authenticates via `ank login` (above); the integration test exercises the full proxy path: it creates temporary Authelia accounts for its `itest-*` identities, enrolls their TOTP through the API (identity code read from the notifier file), logs in non-interactively (`--username`/`--password`/`--totp`), and removes the accounts afterwards. It requires `mkcert -install`, since the CLI verifies the proxy certificate.