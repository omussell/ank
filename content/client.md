# ank client

CLI for one user per config file. Build it with:

```bash
cd ank && go build -o bin/ank ./client
```

## Configuration

Two files, both under `$HOME/.ank`:

- `config.json` — the user's identity: `{"email", "private_key", "public_key"}` (base64 X25519/nacl box keys). Created by `register`. Use `-config PATH` to run multiple users side by side.
- `domains.json` — maps each domain to its endpoints:

```json
{
  "company1.com": {"server": "http://localhost:8000", "kt": "http://localhost:8001", "kt_public_key": "<optional pin>"}
}
```

`kt_public_key` is an optional ed25519 pin (from the KT server's `GET /key`); with a pin, KT entries must verify against it or messages show as `(unverified)`. When the Authelia stack is in use, `server` points at the protected app (`https://127.0.0.1:8443` / `:9443`) and an `authelia` field gives the portal URL; the direct ports still work for local testing.

## Commands

```bash
ank [-config PATH] <command>
```

- `register EMAIL` — generate a keypair if needed, write the config, publish the key to the domain's KT server, and register with the ANK server.
- `login` — authenticate against the company's Authelia portal (username from the config email, prompted when there is none, or passed with `--username`/`--password` for non-interactive use) and store the session cookie at `~/.ank/sessions/<domain>/<username>.json`. Completes the TOTP second factor when the account has one enrolled (`--totp CODE` or prompt). Needed to read or send through the protected ports; the cookie is attached automatically afterwards. See [Authentication](https://omussell.github.io/ank/authentication/).
- `enroll-totp` / `enroll-verify` — enroll a TOTP second factor: generates the secret server-side (after an identity-code challenge), prints it for your authenticator, then confirms with a generated code. See [Authentication](https://omussell.github.io/ank/authentication/#second-factor-totp).
- `send --to EMAIL --message MSG` — look up the recipient's key on their KT server, seal the envelope, and post the ciphertext to their ANK server. Fails if the recipient has no published key.
- `read [-range START,END]` — fetch and decrypt messages. Default shows only the latest; `-range` filters by inclusive ISO days (e.g. `2026-12-20,2026-12-21`). Prints `[timestamp] sender (verified|unverified): body`.
- `whoami` — print the configured email.

## Authentication

The company's ANK server sits behind NGINX + [Authelia](https://www.authelia.com/): requests to the protected ports (`https://127.0.0.1:8443` / `:9443`) are forward-authenticated, and the CLI obtains a session cookie with:

```bash
ank login    # prompts for Username if the config has no email, then password, then TOTP code if enrolled
ank login --username alice --password ...   # non-interactive equivalent
ank login --username alice --password ... --totp 123456   # with the second-factor code
```

The cookie is stored per company and user at `~/.ank/sessions/<domain>/<username>.json` and attached automatically to later requests. A missing/expired session shows as "not authenticated — run: ank login"; a `403` from Authelia (user not in the company's group) or from the ANK server (reading another user's mailbox) shows as "access denied by authorization policy". The integration test exercises this whole path (temporary Authelia accounts, programmatic TOTP enrollment, plus the `--username`/`--password`/`--totp` flags); direct-port usage skips login — the ANK server accepts a `Remote-Email` identity header there. Full setup: [Authentication](https://omussell.github.io/ank/authentication/).

## How a message is protected

The sender wraps `{from, sender_pub, body}` in a sealed envelope (nacl/box) using an ephemeral X25519 key and the recipient's published key. On read, the recipient decrypts, looks up the sender's key on the sender's KT server, and compares it with the envelope's `sender_pub`.

This proves the sender's key is the one published by their domain — it does not prove private-key possession; there is no authentication or message signing yet.