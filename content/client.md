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

`kt_public_key` is an optional ed25519 pin (from the KT server's `GET /key`); with a pin, KT entries must verify against it or messages show as `(unverified)`.

## Commands

```bash
ank [-config PATH] <command>
```

- `register EMAIL` — generate a keypair if needed, write the config, publish the key to the domain's KT server, and register with the ANK server.
- `send --to EMAIL --message MSG` — look up the recipient's key on their KT server, seal the envelope, and post the ciphertext to their ANK server. Fails if the recipient has no published key.
- `read [-range START,END]` — fetch and decrypt messages. Default shows only the latest; `-range` filters by inclusive ISO days (e.g. `2026-12-20,2026-12-21`). Prints `[timestamp] sender (verified|unverified): body`.
- `whoami` — print the configured email.

## How a message is protected

The sender wraps `{from, sender_pub, body}` in a sealed envelope (nacl/box) using an ephemeral X25519 key and the recipient's published key. On read, the recipient decrypts, looks up the sender's key on the sender's KT server, and compares it with the envelope's `sender_pub`.

This proves the sender's key is the one published by their domain — it does not prove private-key possession; there is no authentication or message signing yet.