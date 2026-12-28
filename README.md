# ANK

<img src="logo.svg" alt="ank" width="120">

Ank, named after ankylosaurus, armoured dinosaur

End-to-end encrypted messaging

This was/is an ambitious attempt to create a secure messaging service akin to Whatsapp. It intends to use ideas like DANE for storing PKI certificates and takes ideas from Certificate Transparency and applies them to user keys.

It would start small and be based on HTTP requests only so that a CLI/TUI/GUI could be created later.

## How it works

Each domain runs two services:

- **ANK server** (sqlite): `users(email_hash)` and `messages(recipient_hash, ciphertext, created_at)`. No plaintext emails and no sender identity — only `blake3` hashes and ciphertext.
- **Key transparency (KT) server** (sqlite): a `blake3(email) -> public_key` directory of X25519 public keys, kept as an append-only log (every publication/revocation is an immutable record) with a signed hash-chain head that independent auditors can verify publicly.

The client (`ank` CLI) assumes one user per config file. By default it uses `~/.ank/config.json` (email address plus key material); a `-config PATH` flag selects a different config file, which is how multiple clients are run at the same time. Domain endpoints come from `~/.ank/domains.json`, mapping each domain to its `{server, kt}` URLs (a stand-in for the target DNS A records).

All identifiers are `blake3(email)`. A message is a sealed envelope `{from, sender_pub, body}`, encrypted to the recipient's KT-published public key with HPKE (DHKEM-X25519 + HKDF-SHA256 + ChaCha20-Poly1305), context-bound to the recipient's email hash. On read, the recipient decrypts and compares the envelope's `sender_pub` against the sender domain's KT entry — whose ed25519 signature is verified against a pinned KT key — printing `(verified)` or `(unverified)`. This proves the key is the one published, not private-key possession.

## Example: alice@company1.com sends to bob@company2.org

Start the stack (company1.com on :8000/:8001, company2.org on :9000/:9001):

```bash
podman-compose build
podman-compose up -d
```

Point the client at it — `~/.ank/domains.json`:

```json
{
  "company1.com": {"server": "http://localhost:8000", "kt": "http://localhost:8001"},
  "company2.org": {"server": "http://localhost:9000", "kt": "http://localhost:9001"}
}
```

Build the client, then register both users (one config file each) and send:

```bash
cd ank && go build -o bin/ank ./client && cd ..

ank/bin/ank -config run/alice.json register alice@company1.com
ank/bin/ank -config run/bob.json register bob@company2.org

ank/bin/ank -config run/alice.json send --to bob@company2.org --message "hey bob"
ank/bin/ank -config run/bob.json read
```

Output:

```
[2026-12-21T16:04:16Z] alice@company1.com (verified): hey bob
```

## Authentication

Each company also runs its own Authelia + NGINX stack: NGINX forward-authenticates every request to that company's ANK server against its own Authelia instance (separate users, sessions, and groups per company). Protected apps listen on `https://127.0.0.1:8443` (company1) and `https://127.0.0.1:9443` (company2), portals on `:9091`/`:9092`. Test users all share the password `ank-test-password` (alice/eve on company1, bob on company2). The CLI logs in with `ank login` (password + TOTP second factor) and talks to the protected ports; inbound `POST /messages` and the KT routes stay open, and the integration test runs through the same proxy path. Users on the same server cannot read each other's mailboxes: the ANK server scopes `GET /messages/{hash}` to the authenticated `Remote-Email` identity. See [Authentication](https://omussell.github.io/ank/authentication/) for the full setup.

## Web client

Each nginx also serves a browser client at `https://127.0.0.1:8443/app/` (company1) and `:9443/app/` (company2): one static page, no framework, laid out like a mail client — message list on the left, selected message on the right, with Reply and Forward prefilling a compose panel that opens on demand. Replies thread via a `reply_to` envelope field; both the message view and the compose panel render the ancestor chain below the body. Crypto runs in a Go WebAssembly module (`ank/web`) using the same HPKE/blake3/ed25519 primitives as the CLI. Sign in with your Authelia email and password (+TOTP) — the page proxies `/authelia/` to the portal same-origin, so the session cookie lands on the app's origin — then register, rotate, compose, and read; register/rotate and the public key live in an Identity popover, and the signed-in email is remembered across reloads. Key material lives in localStorage (prototype-grade), and KT signature verification pins the KT's own `GET /key` response (trust-on-first-use) rather than an out-of-band `domains.json` pin. Build the module with `cd ank && GOOS=js GOARCH=wasm go build -o ../web/ank.wasm ./web` (`integration-test.sh` builds it if missing); `web/config.js` maps domains to proxy origins, and static assets are served `no-store` so both origins always agree.

## Building

- Go binaries (1.26+): `cd ank && go build ./...` — entry points are `./client`, `./server`, `./key_transparency`.
- Containers: `podman-compose build` — builds `localhost/ank-server` and `localhost/ank-kt` once and reuses them across all four compose services.
- Docs: `doctave build`, then copy `site/` into `docs/` and commit — GitHub Pages serves the built site from `docs/` on main.

## Tests

- Unit: `cd ank && go test ./...` (also `go vet ./...`).
- Integration: with the stack running (`podman-compose up -d`) and `mkcert -install` done, run `./integration-test.sh` — it enrolls TOTP for its test identities, logs in through the Authelia-protected proxy (password + second factor) on both domains, sends in both directions, and checks delivery with `(verified)` plus rejection of unregistered recipients.

## Documentation

<https://omussell.github.io/ank>

## Running opencode in an OpenShell sandbox

This repo can be worked on with [opencode](https://opencode.ai) inside an [OpenShell](https://docs.nvidia.com/openshell/latest/) sandbox: the gateway (Podman driver) runs opencode as a rootless container with default-deny egress. Attach the providers you need (one for opencode's inference endpoint, one for GitHub clones), and add narrow `network_policies` rules for any other host the agent must reach. See the OpenShell docs for creating sandboxes, live policy updates, and logs.


## License

Unlicense
