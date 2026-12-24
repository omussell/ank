# Key transparency (KT) server

A directory of `blake3(email)` -> X25519 public keys, so senders can find recipients' keys without learning anything else about users. Every entry is signed by the KT server's ed25519 signing key.

## Running

```bash
cd ank && go build -o bin/ank-kt ./key_transparency
bin/ank-kt [PORT]
```

- Port: first CLI arg (default `8001`)
- `ANK_ADDR`: listen address (default `127.0.0.1`)
- `ANK_DB`: sqlite path (default `kt.db`)

The ed25519 signing key is generated on first start and persisted in the `signing_key` table, so pins stay stable across restarts.

## Endpoints

### `POST /keys`

Publish (or replace) a user's public key.

```json
{"email": "alice@example.com", "public_key": "<base64 X25519>"}
```

The server hashes the email, signs a statement, and stores it. Re-registering overwrites the previous key. Returns `200` with `{"status": "registered", "email_hash": ...}`.

### `GET /keys/{digest}`

Look up a key by email hash:

```json
{"email_hash": "...", "public_key": "...", "signature": "...", "issued_at": "..."}
```

`404` if unknown. The signature covers the JSON of `{"email_hash", "public_key", "issued_at"}` (field order as in `ank.KeyStatement`), base64-encoded, verified with the server's ed25519 key.

### `GET /key`

Returns the server's own signing public key (base64 ed25519):

```json
{"public_key": "..."}
```

This is the value clients pin as `kt_public_key` in their `domains.json` to verify KT responses out-of-band.