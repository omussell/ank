# Key transparency (KT) server

A directory of `blake3(email)` -> X25519 public keys, so senders can find recipients' keys without learning anything else about users. The directory is an **append-only, publicly auditable log**: every key publication and revocation is an immutable record, and the KT attests a running hash chain with its ed25519 signing key.

## Running

```bash
cd ank && go build -o bin/ank-kt ./key_transparency
bin/ank-kt [PORT]
```

- Port: first CLI arg (default `8001`)
- `ANK_ADDR`: listen address (default `127.0.0.1`)
- `ANK_DB`: sqlite path (default `kt.db`)

The ed25519 signing key is generated on first start and persisted in the `signing_key` table, so pins stay stable across restarts.

## Key history log

Records live in `key_history(seq, email_hash, public_key, issued_at, type, signature)` where `type` is `key` or `revoke`. Nothing is ever updated or deleted: registration and rotation append a `key` record, revocation appends a `revoke` record. The "current" key for a digest is the latest `key` record, and it is revoked iff a later `revoke` record exists (so re-registering after a revocation un-revokes it).

The KT also maintains a signed head in `log_head`, extending a hash chain:

```
head_0 = SHA256("ank-kt-log-genesis-v1")
head_n = SHA256(head_{n-1} || json({"seq","email_hash","public_key","issued_at","type"}))
```

`head_n` is signed as `ed25519.Sign(json({"seq": n, "head": head_n}))`. An independent auditor can fetch `GET /keys/log`, recompute the chain from the served records, and verify it matches the signed head from `GET /keys/head` — detecting any silent rewrite or rollback of history. Each record's own `signature` covers the `ank.KeyStatement` JSON (`key` records) or the same statement with an empty public key (`revoke` records).

> Note: the prototype does not migrate pre-log registrations. A KT database created before the append-only log existed keeps its old `keys` table but starts a fresh, empty `key_history`; prior registrations are simply abandoned and must be re-published.

## Endpoints

### `POST /keys`

Start publishing a user's public key (proof-of-possession step 1 of 2).

```json
{"email": "alice@example.com", "public_key": "<base64 X25519>"}
```

Returns a 32-byte challenge HPKE-sealed to the claimed key. Nothing is stored until `POST /keys/confirm`.

### `POST /keys/confirm`

Proof-of-possession step 2: presents the decrypted challenge, which appends a `key` record to the log. Returns `200` with `{"status": "registered", "email_hash": ..., "seq": ...}`.

### `POST /keys/revoke`

Appends a `revoke` record for the caller's own key. Returns `200` with `{"status": "revoked", "seq": ...}`, or `404` if the digest has never published a key.

### `GET /keys/{digest}`

Look up the current key by email hash:

```json
{"email_hash": "...", "public_key": "...", "signature": "...", "issued_at": "...", "revoked_at": "..."}
```

`404` if the digest has no key record. `revoked_at` is non-empty when a later revocation exists. The signature covers the JSON of `{"email_hash", "public_key", "issued_at"}` (field order as in `ank.KeyStatement`), base64-encoded, verified with the server's ed25519 key.

### `GET /keys/head`

The current signed log head — public, for auditors:

```json
{"seq": 12, "head": "<hex sha256>", "signature": "<base64 ed25519>"}
```

Before any record exists, returns the genesis head with `seq: 0`.

### `GET /keys/log`

The whole append-only log in sequence order. Optional `?from=N` returns records with `seq >= N` (for incremental audit):

```json
{"entries": [{"seq": 1, "email_hash": "...", "public_key": "...", "issued_at": "...", "type": "key", "signature": "..."}]}
```

### `GET /keys/{digest}/history`

A single user's full key history (all `key` and `revoke` records), `404` if unknown:

```json
{"email_hash": "...", "entries": [ ... ]}
```

### `GET /key`

Returns the server's own signing public key (base64 ed25519):

```json
{"public_key": "..."}
```

This is the value clients pin as `kt_public_key` in their `domains.json` to verify KT responses out-of-band.

## Public access

`GET /keys/{digest}`, `GET /keys/head`, `GET /keys/log`, `GET /keys/{digest}/history`, and `GET /key` are public (NGINX serves them without Authelia). The write endpoints (`POST /keys`, `/keys/confirm`, `/keys/revoke`) require an authenticated identity. Note that the log is publicly enumerable: anyone can download all records, and since `blake3(email)` is unsalted they can dictionary-check which addresses exist and when each rotated (see the security review's blake3 finding).