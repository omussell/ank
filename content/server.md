# ANK server

Stores users and encrypted messages. It never sees plaintext or sender identity: users are `blake3(email)` hashes and messages are opaque ciphertext blobs.

## Running

```bash
cd ank && go build -o bin/ank-server ./server
bin/ank-server [PORT]
```

- Port: first CLI arg (default `8000`)
- `ANK_ADDR`: listen address (default `127.0.0.1`)
- `ANK_DB`: sqlite path (default `ank.db`)

## Endpoints

### `POST /users`

Register a user by hash.

```json
{"email_hash": "<hex blake3 of email>"}
```

Returns `201` with `{"status": "created", "email_hash": ...}`; `409` if the user already exists; `400` on bad JSON.

### `GET /users/{hash}`

Check whether a user exists. Returns `200` with `{"email_hash": ...}` or `404`.

### `POST /messages`

Store a message for a recipient.

```json
{"recipient_hash": "<hex blake3>", "ciphertext": "<base64>"}
```

Returns `201` with `{"status": "stored"}`, or `404` if the recipient is not registered.

### `GET /messages/{hash}`

List messages for a recipient in insertion order:

```json
[{"ciphertext": "<base64>", "created_at": "..."}]
```

Returns an empty array if there are none.