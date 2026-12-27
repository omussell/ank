# Security & Privacy Review

Review of the current implementation (client, server, KT, nginx/Authelia stack), roughly by severity. Statuses updated after the hardening pass: KT registration vouched by Authelia and gated by proof-of-possession, client crypto hardened (fail-closed pin, low-order rejection), manual key revocation added. Every finding now carries a status; accepted/deferred items record their rationale.

## High

1. **KT key substitution / squatting** — `POST /keys` (key_transparency/main.go:109) is unauthenticated, accepts any `{email, public_key}`, and overwrites existing entries (`ON CONFLICT DO UPDATE`, :119). No proof-of-possession of the private key, no email-ownership proof. Anyone can pre-register or re-register `bob@company2.org` with their own key and receive all his mail. The client pin defeats a *forged* KT, not a *compromised/malicious* KT signing attacker keys with its real signing key — and senders have no TOFU cache, so recipient-key swaps are invisible (read-side verification only catches sender impersonation). Fix: PoP challenge at registration, client-side key-change warnings, ideally an append-only log with signed consistency proofs.

   **Status: mitigated.** Registration is a two-step proof-of-possession: `POST /keys` returns a 32-byte challenge HPKE-sealed to the claimed key (derived statelessly from the KT signing key via HKDF), and the key is stored and signed only when `POST /keys/confirm` presents the decrypted proof. All three KT write endpoints (`/keys`, `/keys/confirm`, `/keys/revoke`) require Authelia (nginx regex location) and the KT server itself enforces `Remote-Email` == body email (401/403), so substitution now needs both the claimed private key and a matching authenticated identity. The KT is now an **append-only log** (`key_history`: every publication/revocation is an immutable record) with a signed hash-chain head (`log_head`), publicly auditable via `GET /keys/head`, `/keys/log`, and `/keys/{digest}/history` — an independent auditor can detect silent rewrites or rollbacks of history. Residual: this does not stop the legitimate owner (or a compromised account) from legitimately signing a key change, and there are still no client-side key-change warnings (deferred); detection relies on an auditor comparing against a previously saved head.

2. **Mailbox isolation is proxy-only** — the server blindly trusts `Remote-Email` (server/main.go:108-116), and compose publishes the raw server ports (`"8000:8000"`, `"9000:9000"`). Anyone reaching those ports reads any mailbox by setting the header. Defense-in-depth: server should authenticate the proxy's assertion (signed header/mTLS), or the ports shouldn't be published.

   **Status: accepted.** Production deployment assumes a strict firewall (only NGINX→ank reachable), TLS with trusted certificates, and hardened hosts (SELinux / strict container policies). The trust model is then "NGINX + Authelia are correct and uncompromised" — standard for reverse-auth architectures; server-side assertion signing adds little against an attacker who already controls the host. Regression tests in `integration-test.sh` verify every ank route bounces unauthenticated requests except documented bypasses.

3. **Open inbound delivery** — `POST /messages` bypasses Authelia by design, with no rate limiting, no sender registration check, and recipient hashes are enumerable (see #4). Trivial spam/storage-DoS vector against any user.

   **Status: accepted.** Open inbound delivery is intentional (SMTP-like); rate limiting is handled upstream by a load balancer/WAF. The sender check referenced here is the recipient-side `(verified)`/`(unverified)` label at read time, not a delivery gate — anonymous senders are a design tradeoff, so low-volume targeted spam can only be labeled, not filtered server-side.

## Medium

4. **`blake3(email)` is a fast, unsalted hash of a low-entropy identifier** — the server's recipient hashes and KT's `email_hash` are offline-brute-forceable; the public `GET /keys/{digest}` even lets anyone enumerate *which* addresses are registered plus their keys. Fine against outsiders, useless against the operator. If operator-honesty is out of scope, document that explicitly.

   **Status: accepted — by design, like DNSSEC NSEC3.** The KT only offers point lookups (no ordered traversal, so no zone-walking equivalent), and the existence oracle is a directory feature, not a leak. A secret salt is impossible because senders compute recipient hashes locally (any salt would be public); offline dictionary-checking against a leaked directory is inherent to client-side routing.

5. **No forward secrecy** — every message's shared secret derives from Bob's long-term key; leak it once, all past mail decrypts. (Alice's ephemeral side is fine; Bob's isn't.)

   **Status: accepted — ratcheting rejected for the prototype.** Message keys are one-shot HPKE derives from the recipient's long-term key; adding per-message ratchets would complicate the key model (state sync, multi-device, skipped messages) for no gain in this threat model. Mitigations in place: `ank rotate` limits the exposure window to the time between rotations, and the keyring keeps old keys so rotation doesn't break delivery. Long-term key compromise is the accepted residual.

6. **Secrets at rest are plaintext** — `~/.ank/config.json` (private key) and session cookies are 0644 JSON; `--password` on the CLI leaks via process list/history. Encrypt at rest / restrict perms / prompt-only password.

   **Status: accepted for the testing phase.** Plaintext on disk is only while running tests/development; production runs on hardened servers (SELinux / strict container policies) where local-file access is out of scope, same rationale as #2.

7. **KT pin is optional** — `pin == "" || verifyKTSignature(...)` (client/main.go:470) silently trusts an unpinned domain. Should fail closed.

   **Status: fixed.** Verification now requires a pin; domains without `kt_public_key` always report `(unverified)`.

8. **No key lifecycle** — `issued_at` is signed but never checked; no expiry, rotation, or revocation. Stale keys trusted forever.

   **Status: partially addressed.** `ank rotate` publishes the new key via the PoP flow and retains the old one in a config keyring, so pre-rotation mail stays readable; rotation now also appends an immutable `key` record to the KT log, so the full key history is retained server-side. Manual revocation added: `POST /keys/revoke` (Authelia + email match) appends a `revoke` record; the client refuses to send to revoked keys, read-side verification treats revoked entries as `(unverified)`, and re-registration un-revokes (a later `key` record supersedes the `revoke`). Expiry and KT-side freshness checks remain open (rotation + keyring is the chosen lifecycle).

## Low

9. KT access metadata (who looks up whom, when) and public directory existence leakage.

   **Status: accepted.** The KT is a public directory (like DNS): existence and point-lookup access are the service, not a leak, and the server is stateless so it records no access metadata beyond what any web server logs. Hiding *which* addresses exist would break sender-side routing (#4).

10. `box.Seal` panics on low-order points (client/main.go:134) — a malicious KT entry crashes the sender; validate instead.

    **Status: fixed.** Message crypto now uses `crypto/hpke` (DHKEM-X25519), which rejects low-order/invalid recipient keys with an error instead of panicking; 32-byte key-length checks added.

11. No dedup/ack — server can drop, duplicate, or reorder messages (inherent to store-and-forward, but worth documenting).

    **Status: accepted — inherent.** Store-and-forward with an open inbound path (#3) has no delivery guarantees by design; the server is a dumb queue. Clients must tolerate duplicates/reordering (messages are self-describing and order-independent), and reliability is delegated to upstream infrastructure, consistent with #2/#3.

## What's solid

- End-to-end encryption with AEAD (HPKE: DHKEM-X25519 + HKDF-SHA256 + ChaCha20-Poly1305); plaintext never reaches the server.
- Server-side per-user mailbox isolation (when accessed through the proxy).
- Sender verification via KT lookup + ed25519 signature pinning at read time.
- Sender anonymity at the crypto layer (ephemeral keypair per send).