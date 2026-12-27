# Security & Privacy Review

Review of the current implementation (client, server, KT, nginx/Authelia stack), roughly by severity.

## High

1. **KT key substitution / squatting** — `POST /keys` (key_transparency/main.go:109) is unauthenticated, accepts any `{email, public_key}`, and overwrites existing entries (`ON CONFLICT DO UPDATE`, :119). No proof-of-possession of the private key, no email-ownership proof. Anyone can pre-register or re-register `bob@company2.org` with their own key and receive all his mail. The client pin defeats a *forged* KT, not a *compromised/malicious* KT signing attacker keys with its real signing key — and senders have no TOFU cache, so recipient-key swaps are invisible (read-side verification only catches sender impersonation). Fix: PoP challenge at registration, client-side key-change warnings, ideally an append-only log with signed consistency proofs.

2. **Mailbox isolation is proxy-only** — the server blindly trusts `Remote-Email` (server/main.go:108-116), and compose publishes the raw server ports (`"8000:8000"`, `"9000:9000"`). Anyone reaching those ports reads any mailbox by setting the header. Defense-in-depth: server should authenticate the proxy's assertion (signed header/mTLS), or the ports shouldn't be published.

3. **Open inbound delivery** — `POST /messages` bypasses Authelia by design, with no rate limiting, no sender registration check, and recipient hashes are enumerable (see #4). Trivial spam/storage-DoS vector against any user.

## Medium

4. **`blake3(email)` is a fast, unsalted hash of a low-entropy identifier** — the server's recipient hashes and KT's `email_hash` are offline-brute-forceable; the public `GET /keys/{digest}` even lets anyone enumerate *which* addresses are registered plus their keys. Fine against outsiders, useless against the operator. If operator-honesty is out of scope, document that explicitly.

5. **No forward secrecy** — every message's shared secret derives from Bob's long-term key; leak it once, all past mail decrypts. (Alice's ephemeral side is fine; Bob's isn't.)

6. **Secrets at rest are plaintext** — `~/.ank/config.json` (private key) and session cookies are 0644 JSON; `--password` on the CLI leaks via process list/history. Encrypt at rest / restrict perms / prompt-only password.

7. **KT pin is optional** — `pin == "" || verifyKTSignature(...)` (client/main.go:470) silently trusts an unpinned domain. Should fail closed.

8. **No key lifecycle** — `issued_at` is signed but never checked; no expiry, rotation, or revocation. Stale keys trusted forever.

## Low

9. KT access metadata (who looks up whom, when) and public directory existence leakage.

10. `box.Seal` panics on low-order points (client/main.go:134) — a malicious KT entry crashes the sender; validate instead.

11. No dedup/ack — server can drop, duplicate, or reorder messages (inherent to store-and-forward, but worth documenting).

## What's solid

- End-to-end encryption with AEAD (NaCl box / sealed box); plaintext never reaches the server.
- Server-side per-user mailbox isolation (when accessed through the proxy).
- Sender verification via KT lookup + ed25519 signature pinning at read time.
- Sender anonymity at the crypto layer (ephemeral keypair per send).