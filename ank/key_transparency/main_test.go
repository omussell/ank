package main

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ed25519"

	"ank/internal/ank"
)

func testKeyPair(t *testing.T) (publicB64, privateB64 string) {
	t.Helper()
	priv, err := hpkeKEM.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	privBytes, err := priv.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(priv.PublicKey().Bytes()), base64.StdEncoding.EncodeToString(privBytes)
}

func postJSON(t *testing.T, mux *http.ServeMux, path, email, body string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest("POST", path, strings.NewReader(body))
	if email != "" {
		req.Header.Set("Remote-Email", email)
	}
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	return rec
}

func getJSON(t *testing.T, mux *http.ServeMux, path string) *httptest.ResponseRecorder {
	t.Helper()
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest("GET", path, nil))
	return rec
}

// recomputeHead rebuilds the hash chain from served log records, the way an
// external auditor would.
func recomputeHead(t *testing.T, records []logRecord) string {
	t.Helper()
	prev := hex.EncodeToString(genesisHead())
	for _, rec := range records {
		prev = computeHead(prev, logEntry{Seq: rec.Seq, EmailHash: rec.EmailHash, PublicKey: rec.PublicKey, IssuedAt: rec.IssuedAt, Type: rec.Type})
	}
	return prev
}

func fetchHead(t *testing.T, mux *http.ServeMux) (seq int64, head, signature string) {
	t.Helper()
	rec := getJSON(t, mux, "/keys/head")
	if rec.Code != 200 {
		t.Fatalf("GET /keys/head: got %d", rec.Code)
	}
	var body struct {
		Seq       int64  `json:"seq"`
		Head      string `json:"head"`
		Signature string `json:"signature"`
	}
	if err := json.NewDecoder(rec.Body).Decode(&body); err != nil {
		t.Fatal(err)
	}
	return body.Seq, body.Head, body.Signature
}

func fetchLog(t *testing.T, mux *http.ServeMux, path string) []logRecord {
	t.Helper()
	rec := getJSON(t, mux, path)
	if rec.Code != 200 {
		t.Fatalf("GET %s: got %d", path, rec.Code)
	}
	var body struct {
		Entries []logRecord `json:"entries"`
	}
	if err := json.NewDecoder(rec.Body).Decode(&body); err != nil {
		t.Fatal(err)
	}
	return body.Entries
}

// popRegister runs the two-step proof-of-possession flow server-side: it
// asks for a challenge, derives the expected proof, and confirms.
func popRegister(t *testing.T, mux *http.ServeMux, email, publicKeyB64 string) *httptest.ResponseRecorder {
	t.Helper()
	rec := postJSON(t, mux, "/keys", email, fmt.Sprintf(`{"email": %q, "public_key": %q}`, email, publicKeyB64))
	if rec.Code != 200 {
		t.Fatalf("POST /keys: got %d", rec.Code)
	}
	var chal struct{ Challenge string }
	if err := json.NewDecoder(rec.Body).Decode(&chal); err != nil {
		t.Fatal(err)
	}
	if chal.Challenge == "" {
		t.Fatal("expected challenge in response")
	}
	proof, err := popChallenge(ank.EmailHash(email), publicKeyB64)
	if err != nil {
		t.Fatal(err)
	}
	rec = postJSON(t, mux, "/keys/confirm", email, fmt.Sprintf(`{"email": %q, "public_key": %q, "proof": %q}`, email, publicKeyB64, base64.StdEncoding.EncodeToString(proof)))
	if rec.Code != 200 {
		t.Fatalf("POST /keys/confirm: got %d", rec.Code)
	}
	return rec
}

func TestKeyLifecycle(t *testing.T) {
	var err error
	db, err = openDB(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	mux := newMux()
	publicB64, _ := testKeyPair(t)
	digest := ank.EmailHash("alice@example.com")

	popRegister(t, mux, "alice@example.com", publicB64)

	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest("GET", "/keys/"+digest, nil))
	if rec.Code != 200 {
		t.Fatalf("GET /keys: got %d", rec.Code)
	}
	var got map[string]string
	json.NewDecoder(rec.Body).Decode(&got)
	if got["public_key"] != publicB64 {
		t.Fatalf("unexpected public key: %v", got)
	}
	if got["revoked_at"] != "" {
		t.Fatalf("expected unrevoked key, got %v", got)
	}

	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest("GET", "/keys/deadbeef", nil))
	if rec.Code != 404 {
		t.Fatalf("expected 404 for unknown digest, got %d", rec.Code)
	}

	newPublicB64, _ := testKeyPair(t)
	popRegister(t, mux, "alice@example.com", newPublicB64)
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest("GET", "/keys/"+digest, nil))
	got = nil
	json.NewDecoder(rec.Body).Decode(&got)
	if got["public_key"] != newPublicB64 {
		t.Fatalf("expected latest key after rotation, got %v", got)
	}
}

func TestAppendOnlyHistory(t *testing.T) {
	var err error
	db, err = openDB(filepath.Join(t.TempDir(), "hist.db"))
	if err != nil {
		t.Fatal(err)
	}
	mux := newMux()
	digest := ank.EmailHash("alice@example.com")

	key1, _ := testKeyPair(t)
	key2, _ := testKeyPair(t)
	key3, _ := testKeyPair(t)

	popRegister(t, mux, "alice@example.com", key1)
	popRegister(t, mux, "alice@example.com", key2) // rotation
	postJSON(t, mux, "/keys/revoke", "alice@example.com", `{"email": "alice@example.com"}`)
	popRegister(t, mux, "alice@example.com", key3) // re-register after revoke

	entries := fetchLog(t, mux, "/keys/"+digest+"/history")
	if len(entries) != 4 {
		t.Fatalf("expected 4 history entries, got %d", len(entries))
	}
	wantTypes := []string{"key", "key", "revoke", "key"}
	wantKeys := []string{key1, key2, "", key3}
	for i, e := range entries {
		if e.Type != wantTypes[i] {
			t.Fatalf("entry %d: type %q, want %q", i, e.Type, wantTypes[i])
		}
		if e.PublicKey != wantKeys[i] {
			t.Fatalf("entry %d: public key %q, want %q", i, e.PublicKey, wantKeys[i])
		}
		if e.Seq != int64(i+1) {
			t.Fatalf("entry %d: seq %d, want %d", i, e.Seq, i+1)
		}
	}

	rec := getJSON(t, mux, "/keys/"+digest)
	var got map[string]string
	json.NewDecoder(rec.Body).Decode(&got)
	if got["public_key"] != key3 {
		t.Fatalf("current key should be key3, got %v", got)
	}
	if got["revoked_at"] != "" {
		t.Fatalf("re-registration should clear revocation, got %v", got)
	}
}

func TestLogHeadChain(t *testing.T) {
	var err error
	db, err = openDB(filepath.Join(t.TempDir(), "chain.db"))
	if err != nil {
		t.Fatal(err)
	}
	mux := newMux()
	popRegister(t, mux, "alice@example.com", mustKeyPair(t))
	popRegister(t, mux, "bob@example.com", mustKeyPair(t))

	seq, head, headSig := fetchHead(t, mux)
	entries := fetchLog(t, mux, "/keys/log")
	if int(seq) != len(entries) {
		t.Fatalf("head seq %d != %d entries", seq, len(entries))
	}
	if got := recomputeHead(t, entries); got != head {
		t.Fatalf("recomputed head %s != served head %s", got, head)
	}

	// Head signature must verify against the KT's own public key.
	pinRec := getJSON(t, mux, "/key")
	var keyPub map[string]string
	json.NewDecoder(pinRec.Body).Decode(&keyPub)
	pin, err := base64.StdEncoding.DecodeString(keyPub["public_key"])
	if err != nil || len(pin) != ed25519.PublicKeySize {
		t.Fatalf("bad KT signing key: %v", keyPub)
	}
	stmt, _ := json.Marshal(logHeadStatement{Seq: seq, Head: head})
	sig, err := base64.StdEncoding.DecodeString(headSig)
	if err != nil {
		t.Fatal(err)
	}
	if !ed25519.Verify(ed25519.PublicKey(pin), stmt, sig) {
		t.Fatal("head signature did not verify")
	}
}

func TestHeadExtendsAcrossRotation(t *testing.T) {
	var err error
	db, err = openDB(filepath.Join(t.TempDir(), "extend.db"))
	if err != nil {
		t.Fatal(err)
	}
	mux := newMux()
	popRegister(t, mux, "alice@example.com", mustKeyPair(t))

	seq1, head1, _ := fetchHead(t, mux)
	log1 := fetchLog(t, mux, "/keys/log")

	popRegister(t, mux, "alice@example.com", mustKeyPair(t)) // rotate

	seq2, head2, _ := fetchHead(t, mux)
	log2 := fetchLog(t, mux, "/keys/log")

	if seq2 <= seq1 || head1 == head2 {
		t.Fatalf("head did not extend: (%d,%s) -> (%d,%s)", seq1, head1, seq2, head2)
	}
	if len(log2) != len(log1)+1 {
		t.Fatalf("log should grow by one entry, got %d -> %d", len(log1), len(log2))
	}
	// Prior entries must be unchanged (append-only prefix).
	for i := range log1 {
		if log1[i].Seq != log2[i].Seq || log1[i].PublicKey != log2[i].PublicKey || log1[i].Type != log2[i].Type {
			t.Fatalf("entry %d changed across rotation", i)
		}
	}
}

func TestLogFromParam(t *testing.T) {
	var err error
	db, err = openDB(filepath.Join(t.TempDir(), "from.db"))
	if err != nil {
		t.Fatal(err)
	}
	mux := newMux()
	popRegister(t, mux, "alice@example.com", mustKeyPair(t))
	popRegister(t, mux, "alice@example.com", mustKeyPair(t))
	popRegister(t, mux, "alice@example.com", mustKeyPair(t))

	entries := fetchLog(t, mux, "/keys/log?from=2")
	if len(entries) != 2 {
		t.Fatalf("expected 2 entries from seq 2, got %d", len(entries))
	}
	if entries[0].Seq != 2 || entries[1].Seq != 3 {
		t.Fatalf("unexpected seqs: %d, %d", entries[0].Seq, entries[1].Seq)
	}

	rec := getJSON(t, mux, "/keys/log?from=bogus")
	if rec.Code != 400 {
		t.Fatalf("expected 400 for bad from, got %d", rec.Code)
	}
}

func mustKeyPair(t *testing.T) string {
	t.Helper()
	pub, _ := testKeyPair(t)
	return pub
}

func TestKeySignature(t *testing.T) {
	var err error
	db, err = openDB(filepath.Join(t.TempDir(), "sig.db"))
	if err != nil {
		t.Fatal(err)
	}
	mux := newMux()
	publicB64, _ := testKeyPair(t)
	digest := ank.EmailHash("alice@example.com")
	popRegister(t, mux, "alice@example.com", publicB64)

	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest("GET", "/keys/"+digest, nil))
	var entry map[string]string
	json.NewDecoder(rec.Body).Decode(&entry)
	if entry["signature"] == "" || entry["issued_at"] == "" {
		t.Fatalf("expected signature and issued_at, got %v", entry)
	}

	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest("GET", "/key", nil))
	var keyPub map[string]string
	json.NewDecoder(rec.Body).Decode(&keyPub)
	pin, err := base64.StdEncoding.DecodeString(keyPub["public_key"])
	if err != nil || len(pin) != ed25519.PublicKeySize {
		t.Fatalf("bad KT signing key: %v", keyPub)
	}

	stmt, err := json.Marshal(ank.KeyStatement{EmailHash: entry["email_hash"], PublicKey: entry["public_key"], IssuedAt: entry["issued_at"]})
	if err != nil {
		t.Fatal(err)
	}
	sig, err := base64.StdEncoding.DecodeString(entry["signature"])
	if err != nil {
		t.Fatal(err)
	}
	if !ed25519.Verify(ed25519.PublicKey(pin), stmt, sig) {
		t.Fatal("KT signature did not verify")
	}
}

func TestIdentityEnforcement(t *testing.T) {
	var err error
	db, err = openDB(filepath.Join(t.TempDir(), "identity.db"))
	if err != nil {
		t.Fatal(err)
	}
	mux := newMux()
	publicB64, _ := testKeyPair(t)
	body := fmt.Sprintf(`{"email": "alice@example.com", "public_key": %q}`, publicB64)

	rec := postJSON(t, mux, "/keys", "", body)
	if rec.Code != 401 {
		t.Fatalf("expected 401 without identity header, got %d", rec.Code)
	}
	rec = postJSON(t, mux, "/keys", "mallory@example.com", body)
	if rec.Code != 403 {
		t.Fatalf("expected 403 for cross-email identity, got %d", rec.Code)
	}
	rec = postJSON(t, mux, "/keys/confirm", "mallory@example.com", fmt.Sprintf(`{"email": "alice@example.com", "public_key": %q, "proof": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="}`, publicB64))
	if rec.Code != 403 {
		t.Fatalf("expected 403 for cross-email confirm, got %d", rec.Code)
	}
}

func TestProofOfPossession(t *testing.T) {
	var err error
	db, err = openDB(filepath.Join(t.TempDir(), "pop.db"))
	if err != nil {
		t.Fatal(err)
	}
	mux := newMux()
	publicB64, _ := testKeyPair(t)
	digest := ank.EmailHash("alice@example.com")

	rec := postJSON(t, mux, "/keys", "alice@example.com", fmt.Sprintf(`{"email": "alice@example.com", "public_key": %q}`, publicB64))
	if rec.Code != 200 {
		t.Fatalf("POST /keys: got %d", rec.Code)
	}

	// Wrong proof: not accepted, nothing stored.
	rec = postJSON(t, mux, "/keys/confirm", "alice@example.com", fmt.Sprintf(`{"email": "alice@example.com", "public_key": %q, "proof": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="}`, publicB64))
	if rec.Code != 403 {
		t.Fatalf("expected 403 for bad proof, got %d", rec.Code)
	}
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest("GET", "/keys/"+digest, nil))
	if rec.Code != 404 {
		t.Fatalf("expected 404 before confirmation, got %d", rec.Code)
	}

	// Correct proof: stored and signed.
	proof, err := popChallenge(digest, publicB64)
	if err != nil {
		t.Fatal(err)
	}
	rec = postJSON(t, mux, "/keys/confirm", "alice@example.com", fmt.Sprintf(`{"email": "alice@example.com", "public_key": %q, "proof": %q}`, publicB64, base64.StdEncoding.EncodeToString(proof)))
	if rec.Code != 200 {
		t.Fatalf("expected 200 for good proof, got %d", rec.Code)
	}
}

func TestRevoke(t *testing.T) {
	var err error
	db, err = openDB(filepath.Join(t.TempDir(), "revoke.db"))
	if err != nil {
		t.Fatal(err)
	}
	mux := newMux()
	publicB64, _ := testKeyPair(t)
	digest := ank.EmailHash("alice@example.com")
	popRegister(t, mux, "alice@example.com", publicB64)

	rec := postJSON(t, mux, "/keys/revoke", "mallory@example.com", `{"email": "alice@example.com"}`)
	if rec.Code != 403 {
		t.Fatalf("expected 403 for cross-email revoke, got %d", rec.Code)
	}
	rec = postJSON(t, mux, "/keys/revoke", "nobody@example.com", `{"email": "nobody@example.com"}`)
	if rec.Code != 404 {
		t.Fatalf("expected 404 for unknown key, got %d", rec.Code)
	}
	rec = postJSON(t, mux, "/keys/revoke", "alice@example.com", `{"email": "alice@example.com"}`)
	if rec.Code != 200 {
		t.Fatalf("expected 200 for revoke, got %d", rec.Code)
	}

	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest("GET", "/keys/"+digest, nil))
	var got map[string]string
	json.NewDecoder(rec.Body).Decode(&got)
	if got["revoked_at"] == "" {
		t.Fatalf("expected revoked_at to be set, got %v", got)
	}

	// Re-registering clears the revocation.
	popRegister(t, mux, "alice@example.com", publicB64)
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest("GET", "/keys/"+digest, nil))
	got = nil
	json.NewDecoder(rec.Body).Decode(&got)
	if got["revoked_at"] != "" {
		t.Fatalf("expected revocation cleared after re-register, got %v", got)
	}
}

func TestSigningKeyPersists(t *testing.T) {
	path := filepath.Join(t.TempDir(), "persist.db")
	if _, err := openDB(path); err != nil {
		t.Fatal(err)
	}
	first := signingPub
	if _, err := openDB(path); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(first, signingPub) {
		t.Fatal("signing key changed across openDB")
	}
}