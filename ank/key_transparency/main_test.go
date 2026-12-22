package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ed25519"

	"ank/internal/ank"
)

func TestKeyLifecycle(t *testing.T) {
	var err error
	db, err = openDB(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	mux := newMux()
	body := `{"email": "alice@example.com", "public_key": "cHVibGxpY2tleQ=="}`
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest("POST", "/keys", strings.NewReader(body)))
	if rec.Code != 200 {
		t.Fatalf("POST /keys: got %d", rec.Code)
	}
	var reg map[string]string
	json.NewDecoder(rec.Body).Decode(&reg)
	digest := reg["email_hash"]
	if digest == "" {
		t.Fatal("expected email_hash in response")
	}

	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest("GET", "/keys/"+digest, nil))
	if rec.Code != 200 {
		t.Fatalf("GET /keys: got %d", rec.Code)
	}
	var got map[string]string
	json.NewDecoder(rec.Body).Decode(&got)
	if got["public_key"] != "cHVibGxpY2tleQ==" {
		t.Fatalf("unexpected public key: %v", got)
	}

	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest("GET", "/keys/deadbeef", nil))
	if rec.Code != 404 {
		t.Fatalf("expected 404 for unknown digest, got %d", rec.Code)
	}

	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest("POST", "/keys", strings.NewReader(`{"email": "alice@example.com", "public_key": "bmV3a2V5"}`)))
	if rec.Code != 200 {
		t.Fatalf("re-POST /keys: got %d", rec.Code)
	}

	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest("GET", "/keys/"+digest, nil))
	if rec.Code != 200 {
		t.Fatalf("GET /keys after re-register: got %d", rec.Code)
	}
	got = nil
	json.NewDecoder(rec.Body).Decode(&got)
	if got["public_key"] != "bmV3a2V5" {
		t.Fatalf("expected overwritten key, got %v", got)
	}
}

func TestKeySignature(t *testing.T) {
	var err error
	db, err = openDB(filepath.Join(t.TempDir(), "sig.db"))
	if err != nil {
		t.Fatal(err)
	}
	mux := newMux()
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest("POST", "/keys", strings.NewReader(`{"email": "alice@example.com", "public_key": "cHVibGxpY2tleQ=="}`)))
	var reg map[string]string
	json.NewDecoder(rec.Body).Decode(&reg)
	digest := reg["email_hash"]

	rec = httptest.NewRecorder()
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
