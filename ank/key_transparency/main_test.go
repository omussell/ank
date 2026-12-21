package main

import (
	"encoding/json"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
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
