package main

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"ank/internal/ank"
)

func setup(t *testing.T) *http.ServeMux {
	t.Helper()
	var err error
	db, err = openDB(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	return newMux()
}

func post(t *testing.T, mux *http.ServeMux, path, body string) *httptest.ResponseRecorder {
	t.Helper()
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest("POST", path, strings.NewReader(body)))
	return rec
}

func TestUserLifecycle(t *testing.T) {
	mux := setup(t)
	hash := ank.EmailHash("bob@company2.org")
	rec := post(t, mux, "/users", `{"email_hash": "`+hash+`"}`)
	if rec.Code != 201 {
		t.Fatalf("expected 201, got %d", rec.Code)
	}
	rec = post(t, mux, "/users", `{"email_hash": "`+hash+`"}`)
	if rec.Code != 409 {
		t.Fatalf("expected 409 on duplicate, got %d", rec.Code)
	}
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest("GET", "/users/"+hash, nil))
	if rec.Code != 200 {
		t.Fatalf("expected 200, got %d", rec.Code)
	}
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest("GET", "/users/deadbeef", nil))
	if rec.Code != 404 {
		t.Fatalf("expected 404, got %d", rec.Code)
	}
}

func TestMessageFlow(t *testing.T) {
	mux := setup(t)
	bobHash := ank.EmailHash("bob@company2.org")
	rec := post(t, mux, "/messages", `{"recipient_hash": "`+bobHash+`", "ciphertext": "xyz"}`)
	if rec.Code != 404 {
		t.Fatalf("expected 404 for unknown recipient, got %d", rec.Code)
	}

	post(t, mux, "/users", `{"email_hash": "`+bobHash+`"}`)
	rec = post(t, mux, "/messages", `{"recipient_hash": "`+bobHash+`", "ciphertext": "xyz"}`)
	if rec.Code != 201 {
		t.Fatalf("expected 201, got %d", rec.Code)
	}

	req := httptest.NewRequest("GET", "/messages/"+bobHash, nil)
	req.Header.Set("Remote-Email", "bob@company2.org")
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("expected 200, got %d", rec.Code)
	}
	body := rec.Body.String()
	if !strings.Contains(body, "xyz") {
		t.Fatalf("expected ciphertext in response: %s", body)
	}
	if strings.Contains(body, "bob@") || strings.Contains(body, "sender") {
		t.Fatalf("raw identifiers leaked: %s", body)
	}

	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest("GET", "/messages/"+bobHash, nil))
	if rec.Code != 401 {
		t.Fatalf("expected 401 without identity, got %d", rec.Code)
	}

	req = httptest.NewRequest("GET", "/messages/"+bobHash, nil)
	req.Header.Set("Remote-Email", "alice@company2.org")
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != 403 {
		t.Fatalf("expected 403 for another user's mailbox, got %d", rec.Code)
	}
}
