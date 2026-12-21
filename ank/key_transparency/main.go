package main

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"os"

	_ "modernc.org/sqlite"

	"ank/internal/ank"
)

var db *sql.DB

type keyRegistration struct {
	Email     string `json:"email"`
	PublicKey string `json:"public_key"`
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

func openDB(path string) (*sql.DB, error) {
	conn, err := sql.Open("sqlite", path)
	if err != nil {
		return nil, err
	}
	if _, err := conn.Exec("CREATE TABLE IF NOT EXISTS keys (email_hash TEXT PRIMARY KEY, public_key TEXT NOT NULL)"); err != nil {
		return nil, err
	}
	return conn, nil
}

func newMux() *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /keys", func(w http.ResponseWriter, r *http.Request) {
		var reg keyRegistration
		if err := json.NewDecoder(r.Body).Decode(&reg); err != nil {
			writeJSON(w, 400, map[string]string{"detail": "bad request"})
			return
		}
		digest := ank.EmailHash(reg.Email)
		if _, err := db.Exec(
			"INSERT INTO keys (email_hash, public_key) VALUES (?, ?) ON CONFLICT(email_hash) DO UPDATE SET public_key = excluded.public_key",
			digest, reg.PublicKey,
		); err != nil {
			writeJSON(w, 500, map[string]string{"detail": "database error"})
			return
		}
		writeJSON(w, 200, map[string]string{"status": "registered", "email_hash": digest})
	})
	mux.HandleFunc("GET /keys/{digest}", func(w http.ResponseWriter, r *http.Request) {
		digest := r.PathValue("digest")
		var publicKey string
		if err := db.QueryRow("SELECT public_key FROM keys WHERE email_hash = ?", digest).Scan(&publicKey); err != nil {
			writeJSON(w, 404, map[string]string{"detail": "unknown key"})
			return
		}
		writeJSON(w, 200, map[string]string{"email_hash": digest, "public_key": publicKey})
	})
	return mux
}

func main() {
	port := "8001"
	if len(os.Args) > 1 {
		port = os.Args[1]
	}
	dbPath := os.Getenv("ANK_DB")
	if dbPath == "" {
		dbPath = "kt.db"
	}
	var err error
	db, err = openDB(dbPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	addr := os.Getenv("ANK_ADDR")
	if addr == "" {
		addr = "127.0.0.1"
	}
	fmt.Printf("ank key transparency listening on %s:%s\n", addr, port)
	if err := http.ListenAndServe(addr+":"+port, newMux()); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}