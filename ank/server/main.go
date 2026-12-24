package main

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strings"

	"ank/internal/ank"

	_ "modernc.org/sqlite"
)

var db *sql.DB

type user struct {
	EmailHash string `json:"email_hash"`
}

type message struct {
	RecipientHash string `json:"recipient_hash"`
	Ciphertext    string `json:"ciphertext"`
}

type storedMessage struct {
	Ciphertext string `json:"ciphertext"`
	CreatedAt  string `json:"created_at"`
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
	for _, stmt := range []string{
		"CREATE TABLE IF NOT EXISTS users (email_hash TEXT PRIMARY KEY)",
		`CREATE TABLE IF NOT EXISTS messages (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			recipient_hash TEXT NOT NULL,
			ciphertext TEXT NOT NULL,
			created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
		)`,
	} {
		if _, err := conn.Exec(stmt); err != nil {
			return nil, err
		}
	}
	return conn, nil
}

func newMux() *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /users", func(w http.ResponseWriter, r *http.Request) {
		var u user
		if err := json.NewDecoder(r.Body).Decode(&u); err != nil {
			writeJSON(w, 400, map[string]string{"detail": "bad request"})
			return
		}
		if _, err := db.Exec("INSERT INTO users (email_hash) VALUES (?)", u.EmailHash); err != nil {
			if strings.Contains(err.Error(), "UNIQUE") {
				writeJSON(w, 409, map[string]string{"detail": "user already exists"})
				return
			}
			writeJSON(w, 500, map[string]string{"detail": "database error"})
			return
		}
		writeJSON(w, 201, map[string]string{"status": "created", "email_hash": u.EmailHash})
	})
	mux.HandleFunc("GET /users/{hash}", func(w http.ResponseWriter, r *http.Request) {
		hash := r.PathValue("hash")
		var scanned string
		if err := db.QueryRow("SELECT email_hash FROM users WHERE email_hash = ?", hash).Scan(&scanned); err != nil {
			writeJSON(w, 404, map[string]string{"detail": "unknown user"})
			return
		}
		writeJSON(w, 200, map[string]string{"email_hash": scanned})
	})
	mux.HandleFunc("POST /messages", func(w http.ResponseWriter, r *http.Request) {
		var m message
		if err := json.NewDecoder(r.Body).Decode(&m); err != nil {
			writeJSON(w, 400, map[string]string{"detail": "bad request"})
			return
		}
		var one int
		if err := db.QueryRow("SELECT 1 FROM users WHERE email_hash = ?", m.RecipientHash).Scan(&one); err != nil {
			writeJSON(w, 404, map[string]string{"detail": "unknown recipient"})
			return
		}
		if _, err := db.Exec(
			"INSERT INTO messages (recipient_hash, ciphertext) VALUES (?, ?)",
			m.RecipientHash, m.Ciphertext,
		); err != nil {
			writeJSON(w, 500, map[string]string{"detail": "database error"})
			return
		}
		writeJSON(w, 201, map[string]string{"status": "stored"})
	})
	mux.HandleFunc("GET /messages/{hash}", func(w http.ResponseWriter, r *http.Request) {
		hash := r.PathValue("hash")
		email := r.Header.Get("Remote-Email")
		if email == "" {
			writeJSON(w, 401, map[string]string{"detail": "missing identity"})
			return
		}
		if ank.EmailHash(email) != hash {
			writeJSON(w, 403, map[string]string{"detail": "forbidden"})
			return
		}
		rows, err := db.Query(
			"SELECT ciphertext, created_at FROM messages WHERE recipient_hash = ? ORDER BY id",
			hash,
		)
		if err != nil {
			writeJSON(w, 500, map[string]string{"detail": "database error"})
			return
		}
		defer rows.Close()
		messages := []storedMessage{}
		for rows.Next() {
			var m storedMessage
			if err := rows.Scan(&m.Ciphertext, &m.CreatedAt); err != nil {
				writeJSON(w, 500, map[string]string{"detail": "database error"})
				return
			}
			messages = append(messages, m)
		}
		writeJSON(w, 200, messages)
	})
	return mux
}

func main() {
	port := "8000"
	if len(os.Args) > 1 {
		port = os.Args[1]
	}
	dbPath := os.Getenv("ANK_DB")
	if dbPath == "" {
		dbPath = "ank.db"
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
	fmt.Printf("ank server listening on %s:%s\n", addr, port)
	if err := http.ListenAndServe(addr+":"+port, newMux()); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
