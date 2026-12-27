package main

import (
	"bytes"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/hpke"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"time"

	"golang.org/x/crypto/ed25519"

	_ "modernc.org/sqlite"

	"ank/internal/ank"
)

// popInfo labels the proof-of-possession challenge (KDF side) and the HPKE
// context used to seal it to the claimed key.
const popInfo = "ank-kt-pop"

var (
	hpkeKEM  = hpke.DHKEM(ecdh.X25519())
	hpkeKDF  = hpke.HKDFSHA256()
	hpkeAEAD = hpke.ChaCha20Poly1305()
)

var (
	db          *sql.DB
	signingPub  ed25519.PublicKey
	signingPriv ed25519.PrivateKey
)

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
	for _, stmt := range []string{
		"CREATE TABLE IF NOT EXISTS keys (email_hash TEXT PRIMARY KEY, public_key TEXT NOT NULL)",
		"CREATE TABLE IF NOT EXISTS signing_key (id INTEGER PRIMARY KEY CHECK (id = 1), public_key TEXT NOT NULL, private_key TEXT NOT NULL)",
	} {
		if _, err := conn.Exec(stmt); err != nil {
			return nil, err
		}
	}
	rows, err := conn.Query("SELECT name FROM pragma_table_info('keys')")
	if err != nil {
		return nil, err
	}
	columns := map[string]bool{}
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			rows.Close()
			return nil, err
		}
		columns[name] = true
	}
	rows.Close()
	for _, column := range []string{"signature", "issued_at", "revoked_at"} {
		if !columns[column] {
			if _, err := conn.Exec("ALTER TABLE keys ADD COLUMN " + column + " TEXT NOT NULL DEFAULT ''"); err != nil {
				return nil, err
			}
		}
	}
	var pubB64, privB64 string
	err = conn.QueryRow("SELECT public_key, private_key FROM signing_key WHERE id = 1").Scan(&pubB64, &privB64)
	if err == sql.ErrNoRows {
		pub, priv, genErr := ed25519.GenerateKey(rand.Reader)
		if genErr != nil {
			return nil, genErr
		}
		pubB64 = base64.StdEncoding.EncodeToString(pub[:])
		privB64 = base64.StdEncoding.EncodeToString(priv[:])
		if _, err := conn.Exec("INSERT INTO signing_key (id, public_key, private_key) VALUES (1, ?, ?)", pubB64, privB64); err != nil {
			return nil, err
		}
	} else if err != nil {
		return nil, err
	}
	pub, err := base64.StdEncoding.DecodeString(pubB64)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("invalid stored signing public key")
	}
	priv, err := base64.StdEncoding.DecodeString(privB64)
	if err != nil || len(priv) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("invalid stored signing private key")
	}
	signingPub = ed25519.PublicKey(pub)
	signingPriv = ed25519.PrivateKey(priv)
	return conn, nil
}

func signStatement(digest, publicKeyB64, issuedAt string) string {
	stmt, err := json.Marshal(ank.KeyStatement{EmailHash: digest, PublicKey: publicKeyB64, IssuedAt: issuedAt})
	if err != nil {
		return ""
	}
	return base64.StdEncoding.EncodeToString(ed25519.Sign(signingPriv, stmt))
}

// authorized reports whether the Authelia-asserted Remote-Email header
// matches the email in the request body.
func authorized(email, header string) bool {
	return header != "" && ank.EmailHash(email) == ank.EmailHash(header)
}

// popChallenge derives the proof-of-possession challenge deterministically
// from the KT signing key, so no per-registration server state is needed.
func popChallenge(emailHash, publicKeyB64 string) ([]byte, error) {
	info := popInfo + "\x00" + emailHash + "\x00" + publicKeyB64
	return hkdf.Expand(sha256.New, signingPriv, info, 32)
}

func newMux() *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /keys", func(w http.ResponseWriter, r *http.Request) {
		var reg keyRegistration
		if err := json.NewDecoder(r.Body).Decode(&reg); err != nil {
			writeJSON(w, 400, map[string]string{"detail": "bad request"})
			return
		}
		header := r.Header.Get("Remote-Email")
		if header == "" {
			writeJSON(w, 401, map[string]string{"detail": "missing identity"})
			return
		}
		if !authorized(reg.Email, header) {
			writeJSON(w, 403, map[string]string{"detail": "forbidden"})
			return
		}
		pub, err := base64.StdEncoding.DecodeString(reg.PublicKey)
		if err != nil || len(pub) != 32 {
			writeJSON(w, 400, map[string]string{"detail": "bad public key"})
			return
		}
		kemPub, err := hpkeKEM.NewPublicKey(pub)
		if err != nil {
			writeJSON(w, 400, map[string]string{"detail": "bad public key"})
			return
		}
		challenge, err := popChallenge(ank.EmailHash(reg.Email), reg.PublicKey)
		if err != nil {
			writeJSON(w, 500, map[string]string{"detail": "challenge derivation failed"})
			return
		}
		sealed, err := hpke.Seal(kemPub, hpkeKDF, hpkeAEAD, []byte(popInfo), challenge)
		if err != nil {
			writeJSON(w, 500, map[string]string{"detail": "challenge sealing failed"})
			return
		}
		writeJSON(w, 200, map[string]string{"challenge": base64.StdEncoding.EncodeToString(sealed)})
	})
	mux.HandleFunc("POST /keys/confirm", func(w http.ResponseWriter, r *http.Request) {
		var conf struct {
			Email     string `json:"email"`
			PublicKey string `json:"public_key"`
			Proof     string `json:"proof"`
		}
		if err := json.NewDecoder(r.Body).Decode(&conf); err != nil {
			writeJSON(w, 400, map[string]string{"detail": "bad request"})
			return
		}
		header := r.Header.Get("Remote-Email")
		if header == "" {
			writeJSON(w, 401, map[string]string{"detail": "missing identity"})
			return
		}
		if !authorized(conf.Email, header) {
			writeJSON(w, 403, map[string]string{"detail": "forbidden"})
			return
		}
		proof, err := base64.StdEncoding.DecodeString(conf.Proof)
		if err != nil || len(proof) != 32 {
			writeJSON(w, 403, map[string]string{"detail": "proof-of-possession failed"})
			return
		}
		pub, err := base64.StdEncoding.DecodeString(conf.PublicKey)
		if err != nil || len(pub) != 32 {
			writeJSON(w, 400, map[string]string{"detail": "bad public key"})
			return
		}
		if _, err := hpkeKEM.NewPublicKey(pub); err != nil {
			writeJSON(w, 400, map[string]string{"detail": "bad public key"})
			return
		}
		challenge, err := popChallenge(ank.EmailHash(conf.Email), conf.PublicKey)
		if err != nil {
			writeJSON(w, 500, map[string]string{"detail": "challenge derivation failed"})
			return
		}
		if !bytes.Equal(proof, challenge) {
			writeJSON(w, 403, map[string]string{"detail": "proof-of-possession failed"})
			return
		}
		digest := ank.EmailHash(conf.Email)
		issuedAt := time.Now().UTC().Format(time.RFC3339)
		signature := signStatement(digest, conf.PublicKey, issuedAt)
		if _, err := db.Exec(
			"INSERT INTO keys (email_hash, public_key, signature, issued_at, revoked_at) VALUES (?, ?, ?, ?, '') ON CONFLICT(email_hash) DO UPDATE SET public_key = excluded.public_key, signature = excluded.signature, issued_at = excluded.issued_at, revoked_at = ''",
			digest, conf.PublicKey, signature, issuedAt,
		); err != nil {
			writeJSON(w, 500, map[string]string{"detail": "database error"})
			return
		}
		writeJSON(w, 200, map[string]string{"status": "registered", "email_hash": digest})
	})
	mux.HandleFunc("POST /keys/revoke", func(w http.ResponseWriter, r *http.Request) {
		var reg keyRegistration
		if err := json.NewDecoder(r.Body).Decode(&reg); err != nil {
			writeJSON(w, 400, map[string]string{"detail": "bad request"})
			return
		}
		header := r.Header.Get("Remote-Email")
		if header == "" {
			writeJSON(w, 401, map[string]string{"detail": "missing identity"})
			return
		}
		if !authorized(reg.Email, header) {
			writeJSON(w, 403, map[string]string{"detail": "forbidden"})
			return
		}
		res, err := db.Exec("UPDATE keys SET revoked_at = ? WHERE email_hash = ?", time.Now().UTC().Format(time.RFC3339), ank.EmailHash(reg.Email))
		if err != nil {
			writeJSON(w, 500, map[string]string{"detail": "database error"})
			return
		}
		if n, _ := res.RowsAffected(); n == 0 {
			writeJSON(w, 404, map[string]string{"detail": "unknown key"})
			return
		}
		writeJSON(w, 200, map[string]string{"status": "revoked"})
	})
	mux.HandleFunc("GET /keys/{digest}", func(w http.ResponseWriter, r *http.Request) {
		digest := r.PathValue("digest")
		var publicKey, signature, issuedAt, revokedAt string
		if err := db.QueryRow("SELECT public_key, signature, issued_at, revoked_at FROM keys WHERE email_hash = ?", digest).Scan(&publicKey, &signature, &issuedAt, &revokedAt); err != nil {
			writeJSON(w, 404, map[string]string{"detail": "unknown key"})
			return
		}
		writeJSON(w, 200, map[string]string{"email_hash": digest, "public_key": publicKey, "signature": signature, "issued_at": issuedAt, "revoked_at": revokedAt})
	})
	mux.HandleFunc("GET /key", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, map[string]string{"public_key": base64.StdEncoding.EncodeToString(signingPub)})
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