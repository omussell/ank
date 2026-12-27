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
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strconv"
	"sync"
	"time"

	"golang.org/x/crypto/ed25519"

	_ "modernc.org/sqlite"

	"ank/internal/ank"
)

// popInfo labels the proof-of-possession challenge (KDF side) and the HPKE
// context used to seal it to the claimed key.
const popInfo = "ank-kt-pop"

// logGenesisInfo seeds the hash chain's initial head, so every KT instance
// starts from the same well-known genesis value.
const logGenesisInfo = "ank-kt-log-genesis-v1"

// Entry types appended to the key history log.
const (
	entryKey    = "key"
	entryRevoke = "revoke"
)

// logEntry is the canonical form hashed into the chain (the signature is
// stored alongside but excluded from the chain input).
type logEntry struct {
	Seq       int64  `json:"seq"`
	EmailHash string `json:"email_hash"`
	PublicKey string `json:"public_key"`
	IssuedAt  string `json:"issued_at"`
	Type      string `json:"type"`
}

// logRecord is a served history entry: the canonical fields plus its signature.
type logRecord struct {
	Seq       int64  `json:"seq"`
	EmailHash string `json:"email_hash"`
	PublicKey string `json:"public_key"`
	IssuedAt  string `json:"issued_at"`
	Type      string `json:"type"`
	Signature string `json:"signature"`
}

// logHeadStatement is what the KT signs to attest the current log head.
type logHeadStatement struct {
	Seq  int64  `json:"seq"`
	Head string `json:"head"`
}

var (
	hpkeKEM  = hpke.DHKEM(ecdh.X25519())
	hpkeKDF  = hpke.HKDFSHA256()
	hpkeAEAD = hpke.ChaCha20Poly1305()
)

var (
	db          *sql.DB
	signingPub  ed25519.PublicKey
	signingPriv ed25519.PrivateKey
	logMu       sync.Mutex // serializes appends so the hash chain cannot fork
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
		"CREATE TABLE IF NOT EXISTS signing_key (id INTEGER PRIMARY KEY CHECK (id = 1), public_key TEXT NOT NULL, private_key TEXT NOT NULL)",
		"CREATE TABLE IF NOT EXISTS key_history (seq INTEGER PRIMARY KEY AUTOINCREMENT, email_hash TEXT NOT NULL, public_key TEXT NOT NULL DEFAULT '', issued_at TEXT NOT NULL, type TEXT NOT NULL, signature TEXT NOT NULL)",
		"CREATE INDEX IF NOT EXISTS idx_key_history_email ON key_history (email_hash, seq)",
		"CREATE TABLE IF NOT EXISTS log_head (id INTEGER PRIMARY KEY CHECK (id = 1), seq INTEGER NOT NULL, head TEXT NOT NULL, signature TEXT NOT NULL)",
	} {
		if _, err := conn.Exec(stmt); err != nil {
			return nil, err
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

func genesisHead() []byte {
	h := sha256.Sum256([]byte(logGenesisInfo))
	return h[:]
}

// computeHead extends the hash chain: head_n = SHA256(head_{n-1} || entry_n),
// where head_{n-1} is the previous head as hex and entry_n is the canonical
// JSON of the log entry. Auditors recompute this from the served log.
func computeHead(prevHeadHex string, entry logEntry) string {
	h := sha256.New()
	h.Write([]byte(prevHeadHex))
	b, _ := json.Marshal(entry)
	h.Write(b)
	return hex.EncodeToString(h.Sum(nil))
}

func signHead(seq int64, headHex string) string {
	stmt, err := json.Marshal(logHeadStatement{Seq: seq, Head: headHex})
	if err != nil {
		return ""
	}
	return base64.StdEncoding.EncodeToString(ed25519.Sign(signingPriv, stmt))
}

// appendEntry inserts one immutable record into key_history and extends the
// signed log head. It never mutates or removes prior records.
func appendEntry(conn *sql.DB, emailHash, publicKey, issuedAt, entryType string) (int64, error) {
	logMu.Lock()
	defer logMu.Unlock()
	var prevHeadHex string
	err := conn.QueryRow("SELECT head FROM log_head WHERE id = 1").Scan(&prevHeadHex)
	if err != nil && err != sql.ErrNoRows {
		return 0, err
	}
	if err == sql.ErrNoRows {
		prevHeadHex = hex.EncodeToString(genesisHead())
	}
	signature := signStatement(emailHash, publicKey, issuedAt)
	if entryType == entryRevoke {
		signature = signStatement(emailHash, "", issuedAt)
	}
	res, err := conn.Exec(
		"INSERT INTO key_history (email_hash, public_key, issued_at, type, signature) VALUES (?, ?, ?, ?, ?)",
		emailHash, publicKey, issuedAt, entryType, signature,
	)
	if err != nil {
		return 0, err
	}
	seq, err := res.LastInsertId()
	if err != nil {
		return 0, err
	}
	headHex := computeHead(prevHeadHex, logEntry{Seq: seq, EmailHash: emailHash, PublicKey: publicKey, IssuedAt: issuedAt, Type: entryType})
	if _, err := conn.Exec(
		"INSERT INTO log_head (id, seq, head, signature) VALUES (1, ?, ?, ?) ON CONFLICT(id) DO UPDATE SET seq = excluded.seq, head = excluded.head, signature = excluded.signature",
		seq, headHex, signHead(seq, headHex),
	); err != nil {
		return 0, err
	}
	return seq, nil
}

// currentKey derives the live key for a digest from the append-only history:
// the latest "key" record, revoked iff a later "revoke" record exists.
func currentKey(conn *sql.DB, digest string) (publicKey, signature, issuedAt, revokedAt string, found bool) {
	var keySeq int64
	err := conn.QueryRow(
		"SELECT seq, public_key, signature, issued_at FROM key_history WHERE email_hash = ? AND type = ? ORDER BY seq DESC LIMIT 1",
		digest, entryKey,
	).Scan(&keySeq, &publicKey, &signature, &issuedAt)
	if err == sql.ErrNoRows {
		return "", "", "", "", false
	} else if err != nil {
		return "", "", "", "", false
	}
	var revSeq int64
	err = conn.QueryRow(
		"SELECT seq, issued_at FROM key_history WHERE email_hash = ? AND type = ? ORDER BY seq DESC LIMIT 1",
		digest, entryRevoke,
	).Scan(&revSeq, &revokedAt)
	if err == nil && revSeq > keySeq {
		return publicKey, signature, issuedAt, revokedAt, true
	}
	return publicKey, signature, issuedAt, "", true
}

func queryRecords(conn *sql.DB, where string, args ...any) ([]logRecord, error) {
	rows, err := conn.Query("SELECT seq, email_hash, public_key, issued_at, type, signature FROM key_history WHERE "+where+" ORDER BY seq", args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	records := []logRecord{}
	for rows.Next() {
		var rec logRecord
		if err := rows.Scan(&rec.Seq, &rec.EmailHash, &rec.PublicKey, &rec.IssuedAt, &rec.Type, &rec.Signature); err != nil {
			return nil, err
		}
		records = append(records, rec)
	}
	return records, rows.Err()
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
		seq, err := appendEntry(db, digest, conf.PublicKey, issuedAt, entryKey)
		if err != nil {
			writeJSON(w, 500, map[string]string{"detail": "database error"})
			return
		}
		writeJSON(w, 200, map[string]any{"status": "registered", "email_hash": digest, "seq": seq})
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
		digest := ank.EmailHash(reg.Email)
		var keyCount int
		if err := db.QueryRow("SELECT COUNT(*) FROM key_history WHERE email_hash = ? AND type = ?", digest, entryKey).Scan(&keyCount); err != nil {
			writeJSON(w, 500, map[string]string{"detail": "database error"})
			return
		}
		if keyCount == 0 {
			writeJSON(w, 404, map[string]string{"detail": "unknown key"})
			return
		}
		seq, err := appendEntry(db, digest, "", time.Now().UTC().Format(time.RFC3339), entryRevoke)
		if err != nil {
			writeJSON(w, 500, map[string]string{"detail": "database error"})
			return
		}
		writeJSON(w, 200, map[string]any{"status": "revoked", "seq": seq})
	})
	mux.HandleFunc("GET /keys/{digest}", func(w http.ResponseWriter, r *http.Request) {
		digest := r.PathValue("digest")
		publicKey, signature, issuedAt, revokedAt, found := currentKey(db, digest)
		if !found {
			writeJSON(w, 404, map[string]string{"detail": "unknown key"})
			return
		}
		writeJSON(w, 200, map[string]string{"email_hash": digest, "public_key": publicKey, "signature": signature, "issued_at": issuedAt, "revoked_at": revokedAt})
	})
	// Public audit endpoints: the signed log head, the whole append-only log
	// (optionally from a sequence number), and a single user's key history.
	mux.HandleFunc("GET /keys/head", func(w http.ResponseWriter, r *http.Request) {
		var seq int64
		var headHex, headSig string
		err := db.QueryRow("SELECT seq, head, signature FROM log_head WHERE id = 1").Scan(&seq, &headHex, &headSig)
		if err == sql.ErrNoRows {
			headHex = hex.EncodeToString(genesisHead())
			seq = 0
			headSig = signHead(0, headHex)
		} else if err != nil {
			writeJSON(w, 500, map[string]string{"detail": "database error"})
			return
		}
		writeJSON(w, 200, map[string]any{"seq": seq, "head": headHex, "signature": headSig})
	})
	mux.HandleFunc("GET /keys/log", func(w http.ResponseWriter, r *http.Request) {
		var from int64
		if f := r.URL.Query().Get("from"); f != "" {
			n, err := strconv.ParseInt(f, 10, 64)
			if err != nil || n < 0 {
				writeJSON(w, 400, map[string]string{"detail": "bad from"})
				return
			}
			from = n
		}
		records, err := queryRecords(db, "seq >= ?", from)
		if err != nil {
			writeJSON(w, 500, map[string]string{"detail": "database error"})
			return
		}
		writeJSON(w, 200, map[string]any{"entries": records})
	})
	mux.HandleFunc("GET /keys/{digest}/history", func(w http.ResponseWriter, r *http.Request) {
		digest := r.PathValue("digest")
		records, err := queryRecords(db, "email_hash = ?", digest)
		if err != nil {
			writeJSON(w, 500, map[string]string{"detail": "database error"})
			return
		}
		if len(records) == 0 {
			writeJSON(w, 404, map[string]string{"detail": "unknown key"})
			return
		}
		writeJSON(w, 200, map[string]any{"email_hash": digest, "entries": records})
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