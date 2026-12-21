package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"sync"

	"ank/internal/ank"
)

var (
	mu   sync.RWMutex
	keys = map[string]string{}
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

func newMux() *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /keys", func(w http.ResponseWriter, r *http.Request) {
		var reg keyRegistration
		if err := json.NewDecoder(r.Body).Decode(&reg); err != nil {
			writeJSON(w, 400, map[string]string{"detail": "bad request"})
			return
		}
		digest := ank.EmailHash(reg.Email)
		mu.Lock()
		keys[digest] = reg.PublicKey
		mu.Unlock()
		writeJSON(w, 200, map[string]string{"status": "registered", "email_hash": digest})
	})
	mux.HandleFunc("GET /keys/{digest}", func(w http.ResponseWriter, r *http.Request) {
		digest := r.PathValue("digest")
		mu.RLock()
		publicKey, ok := keys[digest]
		mu.RUnlock()
		if !ok {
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
