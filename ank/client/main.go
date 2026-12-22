package main

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/crypto/ed25519"
	"golang.org/x/crypto/nacl/box"

	"ank/internal/ank"
)

var ankDir = filepath.Join(os.Getenv("HOME"), ".ank")

type domainConfig struct {
	Server      string `json:"server"`
	KT          string `json:"kt"`
	KTPublicKey string `json:"kt_public_key,omitempty"`
}

type keyEntry struct {
	EmailHash string `json:"email_hash"`
	PublicKey string `json:"public_key"`
	Signature string `json:"signature"`
	IssuedAt  string `json:"issued_at"`
}

type envelope struct {
	From      string `json:"from"`
	SenderPub string `json:"sender_pub"`
	Body      string `json:"body"`
}

type messageRow struct {
	Ciphertext string `json:"ciphertext"`
	CreatedAt  string `json:"created_at"`
}

func fail(format string, args ...any) {
	fmt.Fprintf(os.Stderr, format+"\n", args...)
	os.Exit(1)
}

func readJSONFile(path string, v any) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	return json.Unmarshal(data, v)
}

func writeFile(path string, value any) {
	data, err := json.Marshal(value)
	if err != nil {
		fail("%v", err)
	}
	if err := os.WriteFile(path, data, 0o644); err != nil {
		fail("%v", err)
	}
}

type userConfig struct {
	Email      string `json:"email"`
	PrivateKey string `json:"private_key"`
	PublicKey  string `json:"public_key"`
}

var configPath string

func loadConfig() userConfig {
	var config userConfig
	if err := readJSONFile(configPath, &config); err != nil || config.Email == "" || config.PrivateKey == "" || config.PublicKey == "" {
		fail("not registered, run: ank register (config: %s)", configPath)
	}
	return config
}

func loadDomains() map[string]domainConfig {
	var domains map[string]domainConfig
	if err := readJSONFile(filepath.Join(ankDir, "domains.json"), &domains); err != nil {
		fail("no domain config found, create ~/.ank/domains.json mapping domain to {server, kt} URLs")
	}
	return domains
}

func domainEndpoint(domains map[string]domainConfig, domain, kind string) (string, bool) {
	entry, ok := domains[domain]
	if !ok {
		return "", false
	}
	if kind == "server" {
		return entry.Server, true
	}
	return entry.KT, true
}

func endpoint(domains map[string]domainConfig, domain, kind string) string {
	url, ok := domainEndpoint(domains, domain, kind)
	if !ok {
		fail("no config for domain %s in ~/.ank/domains.json", domain)
	}
	return url
}

func encryptTo(publicKeyB64, plaintext string) (string, error) {
	recipient, err := base64.StdEncoding.DecodeString(publicKeyB64)
	if err != nil {
		return "", err
	}
	var recipientKey [32]byte
	copy(recipientKey[:], recipient)
	ephPublic, ephPrivate, err := box.GenerateKey(rand.Reader)
	if err != nil {
		return "", err
	}
	var nonce [24]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return "", err
	}
	sealed := box.Seal(nil, []byte(plaintext), &nonce, &recipientKey, ephPrivate)
	out := append(append([]byte{}, ephPublic[:]...), nonce[:]...)
	out = append(out, sealed...)
	return base64.StdEncoding.EncodeToString(out), nil
}

func decrypt(privateKeyB64, ciphertextB64 string) (string, error) {
	private, err := base64.StdEncoding.DecodeString(privateKeyB64)
	if err != nil {
		return "", err
	}
	var privateKey [32]byte
	copy(privateKey[:], private)
	ciphertext, err := base64.StdEncoding.DecodeString(ciphertextB64)
	if err != nil {
		return "", err
	}
	if len(ciphertext) < 56 {
		return "", fmt.Errorf("ciphertext too short")
	}
	var ephPublic [32]byte
	copy(ephPublic[:], ciphertext[:32])
	var nonce [24]byte
	copy(nonce[:], ciphertext[32:56])
	plaintext, ok := box.Open(nil, ciphertext[56:], &nonce, &ephPublic, &privateKey)
	if !ok {
		return "", fmt.Errorf("decryption failed")
	}
	return string(plaintext), nil
}

func postJSON(url string, body any) (*http.Response, error) {
	data, err := json.Marshal(body)
	if err != nil {
		return nil, err
	}
	return http.Post(url, "application/json", bytes.NewReader(data))
}

func lookupKey(ktURL, email string) (keyEntry, bool) {
	response, err := http.Get(fmt.Sprintf("%s/keys/%s", ktURL, ank.EmailHash(email)))
	if err != nil {
		fail("KT unreachable: %v", err)
	}
	defer response.Body.Close()
	if response.StatusCode != 200 {
		return keyEntry{}, false
	}
	var entry keyEntry
	if err := json.NewDecoder(response.Body).Decode(&entry); err != nil {
		fail("bad KT response: %v", err)
	}
	return entry, true
}

func pinnedKTPublicKey(domains map[string]domainConfig, domain string) string {
	entry, ok := domains[domain]
	if !ok {
		return ""
	}
	return entry.KTPublicKey
}

func verifyKTSignature(pinB64 string, entry keyEntry) bool {
	pin, err := base64.StdEncoding.DecodeString(pinB64)
	if err != nil || len(pin) != ed25519.PublicKeySize {
		return false
	}
	stmt, err := json.Marshal(ank.KeyStatement{EmailHash: entry.EmailHash, PublicKey: entry.PublicKey, IssuedAt: entry.IssuedAt})
	if err != nil {
		return false
	}
	signature, err := base64.StdEncoding.DecodeString(entry.Signature)
	if err != nil {
		return false
	}
	return ed25519.Verify(ed25519.PublicKey(pin), stmt, signature)
}

func cmdRegister(args []string) {
	fs := flag.NewFlagSet("register", flag.ExitOnError)
	fs.Parse(args)
	email := fs.Arg(0)
	if email == "" {
		fail("usage: ank register EMAIL")
	}
	domains := loadDomains()
	server := endpoint(domains, ank.DomainOf(email), "server")
	kt := endpoint(domains, ank.DomainOf(email), "kt")

	var config userConfig
	_ = readJSONFile(configPath, &config)
	if config.Email != email || config.PrivateKey == "" {
		publicKey, privateKey, err := box.GenerateKey(rand.Reader)
		if err != nil {
			fail("key generation failed: %v", err)
		}
		config = userConfig{
			Email:      email,
			PrivateKey: base64.StdEncoding.EncodeToString(privateKey[:]),
			PublicKey:  base64.StdEncoding.EncodeToString(publicKey[:]),
		}
	}
	publicKeyB64 := config.PublicKey

	if dir := filepath.Dir(configPath); dir != "" {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			fail("%v", err)
		}
	}
	writeFile(configPath, config)

	response, err := postJSON(kt+"/keys", map[string]string{"email": email, "public_key": publicKeyB64})
	if err != nil {
		fail("KT unreachable: %v", err)
	}
	response.Body.Close()
	if response.StatusCode != 200 {
		fail("key transparency registration failed: %d", response.StatusCode)
	}
	response, err = postJSON(server+"/users", map[string]string{
		"email_hash": ank.EmailHash(email),
	})
	if err != nil {
		fail("server unreachable: %v", err)
	}
	response.Body.Close()
	if response.StatusCode != 201 && response.StatusCode != 409 {
		fail("server registration failed: %d", response.StatusCode)
	}
	fmt.Printf("registered %s\n", email)
}

func cmdSend(args []string) {
	fs := flag.NewFlagSet("send", flag.ExitOnError)
	to := fs.String("to", "", "recipient email")
	message := fs.String("message", "", "plain text message")
	fs.Parse(args)
	if *to == "" || *message == "" {
		fail("usage: ank send --to EMAIL --message MSG")
	}
	config := loadConfig()
	domains := loadDomains()
	toDomain := ank.DomainOf(*to)
	server := endpoint(domains, toDomain, "server")

	recipient, found := lookupKey(endpoint(domains, toDomain, "kt"), *to)
	if !found {
		fail("no public key for %s", *to)
	}

	payload, err := json.Marshal(envelope{
		From:      config.Email,
		SenderPub: config.PublicKey,
		Body:      *message,
	})
	if err != nil {
		fail("%v", err)
	}
	ciphertext, err := encryptTo(recipient.PublicKey, string(payload))
	if err != nil {
		fail("encryption failed: %v", err)
	}
	response, err := postJSON(server+"/messages", map[string]string{
		"recipient_hash": ank.EmailHash(*to),
		"ciphertext":     ciphertext,
	})
	if err != nil {
		fail("server unreachable: %v", err)
	}
	response.Body.Close()
	if response.StatusCode != 201 {
		fail("send failed: %d", response.StatusCode)
	}
	fmt.Println("sent")
}

func selectMessages(messages []messageRow, dateRange string) ([]messageRow, error) {
	if dateRange == "" {
		if len(messages) == 0 {
			return nil, nil
		}
		return messages[len(messages)-1:], nil
	}
	parts := strings.Split(dateRange, ",")
	if len(parts) != 2 {
		return nil, fmt.Errorf("range must be START,END in ISO days (e.g. 2026-12-20,2026-12-21), got %q", dateRange)
	}
	start, err := time.Parse("2006-01-02", strings.TrimSpace(parts[0]))
	if err != nil {
		return nil, fmt.Errorf("bad start date %q: %v", parts[0], err)
	}
	end, err := time.Parse("2006-01-02", strings.TrimSpace(parts[1]))
	if err != nil {
		return nil, fmt.Errorf("bad end date %q: %v", parts[1], err)
	}
	endExclusive := end.AddDate(0, 0, 1)
	var selected []messageRow
	for _, m := range messages {
		t, err := time.Parse(time.RFC3339, m.CreatedAt)
		if err != nil {
			t, err = time.Parse("2006-01-02 15:04:05", m.CreatedAt)
		}
		if err != nil {
			continue
		}
		if !t.Before(start) && t.Before(endExclusive) {
			selected = append(selected, m)
		}
	}
	return selected, nil
}

func cmdRead(args []string) {
	fs := flag.NewFlagSet("read", flag.ExitOnError)
	dateRange := fs.String("range", "", "messages in ISO day range START,END (default: latest message only)")
	fs.Parse(args)
	config := loadConfig()
	domains := loadDomains()
	server := endpoint(domains, ank.DomainOf(config.Email), "server")

	response, err := http.Get(fmt.Sprintf("%s/messages/%s", server, ank.EmailHash(config.Email)))
	if err != nil {
		fail("server unreachable: %v", err)
	}
	defer response.Body.Close()
	var messages []messageRow
	if err := json.NewDecoder(response.Body).Decode(&messages); err != nil {
		fail("bad server response: %v", err)
	}
	selected, err := selectMessages(messages, *dateRange)
	if err != nil {
		fail("%v", err)
	}
	if len(selected) == 0 {
		fmt.Println("no messages")
		return
	}
	privateKeyB64 := config.PrivateKey
	for _, m := range selected {
		plaintext, err := decrypt(privateKeyB64, m.Ciphertext)
		if err != nil {
			fmt.Printf("[%s] <undecryptable>\n", m.CreatedAt)
			continue
		}
		var env envelope
		if err := json.Unmarshal([]byte(plaintext), &env); err != nil {
			fmt.Printf("[%s] <undecryptable>\n", m.CreatedAt)
			continue
		}
		status := "unverified"
		if ktURL, ok := domainEndpoint(domains, ank.DomainOf(env.From), "kt"); ok {
			if entry, found := lookupKey(ktURL, env.From); found && entry.EmailHash == ank.EmailHash(env.From) && entry.PublicKey == env.SenderPub {
				if pin := pinnedKTPublicKey(domains, ank.DomainOf(env.From)); pin == "" || verifyKTSignature(pin, entry) {
					status = "verified"
				}
			}
		}
		fmt.Printf("[%s] %s (%s): %s\n", m.CreatedAt, env.From, status, env.Body)
	}
}

func cmdWhoami() {
	config := loadConfig()
	fmt.Println(config.Email)
}

func main() {
	flag.StringVar(&configPath, "config", filepath.Join(ankDir, "config.json"), "config file path")
	flag.Parse()
	rest := flag.Args()
	if len(rest) < 1 {
		fail("usage: ank [-config PATH] <register|send|read|whoami>")
	}
	args := rest[1:]
	switch rest[0] {
	case "register":
		cmdRegister(args)
	case "send":
		cmdSend(args)
	case "read":
		cmdRead(args)
	case "whoami":
		cmdWhoami()
	default:
		fail("unknown command: %s", rest[0])
	}
}
