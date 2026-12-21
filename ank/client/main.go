package main

import (
	"bytes"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"net/http"
	"os"
	"path/filepath"

	"golang.org/x/crypto/nacl/box"

	"ank/internal/ank"
)

var ankDir = filepath.Join(os.Getenv("HOME"), ".ank")

type domainConfig struct {
	Server string `json:"server"`
	KT     string `json:"kt"`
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

func loadConfig() map[string]string {
	var config map[string]string
	if err := readJSONFile(filepath.Join(ankDir, "config.json"), &config); err != nil || config["email"] == "" {
		fail("not registered, run: ank register")
	}
	return config
}

type keyPair struct {
	PrivateKey string `json:"private_key"`
	PublicKey  string `json:"public_key"`
}

func loadKeys() map[string]keyPair {
	var keys map[string]keyPair
	if err := readJSONFile(filepath.Join(ankDir, "keys.json"), &keys); err != nil {
		return map[string]keyPair{}
	}
	return keys
}

func loadKey(email string) keyPair {
	kp, ok := loadKeys()[email]
	if !ok || kp.PrivateKey == "" || kp.PublicKey == "" {
		fail("no keys for %s, run: ank register", email)
	}
	return kp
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

func lookupKey(ktURL, email string) (string, bool) {
	response, err := http.Get(fmt.Sprintf("%s/keys/%s", ktURL, ank.EmailHash(email)))
	if err != nil {
		fail("KT unreachable: %v", err)
	}
	defer response.Body.Close()
	if response.StatusCode != 200 {
		return "", false
	}
	var body struct {
		PublicKey string `json:"public_key"`
	}
	if err := json.NewDecoder(response.Body).Decode(&body); err != nil {
		fail("bad KT response: %v", err)
	}
	return body.PublicKey, true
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

	keys := loadKeys()
	kp, ok := keys[email]
	if !ok {
		publicKey, privateKey, err := box.GenerateKey(rand.Reader)
		if err != nil {
			fail("key generation failed: %v", err)
		}
		kp = keyPair{
			PrivateKey: base64.StdEncoding.EncodeToString(privateKey[:]),
			PublicKey:  base64.StdEncoding.EncodeToString(publicKey[:]),
		}
		keys[email] = kp
	}
	publicKeyB64 := kp.PublicKey

	if err := os.MkdirAll(ankDir, 0o755); err != nil {
		fail("%v", err)
	}
	writeFile(filepath.Join(ankDir, "keys.json"), keys)
	writeFile(filepath.Join(ankDir, "config.json"), map[string]string{"email": email})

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
	senderKey := loadKey(config["email"])
	domains := loadDomains()
	toDomain := ank.DomainOf(*to)
	server := endpoint(domains, toDomain, "server")

	recipientKey, found := lookupKey(endpoint(domains, toDomain, "kt"), *to)
	if !found {
		fail("no public key for %s", *to)
	}

	payload, err := json.Marshal(envelope{
		From:      config["email"],
		SenderPub: senderKey.PublicKey,
		Body:      *message,
	})
	if err != nil {
		fail("%v", err)
	}
	ciphertext, err := encryptTo(recipientKey, string(payload))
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

func cmdRead() {
	config := loadConfig()
	myKey := loadKey(config["email"])
	domains := loadDomains()
	server := endpoint(domains, ank.DomainOf(config["email"]), "server")

	response, err := http.Get(fmt.Sprintf("%s/messages/%s", server, ank.EmailHash(config["email"])))
	if err != nil {
		fail("server unreachable: %v", err)
	}
	defer response.Body.Close()
	var messages []messageRow
	if err := json.NewDecoder(response.Body).Decode(&messages); err != nil {
		fail("bad server response: %v", err)
	}
	if len(messages) == 0 {
		fmt.Println("no messages")
		return
	}
	privateKeyB64 := myKey.PrivateKey
	for _, m := range messages {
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
			if published, found := lookupKey(ktURL, env.From); found {
				if subtle.ConstantTimeCompare([]byte(published), []byte(env.SenderPub)) == 1 {
					status = "verified"
				}
			}
		}
		fmt.Printf("[%s] %s (%s): %s\n", m.CreatedAt, env.From, status, env.Body)
	}
}

func cmdWhoami() {
	config := loadConfig()
	fmt.Println(config["email"])
}

func main() {
	if len(os.Args) < 2 {
		fail("usage: ank <register|send|read|whoami>")
	}
	args := os.Args[2:]
	switch os.Args[1] {
	case "register":
		cmdRegister(args)
	case "send":
		cmdSend(args)
	case "read":
		cmdRead()
	case "whoami":
		cmdWhoami()
	default:
		fail("unknown command: %s", os.Args[1])
	}
}
