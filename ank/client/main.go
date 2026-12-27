package main

import (
	"bufio"
	"bytes"
	"crypto/ecdh"
	"crypto/hpke"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/crypto/ed25519"
	"golang.org/x/term"

	"ank/internal/ank"
)

var ankDir = filepath.Join(os.Getenv("HOME"), ".ank")

// Message crypto: HPKE ciphersuite DHKEM(X25519, HKDF-SHA256) + ChaCha20-Poly1305.
var (
	hpkeKEM  = hpke.DHKEM(ecdh.X25519())
	hpkeKDF  = hpke.HKDFSHA256()
	hpkeAEAD = hpke.ChaCha20Poly1305()
)

type domainConfig struct {
	Server      string `json:"server"`
	KT          string `json:"kt"`
	KTPublicKey string `json:"kt_public_key,omitempty"`
	Authelia    string `json:"authelia,omitempty"`
}

type keyEntry struct {
	EmailHash string `json:"email_hash"`
	PublicKey string `json:"public_key"`
	Signature string `json:"signature"`
	IssuedAt  string `json:"issued_at"`
	RevokedAt string `json:"revoked_at"`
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

type retiredKey struct {
	PublicKey  string `json:"public_key"`
	PrivateKey string `json:"private_key"`
	RotatedAt  string `json:"rotated_at"`
}

type userConfig struct {
	Email      string       `json:"email"`
	PrivateKey string       `json:"private_key"`
	PublicKey  string       `json:"public_key"`
	Keyring    []retiredKey `json:"keyring,omitempty"`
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

func encryptTo(publicKeyB64, info, plaintext string) (string, error) {
	recipient, err := base64.StdEncoding.DecodeString(publicKeyB64)
	if err != nil {
		return "", err
	}
	if len(recipient) != 32 {
		return "", fmt.Errorf("recipient public key must be 32 bytes")
	}
	pub, err := hpkeKEM.NewPublicKey(recipient)
	if err != nil {
		return "", fmt.Errorf("recipient public key invalid: %w", err)
	}
	sealed, err := hpke.Seal(pub, hpkeKDF, hpkeAEAD, []byte(info), []byte(plaintext))
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(sealed), nil
}

func decrypt(info, privateKeyB64, ciphertextB64 string) (string, error) {
	private, err := base64.StdEncoding.DecodeString(privateKeyB64)
	if err != nil {
		return "", err
	}
	if len(private) != 32 {
		return "", fmt.Errorf("private key must be 32 bytes")
	}
	priv, err := hpkeKEM.NewPrivateKey(private)
	if err != nil {
		return "", err
	}
	ciphertext, err := base64.StdEncoding.DecodeString(ciphertextB64)
	if err != nil {
		return "", err
	}
	plaintext, err := hpke.Open(priv, hpkeKDF, hpkeAEAD, []byte(info), ciphertext)
	if err != nil {
		return "", fmt.Errorf("decryption failed")
	}
	return string(plaintext), nil
}

// decryptWithKeyring tries the active key first, then retired keyring
// entries, so messages encrypted before a rotation stay readable.
func decryptWithKeyring(config userConfig, info, ciphertextB64 string) (string, error) {
	if plaintext, err := decrypt(info, config.PrivateKey, ciphertextB64); err == nil {
		return plaintext, nil
	}
	for _, k := range config.Keyring {
		if plaintext, err := decrypt(info, k.PrivateKey, ciphertextB64); err == nil {
			return plaintext, nil
		}
	}
	return "", fmt.Errorf("decryption failed")
}

// popInfo labels the KT proof-of-possession challenge, matching the server.
const popInfo = "ank-kt-pop"

// openChallenge opens a KT proof-of-possession challenge sealed to our key.
func openChallenge(privateKeyB64, challengeB64 string) ([]byte, error) {
	private, err := base64.StdEncoding.DecodeString(privateKeyB64)
	if err != nil {
		return nil, err
	}
	if len(private) != 32 {
		return nil, fmt.Errorf("private key must be 32 bytes")
	}
	priv, err := hpkeKEM.NewPrivateKey(private)
	if err != nil {
		return nil, err
	}
	ciphertext, err := base64.StdEncoding.DecodeString(challengeB64)
	if err != nil {
		return nil, err
	}
	return hpke.Open(priv, hpkeKDF, hpkeAEAD, []byte(popInfo), ciphertext)
}

// publishKey registers the config's public key at KT via the two-step
// proof-of-possession flow: request a challenge, decrypt it, confirm.
func publishKey(domains map[string]domainConfig, config userConfig) {
	domain := ank.DomainOf(config.Email)
	kt := endpoint(domains, domain, "kt")
	response, err := apiRequest("POST", kt+"/keys", map[string]string{"email": config.Email, "public_key": config.PublicKey}, config.Email, domain)
	if err != nil {
		if errors.Is(err, errNotLoggedIn) {
			fail("KT registration requires login — run: ank login, then retry")
		}
		fail("key transparency unreachable: %v", err)
	}
	if response.StatusCode != 200 {
		response.Body.Close()
		fail("key transparency registration failed: %d", response.StatusCode)
	}
	var chal struct {
		Challenge string `json:"challenge"`
	}
	if err := json.NewDecoder(response.Body).Decode(&chal); err != nil {
		response.Body.Close()
		fail("bad KT response: %v", err)
	}
	response.Body.Close()
	proof, err := openChallenge(config.PrivateKey, chal.Challenge)
	if err != nil {
		fail("proof-of-possession failed: %v", err)
	}
	response, err = apiRequest("POST", kt+"/keys/confirm", map[string]string{
		"email":      config.Email,
		"public_key": config.PublicKey,
		"proof":      base64.StdEncoding.EncodeToString(proof),
	}, config.Email, domain)
	if err != nil {
		fail("key transparency unreachable: %v", err)
	}
	response.Body.Close()
	if response.StatusCode != 200 {
		fail("proof-of-possession rejected: %d", response.StatusCode)
	}
}

var apiHTTP = &http.Client{
	CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
		return http.ErrUseLastResponse
	},
}

// tlsHint appends a remediation note when a TLS verification error is almost
// certainly the untrusted mkcert proxy certificate.
func tlsHint(err error) string {
	if strings.Contains(err.Error(), "x509") {
		return " (proxy certificate not trusted — run: mkcert -install)"
	}
	return ""
}

var (
	errNotLoggedIn = errors.New("not authenticated — run: ank login")
	errDenied      = errors.New("access denied by authorization policy")
)

type session struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

func usernameOf(email string) string {
	if i := strings.Index(email, "@"); i >= 0 {
		return email[:i]
	}
	return email
}

func sessionPath(domain, username string) string {
	return filepath.Join(ankDir, "sessions", domain, username+".json")
}

func loadSession(email, domain string) (session, bool) {
	var s session
	if err := readJSONFile(sessionPath(domain, usernameOf(email)), &s); err != nil || s.Name == "" {
		return session{}, false
	}
	return s, true
}

// apiRequest calls an ank server or KT endpoint. When email and domain are
// non-empty it attaches that user's Authelia session cookie for that domain
// if one exists. Redirects are not followed: a 302 from the proxy means the
// caller must log in.
func apiRequest(method, url string, body any, email, domain string) (*http.Response, error) {
	var reader io.Reader
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		reader = bytes.NewReader(data)
	}
	req, err := http.NewRequest(method, url, reader)
	if err != nil {
		return nil, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if email != "" {
		req.Header.Set("Remote-Email", email)
	}
	if email != "" && domain != "" {
		if s, ok := loadSession(email, domain); ok {
			req.AddCookie(&http.Cookie{Name: s.Name, Value: s.Value})
		}
	}
	resp, err := apiHTTP.Do(req)
	if err != nil {
		if hint := tlsHint(err); hint != "" {
			err = fmt.Errorf("%v%s", err, hint)
		}
		return nil, err
	}
	if resp.StatusCode == http.StatusFound || resp.StatusCode == http.StatusUnauthorized {
		resp.Body.Close()
		return nil, errNotLoggedIn
	}
	if resp.StatusCode == http.StatusForbidden {
		resp.Body.Close()
		return nil, errDenied
	}
	return resp, nil
}

func lookupKey(ktURL, email string) (keyEntry, bool) {
	response, err := apiRequest("GET", fmt.Sprintf("%s/keys/%s", ktURL, ank.EmailHash(email)), nil, "", "")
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
	domain := ank.DomainOf(email)
	server := endpoint(domains, domain, "server")

	var config userConfig
	_ = readJSONFile(configPath, &config)
	if config.Email != email || config.PrivateKey == "" {
		priv, err := hpkeKEM.GenerateKey()
		if err != nil {
			fail("key generation failed: %v", err)
		}
		privBytes, err := priv.Bytes()
		if err != nil {
			fail("key serialization failed: %v", err)
		}
		config = userConfig{
			Email:      email,
			PrivateKey: base64.StdEncoding.EncodeToString(privBytes),
			PublicKey:  base64.StdEncoding.EncodeToString(priv.PublicKey().Bytes()),
		}
	}
	if dir := filepath.Dir(configPath); dir != "" {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			fail("%v", err)
		}
	}
	writeFile(configPath, config)

	publishKey(domains, config)

	response, err := apiRequest("POST", server+"/users", map[string]string{
		"email_hash": ank.EmailHash(email),
	}, email, domain)
	if err != nil {
		fail("%v", err)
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
	if recipient.RevokedAt != "" {
		fail("recipient key for %s is revoked", *to)
	}

	payload, err := json.Marshal(envelope{
		From:      config.Email,
		SenderPub: config.PublicKey,
		Body:      *message,
	})
	if err != nil {
		fail("%v", err)
	}
	ciphertext, err := encryptTo(recipient.PublicKey, ank.EmailHash(*to), string(payload))
	if err != nil {
		fail("encryption failed: %v", err)
	}
	response, err := apiRequest("POST", server+"/messages", map[string]string{
		"recipient_hash": ank.EmailHash(*to),
		"ciphertext":     ciphertext,
	}, config.Email, toDomain)
	if err != nil {
		fail("%v", err)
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

	response, err := apiRequest("GET", fmt.Sprintf("%s/messages/%s", server, ank.EmailHash(config.Email)), nil, config.Email, ank.DomainOf(config.Email))
	if err != nil {
		fail("%v", err)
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
	for _, m := range selected {
		plaintext, err := decryptWithKeyring(config, ank.EmailHash(config.Email), m.Ciphertext)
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
			if entry, found := lookupKey(ktURL, env.From); found && entry.RevokedAt == "" && entry.EmailHash == ank.EmailHash(env.From) && entry.PublicKey == env.SenderPub {
				if pin := pinnedKTPublicKey(domains, ank.DomainOf(env.From)); pin != "" && verifyKTSignature(pin, entry) {
					status = "verified"
				}
			}
		}
		fmt.Printf("[%s] %s (%s): %s\n", m.CreatedAt, env.From, status, env.Body)
	}
}

func cmdRotate(args []string) {
	fs := flag.NewFlagSet("rotate", flag.ExitOnError)
	fs.Parse(args)
	config := loadConfig()
	domains := loadDomains()

	priv, err := hpkeKEM.GenerateKey()
	if err != nil {
		fail("key generation failed: %v", err)
	}
	privBytes, err := priv.Bytes()
	if err != nil {
		fail("key serialization failed: %v", err)
	}

	next := config
	next.PublicKey = base64.StdEncoding.EncodeToString(priv.PublicKey().Bytes())
	next.PrivateKey = base64.StdEncoding.EncodeToString(privBytes)
	publishKey(domains, next)

	next.Keyring = append(config.Keyring, retiredKey{
		PublicKey:  config.PublicKey,
		PrivateKey: config.PrivateKey,
		RotatedAt:  time.Now().UTC().Format(time.RFC3339),
	})
	writeFile(configPath, next)
	fmt.Println("rotated key; messages sent before rotation stay readable from the keyring")
}

func cmdWhoami() {
	config := loadConfig()
	fmt.Println(config.Email)
}

// resolveLogin resolves the Authelia username, domain, and portal URL for a
// login-style command, prompting for the username when the config has no email.
func resolveLogin(usernameFlag string) (username, domain, portal string) {
	var config userConfig
	_ = readJSONFile(configPath, &config)
	email := config.Email
	if usernameFlag == "" {
		if email == "" {
			fmt.Print("Username: ")
			line, err := bufio.NewReader(os.Stdin).ReadString('\n')
			if err != nil && line == "" {
				fail("username prompt failed: %v", err)
			}
			email = strings.TrimSpace(line)
			if email == "" {
				fail("no username entered")
			}
		}
		usernameFlag = usernameOf(email)
	}
	domain = ank.DomainOf(email)
	if domain == "" {
		fail("cannot resolve domain: %s has no email; run: ank register EMAIL", configPath)
	}
	entry, ok := loadDomains()[domain]
	if !ok || entry.Authelia == "" {
		fail("no Authelia URL for %s in ~/.ank/domains.json (add \"authelia\" to the domain entry)", domain)
	}
	return usernameFlag, domain, entry.Authelia
}

func promptPassword(passwordFlag string) string {
	if passwordFlag != "" {
		return passwordFlag
	}
	fmt.Print("Password: ")
	pw, err := term.ReadPassword(int(os.Stdin.Fd()))
	fmt.Println()
	if err != nil {
		fail("password prompt failed: %v", err)
	}
	return string(pw)
}

func promptLine(label string) string {
	fmt.Print(label)
	line, err := bufio.NewReader(os.Stdin).ReadString('\n')
	if err != nil {
		fail("%snot provided: %v", label, err)
	}
	return strings.TrimSpace(line)
}

// firstFactor runs the Authelia password factor and returns the session cookie.
func firstFactor(portal, username, password string) session {
	body, err := json.Marshal(map[string]any{
		"username":       username,
		"password":       password,
		"keepMeSignedIn": true,
	})
	if err != nil {
		fail("%v", err)
	}
	resp, err := apiHTTP.Post(portal+"/api/firstfactor", "application/json", bytes.NewReader(body))
	if err != nil {
		fail("Authelia unreachable: %v%s", err, tlsHint(err))
	}
	defer resp.Body.Close()
	var out struct {
		Status string `json:"status"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&out)
	if resp.StatusCode != http.StatusOK || out.Status != "OK" {
		fail("login failed (HTTP %d, status %q) — check the password", resp.StatusCode, out.Status)
	}
	cookies := resp.Cookies()
	if len(cookies) == 0 {
		fail("portal returned no session cookie")
	}
	return session{Name: cookies[0].Name, Value: cookies[0].Value}
}

func portalRequest(method, url string, body any, sess session) (*http.Response, error) {
	var reader io.Reader
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		reader = bytes.NewReader(data)
	}
	req, err := http.NewRequest(method, url, reader)
	if err != nil {
		return nil, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.AddCookie(&http.Cookie{Name: sess.Name, Value: sess.Value})
	return apiHTTP.Do(req)
}

func saveSession(domain, username string, sess session) {
	path := sessionPath(domain, username)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		fail("%v", err)
	}
	writeFile(path, sess)
}

func cmdLogin(args []string) {
	fs := flag.NewFlagSet("login", flag.ExitOnError)
	usernameFlag := fs.String("username", "", "Authelia username")
	passwordFlag := fs.String("password", "", "password (skips the interactive prompt)")
	totpFlag := fs.String("totp", "", "TOTP code (required when the account has a second factor enrolled)")
	fs.Parse(args)
	username, domain, portal := resolveLogin(*usernameFlag)
	fmt.Printf("logging in to %s as %s (portal: %s)\n", domain, username, portal)
	password := promptPassword(*passwordFlag)
	sess := firstFactor(portal, username, password)

	// If the account has TOTP enrolled, complete the second factor; the portal
	// regenerates the session when it does, so capture the final cookie.
	probe, err := portalRequest(http.MethodGet, portal+"/api/secondfactor/totp", nil, sess)
	if err != nil {
		fail("Authelia unreachable: %v%s", err, tlsHint(err))
	}
	defer probe.Body.Close()
	switch probe.StatusCode {
	case http.StatusNotFound:
		// No second factor enrolled; the first-factor session is final.
	case http.StatusOK:
		code := *totpFlag
		if code == "" {
			code = promptLine("TOTP code: ")
		}
		resp, err := portalRequest(http.MethodPost, portal+"/api/secondfactor/totp", map[string]string{"token": code}, sess)
		if err != nil {
			fail("Authelia unreachable: %v%s", err, tlsHint(err))
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			fail("TOTP rejected (HTTP %d) — codes rotate every 30s and cannot be reused", resp.StatusCode)
		}
		if cookies := resp.Cookies(); len(cookies) > 0 {
			sess = session{Name: cookies[0].Name, Value: cookies[0].Value}
		}
	default:
		fail("second-factor check failed (HTTP %d)", probe.StatusCode)
	}

	saveSession(domain, username, sess)
	fmt.Println("logged in")
}

// cmdEnrollTOTP starts TOTP enrollment. Registration requires an elevated
// session, so the command runs the one-time-code identity challenge first
// (code arrives in the user's identity email), then generates the secret
// server-side, saves the session, and prints it for the authenticator.
func cmdEnrollTOTP(args []string) {
	fs := flag.NewFlagSet("enroll-totp", flag.ExitOnError)
	usernameFlag := fs.String("username", "", "Authelia username")
	passwordFlag := fs.String("password", "", "password (skips the interactive prompt)")
	otcFlag := fs.String("otc", "", "one-time identity code (skips the prompt)")
	otcFile := fs.String("otc-file", "", "read the one-time identity code from the last line of this file")
	fs.Parse(args)
	username, domain, portal := resolveLogin(*usernameFlag)
	fmt.Printf("enrolling TOTP for %s as %s\n", domain, username)
	password := promptPassword(*passwordFlag)
	sess := firstFactor(portal, username, password)

	resp, err := portalRequest(http.MethodPost, portal+"/api/user/session/elevation", nil, sess)
	if err != nil {
		fail("Authelia unreachable: %v%s", err, tlsHint(err))
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		fail("elevation challenge failed (HTTP %d)", resp.StatusCode)
	}
	// Both elevation endpoints regenerate the session; track the newest cookie.
	if cookies := resp.Cookies(); len(cookies) > 0 {
		sess = session{Name: cookies[0].Name, Value: cookies[0].Value}
	}

	otc := *otcFlag
	if otc == "" && *otcFile != "" {
		line, err := lastOTCLine(*otcFile)
		if err != nil {
			fail("%v", err)
		}
		otc = line
	}
	if otc == "" {
		otc = promptLine("Identity code: ")
	}
	resp, err = portalRequest(http.MethodPut, portal+"/api/user/session/elevation", map[string]string{"otc": otc}, sess)
	if err != nil {
		fail("Authelia unreachable: %v%s", err, tlsHint(err))
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		fail("elevation failed (HTTP %d) — check the identity code", resp.StatusCode)
	}
	if cookies := resp.Cookies(); len(cookies) > 0 {
		sess = session{Name: cookies[0].Name, Value: cookies[0].Value}
	}

	resp, err = portalRequest(http.MethodPut, portal+"/api/secondfactor/totp/register",
		map[string]any{"algorithm": "SHA1", "length": 6, "period": 30}, sess)
	if err != nil {
		fail("Authelia unreachable: %v%s", err, tlsHint(err))
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		fail("TOTP registration failed (HTTP %d)", resp.StatusCode)
	}
	var out struct {
		Status string `json:"status"`
		Data   struct {
			Base32Secret string `json:"base32_secret"`
			OTPAuthURL   string `json:"otpauth_url"`
		} `json:"data"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		fail("%v", err)
	}
	if out.Status != "OK" || out.Data.Base32Secret == "" {
		fail("TOTP registration failed: %s", out.Status)
	}
	saveSession(domain, username, sess)
	fmt.Printf("base32_secret: %s\n", out.Data.Base32Secret)
	fmt.Printf("otpauth_url: %s\n", out.Data.OTPAuthURL)
	fmt.Println("registration pending (10 min) — verify with: ank enroll-verify --code CODE")
}

// lastOTCLine returns the last line of an Authelia filesystem-notifier file
// that looks like a one-time code: 8 upper-case letters/digits on their own
// line. Used by --otc-file for automated flows.
func lastOTCLine(path string) (string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	lines := strings.Split(string(data), "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		s := strings.TrimSpace(lines[i])
		if len(s) != 8 {
			continue
		}
		ok := true
		for _, r := range s {
			if !((r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9')) {
				ok = false
				break
			}
		}
		if ok {
			return s, nil
		}
	}
	return "", fmt.Errorf("no one-time code found in %s", path)
}

// cmdEnrollVerify confirms a pending TOTP enrollment with a generated code.
func cmdEnrollVerify(args []string) {
	fs := flag.NewFlagSet("enroll-verify", flag.ExitOnError)
	codeFlag := fs.String("code", "", "TOTP code from your authenticator")
	fs.Parse(args)
	var config userConfig
	if err := readJSONFile(configPath, &config); err != nil || config.Email == "" {
		fail("not registered, run: ank register (config: %s)", configPath)
	}
	domain := ank.DomainOf(config.Email)
	if domain == "" {
		fail("cannot resolve domain for %s", config.Email)
	}
	entry, ok := loadDomains()[domain]
	if !ok || entry.Authelia == "" {
		fail("no Authelia URL for %s in ~/.ank/domains.json", domain)
	}
	sess, ok := loadSession(config.Email, domain)
	if !ok {
		fail("no session for %s — run: ank enroll-totp", config.Email)
	}
	code := *codeFlag
	if code == "" {
		code = promptLine("TOTP code: ")
	}
	resp, err := portalRequest(http.MethodPost, entry.Authelia+"/api/secondfactor/totp/register", map[string]string{"token": code}, sess)
	if err != nil {
		fail("Authelia unreachable: %v%s", err, tlsHint(err))
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusForbidden {
		fail("TOTP verification failed (HTTP 403) — check the code, or the pending registration expired (run: ank enroll-totp)")
	}
	if resp.StatusCode != http.StatusOK {
		fail("TOTP verification failed (HTTP %d)", resp.StatusCode)
	}
	fmt.Println("TOTP enrolled")
}

func main() {
	flag.StringVar(&configPath, "config", filepath.Join(ankDir, "config.json"), "config file path")
	flag.Parse()
	rest := flag.Args()
	if len(rest) < 1 {
		fail("usage: ank [-config PATH] <register|rotate|send|read|login|enroll-totp|enroll-verify|whoami>")
	}
	args := rest[1:]
	switch rest[0] {
	case "register":
		cmdRegister(args)
	case "rotate":
		cmdRotate(args)
	case "send":
		cmdSend(args)
	case "read":
		cmdRead(args)
	case "login":
		cmdLogin(args)
	case "enroll-totp":
		cmdEnrollTOTP(args)
	case "enroll-verify":
		cmdEnrollVerify(args)
	case "whoami":
		cmdWhoami()
	default:
		fail("unknown command: %s", rest[0])
	}
}
