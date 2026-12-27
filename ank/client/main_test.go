package main

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"testing"

	"golang.org/x/crypto/ed25519"

	"ank/internal/ank"
)

func generateKeyPair(t *testing.T) (publicB64, privateB64 string) {
	t.Helper()
	priv, err := hpkeKEM.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	privBytes, err := priv.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(priv.PublicKey().Bytes()), base64.StdEncoding.EncodeToString(privBytes)
}

func TestEncryptDecryptRoundtrip(t *testing.T) {
	publicB64, privateB64 := generateKeyPair(t)
	ciphertext, err := encryptTo(publicB64, "info", "hello ank")
	if err != nil {
		t.Fatal(err)
	}
	plaintext, err := decrypt("info", privateB64, ciphertext)
	if err != nil {
		t.Fatal(err)
	}
	if plaintext != "hello ank" {
		t.Fatalf("got %q", plaintext)
	}
}

func TestDecryptWithWrongKeyFails(t *testing.T) {
	publicB64, _ := generateKeyPair(t)
	_, wrongPrivateB64 := generateKeyPair(t)
	ciphertext, err := encryptTo(publicB64, "info", "secret")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := decrypt("info", wrongPrivateB64, ciphertext); err == nil {
		t.Fatal("expected decryption failure with wrong key")
	}
}

func TestDecryptWithWrongInfoFails(t *testing.T) {
	publicB64, privateB64 := generateKeyPair(t)
	ciphertext, err := encryptTo(publicB64, "recipient-a", "secret")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := decrypt("recipient-b", privateB64, ciphertext); err == nil {
		t.Fatal("expected decryption failure with wrong info binding")
	}
}

func TestEncryptRejectsLowOrderKey(t *testing.T) {
	lowOrder := make([]byte, 32)
	if _, err := encryptTo(base64.StdEncoding.EncodeToString(lowOrder), "info", "hello"); err == nil {
		t.Fatal("expected error for low-order recipient key")
	}
	if _, err := encryptTo(base64.StdEncoding.EncodeToString([]byte{1, 2, 3}), "info", "hello"); err == nil {
		t.Fatal("expected error for short recipient key")
	}
}

func TestSelectMessages(t *testing.T) {
	messages := []messageRow{
		{Ciphertext: "a", CreatedAt: "2026-12-19T10:00:00Z"},
		{Ciphertext: "b", CreatedAt: "2026-12-20 10:00:00"},
		{Ciphertext: "c", CreatedAt: "2026-12-21T10:00:00Z"},
		{Ciphertext: "d", CreatedAt: "2026-12-22T10:00:00Z"},
	}

	latest, err := selectMessages(messages, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(latest) != 1 || latest[0].Ciphertext != "d" {
		t.Fatalf("expected only latest, got %+v", latest)
	}

	inRange, err := selectMessages(messages, "2026-12-20,2026-12-21")
	if err != nil {
		t.Fatal(err)
	}
	if len(inRange) != 2 || inRange[0].Ciphertext != "b" || inRange[1].Ciphertext != "c" {
		t.Fatalf("expected b and c, got %+v", inRange)
	}

	empty, err := selectMessages(nil, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(empty) != 0 {
		t.Fatalf("expected no messages, got %+v", empty)
	}

	if _, err := selectMessages(messages, "2026-12-20"); err == nil {
		t.Fatal("expected error for malformed range")
	}
	if _, err := selectMessages(messages, "nope,2026-12-21"); err == nil {
		t.Fatal("expected error for bad start date")
	}
}

func TestOpenChallengeRoundtrip(t *testing.T) {
	publicB64, privateB64 := generateKeyPair(t)
	challenge := []byte("proof-of-possession challenge")
	sealed, err := encryptTo(publicB64, popInfo, string(challenge))
	if err != nil {
		t.Fatal(err)
	}
	got, err := openChallenge(privateB64, sealed)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, challenge) {
		t.Fatalf("got %q", got)
	}
	_, otherPrivateB64 := generateKeyPair(t)
	if _, err := openChallenge(otherPrivateB64, sealed); err == nil {
		t.Fatal("challenge opened with wrong private key")
	}
}

func TestVerifyKTSignature(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	entry := keyEntry{
		EmailHash: "abc123",
		PublicKey: "cHVibGlr",
		IssuedAt:  "2026-12-21T16:39:39Z",
	}
	stmt, err := json.Marshal(ank.KeyStatement{EmailHash: entry.EmailHash, PublicKey: entry.PublicKey, IssuedAt: entry.IssuedAt})
	if err != nil {
		t.Fatal(err)
	}
	entry.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(priv, stmt))
	pin := base64.StdEncoding.EncodeToString(pub)

	if !verifyKTSignature(pin, entry) {
		t.Fatal("valid signature rejected")
	}
	tampered := entry
	tampered.PublicKey = "dGFtcGVyZWQ="
	if verifyKTSignature(pin, tampered) {
		t.Fatal("tampered entry accepted")
	}
	other, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if verifyKTSignature(base64.StdEncoding.EncodeToString(other), entry) {
		t.Fatal("entry accepted under wrong pinned key")
	}
}

func TestDecryptWithKeyring(t *testing.T) {
	oldPublicB64, oldPrivateB64 := generateKeyPair(t)
	newPublicB64, newPrivateB64 := generateKeyPair(t)
	ciphertext, err := encryptTo(oldPublicB64, "info", "old mail")
	if err != nil {
		t.Fatal(err)
	}
	config := userConfig{
		Email:      "alice@company1.com",
		PublicKey:  newPublicB64,
		PrivateKey: newPrivateB64,
		Keyring: []retiredKey{{
			PublicKey:  oldPublicB64,
			PrivateKey: oldPrivateB64,
		}},
	}
	plaintext, err := decryptWithKeyring(config, "info", ciphertext)
	if err != nil || plaintext != "old mail" {
		t.Fatalf("keyring fallback failed: %v %q", err, plaintext)
	}
}

func TestEnvelopeRoundtrip(t *testing.T) {
	payload, err := json.Marshal(envelope{
		From:      "alice@company1.com",
		SenderPub: "cHVibGlr",
		Body:      "hi bob",
	})
	if err != nil {
		t.Fatal(err)
	}
	var env envelope
	if err := json.Unmarshal(payload, &env); err != nil {
		t.Fatal(err)
	}
	if env.From != "alice@company1.com" || env.Body != "hi bob" || env.SenderPub != "cHVibGlr" {
		t.Fatalf("got %+v", env)
	}
}
