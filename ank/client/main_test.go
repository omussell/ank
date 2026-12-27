package main

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"testing"

	"golang.org/x/crypto/ed25519"
	"golang.org/x/crypto/nacl/box"

	"ank/internal/ank"
)

func TestEncryptDecryptRoundtrip(t *testing.T) {
	public, private, err := box.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	publicB64 := base64.StdEncoding.EncodeToString(public[:])
	privateB64 := base64.StdEncoding.EncodeToString(private[:])
	ciphertext, err := encryptTo(publicB64, "hello ank")
	if err != nil {
		t.Fatal(err)
	}
	plaintext, err := decrypt(publicB64, privateB64, ciphertext)
	if err != nil {
		t.Fatal(err)
	}
	if plaintext != "hello ank" {
		t.Fatalf("got %q", plaintext)
	}
}

func TestDecryptWithWrongKeyFails(t *testing.T) {
	public, _, err := box.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, wrong, err := box.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ciphertext, err := encryptTo(base64.StdEncoding.EncodeToString(public[:]), "secret")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := decrypt(base64.StdEncoding.EncodeToString(public[:]), base64.StdEncoding.EncodeToString(wrong[:]), ciphertext); err == nil {
		t.Fatal("expected decryption failure with wrong key")
	}
}

func TestEncryptRejectsLowOrderKey(t *testing.T) {
	lowOrder := make([]byte, 32)
	if _, err := encryptTo(base64.StdEncoding.EncodeToString(lowOrder), "hello"); err == nil {
		t.Fatal("expected error for low-order recipient key")
	}
	if _, err := encryptTo(base64.StdEncoding.EncodeToString([]byte{1, 2, 3}), "hello"); err == nil {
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
	oldPub, oldPriv, err := box.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	newPub, newPriv, err := box.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ciphertext, err := encryptTo(base64.StdEncoding.EncodeToString(oldPub[:]), "old mail")
	if err != nil {
		t.Fatal(err)
	}
	config := userConfig{
		Email:      "alice@company1.com",
		PublicKey:  base64.StdEncoding.EncodeToString(newPub[:]),
		PrivateKey: base64.StdEncoding.EncodeToString(newPriv[:]),
		Keyring: []retiredKey{{
			PublicKey:  base64.StdEncoding.EncodeToString(oldPub[:]),
			PrivateKey: base64.StdEncoding.EncodeToString(oldPriv[:]),
		}},
	}
	plaintext, err := decryptWithKeyring(config, ciphertext)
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
