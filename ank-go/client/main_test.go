package main

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"testing"

	"golang.org/x/crypto/nacl/box"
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
	plaintext, err := decrypt(privateB64, ciphertext)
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
	if _, err := decrypt(base64.StdEncoding.EncodeToString(wrong[:]), ciphertext); err == nil {
		t.Fatal("expected decryption failure with wrong key")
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
