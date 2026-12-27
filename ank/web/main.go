//go:build js && wasm

// Command web builds the ank web client's crypto core as a WebAssembly
// module. It exposes the same primitives the CLI uses — HPKE seal/open,
// blake3 email hashing, KT proof-of-possession, statement verification —
// to JavaScript via syscall/js. Errors are reported by setting
// window.ankLastError; every exported function returns a string.
package main

import (
	"crypto/ecdh"
	"crypto/hpke"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"syscall/js"

	"golang.org/x/crypto/ed25519"

	"ank/internal/ank"
)

// Message crypto: HPKE ciphersuite DHKEM(X25519, HKDF-SHA256) + ChaCha20-Poly1305.
var (
	hpkeKEM  = hpke.DHKEM(ecdh.X25519())
	hpkeKDF  = hpke.HKDFSHA256()
	hpkeAEAD = hpke.ChaCha20Poly1305()
)

// popInfo labels the KT proof-of-possession challenge, matching the server.
const popInfo = "ank-kt-pop"

func setErr(err error) {
	if err != nil {
		js.Global().Set("ankLastError", err.Error())
	}
}

func decodeKey(b64, what string) ([]byte, error) {
	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", what, err)
	}
	if len(raw) != 32 {
		return nil, fmt.Errorf("%s must be 32 bytes", what)
	}
	return raw, nil
}

func ankEmailHash(email string) string {
	return ank.EmailHash(email)
}

func ankGenerateKey() string {
	priv, err := hpkeKEM.GenerateKey()
	if err != nil {
		setErr(err)
		return ""
	}
	privBytes, err := priv.Bytes()
	if err != nil {
		setErr(err)
		return ""
	}
	out, err := json.Marshal(map[string]string{
		"private_key": base64.StdEncoding.EncodeToString(privBytes),
		"public_key":  base64.StdEncoding.EncodeToString(priv.PublicKey().Bytes()),
	})
	if err != nil {
		setErr(err)
		return ""
	}
	return string(out)
}

func ankSeal(publicKeyB64, info, plaintext string) string {
	raw, err := decodeKey(publicKeyB64, "recipient public key")
	if err != nil {
		setErr(err)
		return ""
	}
	pub, err := hpkeKEM.NewPublicKey(raw)
	if err != nil {
		setErr(fmt.Errorf("recipient public key invalid: %w", err))
		return ""
	}
	sealed, err := hpke.Seal(pub, hpkeKDF, hpkeAEAD, []byte(info), []byte(plaintext))
	if err != nil {
		setErr(err)
		return ""
	}
	return base64.StdEncoding.EncodeToString(sealed)
}

func openWith(privateKeyB64, info, ciphertextB64 string) ([]byte, error) {
	raw, err := decodeKey(privateKeyB64, "private key")
	if err != nil {
		return nil, err
	}
	priv, err := hpkeKEM.NewPrivateKey(raw)
	if err != nil {
		return nil, fmt.Errorf("private key invalid: %w", err)
	}
	ciphertext, err := base64.StdEncoding.DecodeString(ciphertextB64)
	if err != nil {
		return nil, err
	}
	return hpke.Open(priv, hpkeKDF, hpkeAEAD, []byte(info), ciphertext)
}

func ankOpen(privateKeyB64, info, ciphertextB64 string) string {
	plaintext, err := openWith(privateKeyB64, info, ciphertextB64)
	if err != nil {
		setErr(fmt.Errorf("decryption failed: %w", err))
		return ""
	}
	return string(plaintext)
}

func ankOpenChallenge(privateKeyB64, challengeB64 string) string {
	proof, err := openWith(privateKeyB64, popInfo, challengeB64)
	if err != nil {
		setErr(err)
		return ""
	}
	return base64.StdEncoding.EncodeToString(proof)
}

func ankVerifyStatement(pinB64, emailHash, publicKey, issuedAt, signatureB64 string) js.Value {
	pin, err := decodeKey(pinB64, "KT pin")
	if err != nil || len(pin) != ed25519.PublicKeySize {
		return js.ValueOf(false)
	}
	stmt, err := json.Marshal(ank.KeyStatement{EmailHash: emailHash, PublicKey: publicKey, IssuedAt: issuedAt})
	if err != nil {
		return js.ValueOf(false)
	}
	signature, err := base64.StdEncoding.DecodeString(signatureB64)
	if err != nil {
		return js.ValueOf(false)
	}
	return js.ValueOf(ed25519.Verify(ed25519.PublicKey(pin), stmt, signature))
}

func main() {
	js.Global().Set("ankEmailHash", js.FuncOf(func(_ js.Value, args []js.Value) any {
		return ankEmailHash(args[0].String())
	}))
	js.Global().Set("ankGenerateKey", js.FuncOf(func(_ js.Value, _ []js.Value) any {
		return ankGenerateKey()
	}))
	js.Global().Set("ankSeal", js.FuncOf(func(_ js.Value, args []js.Value) any {
		return ankSeal(args[0].String(), args[1].String(), args[2].String())
	}))
	js.Global().Set("ankOpen", js.FuncOf(func(_ js.Value, args []js.Value) any {
		return ankOpen(args[0].String(), args[1].String(), args[2].String())
	}))
	js.Global().Set("ankOpenChallenge", js.FuncOf(func(_ js.Value, args []js.Value) any {
		return ankOpenChallenge(args[0].String(), args[1].String())
	}))
	js.Global().Set("ankVerifyStatement", js.FuncOf(func(_ js.Value, args []js.Value) any {
		return ankVerifyStatement(args[0].String(), args[1].String(), args[2].String(), args[3].String(), args[4].String())
	}))
	<-make(chan struct{})
}