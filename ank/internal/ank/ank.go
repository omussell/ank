package ank

import (
	"encoding/hex"
	"strings"

	"lukechampine.com/blake3"
)

type KeyStatement struct {
	EmailHash string `json:"email_hash"`
	PublicKey string `json:"public_key"`
	IssuedAt  string `json:"issued_at"`
}

func Sum(data []byte) string {
	h := blake3.New(32, nil)
	h.Write(data)
	return hex.EncodeToString(h.Sum(nil))
}

func EmailHash(email string) string {
	return Sum([]byte(strings.ToLower(strings.TrimSpace(email))))
}

func DomainOf(email string) string {
	parts := strings.SplitN(strings.ToLower(strings.TrimSpace(email)), "@", 2)
	if len(parts) != 2 {
		return ""
	}
	return parts[1]
}
