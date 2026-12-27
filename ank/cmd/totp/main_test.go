package main

import (
	"encoding/base32"
	"testing"
)

// RFC 6238 Appendix B test vectors, SHA1, secret "12345678901234567890".
func TestTOTPCode(t *testing.T) {
	key := []byte("12345678901234567890")
	cases := []struct {
		step   uint64
		digits int
		want   string
	}{
		{1, 8, "94287082"},  // T=59
		{1, 6, "287082"},    // T=59
		{37037036, 8, "07081804"}, // T=1111111109
		{37037036, 6, "081804"},   // T=1111111109
	}
	for _, c := range cases {
		if got := totpCode(key, c.step, c.digits); got != c.want {
			t.Errorf("step %d digits %d: got %s, want %s", c.step, c.digits, got, c.want)
		}
	}
}

func TestBase32SecretDecoding(t *testing.T) {
	// The helper accepts the padding-free base32 form Authelia prints.
	key, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ")
	if err != nil {
		t.Fatal(err)
	}
	if string(key) != "12345678901234567890" {
		t.Fatalf("decoded %q, want the RFC 6238 secret", key)
	}
}