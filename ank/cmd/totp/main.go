// Command totp prints RFC 6238 codes from a base32 secret. It exists so the
// integration test can drive Authelia TOTP enrollment and login without an
// external authenticator; stdlib only, no dependencies.
package main

import (
	"crypto/hmac"
	"crypto/sha1"
	"encoding/base32"
	"encoding/binary"
	"flag"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
)

func main() {
	secret := flag.String("secret", "", "base32-encoded TOTP secret")
	digits := flag.Int("digits", 6, "code length")
	period := flag.Int("period", 30, "time step in seconds")
	count := flag.Int("count", 1, "print this many step codes, starting at the current step")
	flag.Parse()
	key, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(strings.ToUpper(strings.TrimSpace(*secret)))
	if err != nil {
		fmt.Fprintf(os.Stderr, "invalid base32 secret: %v\n", err)
		os.Exit(1)
	}
	step := uint64(time.Now().Unix() / int64(*period))
	for i := 0; i < *count; i++ {
		fmt.Println(totpCode(key, step+uint64(i), *digits))
	}
}

func totpCode(key []byte, step uint64, digits int) string {
	buf := make([]byte, 8)
	binary.BigEndian.PutUint64(buf, step)
	mac := hmac.New(sha1.New, key)
	mac.Write(buf)
	sum := mac.Sum(nil)
	off := int(sum[len(sum)-1] & 0x0f)
	truncated := uint64(binary.BigEndian.Uint32(sum[off:off+4]) & 0x7fffffff)
	mod := uint64(1)
	for i := 0; i < digits; i++ {
		mod *= 10
	}
	code := strconv.FormatUint(truncated%mod, 10)
	for len(code) < digits {
		code = "0" + code
	}
	return code
}