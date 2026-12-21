package ank

import "testing"

func TestEmailHashNormalizes(t *testing.T) {
	if EmailHash("  Alice@Example.COM ") != EmailHash("alice@example.com") {
		t.Fatal("email hash should strip and lowercase")
	}
	if len(EmailHash("alice@example.com")) != 64 {
		t.Fatal("expected 64-char hex digest")
	}
}

func TestDomainOf(t *testing.T) {
	if got := DomainOf("Alice@Company1.COM"); got != "company1.com" {
		t.Fatalf("got %q", got)
	}
	if got := DomainOf("not-an-email"); got != "" {
		t.Fatalf("got %q", got)
	}
}
