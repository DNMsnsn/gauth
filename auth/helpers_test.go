package auth

import (
	"strings"
	"testing"
	"time"
)

const testSecret = "0123456789abcdef0123456789abcdef" // 32 octets

func newTestAuth(t *testing.T) *Auth {
	t.Helper()

	a, err := New(Config{JWTSecret: []byte(testSecret)})
	if err != nil {
		t.Fatalf("New returned an error: %v", err)
	}

	return a
}

func newTestAuthWithDuration(t *testing.T, d time.Duration) *Auth {
	t.Helper()

	a, err := New(Config{JWTSecret: []byte(testSecret), AccessTokenDuration: d})
	if err != nil {
		t.Fatalf("New returned an error: %v", err)
	}

	return a
}

// tamperSignature modifie le dernier caractère de la signature du JWT.
func tamperSignature(token string) string {
	last := token[len(token)-1]
	repl := "A"
	if string(last) == "A" {
		repl = "B"
	}

	return strings.TrimSuffix(token, string(last)) + repl
}
