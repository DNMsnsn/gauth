package auth

import (
	"encoding/base64"
	"encoding/hex"
	"testing"
)

func TestGenerateRefreshToken(t *testing.T) {
	a := newTestAuth(t)

	token, err := a.GenerateRefreshToken()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	raw, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil {
		t.Fatalf("token is not valid base64 URL: %v", err)
	}
	if len(raw) != 32 {
		t.Fatalf("decoded length = %d, want 32", len(raw))
	}
}

func TestGenerateRefreshToken_Unique(t *testing.T) {
	a := newTestAuth(t)
	seen := make(map[string]struct{})

	for i := 0; i < 1000; i++ {
		token, err := a.GenerateRefreshToken()
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if _, dup := seen[token]; dup {
			t.Fatalf("duplicate refresh token generated: %q", token)
		}
		seen[token] = struct{}{}
	}
}

func TestHashRefreshToken(t *testing.T) {
	a := newTestAuth(t)

	t.Run("empty token", func(t *testing.T) {
		hash, err := a.HashRefreshToken("")
		if err == nil {
			t.Fatal("expected an error")
		}
		if hash != "" {
			t.Fatalf("hash = %q, want empty", hash)
		}
	})

	t.Run("sha256 hex format", func(t *testing.T) {
		hash, err := a.HashRefreshToken("some-token")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(hash) != 64 {
			t.Fatalf("len(hash) = %d, want 64", len(hash))
		}
		if _, err := hex.DecodeString(hash); err != nil {
			t.Fatalf("hash is not hexadecimal: %v", err)
		}
	})

	t.Run("known vector", func(t *testing.T) {
		hash, err := a.HashRefreshToken("abc")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		const want = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
		if hash != want {
			t.Fatalf("hash = %s, want %s", hash, want)
		}
	})

	t.Run("deterministic and distinct", func(t *testing.T) {
		h1, _ := a.HashRefreshToken("token-a")
		h2, _ := a.HashRefreshToken("token-a")
		h3, _ := a.HashRefreshToken("token-b")

		if h1 != h2 {
			t.Fatal("same token must give the same hash")
		}
		if h1 == h3 {
			t.Fatal("different tokens must give different hashes")
		}
	})
}

func TestValidateRefreshToken(t *testing.T) {
	a := newTestAuth(t)

	token, err := a.GenerateRefreshToken()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	hash, err := a.HashRefreshToken(token)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	otherHash, _ := a.HashRefreshToken("another-token")

	tests := []struct {
		name  string
		token string
		hash  string
		want  bool
	}{
		{"matching", token, hash, true},
		{"wrong token", token + "x", hash, false},
		{"wrong hash", token, otherHash, false},
		{"empty token", "", hash, false},
		{"empty hash", token, "", false},
		{"both empty", "", "", false},
		{"raw token as hash", token, token, false},
		{"truncated hash", token, hash[:32], false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := a.ValidateRefreshToken(tt.token, tt.hash); got != tt.want {
				t.Fatalf("ValidateRefreshToken = %v, want %v", got, tt.want)
			}
		})
	}
}
