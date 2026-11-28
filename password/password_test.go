package password

import (
	"strings"
	"testing"
)

func TestHashPassword(t *testing.T) {
	password := "MyPassword123!"

	hash, err := HashPassword(password)
	if err != nil {
		t.Fatalf("HashPassword returned an error: %v", err)
	}

	if hash == "" {
		t.Fatal("HashPassword returned an empty hash")
	}

	if hash == password {
		t.Fatal("Password was not hashed")
	}

	if !strings.HasPrefix(hash, "$2") {
		t.Fatalf("hash does not look like bcrypt: %q", hash)
	}
}

func TestHashPassword_EmptyPassword(t *testing.T) {
	hash, err := HashPassword("")
	if err == nil {
		t.Fatal("expected an error for an empty password")
	}
	if hash != "" {
		t.Fatalf("hash = %q, want empty", hash)
	}
}

func TestHashPassword_TooLong(t *testing.T) {
	hash, err := HashPassword(strings.Repeat("a", 73))
	if err == nil {
		t.Fatal("expected an error for a password longer than 72 bytes")
	}
	if hash != "" {
		t.Fatalf("hash = %q, want empty", hash)
	}
}

func TestHashPassword_MaxLength(t *testing.T) {
	pwd := strings.Repeat("a", 72)

	hash, err := HashPassword(pwd)
	if err != nil {
		t.Fatalf("72-byte password should be accepted: %v", err)
	}
	if !CheckPasswordHash(pwd, hash) {
		t.Fatal("72-byte password was rejected")
	}
}

func TestHashPassword_UniqueSalt(t *testing.T) {
	h1, err := HashPassword("SamePassword1!")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	h2, err := HashPassword("SamePassword1!")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if h1 == h2 {
		t.Fatal("two hashes of the same password must differ (random salt)")
	}
}

func TestCheckPasswordHash(t *testing.T) {
	password := "MyPassword123!"

	hash, err := HashPassword(password)
	if err != nil {
		t.Fatalf("HashPassword returned an error: %v", err)
	}

	if !CheckPasswordHash(password, hash) {
		t.Fatal("Correct password was rejected")
	}

	if CheckPasswordHash("WrongPassword", hash) {
		t.Fatal("Incorrect password was accepted")
	}
}

func TestCheckPasswordHash_EdgeCases(t *testing.T) {
	hash, err := HashPassword("MyPassword123!")
	if err != nil {
		t.Fatalf("HashPassword returned an error: %v", err)
	}

	tests := []struct {
		name     string
		password string
		hash     string
	}{
		{"empty password", "", hash},
		{"empty hash", "MyPassword123!", ""},
		{"both empty", "", ""},
		{"malformed hash", "MyPassword123!", "not-a-bcrypt-hash"},
		{"plain text as hash", "MyPassword123!", "MyPassword123!"},
		{"case-changed password", "mypassword123!", hash},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if CheckPasswordHash(tt.password, tt.hash) {
				t.Fatal("expected false")
			}
		})
	}
}
