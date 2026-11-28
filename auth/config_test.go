package auth

import (
	"testing"
	"time"
)

func TestNew(t *testing.T) {
	tests := []struct {
		name     string
		config   Config
		wantErr  bool
		wantTime time.Duration
	}{
		{"nil secret", Config{}, true, 0},
		{"short secret", Config{JWTSecret: []byte("too-short")}, true, 0},
		{"31 bytes", Config{JWTSecret: make([]byte, 31)}, true, 0},
		{"exactly 32 bytes uses default duration", Config{JWTSecret: make([]byte, 32)}, false, 15 * time.Minute},
		{"custom duration", Config{JWTSecret: make([]byte, 40), AccessTokenDuration: time.Hour}, false, time.Hour},
		{"zero duration falls back to default", Config{JWTSecret: make([]byte, 32), AccessTokenDuration: 0}, false, 15 * time.Minute},
		{"negative duration falls back to default", Config{JWTSecret: make([]byte, 32), AccessTokenDuration: -time.Second}, false, 15 * time.Minute},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a, err := New(tt.config)

			if tt.wantErr {
				if err == nil {
					t.Fatal("expected an error, got nil")
				}
				if a != nil {
					t.Fatal("expected nil Auth on error")
				}
				return
			}

			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if a.config.AccessTokenDuration != tt.wantTime {
				t.Fatalf("duration = %v, want %v", a.config.AccessTokenDuration, tt.wantTime)
			}
		})
	}
}

func TestNewCopiesSecret(t *testing.T) {
	secret := []byte(testSecret)

	a, err := New(Config{JWTSecret: secret})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	token, err := a.GenerateAccessToken(1)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	// Modifier le slice de l'appelant ne doit pas casser l'instance.
	for i := range secret {
		secret[i] = 'x'
	}

	if _, err := a.ValidateAccessToken(token); err != nil {
		t.Fatalf("token invalid after caller mutated its secret: %v", err)
	}
}
