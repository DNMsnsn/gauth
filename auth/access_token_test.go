package auth

import (
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

func TestGenerateAccessToken_InvalidUserID(t *testing.T) {
	a := newTestAuth(t)

	for _, id := range []int64{0, -1, -100} {
		token, err := a.GenerateAccessToken(id)
		if err == nil {
			t.Fatalf("userID %d: expected an error", id)
		}
		if token != "" {
			t.Fatalf("userID %d: expected empty token, got %q", id, token)
		}
	}
}

func TestGenerateAndValidateAccessToken(t *testing.T) {
	a := newTestAuthWithDuration(t, 5*time.Minute)

	token, err := a.GenerateAccessToken(123)
	if err != nil {
		t.Fatalf("GenerateAccessToken error: %v", err)
	}
	if strings.Count(token, ".") != 2 {
		t.Fatalf("token is not a valid JWT format: %q", token)
	}

	claims, err := a.ValidateAccessToken(token)
	if err != nil {
		t.Fatalf("ValidateAccessToken error: %v", err)
	}
	if claims.UserID != 123 {
		t.Fatalf("UserID = %d, want 123", claims.UserID)
	}

	got := claims.ExpiresAt.Sub(claims.IssuedAt.Time)
	if got != 5*time.Minute {
		t.Fatalf("exp - iat = %v, want 5m", got)
	}
}

func TestValidateAccessToken_Invalid(t *testing.T) {
	a := newTestAuth(t)
	valid, err := a.GenerateAccessToken(1)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	other, err := New(Config{JWTSecret: []byte("fedcba9876543210fedcba9876543210")})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	otherToken, err := other.GenerateAccessToken(1)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	tests := []struct {
		name  string
		token string
	}{
		{"empty", ""},
		{"garbage", "not-a-jwt"},
		{"two segments", "abc.def"},
		{"signed with another secret", otherToken},
		{"tampered signature", tamperSignature(valid)},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			claims, err := a.ValidateAccessToken(tt.token)
			if err == nil {
				t.Fatal("expected an error, got nil")
			}
			if claims != nil {
				t.Fatal("expected nil claims on error")
			}
		})
	}
}

// signCustom signe des claims arbitraires avec la clé de test pour simuler des tokens forgés.
func signCustom(t *testing.T, method jwt.SigningMethod, claims jwt.Claims, key any) string {
	t.Helper()

	s, err := jwt.NewWithClaims(method, claims).SignedString(key)
	if err != nil {
		t.Fatalf("cannot sign custom token: %v", err)
	}

	return s
}

func TestValidateAccessToken_CustomClaims(t *testing.T) {
	a := newTestAuth(t)
	secret := []byte(testSecret)
	now := time.Now()

	tests := []struct {
		name    string
		token   string
		wantErr bool
	}{
		{
			name: "expired",
			token: signCustom(t, jwt.SigningMethodHS256, AccessClaims{
				UserID: 1,
				RegisteredClaims: jwt.RegisteredClaims{
					IssuedAt:  jwt.NewNumericDate(now.Add(-2 * time.Hour)),
					ExpiresAt: jwt.NewNumericDate(now.Add(-time.Hour)),
				},
			}, secret),
			wantErr: true,
		},
		{
			name: "missing expiration",
			token: signCustom(t, jwt.SigningMethodHS256, AccessClaims{
				UserID:           1,
				RegisteredClaims: jwt.RegisteredClaims{IssuedAt: jwt.NewNumericDate(now)},
			}, secret),
			wantErr: true,
		},
		{
			name: "issued in the future",
			token: signCustom(t, jwt.SigningMethodHS256, AccessClaims{
				UserID: 1,
				RegisteredClaims: jwt.RegisteredClaims{
					IssuedAt:  jwt.NewNumericDate(now.Add(time.Hour)),
					ExpiresAt: jwt.NewNumericDate(now.Add(2 * time.Hour)),
				},
			}, secret),
			wantErr: true,
		},
		{
			name: "user ID zero",
			token: signCustom(t, jwt.SigningMethodHS256, AccessClaims{
				UserID: 0,
				RegisteredClaims: jwt.RegisteredClaims{
					IssuedAt:  jwt.NewNumericDate(now),
					ExpiresAt: jwt.NewNumericDate(now.Add(time.Hour)),
				},
			}, secret),
			wantErr: true,
		},
		{
			name: "negative user ID",
			token: signCustom(t, jwt.SigningMethodHS256, AccessClaims{
				UserID: -5,
				RegisteredClaims: jwt.RegisteredClaims{
					IssuedAt:  jwt.NewNumericDate(now),
					ExpiresAt: jwt.NewNumericDate(now.Add(time.Hour)),
				},
			}, secret),
			wantErr: true,
		},
		{
			name: "wrong algorithm HS512",
			token: signCustom(t, jwt.SigningMethodHS512, AccessClaims{
				UserID: 1,
				RegisteredClaims: jwt.RegisteredClaims{
					IssuedAt:  jwt.NewNumericDate(now),
					ExpiresAt: jwt.NewNumericDate(now.Add(time.Hour)),
				},
			}, secret),
			wantErr: true,
		},
		{
			name: "alg none",
			token: signCustom(t, jwt.SigningMethodNone, AccessClaims{
				UserID: 1,
				RegisteredClaims: jwt.RegisteredClaims{
					IssuedAt:  jwt.NewNumericDate(now),
					ExpiresAt: jwt.NewNumericDate(now.Add(time.Hour)),
				},
			}, jwt.UnsafeAllowNoneSignatureType),
			wantErr: true,
		},
		{
			name: "valid custom token",
			token: signCustom(t, jwt.SigningMethodHS256, AccessClaims{
				UserID: 9,
				RegisteredClaims: jwt.RegisteredClaims{
					IssuedAt:  jwt.NewNumericDate(now),
					ExpiresAt: jwt.NewNumericDate(now.Add(time.Hour)),
				},
			}, secret),
			wantErr: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			claims, err := a.ValidateAccessToken(tt.token)

			if tt.wantErr {
				if err == nil {
					t.Fatal("expected an error, got nil")
				}
				return
			}

			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if claims.UserID != 9 {
				t.Fatalf("UserID = %d, want 9", claims.UserID)
			}
		})
	}
}

func TestValidateAccessToken_ExpiresAfterDuration(t *testing.T) {
	a := newTestAuthWithDuration(t, time.Second)

	token, err := a.GenerateAccessToken(1)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if _, err := a.ValidateAccessToken(token); err != nil {
		t.Fatalf("token should be valid right after creation: %v", err)
	}

	time.Sleep(2100 * time.Millisecond)

	if _, err := a.ValidateAccessToken(token); err == nil {
		t.Fatal("token should be expired")
	}
}
