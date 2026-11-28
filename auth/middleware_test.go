package auth

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

func TestAuthMiddleware_Rejects(t *testing.T) {
	a := newTestAuth(t)
	valid, err := a.GenerateAccessToken(1)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	now := time.Now()
	expired := signCustom(t, jwt.SigningMethodHS256, AccessClaims{
		UserID: 1,
		RegisteredClaims: jwt.RegisteredClaims{
			IssuedAt:  jwt.NewNumericDate(now.Add(-2 * time.Hour)),
			ExpiresAt: jwt.NewNumericDate(now.Add(-time.Hour)),
		},
	}, []byte(testSecret))

	tests := []struct {
		name   string
		header string
		body   string
	}{
		{"missing header", "", "Missing authorization header\n"},
		{"wrong scheme", "Basic " + valid, "Invalid authorization format\n"},
		{"token without scheme", valid, "Invalid authorization format\n"},
		{"scheme only", "Bearer", "Invalid authorization format\n"},
		{"scheme with blank token", "Bearer    ", "Invalid authorization format\n"},
		{"garbage token", "Bearer garbage", "Invalid or expired access token\n"},
		{"tampered token", "Bearer " + tamperSignature(valid), "Invalid or expired access token\n"},
		{"expired token", "Bearer " + expired, "Invalid or expired access token\n"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			called := false
			handler := a.AuthMiddleware(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
				called = true
			}))

			req := httptest.NewRequest(http.MethodGet, "/", nil)
			if tt.header != "" {
				req.Header.Set("Authorization", tt.header)
			}
			rec := httptest.NewRecorder()

			handler.ServeHTTP(rec, req)

			if rec.Code != http.StatusUnauthorized {
				t.Fatalf("status = %d, want 401", rec.Code)
			}
			if called {
				t.Fatal("next handler must not be called")
			}
			if rec.Body.String() != tt.body {
				t.Fatalf("body = %q, want %q", rec.Body.String(), tt.body)
			}
		})
	}
}

func TestAuthMiddleware_Accepts(t *testing.T) {
	a := newTestAuth(t)
	token, err := a.GenerateAccessToken(55)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	for _, scheme := range []string{"Bearer", "bearer", "BEARER"} {
		t.Run(scheme, func(t *testing.T) {
			var gotID int64
			var ctxErr error

			handler := a.AuthMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				gotID, ctxErr = GetUserID(r.Context())
				w.WriteHeader(http.StatusNoContent)
			}))

			req := httptest.NewRequest(http.MethodGet, "/", nil)
			req.Header.Set("Authorization", scheme+" "+token)
			rec := httptest.NewRecorder()

			handler.ServeHTTP(rec, req)

			if rec.Code != http.StatusNoContent {
				t.Fatalf("status = %d, want 204", rec.Code)
			}
			if ctxErr != nil {
				t.Fatalf("GetUserID error: %v", ctxErr)
			}
			if gotID != 55 {
				t.Fatalf("user ID in context = %d, want 55", gotID)
			}
		})
	}
}
