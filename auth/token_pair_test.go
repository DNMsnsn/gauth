package auth

import "testing"

func TestGenerateTokenPair(t *testing.T) {
	a := newTestAuth(t)

	pair, err := a.GenerateTokenPair(77)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if pair == nil || pair.AccessToken == "" || pair.RefreshToken == "" {
		t.Fatalf("incomplete token pair: %+v", pair)
	}

	claims, err := a.ValidateAccessToken(pair.AccessToken)
	if err != nil {
		t.Fatalf("access token of the pair is invalid: %v", err)
	}
	if claims.UserID != 77 {
		t.Fatalf("UserID = %d, want 77", claims.UserID)
	}

	hash, err := a.HashRefreshToken(pair.RefreshToken)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !a.ValidateRefreshToken(pair.RefreshToken, hash) {
		t.Fatal("refresh token of the pair does not validate against its hash")
	}
}

func TestGenerateTokenPair_InvalidUserID(t *testing.T) {
	a := newTestAuth(t)

	for _, id := range []int64{0, -1} {
		pair, err := a.GenerateTokenPair(id)
		if err == nil {
			t.Fatalf("userID %d: expected an error", id)
		}
		if pair != nil {
			t.Fatalf("userID %d: expected nil pair", id)
		}
	}
}

func TestGenerateTokenPair_Unique(t *testing.T) {
	a := newTestAuth(t)

	p1, _ := a.GenerateTokenPair(1)
	p2, _ := a.GenerateTokenPair(1)

	if p1.RefreshToken == p2.RefreshToken {
		t.Fatal("refresh tokens must be unique")
	}
}
