package auth

import (
	"context"
	"testing"
)

func TestGetUserID_NotFound(t *testing.T) {
	id, err := GetUserID(context.Background())
	if err == nil {
		t.Fatal("expected an error when user ID is missing")
	}
	if id != 0 {
		t.Fatalf("id = %d, want 0", id)
	}
}

func TestContextWithUserID_RoundTrip(t *testing.T) {
	ctx := ContextWithUserID(context.Background(), 42)

	id, err := GetUserID(ctx)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if id != 42 {
		t.Fatalf("id = %d, want 42", id)
	}
}

func TestGetUserID_WrongType(t *testing.T) {
	ctx := context.WithValue(context.Background(), userIDKey{}, "42")

	if _, err := GetUserID(ctx); err == nil {
		t.Fatal("expected an error when the stored value is not an int64")
	}
}

func TestContextWithUserID_DoesNotAffectParent(t *testing.T) {
	parent := context.Background()
	_ = ContextWithUserID(parent, 7)

	if _, err := GetUserID(parent); err == nil {
		t.Fatal("parent context must not contain the user ID")
	}
}
