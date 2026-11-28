package auth

import (
	"context"
	"errors"
)

// userIDKey est la clé privée utilisée pour stocker l'ID utilisateur dans le contexte.
type userIDKey struct{}

// ContextWithUserID retourne un contexte enfant contenant l'ID utilisateur.
func ContextWithUserID(ctx context.Context, userID int64) context.Context {
	return context.WithValue(ctx, userIDKey{}, userID)
}

// GetUserID récupère l'ID utilisateur depuis le contexte.
func GetUserID(ctx context.Context) (int64, error) {
	userID, ok := ctx.Value(userIDKey{}).(int64)
	if !ok {
		return 0, errors.New("user ID not found in context")
	}

	return userID, nil
}
