package auth

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
)

// GenerateRefreshToken génère un token aléatoire sécurisé (32 octets, base64 URL).
func (a *Auth) GenerateRefreshToken() (string, error) {
	b := make([]byte, 32)

	if _, err := rand.Read(b); err != nil {
		return "", err
	}

	return base64.RawURLEncoding.EncodeToString(b), nil
}

// HashRefreshToken calcule le hash SHA-256 (hexadécimal) du Refresh Token.
func (a *Auth) HashRefreshToken(token string) (string, error) {
	if token == "" {
		return "", errors.New("refresh token is empty")
	}

	return hashToken(token), nil
}

// ValidateRefreshToken compare le token reçu avec son hash stocké.
func (a *Auth) ValidateRefreshToken(token, storedHash string) bool {
	if token == "" || storedHash == "" {
		return false
	}

	return subtle.ConstantTimeCompare(
		[]byte(hashToken(token)),
		[]byte(storedHash),
	) == 1
}

func hashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}
