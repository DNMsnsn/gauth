// Package auth fournit la génération et la validation de tokens
// (Access Token JWT et Refresh Token opaque) ainsi qu'un middleware HTTP.
package auth

import (
	"errors"
	"time"
)

const (
	minSecretLength        = 32
	defaultAccessTokenTime = 15 * time.Minute
)

// Config contient la configuration de la bibliothèque.
type Config struct {
	// JWTSecret est la clé HMAC utilisée pour signer les Access Tokens (32 octets minimum).
	JWTSecret []byte
	// AccessTokenDuration est la durée de validité d'un Access Token (15 minutes par défaut).
	AccessTokenDuration time.Duration
}

// Auth porte la configuration et expose les opérations d'authentification.
type Auth struct {
	config Config
}

// New crée une nouvelle instance de la bibliothèque.
func New(config Config) (*Auth, error) {
	if len(config.JWTSecret) < minSecretLength {
		return nil, errors.New("JWT secret must contain at least 32 bytes")
	}

	if config.AccessTokenDuration <= 0 {
		config.AccessTokenDuration = defaultAccessTokenTime
	}

	// Copie défensive : l'appelant ne doit pas pouvoir modifier la clé après coup.
	secret := make([]byte, len(config.JWTSecret))
	copy(secret, config.JWTSecret)
	config.JWTSecret = secret

	return &Auth{config: config}, nil
}
