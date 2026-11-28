// Package password gère le hachage et la vérification des mots de passe (bcrypt).
package password

import (
	"errors"

	"golang.org/x/crypto/bcrypt"
)

// HashPassword hache un mot de passe lors de l'inscription.
// bcrypt refuse les mots de passe de plus de 72 octets : une erreur est alors retournée.
func HashPassword(password string) (string, error) {
	if password == "" {
		return "", errors.New("password is empty")
	}

	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		return "", err
	}

	return string(hash), nil
}

// CheckPasswordHash vérifie un mot de passe par rapport à son hash lors de la connexion.
func CheckPasswordHash(password, hash string) bool {
	if password == "" || hash == "" {
		return false
	}

	return bcrypt.CompareHashAndPassword([]byte(hash), []byte(password)) == nil
}
