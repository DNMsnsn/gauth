# gauth

Small Go **token-based** authentication library:

- **Access Token**: Short-lived HS256-signed JWT carrying the user ID;
- **Refresh Token**: Opaque random token (256 bits), with only its **SHA-256 hash** stored server-side;
- **HTTP Middleware**: Checks the `Authorization: Bearer <token>` header and places the user ID into the request context;
- **Passwords**: Hashing and verification with bcrypt.

Dependencies: [`golang-jwt/jwt/v5`](https://github.com/golang-jwt/jwt) and `golang.org/x/crypto/bcrypt`.

## Structure

```
gauth/
├── auth/                  # main package
│   ├── config.go          # Config, Auth, New
│   ├── access_token.go    # GenerateAccessToken, ValidateAccessToken
│   ├── refresh_token.go   # GenerateRefreshToken, HashRefreshToken, ValidateRefreshToken
│   ├── token_pair.go      # GenerateTokenPair
│   ├── context.go         # ContextWithUserID, GetUserID
│   ├── middleware.go      # AuthMiddleware
│   └── *_test.go
├── password/              # bcrypt hashing
│   ├── password.go
│   └── password_test.go
└── examples/server/       # complete API (register, login, refresh, logout)
```

> The module name is `gauth` (see `go.mod`). If you publish the library, replace it with your path
> (e.g., `github.com/DNMsnsn/gauth`) in `go.mod` and in imports.

## Installation

```bash
go get [github.com/golang-jwt/jwt/v5](https://github.com/golang-jwt/jwt/v5) golang.org/x/crypto
go mod tidy
```

## Quick Start

```go
package main

import (
	"fmt"
	"log"
	"time"

	"gauth/auth"
	"gauth/password"
)

func main() {
	// 1. Create the instance (at least 32-byte secret).
	a, err := auth.New(auth.Config{
		JWTSecret:           []byte("a-secret-at-least-32-characters-!!"),
		AccessTokenDuration: 15 * time.Minute, // optional, 15 min by default
	})
	if err != nil {
		log.Fatal(err)
	}

	// 2. Registration: hash the password before storing it.
	hash, err := password.HashPassword("password123")
	if err != nil {
		log.Fatal(err)
	}

	// 3. Login: verify the password then generate the tokens.
	if !password.CheckPasswordHash("password123", hash) {
		log.Fatal("invalid credentials")
	}

	pair, err := a.GenerateTokenPair(42) // 42 = user ID
	if err != nil {
		log.Fatal(err)
	}

	// Store the refresh token HASH in the database, never the token itself.
	refreshHash, _ := a.HashRefreshToken(pair.RefreshToken)
	_ = refreshHash // save with the user ID and an expiration date

	// 4. Validate an access token.
	claims, err := a.ValidateAccessToken(pair.AccessToken)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println("user:", claims.UserID) // 42
}
```

### Protecting Routes

```go
mux := http.NewServeMux()

mux.Handle("GET /me", a.AuthMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
	userID, err := auth.GetUserID(r.Context())
	if err != nil {
		http.Error(w, "unauthenticated", http.StatusUnauthorized)
		return
	}
	fmt.Fprintf(w, "hello user %d", userID)
})))
```

The middleware responds with `401` if the header is missing or malformed, or if the token is invalid or expired. The `Bearer` scheme is case-insensitive.

## API Reference

### Package `auth`

| Item | Description |
|---|---|
| `type Config` | `JWTSecret []byte` (at least 32 bytes) and `AccessTokenDuration time.Duration` (default: 15 min). |
| `New(Config) (*Auth, error)` | Validates the config and copies the secret. Returns an error if the secret is shorter than 32 bytes. |
| `(*Auth).GenerateAccessToken(userID int64) (string, error)` | HS256 JWT with `user_id`, `iat`, and `exp`. Returns an error if `userID <= 0`. |
| `(*Auth).ValidateAccessToken(token string) (*AccessClaims, error)` | Verifies signature, algorithm (HS256 only), required `exp`, `iat`, and `user_id > 0`. |
| `(*Auth).GenerateRefreshToken() (string, error)` | 32 random bytes (`crypto/rand`) encoded as URL-safe base64. |
| `(*Auth).HashRefreshToken(token string) (string, error)` | Hex-encoded SHA-256 (64 characters). Returns an error if the token is empty. |
| `(*Auth).ValidateRefreshToken(token, storedHash string) bool` | Compares the received token's hash with the stored hash in constant time. |
| `(*Auth).GenerateTokenPair(userID int64) (*TokenPair, error)` | Generates an access token and a refresh token. |
| `(*Auth).AuthMiddleware(next http.Handler) http.Handler` | Bearer authentication middleware. |
| `ContextWithUserID(ctx, userID) context.Context` | Places the user ID into a context (useful for tests). |
| `GetUserID(ctx) (int64, error)` | Reads the user ID; returns an error if absent. |

### Package `password`

| Function | Description |
|---|---|
| `HashPassword(password string) (string, error)` | bcrypt hash (default cost). Returns an error if the password is empty or exceeds **72 bytes** (bcrypt limit). |
| `CheckPasswordHash(password, hash string) bool` | `true` if the password matches. Returns `false` if either input is empty or if the hash is invalid. |

## Complete Example

`examples/server` is a ready-to-run HTTP API with in-memory storage.

```bash
export JWT_SECRET="a-secret-at-least-32-characters-!!"
go run ./examples/server
```

| Route | Role |
|---|---|
| `POST /register` | Creates an account (`email`, `password` at least 8 characters). |
| `POST /login` | Returns `access_token` and `refresh_token`. |
| `GET /me` | **Protected** route: returns the authenticated user. |
| `POST /refresh` | Exchanges a refresh token for a **new pair** (rotation: the old one becomes unusable). |
| `POST /logout` | Revokes the refresh token. |

Testing with `curl`:

```bash
# Register
curl -X POST localhost:8080/register -d '{"email":"alice@example.com","password":"password123"}'

# Login -> {"access_token":"...","refresh_token":"..."}
curl -X POST localhost:8080/login -d '{"email":"alice@example.com","password":"password123"}'

# Protected route
curl -H "Authorization: Bearer <access_token>" localhost:8080/me

# Refresh
curl -X POST localhost:8080/refresh -d '{"refresh_token":"<refresh_token>"}'

# Logout
curl -X POST localhost:8080/logout -d '{"refresh_token":"<refresh_token>"}'
```

## Security Best Practices

- **Secret**: Generate it randomly (`openssl rand -base64 48`) and load it from the environment, never in code. Changing the secret invalidates all access tokens.
- **Refresh tokens**: Store only their hash (`HashRefreshToken`), along with the user ID and an expiration date. Rotate them on every use, as in the example.
- **HTTPS required**: Tokens travel in plain text in headers.
- **Lifetime**: Keep the access token short-lived. It cannot be revoked before expiration because it is verified without database access.
- **Error messages**: On login, return the same message whether the email exists or not, as in the example.
- **Rate limiting**: Add rate limiting on `/login` and `/refresh` to limit brute-force attacks. The library does not provide it.

## Tests

```bash
go test ./...            # all tests
go test -race -cover ./...
```

Tests cover configuration, access tokens (expired, forged, `alg: none`, wrong algorithm, wrong key), refresh tokens, context, middleware, and passwords.
