package auth

// TokenPair représente les deux tokens générés pour un utilisateur.
type TokenPair struct {
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
}

// GenerateTokenPair génère l'Access Token et le Refresh Token.
func (a *Auth) GenerateTokenPair(userID int64) (*TokenPair, error) {
	accessToken, err := a.GenerateAccessToken(userID)
	if err != nil {
		return nil, err
	}

	refreshToken, err := a.GenerateRefreshToken()
	if err != nil {
		return nil, err
	}

	return &TokenPair{
		AccessToken:  accessToken,
		RefreshToken: refreshToken,
	}, nil
}
