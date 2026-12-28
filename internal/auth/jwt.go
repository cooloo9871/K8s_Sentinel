package auth

import (
	"crypto/rand"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

type Claims struct {
	Username string `json:"username"`
	Role     Role   `json:"role"`
	// Not in the token: read from the account on every request, as the role is.
	Namespaces []string `json:"-"`
	// Where the account signs in, read from the account too.
	Source string `json:"-"`
	// Where the account signed in for this session. A session is that
	// account's alone: one of the same name from elsewhere does not inherit it.
	From string `json:"src,omitempty"`
	// Which of the account's sessions it is one of: see User.Session.
	Session string `json:"sid,omitempty"`
	// What the account's role grants, resolved on every request too.
	Perms Permissions `json:"-"`
	jwt.RegisteredClaims
}

func LoadOrCreateSecret(path string) ([]byte, error) {
	// JWT_SECRET overrides the file entirely: injected from a Kubernetes Secret
	// it survives Pod restarts without needing a PersistentVolume, so an upgrade
	// no longer regenerates the key and logs every user out. Trimmed because a
	// Secret's value often arrives with a trailing newline.
	if env := strings.TrimSpace(os.Getenv("JWT_SECRET")); env != "" {
		if len(env) < 32 {
			return nil, fmt.Errorf("JWT_SECRET must be at least 32 characters, got %d", len(env))
		}
		return []byte(env), nil
	}
	data, err := os.ReadFile(path)
	if err == nil {
		// Take the file as it is when the length already matches. The secret is 32
		// raw random bytes, so its last byte can legitimately be a space, tab, CR
		// or LF — 4 values out of 256. Trimming first therefore misread roughly one
		// restart in 64 as the wrong length, generated a fresh secret, overwrote
		// the file and logged every user out for no reason.
		if len(data) == 32 {
			return data, nil
		}
		// Only then trim, for a secret placed there by hand and given a newline.
		if trimmed := []byte(strings.TrimRight(string(data), " \t\r\n")); len(trimmed) == 32 {
			return trimmed, nil
		}
	} else if !os.IsNotExist(err) {
		// A secret that could not be read this once is still the secret:
		// replacing it would log everyone out.
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	secret := make([]byte, 32)
	if _, err := rand.Read(secret); err != nil {
		return nil, err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, secret, 0600); err != nil {
		return nil, err
	}
	if err := os.Rename(tmp, path); err != nil {
		return nil, err
	}
	return secret, nil
}

func SignToken(secret []byte, u User, expiry time.Duration) (string, error) {
	jti := make([]byte, 16)
	if _, err := rand.Read(jti); err != nil {
		return "", err
	}
	// A session is from after whatever ended the account's sessions last: see
	// UserStore.EndDirectorySessions.
	issued := time.Now()
	if ended := time.Unix(u.PasswordChangedAt, 0); ended.After(issued) {
		issued = ended
	}
	claims := Claims{
		Username: u.Username,
		Role:     u.Role,
		From:     u.Source,
		Session:  u.Session,
		RegisteredClaims: jwt.RegisteredClaims{
			ID:        fmt.Sprintf("%x", jti),
			ExpiresAt: jwt.NewNumericDate(time.Now().Add(expiry)),
			IssuedAt:  jwt.NewNumericDate(issued),
		},
	}
	return jwt.NewWithClaims(jwt.SigningMethodHS256, claims).SignedString(secret)
}

func ParseToken(secret []byte, tokenStr string) (*Claims, error) {
	tok, err := jwt.ParseWithClaims(tokenStr, &Claims{}, func(t *jwt.Token) (any, error) {
		if _, ok := t.Method.(*jwt.SigningMethodHMAC); !ok {
			return nil, fmt.Errorf("unexpected signing method")
		}
		return secret, nil
	})
	if err != nil {
		return nil, err
	}
	claims, ok := tok.Claims.(*Claims)
	if !ok || !tok.Valid {
		return nil, fmt.Errorf("invalid token")
	}
	return claims, nil
}
