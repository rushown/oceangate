package gate

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"time"
)

// Roles carried in tokens.
const (
	RoleAnon          = "anon"          // the public API key: safe to ship in HTML
	RoleAuthenticated = "authenticated" // a signed-in user's access token
	RoleService       = "service_role"  // the secret server key: bypasses every rule
)

const issuer = "oceangate"

// Claims is the JWT payload the gateway issues and accepts.
type Claims struct {
	Sub   string `json:"sub,omitempty"` // user id
	Role  string `json:"role"`
	Email string `json:"email,omitempty"`
	Gen   int    `json:"gen,omitempty"` // user's session generation; bumped to revoke tokens
	Iss   string `json:"iss"`
	Iat   int64  `json:"iat"`
	Exp   int64  `json:"exp,omitempty"` // 0 = never (API keys)
}

var (
	b64        = base64.RawURLEncoding
	jwtHeader  = b64.EncodeToString([]byte(`{"alg":"HS256","typ":"JWT"}`))
	errBadJWT  = errors.New("invalid token")
	errExpired = errors.New("token expired")
)

type signer struct{ key []byte }

func (s signer) sign(c Claims) string {
	c.Iss = issuer
	p, _ := json.Marshal(c)
	msg := jwtHeader + "." + b64.EncodeToString(p)
	return msg + "." + b64.EncodeToString(s.mac(msg))
}

func (s signer) mac(msg string) []byte {
	m := hmac.New(sha256.New, s.key)
	m.Write([]byte(msg))
	return m.Sum(nil)
}

func (s signer) verify(tok string, now time.Time) (Claims, error) {
	var c Claims
	h, rest, ok := strings.Cut(tok, ".")
	if !ok {
		return c, errBadJWT
	}
	p, sig, ok := strings.Cut(rest, ".")
	if !ok || strings.Contains(sig, ".") {
		return c, errBadJWT
	}
	// Only accept our exact header: no "alg": "none", no algorithm swaps.
	if h != jwtHeader {
		return c, errBadJWT
	}
	want := s.mac(h + "." + p)
	got, err := b64.DecodeString(sig)
	if err != nil || !hmac.Equal(got, want) {
		return c, errBadJWT
	}
	raw, err := b64.DecodeString(p)
	if err != nil || json.Unmarshal(raw, &c) != nil || c.Iss != issuer {
		return Claims{}, errBadJWT
	}
	switch c.Role {
	case RoleAnon, RoleService:
	case RoleAuthenticated:
		if c.Sub == "" || c.Exp == 0 {
			return Claims{}, errBadJWT
		}
	default:
		return Claims{}, errBadJWT
	}
	if c.Exp != 0 && now.Unix() >= c.Exp {
		return Claims{}, errExpired
	}
	return c, nil
}

// APIKeys returns the anon and service keys for a secret. They are
// deterministic, so `oceangate keys` can print them at any time; rotating
// the secret revokes them (and every session).
func APIKeys(secret string) (anon, service string) {
	s := signer{[]byte(secret)}
	return s.sign(Claims{Role: RoleAnon}), s.sign(Claims{Role: RoleService})
}
