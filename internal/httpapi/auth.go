package httpapi

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/makizm/alertmux/internal/secrets"
)

const (
	sessionCookie = "relay_session"
	sessionTTL    = 12 * time.Hour
)

// Auth is admin authentication. Sessions are stateless HMAC-signed cookies ("<expiry>.<nonce>.<sig>"), so they
// keep working across restarts and replicas sharing SECRET_KEY (and across the Node.js → Go upgrade). The CSRF
// token is derived from the cookie and must come back in the X-CSRF-Token header on every state-changing request.
type Auth struct {
	key          []byte
	passwordHash string
	mu           sync.Mutex
	failures     map[string]lockout
}

type lockout struct {
	n     int
	until time.Time
}

func NewAuth(secretKey, adminPassword string) *Auth {
	m := hmac.New(sha256.New, []byte("smtp-relay:session"))
	m.Write([]byte(secretKey))
	return &Auth{key: m.Sum(nil), passwordHash: secrets.HashPassword(adminPassword), failures: map[string]lockout{}}
}

func (a *Auth) sign(s string) string {
	m := hmac.New(sha256.New, a.key)
	m.Write([]byte(s))
	return base64.RawURLEncoding.EncodeToString(m.Sum(nil))
}

// Login returns a new cookie value, or an error message for the UI.
func (a *Auth) Login(password, ip string) (string, error) {
	a.mu.Lock()
	f, had := a.failures[ip]
	a.mu.Unlock()
	if had && f.until.After(time.Now()) && f.n >= 10 {
		return "", errors.New("Too many failed attempts. Try again in 15 minutes.") //nolint:staticcheck // ST1005: shown verbatim in the UI
	}
	if !secrets.VerifyPassword(password, a.passwordHash) {
		a.mu.Lock()
		n := 1
		if had && f.until.After(time.Now()) {
			n = f.n + 1
		}
		a.failures[ip] = lockout{n: n, until: time.Now().Add(15 * time.Minute)}
		a.mu.Unlock()
		return "", errors.New("Wrong password.") //nolint:staticcheck // ST1005: shown verbatim in the UI
	}
	a.mu.Lock()
	delete(a.failures, ip)
	a.mu.Unlock()
	nonce := make([]byte, 12)
	_, _ = rand.Read(nonce)
	payload := fmt.Sprintf("%d.%s", time.Now().Add(sessionTTL).UnixMilli(), base64.RawURLEncoding.EncodeToString(nonce))
	return payload + "." + a.sign("s:"+payload), nil
}

// Session returns the valid session cookie value, or "".
func (a *Auth) Session(r *http.Request) string {
	c, err := r.Cookie(sessionCookie)
	if err != nil || c.Value == "" {
		return ""
	}
	v := c.Value
	i := strings.LastIndexByte(v, '.')
	if i < 0 {
		return ""
	}
	payload := v[:i]
	if !hmac.Equal([]byte(v[i+1:]), []byte(a.sign("s:"+payload))) {
		return ""
	}
	exp, _, _ := strings.Cut(payload, ".")
	ms, err := strconv.ParseInt(exp, 10, 64)
	if err != nil || ms < time.Now().UnixMilli() {
		return ""
	}
	return v
}

func (a *Auth) CSRFFor(session string) string { return a.sign("c:" + session) }

func (a *Auth) CheckCSRF(r *http.Request, session string) bool {
	h := r.Header.Get("x-csrf-token")
	return h != "" && hmac.Equal([]byte(h), []byte(a.CSRFFor(session)))
}

func (a *Auth) Cookie(value string, secure, clear bool) string {
	parts := []string{sessionCookie + "=" + value, "Path=/", "HttpOnly", "SameSite=Strict"}
	if clear {
		parts[0] = sessionCookie + "="
		parts = append(parts, "Max-Age=0")
	} else {
		parts = append(parts, fmt.Sprintf("Max-Age=%d", int(sessionTTL.Seconds())))
	}
	if secure {
		parts = append(parts, "Secure")
	}
	return strings.Join(parts, "; ")
}
