package app

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/makizm/alertmux/internal/config"
	"github.com/makizm/alertmux/internal/secrets"
	"github.com/makizm/alertmux/internal/store"
)

// httpsEnv drives the admin UI over HTTPS or HTTP on one port, the way a browser would after a mode change.
type httpsEnv struct {
	t      *testing.T
	port   int
	client *http.Client
	cookie string
	csrf   string
}

func newHTTPSEnv(t *testing.T, cfg config.Config) (*App, *httpsEnv) {
	t.Helper()
	a, err := New(cfg, Options{})
	if err != nil {
		t.Fatal(err)
	}
	port, err := a.Start()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(a.Stop)
	return a, &httpsEnv{t: t, port: port, client: &http.Client{
		Timeout:       5 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		// New connection per request, so each one sees the current mode.
		Transport: &http.Transport{DisableKeepAlives: true, TLSClientConfig: &tls.Config{InsecureSkipVerify: true}},
	}}
}

func (e *httpsEnv) do(scheme, method, path string, body any) (*http.Response, map[string]any) {
	e.t.Helper()
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, fmt.Sprintf("%s://127.0.0.1:%d%s", scheme, e.port, path), rd)
	req.Header.Set("cookie", e.cookie)
	req.Header.Set("x-csrf-token", e.csrf)
	req.Header.Set("content-type", "application/json")
	res, err := e.client.Do(req)
	if err != nil {
		e.t.Fatalf("%s %s %s: %v", scheme, method, path, err)
	}
	defer res.Body.Close()
	out := map[string]any{}
	_ = json.NewDecoder(res.Body).Decode(&out)
	return res, out
}

func (e *httpsEnv) login(scheme string) *http.Response {
	e.t.Helper()
	res, _ := e.do(scheme, "POST", "/api/login", map[string]any{"password": "tls-password-123"})
	if res.StatusCode != 200 {
		e.t.Fatalf("login: %d", res.StatusCode)
	}
	e.cookie = strings.Split(res.Header.Get("set-cookie"), ";")[0]
	_, s := e.do(scheme, "GET", "/api/session", nil)
	e.csrf, _ = s["csrf"].(string)
	return res
}

// served returns the certificate the server presents for name.
func (e *httpsEnv) served(name string) *x509.Certificate {
	e.t.Helper()
	conn, err := tls.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", e.port), &tls.Config{ServerName: name, InsecureSkipVerify: true})
	if err != nil {
		e.t.Fatal(err)
	}
	defer conn.Close()
	return conn.ConnectionState().PeerCertificates[0]
}

func testConfig(t *testing.T, adminTLS string) config.Config {
	return config.Config{DataDir: t.TempDir(), HTTPHost: "127.0.0.1", HTTPPort: 0, SMTPPort: freePort(t),
		AdminPassword: "tls-password-123", SecretKey: "tls-secret", CookieSecure: "auto", AdminTLS: adminTLS}
}

func ecPair(t *testing.T, cn string, notAfter time.Time) (string, string) {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: cn}, DNSNames: []string{cn},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: notAfter, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	kd, _ := x509.MarshalPKCS8PrivateKey(key)
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kd}))
}

func TestAdminHTTPS(t *testing.T) {
	cfg := testConfig(t, "")
	a, e := newHTTPSEnv(t, cfg)

	t.Run("new install starts on self-signed HTTPS", func(t *testing.T) {
		if res, _ := e.do("https", "GET", "/healthz", nil); res.StatusCode != 200 {
			t.Fatalf("https healthz: %d", res.StatusCode)
		}
		if res, _ := e.do("http", "GET", "/healthz", nil); res.StatusCode != 400 {
			t.Fatalf("plain HTTP to the HTTPS port: %d, want 400", res.StatusCode)
		}
		res := e.login("https")
		if !strings.Contains(res.Header.Get("set-cookie"), "Secure") {
			t.Fatalf("session cookie over HTTPS isn't Secure: %s", res.Header.Get("set-cookie"))
		}
		if res.Header.Get("strict-transport-security") != "" {
			t.Fatal("HSTS sent with a self-signed certificate")
		}
		leaf := e.served("")
		if _, ok := leaf.PublicKey.(*ecdsa.PublicKey); !ok || !bytes.Equal(leaf.RawIssuer, leaf.RawSubject) {
			t.Fatalf("want a self-signed ECDSA certificate, got %v", leaf.PublicKeyAlgorithm)
		}
	})

	t.Run("self-signed certificate follows the names", func(t *testing.T) {
		res, out := e.do("https", "PUT", "/api/tls", map[string]any{"mode": "self-signed", "names": "relay.lan\n10.0.0.5"})
		if res.StatusCode != 200 {
			t.Fatalf("PUT: %d %v", res.StatusCode, out)
		}
		leaf := e.served("relay.lan")
		if leaf.VerifyHostname("relay.lan") != nil || leaf.VerifyHostname("10.0.0.5") != nil {
			t.Fatalf("certificate names %v %v", leaf.DNSNames, leaf.IPAddresses)
		}
	})

	t.Run("uploaded certificate is validated and served", func(t *testing.T) {
		certPEM, keyPEM := ecPair(t, "relay.example.com", time.Now().Add(90*24*time.Hour))
		_, otherKey := ecPair(t, "relay.example.com", time.Now().Add(90*24*time.Hour))
		res, out := e.do("https", "PUT", "/api/tls", map[string]any{"mode": "custom", "names": []string{"relay.example.com"}, "certPem": certPEM, "keyPem": otherKey})
		if res.StatusCode != 400 {
			t.Fatalf("mismatched key accepted: %d %v", res.StatusCode, out)
		}
		expired, expiredKey := ecPair(t, "relay.example.com", time.Now().Add(-time.Hour))
		if res, _ := e.do("https", "PUT", "/api/tls", map[string]any{"mode": "custom", "certPem": expired, "keyPem": expiredKey}); res.StatusCode != 400 {
			t.Fatalf("expired certificate accepted: %d", res.StatusCode)
		}
		res, out = e.do("https", "PUT", "/api/tls", map[string]any{"mode": "custom", "names": []string{"relay.example.com", "other.example.com"}, "certPem": certPEM, "keyPem": keyPEM})
		if res.StatusCode != 200 {
			t.Fatalf("PUT: %d %v", res.StatusCode, out)
		}
		if w, _ := out["warnings"].([]any); len(w) != 1 || !strings.Contains(fmt.Sprint(w[0]), "other.example.com") {
			t.Fatalf("want a warning for the uncovered name, got %v", out["warnings"])
		}
		if got := e.served("relay.example.com").Subject.CommonName; got != "relay.example.com" {
			t.Fatalf("served %q", got)
		}
		// Saving again without PEM keeps the stored certificate, and the key never comes back from the API.
		if res, out := e.do("https", "PUT", "/api/tls", map[string]any{"mode": "custom", "names": []string{"relay.example.com"}}); res.StatusCode != 200 {
			t.Fatalf("PUT without PEM: %d %v", res.StatusCode, out)
		}
		_, st := e.do("https", "GET", "/api/tls", nil)
		if b, _ := json.Marshal(st); strings.Contains(string(b), "PRIVATE KEY") {
			t.Fatal("status contains the private key")
		}
	})

	t.Run("modes other than self-signed and custom are refused", func(t *testing.T) {
		res, out := e.do("https", "PUT", "/api/tls", map[string]any{"mode": "acme", "names": []string{"relay.example.com"}})
		if res.StatusCode != 400 || !strings.Contains(fmt.Sprint(out["details"]), "Unknown HTTPS mode") {
			t.Fatalf("got %d %v", res.StatusCode, out)
		}
	})

	t.Run("HTTPS can't be turned off from the page", func(t *testing.T) {
		res, out := e.do("https", "PUT", "/api/tls", map[string]any{"mode": "off"})
		if res.StatusCode != 400 || !strings.Contains(fmt.Sprint(out["details"]), "ADMIN_TLS=off") {
			t.Fatalf("got %d %v", res.StatusCode, out)
		}
		if res, _ := e.do("https", "GET", "/healthz", nil); res.StatusCode != 200 {
			t.Fatalf("HTTPS after refused change: %d", res.StatusCode)
		}
	})
	_ = a
}

func TestAdminHTTPSUpgrade(t *testing.T) {
	// An install from before HTTPS existed: its database has events but no HTTPS setting. It gets HTTPS too.
	cfg := testConfig(t, "")
	st, err := store.Open(cfg.DataDir, secrets.NewBox(cfg.SecretKey), cfg.SMTPPort, nil)
	if err != nil {
		t.Fatal(err)
	}
	st.AddEvent("info", "startup", "Alertmux 0.2.0 starting", nil)
	_ = st.Close()

	_, e := newHTTPSEnv(t, cfg)
	if res, _ := e.do("https", "GET", "/healthz", nil); res.StatusCode != 200 {
		t.Fatalf("upgraded install should serve HTTPS: %d", res.StatusCode)
	}
	if res, _ := e.do("http", "GET", "/healthz", nil); res.StatusCode != 400 {
		t.Fatalf("plain HTTP on an upgraded install: %d, want 400", res.StatusCode)
	}
}

func TestAdminHTTPSPinned(t *testing.T) {
	// ADMIN_TLS pins the mode and the HTTPS page can't change it.
	_, p := newHTTPSEnv(t, testConfig(t, "self-signed"))
	p.login("https")
	res, out := p.do("https", "PUT", "/api/tls", map[string]any{"mode": "custom"})
	if res.StatusCode != 400 || !strings.Contains(fmt.Sprint(out["error"]), "ADMIN_TLS") {
		t.Fatalf("pinned mode changed: %d %v", res.StatusCode, out)
	}
	_, st := p.do("https", "GET", "/api/tls", nil)
	if st["pinnedBy"] != "ADMIN_TLS" || st["mode"] != "self-signed" {
		t.Fatalf("status %v", st)
	}
}

func TestAdminHTTPSOffByEnv(t *testing.T) {
	// ADMIN_TLS=off, for running behind a reverse proxy that handles HTTPS: plain HTTP only.
	_, p := newHTTPSEnv(t, testConfig(t, "off"))
	if res, _ := p.do("http", "GET", "/healthz", nil); res.StatusCode != 200 {
		t.Fatalf("plain HTTP with ADMIN_TLS=off: %d", res.StatusCode)
	}
	if res, err := p.client.Get(fmt.Sprintf("https://127.0.0.1:%d/healthz", p.port)); err == nil {
		res.Body.Close()
		t.Fatal("HTTPS served with ADMIN_TLS=off")
	}
	p.login("http")
	_, st := p.do("http", "GET", "/api/tls", nil)
	if st["pinnedBy"] != "ADMIN_TLS" || st["mode"] != "off" || st["certificate"] != nil {
		t.Fatalf("status %v", st)
	}
}
