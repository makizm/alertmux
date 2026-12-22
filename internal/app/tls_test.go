package app

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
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

func testConfig(t *testing.T, httpsEnv string) config.Config {
	return config.Config{DataDir: t.TempDir(), HTTPHost: "127.0.0.1", HTTPPort: 0, SMTPPort: freePort(t),
		AdminPassword: "tls-password-123", SecretKey: "tls-secret", CookieSecure: "auto", HTTPS: httpsEnv}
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
		if res, out := e.do("https", "PUT", "/api/settings", map[string]any{"smtp": map[string]any{"hostname": "relay.lan"}}); res.StatusCode != 200 {
			t.Fatalf("PUT settings: %d %v", res.StatusCode, out)
		}
		if e.served("relay.lan").VerifyHostname("relay.lan") != nil {
			t.Fatal("hostname not applied")
		}
		res, out := e.do("https", "PUT", "/api/tls", map[string]any{"https": "self-signed", "smtp": "self-signed", "smtpNames": "relay.lan\n10.0.0.5"})
		if res.StatusCode != 200 {
			t.Fatalf("PUT: %d %v", res.StatusCode, out)
		}
		leaf := e.served("relay.lan")
		if leaf.VerifyHostname("relay.lan") != nil || leaf.VerifyHostname("10.0.0.5") != nil {
			t.Fatalf("certificate names %v %v", leaf.DNSNames, leaf.IPAddresses)
		}
	})

	upload := func(body map[string]any) (*http.Response, map[string]any) {
		for _, k := range []string{"cert", "key"} {
			if v, ok := body[k].(string); ok {
				body[k] = base64.StdEncoding.EncodeToString([]byte(v))
			}
		}
		return e.do("https", "POST", "/api/certs", body)
	}

	var webID, mailID string
	t.Run("uploaded certificates are validated, listed and assigned per service", func(t *testing.T) {
		certPEM, keyPEM := ecPair(t, "relay.example.com", time.Now().Add(90*24*time.Hour))
		_, otherKey := ecPair(t, "relay.example.com", time.Now().Add(90*24*time.Hour))
		if res, out := upload(map[string]any{"type": "pair", "cert": certPEM, "key": otherKey}); res.StatusCode != 400 {
			t.Fatalf("mismatched key accepted: %d %v", res.StatusCode, out)
		}
		expired, expiredKey := ecPair(t, "relay.example.com", time.Now().Add(-time.Hour))
		if res, _ := upload(map[string]any{"type": "pair", "cert": expired, "key": expiredKey}); res.StatusCode != 400 {
			t.Fatalf("expired certificate accepted: %d", res.StatusCode)
		}
		res, out := upload(map[string]any{"type": "pair", "name": "Web", "cert": certPEM, "key": keyPEM})
		if res.StatusCode != 200 {
			t.Fatalf("upload: %d %v", res.StatusCode, out)
		}
		webID = fmt.Sprint(out["ids"].([]any)[0])
		mailPEM, mailKey := ecPair(t, "smtp.example.com", time.Now().Add(90*24*time.Hour))
		_, out = upload(map[string]any{"type": "pair", "name": "Mail", "cert": mailPEM + mailKey})
		mailID = fmt.Sprint(out["ids"].([]any)[0])

		// Stored, not served until assigned.
		if got := e.served("relay.example.com").Subject.CommonName; got != "relay.lan" {
			t.Fatalf("served %q before assigning", got)
		}
		res, out = e.do("https", "PUT", "/api/tls", map[string]any{"https": webID, "smtp": mailID, "smtpNames": []string{"smtp.example.com", "other.example.com"}})
		if res.StatusCode != 200 {
			t.Fatalf("PUT: %d %v", res.StatusCode, out)
		}
		w := fmt.Sprint(out["warnings"])
		if !strings.Contains(w, "HTTPS: Web doesn't cover relay.lan") || !strings.Contains(w, "SMTP: Mail doesn't cover other.example.com") {
			t.Fatalf("want warnings for the uncovered names, got %v", w)
		}
		if got := e.served("relay.example.com").Subject.CommonName; got != "relay.example.com" {
			t.Fatalf("served %q", got)
		}
		if got := a.TLS.SMTPConfig(); got == nil {
			t.Fatal("no SMTP config")
		} else if c, _ := got.GetCertificate(nil); c.Leaf.Subject.CommonName != "smtp.example.com" {
			t.Fatalf("SMTP serves %q", c.Leaf.Subject.CommonName)
		}
		_, st := e.do("https", "GET", "/api/tls", nil)
		if b, _ := json.Marshal(st); strings.Contains(string(b), "PRIVATE KEY") {
			t.Fatal("status contains the private key")
		}
		if n := len(st["certificates"].([]any)); n != 3 {
			t.Fatalf("%d certificates listed, want 3", n)
		}
	})

	t.Run("an assigned certificate can't be deleted; switching back works", func(t *testing.T) {
		if res, _ := e.do("https", "DELETE", "/api/certs/"+webID, nil); res.StatusCode != 400 {
			t.Fatalf("deleted the assigned certificate: %d", res.StatusCode)
		}
		if res, out := e.do("https", "PUT", "/api/tls", map[string]any{"https": "self-signed", "smtp": mailID, "smtpNames": []string{"relay.lan"}}); res.StatusCode != 200 {
			t.Fatalf("PUT: %d %v", res.StatusCode, out)
		}
		if got := e.served("relay.lan").Subject.CommonName; got != "relay.lan" {
			t.Fatalf("served %q after switching back", got)
		}
		if res, _ := e.do("https", "DELETE", "/api/certs/"+webID, nil); res.StatusCode != 200 {
			t.Fatalf("delete: %d", res.StatusCode)
		}
	})

	t.Run("a CSR's key stays until its certificate is uploaded", func(t *testing.T) {
		res, out := e.do("https", "POST", "/api/certs/csr", map[string]any{"commonName": "csr.example.com", "keyType": "ecdsa-p256"})
		if res.StatusCode != 200 {
			t.Fatalf("CSR: %d %v", res.StatusCode, out)
		}
		id := fmt.Sprint(out["id"])
		req, _ := http.NewRequest("GET", fmt.Sprintf("https://127.0.0.1:%d/api/certs/%s/csr", e.port, id), nil)
		req.Header.Set("cookie", e.cookie)
		dl, err := e.client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(dl.Body)
		dl.Body.Close()
		blk, _ := pem.Decode(body)
		if blk == nil || blk.Type != "CERTIFICATE REQUEST" {
			t.Fatalf("download: %d %q", dl.StatusCode, body)
		}
		csr, _ := x509.ParseCertificateRequest(blk.Bytes)
		caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		caTmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Test CA"}, IsCA: true, BasicConstraintsValid: true,
			KeyUsage: x509.KeyUsageCertSign, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(60 * 24 * time.Hour)}
		caDER, _ := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, caKey.Public(), caKey)
		ca, _ := x509.ParseCertificate(caDER)
		der, _ := x509.CreateCertificate(rand.Reader, &x509.Certificate{SerialNumber: big.NewInt(2), Subject: csr.Subject, DNSNames: csr.DNSNames,
			NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(30 * 24 * time.Hour)}, ca, csr.PublicKey, caKey)
		res, out = upload(map[string]any{"type": "signed", "cert": string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))})
		if res.StatusCode != 200 || fmt.Sprint(out["ids"].([]any)[0]) != id {
			t.Fatalf("signed upload: %d %v", res.StatusCode, out)
		}
		if res, out := upload(map[string]any{"type": "ca", "cert": string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}))}); res.StatusCode != 200 {
			t.Fatalf("CA upload: %d %v", res.StatusCode, out)
		}
		if res, out := e.do("https", "PUT", "/api/settings", map[string]any{"smtp": map[string]any{"hostname": "csr.example.com"}}); res.StatusCode != 200 {
			t.Fatalf("PUT settings: %d %v", res.StatusCode, out)
		}
		if res, out := e.do("https", "PUT", "/api/tls", map[string]any{"https": id, "smtp": id}); res.StatusCode != 200 || fmt.Sprint(out["warnings"]) != "[]" {
			t.Fatalf("assign: %d %v", res.StatusCode, out)
		}
		if got := e.served("csr.example.com").Subject.CommonName; got != "csr.example.com" {
			t.Fatalf("served %q", got)
		}
	})

	t.Run("unknown certificates are refused", func(t *testing.T) {
		res, out := e.do("https", "PUT", "/api/tls", map[string]any{"https": "nope", "smtp": "self-signed"})
		if res.StatusCode != 400 || !strings.Contains(fmt.Sprint(out["details"]), "choose a certificate") {
			t.Fatalf("got %d %v", res.StatusCode, out)
		}
		if res, _ := e.do("https", "GET", "/healthz", nil); res.StatusCode != 200 {
			t.Fatalf("HTTPS after refused change: %d", res.StatusCode)
		}
	})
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
	// HTTPS=self-signed overrides the admin UI's assigned certificate, not SMTP's.
	_, p := newHTTPSEnv(t, testConfig(t, "self-signed"))
	p.login("https")
	certPEM, keyPEM := ecPair(t, "relay.example.com", time.Now().Add(90*24*time.Hour))
	res, out := p.do("https", "POST", "/api/certs", map[string]any{"type": "pair",
		"cert": base64.StdEncoding.EncodeToString([]byte(certPEM + keyPEM))})
	if res.StatusCode != 200 {
		t.Fatalf("upload: %d %v", res.StatusCode, out)
	}
	id := fmt.Sprint(out["ids"].([]any)[0])
	if res, out := p.do("https", "PUT", "/api/tls", map[string]any{"https": id, "smtp": id}); res.StatusCode != 200 {
		t.Fatalf("assign: %d %v", res.StatusCode, out)
	}
	// Assigned, but the admin UI keeps the self-signed certificate while HTTPS=self-signed is set.
	if got := p.served("relay.example.com"); got.Subject.CommonName == "relay.example.com" {
		t.Fatal("pinned admin UI serves the assigned certificate")
	}
	_, st := p.do("https", "GET", "/api/tls", nil)
	if st["pinnedBy"] != "HTTPS" || st["pinned"] != "self-signed" || st["servedHttps"] != "self-signed" || st["servedSmtp"] != id {
		t.Fatalf("status %v", st)
	}
}

func TestAdminHTTPSOffByEnv(t *testing.T) {
	// HTTPS=off, for running behind a reverse proxy that handles HTTPS: plain HTTP only.
	_, p := newHTTPSEnv(t, testConfig(t, "off"))
	if res, _ := p.do("http", "GET", "/healthz", nil); res.StatusCode != 200 {
		t.Fatalf("plain HTTP with HTTPS=off: %d", res.StatusCode)
	}
	if res, err := p.client.Get(fmt.Sprintf("https://127.0.0.1:%d/healthz", p.port)); err == nil {
		res.Body.Close()
		t.Fatal("HTTPS served with HTTPS=off")
	}
	p.login("http")
	_, st := p.do("http", "GET", "/api/tls", nil)
	if st["pinnedBy"] != "HTTPS" || st["pinned"] != "off" || st["servedHttps"] != "" || st["servedSmtp"] != "self-signed" {
		t.Fatalf("status %v", st)
	}
}
