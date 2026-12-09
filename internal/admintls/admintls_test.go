package admintls

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/acme"

	"github.com/makizm/alertmux/internal/secrets"
	"github.com/makizm/alertmux/internal/store"
)

func TestCleanNames(t *testing.T) {
	got, errs := cleanNames([]string{" Relay.LAN. ", "relay.lan", "10.0.0.5", "::1", "bad_name", ""})
	if want := []string{"relay.lan", "10.0.0.5", "::1"}; !slices.Equal(got, want) {
		t.Fatalf("names %v, want %v", got, want)
	}
	if len(errs) != 1 || !strings.Contains(errs[0], "bad_name") {
		t.Fatalf("errors %v", errs)
	}
}

func TestCheckUpload(t *testing.T) {
	now := time.Now()
	certPEM, keyPEM, err := generateSelfSigned([]string{"relay.lan"}, now)
	if err != nil {
		t.Fatal(err)
	}
	if _, w, err := checkUpload(certPEM, keyPEM, []string{"relay.lan"}, now); err != nil || len(w) != 0 {
		t.Fatalf("valid self-signed pair: %v %v", err, w)
	}
	_, w, _ := checkUpload(certPEM, keyPEM, []string{"other.lan"}, now)
	if len(w) != 1 || !strings.Contains(w[0], "other.lan") {
		t.Fatalf("name warning: %v", w)
	}

	rsaKey, _ := rsa.GenerateKey(rand.Reader, 1024)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "x"}, NotBefore: now, NotAfter: now.Add(time.Hour)}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &rsaKey.PublicKey, rsaKey)
	weakCert := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	weakKey := string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(rsaKey)}))

	for _, c := range []struct{ name, cert, key, want string }{
		{"empty", "", "", "Paste both"},
		{"encrypted key", certPEM, "-----BEGIN ENCRYPTED PRIVATE KEY-----\nAAAA\n-----END ENCRYPTED PRIVATE KEY-----", "encrypted"},
		{"not PEM", "MIIB...", keyPEM, "PEM format"},
		{"weak RSA", weakCert, weakKey, "2048 bits"},
	} {
		if _, _, err := checkUpload(c.cert, c.key, nil, now); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: got %v, want %q", c.name, err, c.want)
		}
	}
}

func TestSelfSignedRenewal(t *testing.T) {
	dir := t.TempDir()
	st, err := store.Open(dir, secrets.NewBox("k"), 25, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	m, err := New(st, "", ModeSelfSigned)
	if err != nil {
		t.Fatal(err)
	}
	first := m.selfSigned()
	if first.Leaf.VerifyHostname("localhost") != nil {
		t.Fatal("default self-signed certificate should cover localhost")
	}
	if m.selfSigned() != first {
		t.Fatal("certificate regenerated without reason")
	}

	// Stored across restarts.
	m2, _ := New(st, "", ModeSelfSigned)
	if m2.selfSigned().Leaf.SerialNumber.Cmp(first.Leaf.SerialNumber) != 0 {
		t.Fatal("self-signed certificate not reused after a restart")
	}

	// Replaced shortly before it expires.
	m2.now = func() time.Time { return first.Leaf.NotAfter.Add(-renewBefore + time.Hour) }
	if m2.selfSigned().Leaf.SerialNumber.Cmp(first.Leaf.SerialNumber) == 0 {
		t.Fatal("expiring self-signed certificate not replaced")
	}
}

func TestSMTPCertificate(t *testing.T) {
	st, err := store.Open(t.TempDir(), secrets.NewBox("k"), 25, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	// Let's Encrypt mode with a certificate already in autocert's cache, so nothing contacts the CA.
	// One name only: the prefetch on start must find everything in the cache.
	names := []string{"relay.example.com"}
	certPEM, keyPEM, err := generateSelfSigned(names, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SetKV("acme:prod:relay.example.com", keyPEM+certPEM, true); err != nil {
		t.Fatal(err)
	}
	if err := st.SetKV(kvSettings, mustJSON(Settings{Mode: ModeACME, Names: names}), false); err != nil {
		t.Fatal(err)
	}
	m, err := New(st, "", ModeOff)
	if err != nil {
		t.Fatal(err)
	}
	cfg := m.SMTPConfig()
	if len(cfg.NextProtos) != 0 {
		t.Fatalf("SMTP config offers ALPN protocols %v", cfg.NextProtos)
	}
	ecdsaHello := func(name string, protos ...string) *tls.ClientHelloInfo {
		return &tls.ClientHelloInfo{ServerName: name, SupportedProtos: protos,
			SignatureSchemes: []tls.SignatureScheme{tls.ECDSAWithP256AndSHA256}, SupportedCurves: []tls.CurveID{tls.CurveP256},
			CipherSuites: []uint16{tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256}, SupportedVersions: []uint16{tls.VersionTLS13}}
	}
	// No SNI, or a name that isn't in the HTTPS settings: the first name's certificate.
	for _, sni := range []string{"", "evil.example.net"} {
		c, err := cfg.GetCertificate(ecdsaHello(sni))
		if err != nil || c == m.selfSigned() || c.Leaf.VerifyHostname("relay.example.com") != nil {
			t.Fatalf("SNI %q: got %v, %v", sni, c, err)
		}
	}
	if _, err := cfg.GetCertificate(ecdsaHello("relay.example.com", acme.ALPNProto)); err == nil {
		t.Fatal("answered an ACME TLS-ALPN challenge on SMTP")
	}

	if _, err := m.Apply(Update{Settings: Settings{Mode: ModeOff}}); err != nil {
		t.Fatal(err)
	}
	if _, err := cfg.GetCertificate(ecdsaHello("relay.example.com")); err == nil {
		t.Fatal("served a certificate with HTTPS off")
	}
}
