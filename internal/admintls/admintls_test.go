package admintls

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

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

	// Made by macOS's openssl (LibreSSL), which spells out the curve unless told ec_param_enc:named_curve.
	explicitCert, _ := os.ReadFile("testdata/explicit-ec-cert.pem")
	explicitKey, _ := os.ReadFile("testdata/explicit-ec-key.pem")

	for _, c := range []struct{ name, cert, key, want string }{
		{"empty", "", "", "Paste both"},
		{"EC key with explicit curve", string(explicitCert), string(explicitKey), "ec_param_enc:named_curve"},
		{"encrypted key", certPEM, "-----BEGIN ENCRYPTED PRIVATE KEY-----\nAAAA\n-----END ENCRYPTED PRIVATE KEY-----", "encrypted"},
		{"not PEM", "MIIB...", keyPEM, "PEM format"},
		{"weak RSA", weakCert, weakKey, "2048 bits"},
	} {
		if _, _, err := checkUpload(c.cert, c.key, nil, now); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: got %v, want %q", c.name, err, c.want)
		}
	}
}

func TestUnknownStoredModeFallsBack(t *testing.T) {
	st, err := store.Open(t.TempDir(), secrets.NewBox("k"), 25, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	// For example "acme", saved by a pre-release build that had Let's Encrypt.
	if err := st.SetKV(kvSettings, `{"mode":"acme","names":["relay.example.com"]}`, false); err != nil {
		t.Fatal(err)
	}
	m, err := New(st, "")
	if err != nil {
		t.Fatal(err)
	}
	if m.Mode() != ModeSelfSigned || !m.Enabled() || m.selfSigned().Leaf.VerifyHostname("relay.example.com") != nil {
		t.Fatalf("mode %q: want HTTPS with a self-signed certificate for the stored names", m.Mode())
	}

	// "off", saved by a pre-release build whose page could turn HTTPS off: only ADMIN_TLS=off does that now.
	if err := st.SetKV(kvSettings, `{"mode":"off","names":[]}`, false); err != nil {
		t.Fatal(err)
	}
	if m, err = New(st, ""); err != nil || m.Mode() != ModeSelfSigned {
		t.Fatalf("stored off: mode %q, %v", m.Mode(), err)
	}
	if m, err = New(st, ModeOff); err != nil || m.Mode() != ModeOff || m.Enabled() {
		t.Fatalf("ADMIN_TLS=off: mode %q, %v", m.Mode(), err)
	}
}

func TestSelfSignedRenewal(t *testing.T) {
	dir := t.TempDir()
	st, err := store.Open(dir, secrets.NewBox("k"), 25, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	m, err := New(st, "")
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
	m2, _ := New(st, "")
	if m2.selfSigned().Leaf.SerialNumber.Cmp(first.Leaf.SerialNumber) != 0 {
		t.Fatal("self-signed certificate not reused after a restart")
	}

	// Replaced shortly before it expires.
	m2.now = func() time.Time { return first.Leaf.NotAfter.Add(-renewBefore + time.Hour) }
	if m2.selfSigned().Leaf.SerialNumber.Cmp(first.Leaf.SerialNumber) == 0 {
		t.Fatal("expiring self-signed certificate not replaced")
	}
}
