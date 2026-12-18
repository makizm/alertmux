package admintls

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"slices"
	"strings"
	"time"
)

func userErr(format string, args ...any) error {
	return &UserError{Message: fmt.Sprintf(format, args...)}
}

// selfSignedValidity stays under the 825 days Apple platforms accept for certificates from user-trusted roots.
const selfSignedValidity = 397 * 24 * time.Hour

// renewBefore is how long before expiry a self-signed certificate is replaced.
const renewBefore = 30 * 24 * time.Hour

// sanNames splits names into DNS names and IP addresses for a certificate. With no names, the certificate
// covers localhost.
func sanNames(names []string) (dns []string, ips []net.IP) {
	for _, n := range names {
		if ip := net.ParseIP(n); ip != nil {
			ips = append(ips, ip)
		} else {
			dns = append(dns, n)
		}
	}
	if len(dns) == 0 && len(ips) == 0 {
		dns = []string{"localhost"}
		ips = []net.IP{net.IPv4(127, 0, 0, 1), net.IPv6loopback}
	}
	return dns, ips
}

// generateSelfSigned returns a PEM certificate and PKCS#8 key: ECDSA P-256, valid for selfSignedValidity.
func generateSelfSigned(names []string, now time.Time) (certPEM, keyPEM string, err error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return "", "", err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return "", "", err
	}
	dns, ips := sanNames(names)
	cn := "Alertmux"
	if len(dns) > 0 {
		cn = dns[0]
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: cn, Organization: []string{"Alertmux self-signed"}},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(selfSignedValidity),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              dns,
		IPAddresses:           ips,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return "", "", err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return "", "", err
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})), nil
}

// coversExactly reports whether leaf's SANs are exactly the ones generateSelfSigned would use for names.
func coversExactly(leaf *x509.Certificate, names []string) bool {
	dns, ips := sanNames(names)
	have := slices.Clone(leaf.DNSNames)
	for _, ip := range leaf.IPAddresses {
		have = append(have, ip.String())
	}
	want := slices.Clone(dns)
	for _, ip := range ips {
		want = append(want, ip.String())
	}
	slices.Sort(have)
	slices.Sort(want)
	return slices.Equal(have, want)
}

// loadPair parses a PEM certificate chain and key into a tls.Certificate with its leaf.
func loadPair(certPEM, keyPEM string) (*tls.Certificate, error) {
	pair, err := tls.X509KeyPair([]byte(certPEM), []byte(keyPEM))
	if err != nil {
		return nil, err
	}
	if pair.Leaf == nil {
		if pair.Leaf, err = x509.ParseCertificate(pair.Certificate[0]); err != nil {
			return nil, err
		}
	}
	return &pair, nil
}

// checkUpload validates an uploaded certificate chain and key. Errors block saving; warnings are shown in
// the UI but don't.
func checkUpload(certPEM, keyPEM string, names []string, now time.Time) (pair *tls.Certificate, warnings []string, err error) {
	certPEM, keyPEM = strings.TrimSpace(certPEM), strings.TrimSpace(keyPEM)
	if certPEM == "" || keyPEM == "" {
		return nil, nil, userErr("Paste both the certificate and its private key")
	}
	if len(certPEM) > 64<<10 || len(keyPEM) > 64<<10 {
		return nil, nil, userErr("Certificate or key is too large")
	}
	if strings.Contains(keyPEM, "ENCRYPTED") {
		return nil, nil, userErr("The private key is encrypted. Export it without a passphrase.")
	}
	if !strings.Contains(certPEM, "-----BEGIN CERTIFICATE-----") {
		return nil, nil, userErr("The certificate must be in PEM format (-----BEGIN CERTIFICATE-----)")
	}
	if !strings.Contains(keyPEM, "PRIVATE KEY-----") {
		return nil, nil, userErr("The private key must be in PEM format (-----BEGIN PRIVATE KEY-----)")
	}
	pair, err = loadPair(certPEM, keyPEM)
	if err != nil {
		if strings.Contains(err.Error(), "invalid ECDSA parameters") {
			// LibreSSL (macOS's openssl) writes EC keys with the curve spelled out, which Go doesn't accept.
			return nil, nil, userErr("The EC private key spells out its curve instead of naming it, which macOS's openssl " +
				"does by default. Make the key again with -pkeyopt ec_param_enc:named_curve added to the openssl command.")
		}
		return nil, nil, userErr("Certificate and key don't load: %v", err)
	}
	leaf := pair.Leaf
	switch k := leaf.PublicKey.(type) {
	case *rsa.PublicKey:
		if k.N.BitLen() < 2048 {
			return nil, nil, userErr("RSA keys must be at least 2048 bits (this one is %d)", k.N.BitLen())
		}
	case *ecdsa.PublicKey, ed25519.PublicKey:
	default:
		return nil, nil, userErr("Unsupported key type. Use ECDSA, RSA or Ed25519.")
	}
	if now.After(leaf.NotAfter) {
		return nil, nil, userErr("The certificate expired on %s", leaf.NotAfter.UTC().Format("2006-01-02"))
	}
	if now.Before(leaf.NotBefore) {
		warnings = append(warnings, fmt.Sprintf("The certificate is only valid from %s", leaf.NotBefore.UTC().Format("2006-01-02 15:04 MST")))
	}
	if leaf.NotAfter.Sub(now) < 14*24*time.Hour {
		warnings = append(warnings, fmt.Sprintf("The certificate expires soon, on %s", leaf.NotAfter.UTC().Format("2006-01-02")))
	}
	for _, n := range names {
		if leaf.VerifyHostname(n) != nil {
			warnings = append(warnings, fmt.Sprintf("The certificate doesn't cover %s, so browsers will warn there", n))
		}
	}
	selfSigned := isSelfSigned(leaf)
	if !selfSigned && len(pair.Certificate) == 1 {
		warnings = append(warnings, "No intermediate CA certificates are included after the server certificate. Some clients may not trust it.")
	}
	return pair, warnings, nil
}

// isSelfSigned reports whether c is signed by its own key. CheckSignatureFrom can't tell: it requires the
// parent to be a CA, which a self-signed server certificate isn't.
func isSelfSigned(c *x509.Certificate) bool {
	return bytes.Equal(c.RawIssuer, c.RawSubject) && c.CheckSignature(c.SignatureAlgorithm, c.RawTBSCertificate, c.Signature) == nil
}

func keyType(leaf *x509.Certificate) string {
	switch k := leaf.PublicKey.(type) {
	case *ecdsa.PublicKey:
		return "ECDSA " + k.Curve.Params().Name
	case *rsa.PublicKey:
		return fmt.Sprintf("RSA %d", k.N.BitLen())
	case ed25519.PublicKey:
		return "Ed25519"
	}
	return leaf.PublicKeyAlgorithm.String()
}
