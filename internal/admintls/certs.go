package admintls

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"encoding/pem"
	"errors"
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

// maxFile is the largest certificate or key file accepted.
const maxFile = 256 << 10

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
	keyPEM, err = encodeKey(key)
	if err != nil {
		return "", "", err
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), keyPEM, nil
}

// coversExactly reports whether leaf's SANs are exactly the ones generateSelfSigned would use for names.
func coversExactly(leaf *x509.Certificate, names []string) bool {
	dns, ips := sanNames(names)
	have := certNames(leaf)
	want := slices.Clone(dns)
	for _, ip := range ips {
		want = append(want, ip.String())
	}
	slices.Sort(have)
	slices.Sort(want)
	return slices.Equal(have, want)
}

func certNames(leaf *x509.Certificate) []string {
	out := append([]string{}, leaf.DNSNames...)
	for _, ip := range leaf.IPAddresses {
		out = append(out, ip.String())
	}
	return out
}

// ---- reading files ----

// parseCertificates reads certificates from a PEM file (which may also hold a private key, returned as is),
// a DER file with one or more certificates, or a PKCS#7 bundle (.p7b, PEM or DER).
func parseCertificates(data []byte) (certs []*x509.Certificate, key *pem.Block, err error) {
	if len(bytes.TrimSpace(data)) == 0 {
		return nil, nil, userErr("The certificate file is empty")
	}
	if len(data) > maxFile {
		return nil, nil, userErr("The certificate file is too large")
	}
	if !bytes.Contains(data, []byte("-----BEGIN")) {
		if certs, err = x509.ParseCertificates(data); err == nil && len(certs) > 0 {
			return certs, nil, nil
		}
		if certs, err = parsePKCS7(data); err == nil {
			return certs, nil, nil
		}
		return nil, nil, userErr("Not a certificate file: expected PEM, DER or PKCS#7 (.p7b).")
	}
	for rest := data; ; {
		var b *pem.Block
		if b, rest = pem.Decode(rest); b == nil {
			break
		}
		switch {
		case b.Type == "CERTIFICATE" || b.Type == "TRUSTED CERTIFICATE" || b.Type == "X509 CERTIFICATE":
			c, err := x509.ParseCertificate(b.Bytes)
			if err != nil {
				if isExplicitCurve(err) {
					return nil, nil, explicitCurveErr
				}
				return nil, nil, userErr("A certificate in the file doesn't parse: %v", err)
			}
			certs = append(certs, c)
		case b.Type == "PKCS7":
			more, err := parsePKCS7(b.Bytes)
			if err != nil {
				return nil, nil, userErr("The PKCS#7 bundle doesn't parse: %v", err)
			}
			certs = append(certs, more...)
		case strings.HasSuffix(b.Type, "PRIVATE KEY") && key == nil:
			key = b
		}
	}
	if len(certs) == 0 {
		return nil, nil, userErr("No certificate found in the file (-----BEGIN CERTIFICATE-----)")
	}
	return certs, key, nil
}

// parsePKCS7 returns the certificates of a PKCS#7 SignedData bundle, as Windows CAs hand them out (.p7b).
func parsePKCS7(der []byte) ([]*x509.Certificate, error) {
	var ci struct {
		Type    asn1.ObjectIdentifier
		Content asn1.RawValue `asn1:"explicit,tag:0"`
	}
	if _, err := asn1.Unmarshal(der, &ci); err != nil {
		return nil, err
	}
	if !ci.Type.Equal(asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 2}) {
		return nil, errors.New("not a PKCS#7 SignedData bundle")
	}
	var sd asn1.RawValue
	if _, err := asn1.Unmarshal(ci.Content.Bytes, &sd); err != nil {
		return nil, err
	}
	// SignedData: version, digestAlgorithms, contentInfo, [0] certificates (optional), ...
	for rest := sd.Bytes; len(rest) > 0; {
		var el asn1.RawValue
		var err error
		if rest, err = asn1.Unmarshal(rest, &el); err != nil {
			return nil, err
		}
		if el.Class == asn1.ClassContextSpecific && el.Tag == 0 {
			certs, err := x509.ParseCertificates(el.Bytes)
			if err != nil {
				return nil, err
			}
			if len(certs) == 0 {
				break
			}
			return certs, nil
		}
	}
	return nil, errors.New("the bundle holds no certificates")
}

var (
	errNeedPassword = &UserError{Message: "The private key is encrypted: enter its password"}
	errNotKey       = &UserError{Message: "The private key doesn't load: expected an RSA, EC, Ed25519 or ML-DSA key as PEM or DER"}
)

// parsePrivateKey reads a private key file: PEM or DER; PKCS#8, PKCS#1 or SEC 1; encrypted with password
// (PKCS#8 or OpenSSL's legacy PEM encryption) or not.
func parsePrivateKey(data []byte, password string) (crypto.Signer, error) {
	if len(bytes.TrimSpace(data)) == 0 {
		return nil, userErr("The private key file is empty")
	}
	if len(data) > maxFile {
		return nil, userErr("The private key file is too large")
	}
	if !bytes.Contains(data, []byte("-----BEGIN")) {
		if _, ok := parseEncryptedKey(data); ok {
			return decryptPKCS8(data, password)
		}
		return keyFromDER(data)
	}
	for rest := data; ; {
		var b *pem.Block
		if b, rest = pem.Decode(rest); b == nil {
			break
		}
		if strings.HasSuffix(b.Type, "PRIVATE KEY") {
			return keyFromBlock(b, password)
		}
	}
	return nil, userErr("No private key found in the key file (-----BEGIN PRIVATE KEY-----)")
}

func keyFromBlock(b *pem.Block, password string) (crypto.Signer, error) {
	der := b.Bytes
	switch {
	case b.Type == "ENCRYPTED PRIVATE KEY":
		return decryptPKCS8(der, password)
	case x509.IsEncryptedPEMBlock(b): //nolint:staticcheck // legacy OpenSSL "Proc-Type: 4,ENCRYPTED" keys are still common
		if password == "" {
			return nil, errNeedPassword
		}
		d, err := x509.DecryptPEMBlock(b, []byte(password)) //nolint:staticcheck // see above
		if err != nil || !isSequence(d) {
			return nil, userErr("Wrong password for the private key")
		}
		der = d
	}
	return keyFromDER(der)
}

func decryptPKCS8(der []byte, password string) (crypto.Signer, error) {
	k, ok := parseEncryptedKey(der)
	if !ok {
		return nil, errNotKey
	}
	if password == "" {
		return nil, errNeedPassword
	}
	plain, err := k.decrypt(password)
	if errors.Is(err, errWrongPassword) {
		return nil, userErr("Wrong password for the private key")
	}
	if err != nil {
		return nil, userErr("The private key is encrypted in a way that isn't supported")
	}
	return keyFromDER(plain)
}

var explicitCurveErr = &UserError{Message: "The EC private key spells out its curve instead of naming it, which macOS's openssl " +
	"does by default. Make the key again with -pkeyopt ec_param_enc:named_curve added to the openssl command."}

// isExplicitCurveKey reports an EC key, PKCS#8 or SEC1, that spells out its curve, which Go doesn't read. Go's error
// for one is the same as for a named curve it doesn't know.
func isExplicitCurveKey(der []byte) bool {
	var p8 struct {
		Version int
		Algo    pkix.AlgorithmIdentifier
		Key     []byte
	}
	if _, err := asn1.Unmarshal(der, &p8); err == nil {
		return p8.Algo.Algorithm.Equal(oidECPublicKey) && p8.Algo.Parameters.Tag == asn1.TagSequence
	}
	var sec1 struct {
		Version int
		Key     []byte
		Params  asn1.RawValue // [0] holding the curve: an OBJECT IDENTIFIER, or a SEQUENCE when spelled out
	}
	if _, err := asn1.Unmarshal(der, &sec1); err != nil || sec1.Params.Class != asn1.ClassContextSpecific || sec1.Params.Tag != 0 {
		return false
	}
	var curve asn1.RawValue
	_, err := asn1.Unmarshal(sec1.Params.Bytes, &curve)
	return err == nil && curve.Tag == asn1.TagSequence
}

// isExplicitCurve reports a certificate parse error from an EC key that spells out its curve.
func isExplicitCurve(err error) bool {
	return strings.Contains(err.Error(), "ECDSA parameters") || strings.Contains(err.Error(), "named curve")
}

// keyFromDER reads an unencrypted key.
func keyFromDER(der []byte) (crypto.Signer, error) {
	if k, err := x509.ParsePKCS8PrivateKey(der); err == nil {
		return asSigner(k)
	}
	if k, err := x509.ParsePKCS1PrivateKey(der); err == nil {
		return k, nil
	}
	if k, err := x509.ParseECPrivateKey(der); err == nil {
		return k, nil
	}
	if isExplicitCurveKey(der) {
		return nil, explicitCurveErr
	}
	return nil, errNotKey
}

var oidECPublicKey = asn1.ObjectIdentifier{1, 2, 840, 10045, 2, 1}

func asSigner(k any) (crypto.Signer, error) {
	switch k := k.(type) {
	case *rsa.PrivateKey:
		return k, nil
	case *ecdsa.PrivateKey:
		return k, nil
	case ed25519.PrivateKey:
		return k, nil
	case *mldsa.PrivateKey:
		return k, nil
	}
	return nil, userErr("Unsupported key type. Use ECDSA, RSA, Ed25519 or ML-DSA.")
}

// orderChain returns leaf followed by the certificates of others that issue it, in order. Certificates that
// aren't part of the chain are dropped.
func orderChain(leaf *x509.Certificate, others []*x509.Certificate) []*x509.Certificate {
	chain := []*x509.Certificate{leaf}
	left := slices.Clone(others)
	for cur := leaf; !isSelfSigned(cur); {
		i := slices.IndexFunc(left, func(c *x509.Certificate) bool { return cur.CheckSignatureFrom(c) == nil })
		if i < 0 {
			break
		}
		cur = left[i]
		chain = append(chain, cur)
		left = slices.Delete(left, i, i+1)
	}
	return chain
}

// ---- writing ----

func encodeKey(k crypto.Signer) (string, error) {
	der, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		return "", err
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})), nil
}

func encodeCerts(certs []*x509.Certificate) string {
	var b strings.Builder
	for _, c := range certs {
		b.Write(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw}))
	}
	return b.String()
}

// ---- checks ----

// checkPublicKey refuses key types and sizes that clients reject.
func checkPublicKey(pub crypto.PublicKey) error {
	switch k := pub.(type) {
	case *rsa.PublicKey:
		if k.N.BitLen() < 2048 {
			return userErr("RSA keys must be at least 2048 bits (this one is %d)", k.N.BitLen())
		}
	case *ecdsa.PublicKey, ed25519.PublicKey, *mldsa.PublicKey:
	default:
		return userErr("Unsupported key type. Use ECDSA, RSA, Ed25519 or ML-DSA.")
	}
	return nil
}

func samePublicKey(a, b crypto.PublicKey) bool {
	ak, ok := a.(interface{ Equal(crypto.PublicKey) bool })
	return ok && ak.Equal(b)
}

// isSelfSigned reports whether c is signed by its own key. CheckSignatureFrom can't tell: it requires the
// parent to be a CA, which a self-signed server certificate isn't.
func isSelfSigned(c *x509.Certificate) bool {
	return bytes.Equal(c.RawIssuer, c.RawSubject) && c.CheckSignature(c.SignatureAlgorithm, c.RawTBSCertificate, c.Signature) == nil
}

func keyType(pub crypto.PublicKey) string {
	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		return "ECDSA " + k.Curve.Params().Name
	case *rsa.PublicKey:
		return fmt.Sprintf("RSA %d", k.N.BitLen())
	case ed25519.PublicKey:
		return "Ed25519"
	case *mldsa.PublicKey:
		return k.Parameters().String()
	}
	return "unknown"
}

// isPostQuantum reports an ML-DSA key, which only clients that support post-quantum certificates accept.
func isPostQuantum(pub crypto.PublicKey) bool {
	_, ok := pub.(*mldsa.PublicKey)
	return ok
}

func fingerprint(der []byte) string {
	sum := sha256.Sum256(der)
	h := strings.ToUpper(hex.EncodeToString(sum[:]))
	parts := make([]string, 0, len(sum))
	for i := 0; i < len(h); i += 2 {
		parts = append(parts, h[i:i+2])
	}
	return strings.Join(parts, ":")
}

// displayName is a default name for a certificate: its first host name, or its subject's common name.
func displayName(c *x509.Certificate) string {
	if n := certNames(c); len(n) > 0 {
		return n[0]
	}
	if c.Subject.CommonName != "" {
		return c.Subject.CommonName
	}
	return c.Subject.String()
}
