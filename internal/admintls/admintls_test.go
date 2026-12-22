package admintls

import (
	"bytes"
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/des"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/md5"
	"crypto/mldsa"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"hash"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/scrypt"

	"github.com/makizm/alertmux/internal/secrets"
	"github.com/makizm/alertmux/internal/settings"
	"github.com/makizm/alertmux/internal/store"
)

func openStore(t *testing.T, dir string) *store.Store {
	t.Helper()
	st, err := store.Open(dir, secrets.NewBox("k"), 25, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	return st
}

func newManager(t *testing.T, st *store.Store, pinned string) *Manager {
	t.Helper()
	m, err := New(st, pinned)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

// testCA is a CA that issues server certificates.
type testCA struct {
	cert *x509.Certificate
	key  crypto.Signer
}

func newCA(t *testing.T, cn string, parent *testCA) *testCA {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: cn},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour), IsCA: true,
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	pc, pk := tmpl, crypto.Signer(key)
	if parent != nil {
		pc, pk = parent.cert, parent.key
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, pc, key.Public(), pk)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	return &testCA{cert: c, key: key}
}

func (ca *testCA) issue(t *testing.T, pub crypto.PublicKey, names ...string) *x509.Certificate {
	t.Helper()
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: names[0]},
		DNSNames: names, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, pub, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	return c
}

func certPEM(cs ...*x509.Certificate) []byte { return []byte(encodeCerts(cs)) }

func keyPEM(t *testing.T, k crypto.Signer) []byte {
	t.Helper()
	s, err := encodeKey(k)
	if err != nil {
		t.Fatal(err)
	}
	return []byte(s)
}

// encryptKey makes an encrypted PKCS#8 key (DER) from a plain one, which Go's crypto/x509 doesn't write.
func encryptKey(t *testing.T, plain []byte, algo asn1.ObjectIdentifier, params any, block cipher.Block, iv []byte) []byte {
	t.Helper()
	n := block.BlockSize() - len(plain)%block.BlockSize()
	data := append(slices.Clone(plain), bytes.Repeat([]byte{byte(n)}, n)...)
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(data, data)
	return mustMarshal(t, encryptedKey{algorithm(t, algo, params), data})
}

func mustMarshal(t *testing.T, v any) []byte {
	t.Helper()
	b, err := asn1.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func algorithm(t *testing.T, oid asn1.ObjectIdentifier, params any) pkix.AlgorithmIdentifier {
	t.Helper()
	return pkix.AlgorithmIdentifier{Algorithm: oid, Parameters: asn1.RawValue{FullBytes: mustMarshal(t, params)}}
}

// encryptedKeys encrypts a plain PKCS#8 key with the password "pw" in each supported way.
func encryptedKeys(t *testing.T, plain []byte) map[string][]byte {
	t.Helper()
	salt, iv := []byte("saltsalt"), []byte("0123456789abcdef")
	out := map[string][]byte{}

	// PBES1. With MD5 it is what macOS's openssl (LibreSSL) makes by default: openssl pkcs8 -topk8.
	for name, c := range map[string]struct {
		oid asn1.ObjectIdentifier
		h   hash.Hash
	}{"PBES1 MD5": {oidPBEWithMD5AndDES, md5.New()}, "PBES1 SHA-1": {oidPBEWithSHA1AndDES, sha1.New()}} {
		dk := append([]byte("pw"), salt...)
		for range 2048 {
			c.h.Reset()
			c.h.Write(dk)
			dk = c.h.Sum(nil)
		}
		block, err := des.NewCipher(dk[:8])
		if err != nil {
			t.Fatal(err)
		}
		out[name] = encryptKey(t, plain, c.oid, pbes1Params{salt, 2048}, block, dk[8:16])
	}

	hmac := func(oid asn1.ObjectIdentifier) pkix.AlgorithmIdentifier {
		return pkix.AlgorithmIdentifier{Algorithm: oid, Parameters: asn1.NullRawValue}
	}
	for name, c := range map[string]struct {
		cipher asn1.ObjectIdentifier
		size   int
		prf    pkix.AlgorithmIdentifier
		h      func() hash.Hash // nil for scrypt
	}{
		"PBES2 AES-256 SHA-256":  {oidAES256CBC, 32, hmac(oidHMACSHA256), sha256.New},
		"PBES2 AES-192 SHA-384":  {oidAES192CBC, 24, hmac(oidHMACSHA384), sha512.New384},
		"PBES2 AES-128 SHA-512":  {oidAES128CBC, 16, hmac(oidHMACSHA512), sha512.New},
		"PBES2 3DES default PRF": {oidDESEDE3CBC, 24, pkix.AlgorithmIdentifier{}, sha1.New},
		"PBES2 AES-256 scrypt":   {oidAES256CBC, 32, pkix.AlgorithmIdentifier{}, nil},
	} {
		var key []byte
		var err error
		var kdf pkix.AlgorithmIdentifier
		if c.h == nil {
			key, err = scrypt.Key([]byte("pw"), salt, 1024, 8, 1, c.size)
			kdf = algorithm(t, oidScrypt, scryptParams{Salt: salt, N: 1024, R: 8, P: 1})
		} else {
			key, err = pbkdf2.Key(c.h, "pw", salt, 2048, c.size)
			kdf = algorithm(t, oidPBKDF2, pbkdf2Params{Salt: salt, Iterations: 2048, PRF: c.prf})
		}
		if err != nil {
			t.Fatal(err)
		}
		newCipher := aes.NewCipher
		if c.cipher.Equal(oidDESEDE3CBC) {
			newCipher = des.NewTripleDESCipher
		}
		block, err := newCipher(key)
		if err != nil {
			t.Fatal(err)
		}
		iv := iv[:block.BlockSize()]
		out[name] = encryptKey(t, plain, oidPBES2, pbes2Params{kdf, algorithm(t, c.cipher, iv)}, block, iv)
	}
	return out
}

func encryptedPEM(der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "ENCRYPTED PRIVATE KEY", Bytes: der})
}

// TestEncryptedKeys covers each encryption, as PEM and DER, with the right, a wrong and no password.
func TestEncryptedKeys(t *testing.T) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	plain, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	fails := func(t *testing.T, data []byte, password, want string) {
		t.Helper()
		if _, err := parsePrivateKey(data, password); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("password %q: got %v, want %q", password, err, want)
		}
	}
	keys := encryptedKeys(t, plain)
	for name, der := range keys {
		t.Run(name, func(t *testing.T) {
			for _, data := range [][]byte{der, encryptedPEM(der)} {
				if got, err := parsePrivateKey(data, "pw"); err != nil || !key.Equal(got) {
					t.Errorf("got %v, %v", got, err)
				}
				fails(t, data, "nope", "Wrong password")
				fails(t, data, "", "enter its password")
			}
		})
	}

	_, explicitKey, _ := explicitCurvePair(t, newCA(t, "Test Root", nil).issue(t, key.Public(), "relay.lan"), key)
	b, _ := pem.Decode(explicitKey)
	fails(t, encryptedKeys(t, b.Bytes)["PBES2 AES-256 SHA-256"], "pw", "ec_param_enc:named_curve")

	// A DER file whose last byte happens to be a newline must be read whole.
	dk, err := pbkdf2.Key(sha1.New, "pw", nil, 1, 32)
	if err != nil {
		t.Fatal(err)
	}
	block, _ := aes.NewCipher(dk)
	iv := make([]byte, 16)
	kdf := algorithm(t, oidPBKDF2, pbkdf2Params{Iterations: 1})
	for {
		der := encryptKey(t, plain, oidPBES2, pbes2Params{kdf, algorithm(t, oidAES256CBC, iv)}, block, iv)
		if der[len(der)-1] == '\n' {
			if _, err := parsePrivateKey(der, "pw"); err != nil {
				t.Errorf("DER ending in a newline byte: %v", err)
			}
			break
		}
		rand.Read(iv)
	}

	// Work limits, and an encryption that isn't known.
	for _, kdf := range []pkix.AlgorithmIdentifier{
		algorithm(t, oidPBKDF2, pbkdf2Params{Salt: iv, Iterations: maxIterations + 1}),
		algorithm(t, oidScrypt, scryptParams{Salt: iv, N: 1 << 30, R: 8, P: 1}),
		algorithm(t, oidHMACSHA1, iv),
	} {
		der := encryptKey(t, plain, oidPBES2, pbes2Params{kdf, algorithm(t, oidAES256CBC, iv)}, block, iv)
		fails(t, der, "pw", "isn't supported")
	}
}

// explicitCurvePair rewrites a P-256 certificate and key (as PKCS#8 and SEC1) to spell out the curve (RFC 3279 section 2.3.5) instead of
// naming it, as macOS's openssl (LibreSSL) does by default. The certificate's signature no longer matches, which
// doesn't matter: Go refuses the curve while parsing.
func explicitCurvePair(t *testing.T, cert *x509.Certificate, key *ecdsa.PrivateKey) (certOut, keyOut, sec1Out []byte) {
	t.Helper()
	marshal := func(v any) []byte {
		b, err := asn1.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	// replace swaps the element at path, an index into each nested SEQUENCE, for b.
	var replace func(der, b []byte, path ...int) []byte
	replace = func(der, b []byte, path ...int) []byte {
		if len(path) == 0 {
			return b
		}
		var seq []asn1.RawValue
		if _, err := asn1.Unmarshal(der, &seq); err != nil {
			t.Fatal(err)
		}
		seq[path[0]] = asn1.RawValue{FullBytes: replace(seq[path[0]].FullBytes, b, path[1:]...)}
		return marshal(seq)
	}

	type field struct {
		Type  asn1.ObjectIdentifier
		Prime *big.Int
	}
	type curve struct{ A, B []byte }
	type parameters struct {
		Version  int
		Field    field
		Curve    curve
		Base     []byte
		Order    *big.Int
		Cofactor int
	}
	p := elliptic.P256().Params()
	base := append([]byte{4}, p.Gx.FillBytes(make([]byte, 32))...)
	base = append(base, p.Gy.FillBytes(make([]byte, 32))...)
	params := marshal(parameters{
		Version: 1,
		Field:   field{asn1.ObjectIdentifier{1, 2, 840, 10045, 1, 1}, p.P},
		Curve:   curve{new(big.Int).Sub(p.P, big.NewInt(3)).Bytes(), p.B.FillBytes(make([]byte, 32))}, // a = p - 3
		Base:    base, Order: p.N, Cofactor: 1,
	})
	algorithm := marshal(pkix.AlgorithmIdentifier{Algorithm: oidECPublicKey, Parameters: asn1.RawValue{FullBytes: params}})

	pkcs8Key, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	sec1Key, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	sec1Params := marshal(asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: params})
	// Certificate > TBSCertificate > SubjectPublicKeyInfo > algorithm, and PrivateKeyInfo > algorithm,
	// and ECPrivateKey > parameters.
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: replace(cert.Raw, algorithm, 0, 6, 0)}),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: replace(pkcs8Key, algorithm, 1)}),
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: replace(sec1Key, sec1Params, 2)})
}

func TestCleanNames(t *testing.T) {
	got, errs := cleanNames([]string{" Relay.LAN. ", "relay.lan", "10.0.0.5", "::1", "bad_name", "*.lan", ""})
	if want := []string{"relay.lan", "10.0.0.5", "::1", "*.lan"}; !slices.Equal(got, want) {
		t.Fatalf("names %v, want %v", got, want)
	}
	if len(errs) != 1 || !strings.Contains(errs[0], "bad_name") {
		t.Fatalf("errors %v", errs)
	}
}

func TestUploadFormats(t *testing.T) {
	ca := newCA(t, "Test Root", nil)
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	leaf := ca.issue(t, key.Public(), "relay.lan")

	plain, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	encPKCS8 := encryptedKeys(t, plain)["PBES2 AES-256 SHA-256"]
	der, _ := x509.MarshalECPrivateKey(key)
	legacy, err := x509.EncryptPEMBlock(rand.Reader, "EC PRIVATE KEY", der, []byte("pw"), x509.PEMCipherAES256) //nolint:staticcheck // testing legacy keys
	if err != nil {
		t.Fatal(err)
	}
	// The outer structure of a PKCS#12 / PFX file, which isn't supported: version 3, then PKCS#7 data.
	pfx := mustMarshal(t, struct {
		Version int
		Data    struct {
			Type    asn1.ObjectIdentifier
			Content asn1.RawValue
		}
	}{3, struct {
		Type    asn1.ObjectIdentifier
		Content asn1.RawValue
	}{asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 1}, asn1.RawValue{Class: asn1.ClassContextSpecific, IsCompound: true, Bytes: mustMarshal(t, leaf.Raw)}}})
	p7b := pkcs7(t, leaf, ca.cert)

	for _, c := range []struct {
		name string
		u    Upload
	}{
		{"PEM pair", Upload{Type: UploadPair, Cert: certPEM(leaf), Key: keyPEM(t, key)}},
		{"DER certificate", Upload{Type: UploadPair, Cert: leaf.Raw, Key: keyPEM(t, key)}},
		{"PKCS#7 bundle", Upload{Type: UploadPair, Cert: p7b, Key: keyPEM(t, key)}},
		{"key in the certificate file", Upload{Type: UploadPair, Cert: append(certPEM(leaf), keyPEM(t, key)...)}},
		{"encrypted PKCS#8", Upload{Type: UploadPair, Cert: certPEM(leaf), Key: encryptedPEM(encPKCS8), Password: "pw"}},
		{"encrypted PKCS#8, DER", Upload{Type: UploadPair, Cert: certPEM(leaf), Key: encPKCS8, Password: "pw"}},
		{"legacy encrypted PEM", Upload{Type: UploadPair, Cert: certPEM(leaf), Key: pem.EncodeToMemory(legacy), Password: "pw"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			m := newManager(t, openStore(t, t.TempDir()), "")
			ids, _, err := m.Upload(c.u)
			if err != nil {
				t.Fatal(err)
			}
			e := m.entries[ids[0]]
			if e.Kind != KindServer || !e.chain[0].Equal(leaf) || e.Name != "relay.lan" {
				t.Fatalf("stored %+v", e.meta)
			}
		})
	}

	explicitCert, explicitKey, explicitSEC1 := explicitCurvePair(t, leaf, key)
	rsaKey, _ := rsa.GenerateKey(rand.Reader, 1024)
	weak := ca.issue(t, rsaKey.Public(), "weak.lan")
	other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	for _, c := range []struct {
		name string
		u    Upload
		want string
	}{
		{"empty", Upload{Type: UploadPair}, "empty"},
		{"no key", Upload{Type: UploadPair, Cert: certPEM(leaf)}, "private key file"},
		{"explicit EC curve", Upload{Type: UploadPair, Cert: explicitCert, Key: explicitKey}, "ec_param_enc:named_curve"},
		{"explicit EC curve, key only", Upload{Type: UploadPair, Cert: certPEM(leaf), Key: explicitKey}, "ec_param_enc:named_curve"},
		{"explicit EC curve, SEC1 key", Upload{Type: UploadPair, Cert: certPEM(leaf), Key: explicitSEC1}, "ec_param_enc:named_curve"},
		{"encrypted, no password", Upload{Type: UploadPair, Cert: certPEM(leaf), Key: encryptedPEM(encPKCS8)}, "enter its password"},
		{"encrypted, wrong password", Upload{Type: UploadPair, Cert: certPEM(leaf), Key: pem.EncodeToMemory(legacy), Password: "nope"}, "Wrong password"},
		{"PFX as certificate", Upload{Type: UploadPair, Cert: pfx, Password: "pw"}, "Not a certificate file"},
		{"PFX as key", Upload{Type: UploadPair, Cert: certPEM(leaf), Key: pfx, Password: "pw"}, "private key doesn't load"},
		{"not a certificate", Upload{Type: UploadPair, Cert: []byte("MIIB..."), Key: keyPEM(t, key)}, "Not a certificate"},
		{"key of another certificate", Upload{Type: UploadPair, Cert: certPEM(leaf), Key: keyPEM(t, other)}, "doesn't belong"},
		{"weak RSA", Upload{Type: UploadPair, Cert: certPEM(weak), Key: keyPEM(t, rsaKey)}, "2048 bits"},
		{"CA as server certificate", Upload{Type: UploadPair, Cert: certPEM(newCA(t, "Sub", ca).cert), Key: nil}, "private key file"},
	} {
		m := newManager(t, openStore(t, t.TempDir()), "")
		if _, _, err := m.Upload(c.u); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: got %v, want %q", c.name, err, c.want)
		}
	}
}

// pkcs7 builds a certificates-only PKCS#7 bundle, as `openssl crl2pkcs7 -nocrl` makes.
func pkcs7(t *testing.T, certs ...*x509.Certificate) []byte {
	t.Helper()
	var raw []byte
	for _, c := range certs {
		raw = append(raw, c.Raw...)
	}
	sd, err := asn1.Marshal(struct {
		Version int
		Digests asn1.RawValue
		Content struct{ Type asn1.ObjectIdentifier }
		Certs   asn1.RawValue
		Signers asn1.RawValue
	}{
		Version: 1,
		Digests: asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSet, IsCompound: true},
		Content: struct{ Type asn1.ObjectIdentifier }{asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 1}},
		Certs:   asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: raw},
		Signers: asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSet, IsCompound: true},
	})
	if err != nil {
		t.Fatal(err)
	}
	out, err := asn1.Marshal(struct {
		Type    asn1.ObjectIdentifier
		Content asn1.RawValue
	}{asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 2}, asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: sd}})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestCSRAndTrustedCAs(t *testing.T) {
	dir := t.TempDir()
	m := newManager(t, openStore(t, dir), "")
	root := newCA(t, "Corp Root", nil)
	inter := newCA(t, "Corp Issuing", root)

	id, err := m.CreateCSR(CSRRequest{Name: "Relay", CommonName: "relay.corp", Names: []string{"10.0.0.5"}, Organization: "Corp", Country: "us", KeyType: "rsa-2048"})
	if err != nil {
		t.Fatal(err)
	}
	e := m.entries[id]
	if e.Kind != KindCSR || e.csr.Subject.CommonName != "relay.corp" || !slices.Equal(e.csr.DNSNames, []string{"relay.corp"}) ||
		len(e.csr.IPAddresses) != 1 || e.csr.Subject.Country[0] != "US" {
		t.Fatalf("request %+v", e.csr)
	}
	if _, err := os.Stat(filepath.Join(dir, "certs", id, "key.pem.enc")); err != nil {
		t.Fatalf("key not kept on disk: %v", err)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "certs", id, "key.pem.enc")); strings.Contains(string(b), "PRIVATE KEY") {
		t.Fatal("key stored in clear text")
	}
	if _, data, err := m.Download(id, "csr"); err != nil || !strings.Contains(string(data), "CERTIFICATE REQUEST") {
		t.Fatalf("download: %v", err)
	}
	if _, err := m.Assign(Settings{HTTPS: id, SMTP: SelfSignedID}); err == nil {
		t.Fatal("a pending request was assigned")
	}

	// The CA signs it; the reply comes back with the intermediate but not the root.
	signed := inter.issue(t, e.csr.PublicKey, "relay.corp")
	if _, _, err := m.Upload(Upload{Type: UploadSigned, Cert: certPEM(inter.issue(t, root.key.Public(), "x.corp"))}); err == nil {
		t.Fatal("a certificate for another key completed the request")
	}
	ids, warnings, err := m.Upload(Upload{Type: UploadSigned, Cert: certPEM(signed, inter.cert)})
	if err != nil || ids[0] != id {
		t.Fatalf("signed upload: %v %v", ids, err)
	}
	if e := m.entries[id]; e.Kind != KindServer || e.Name != "Relay" || e.trust != "unknown-ca" || len(e.pair.Certificate) != 2 {
		t.Fatalf("after signing: kind %s trust %s chain %d", e.Kind, e.trust, len(e.pair.Certificate))
	}
	if !slices.ContainsFunc(warnings, func(w string) bool { return strings.Contains(w, "trusted CA") }) {
		t.Fatalf("warnings %v", warnings)
	}

	// Trusting the root makes the chain trusted, served without the root.
	if _, _, err := m.Upload(Upload{Type: UploadCA, Cert: certPEM(root.cert)}); err != nil {
		t.Fatal(err)
	}
	if e := m.entries[id]; e.trust != "trusted" || len(e.pair.Certificate) != 2 {
		t.Fatalf("with the root trusted: trust %s chain %d", e.trust, len(e.pair.Certificate))
	}
	if _, _, err := m.Upload(Upload{Type: UploadCA, Cert: certPEM(root.cert)}); err == nil {
		t.Fatal("the same CA added twice")
	}

	// A certificate uploaded without its intermediate gets it from the trusted CAs.
	if _, _, err := m.Upload(Upload{Type: UploadCA, Cert: certPEM(inter.cert)}); err != nil {
		t.Fatal(err)
	}
	k2, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ids, _, err = m.Upload(Upload{Type: UploadPair, Cert: certPEM(inter.issue(t, k2.Public(), "smtp.corp")), Key: keyPEM(t, k2)})
	if err != nil {
		t.Fatal(err)
	}
	if e := m.entries[ids[0]]; e.trust != "trusted" || len(e.pair.Certificate) != 2 {
		t.Fatalf("completed chain: trust %s chain %d", e.trust, len(e.pair.Certificate))
	}

	// Everything survives a restart.
	m2 := newManager(t, m.st, "")
	if len(m2.Status().Certificates) != len(m.Status().Certificates) || m2.entries[id].Kind != KindServer {
		t.Fatalf("after restart: %+v", m2.Status().Certificates)
	}
}

func TestAssignPerService(t *testing.T) {
	m := newManager(t, openStore(t, t.TempDir()), "")
	ca := newCA(t, "Root", nil)
	upload := func(name string) string {
		k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		ids, _, err := m.Upload(Upload{Type: UploadPair, Cert: certPEM(ca.issue(t, k.Public(), name)), Key: keyPEM(t, k)})
		if err != nil {
			t.Fatal(err)
		}
		return ids[0]
	}
	web, mail := upload("admin.lan"), upload("smtp.lan")
	if _, err := m.Assign(Settings{HTTPS: web, SMTP: mail, SMTPNames: []string{"smtp.lan"}}); err != nil {
		t.Fatal(err)
	}
	served := func(cfg *tls.Config) string {
		c, err := cfg.GetCertificate(&tls.ClientHelloInfo{})
		if err != nil {
			t.Fatal(err)
		}
		return c.Leaf.Subject.CommonName
	}
	if served(m.cfg) != "admin.lan" || served(m.SMTPConfig()) != "smtp.lan" {
		t.Fatalf("served %s and %s", served(m.cfg), served(m.SMTPConfig()))
	}
	st := m.Status()
	if st.ServedHTTPS != web || st.ServedSMTP != mail {
		t.Fatalf("status %+v", st)
	}

	// Assigned certificates and the self-signed one can't be deleted; others can.
	for _, id := range []string{web, SelfSignedID} {
		if _, err := m.Delete(id); err == nil {
			t.Fatalf("deleted %s", id)
		}
	}
	if _, err := m.Assign(Settings{HTTPS: web, SMTP: web}); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Delete(mail); err != nil {
		t.Fatal(err)
	}
	if served(m.SMTPConfig()) != "admin.lan" {
		t.Fatal("SMTP not switched")
	}

	// HTTPS=self-signed overrides the admin UI's certificate only.
	p := newManager(t, m.st, ModeSelfSigned)
	if c, _ := p.cfg.GetCertificate(nil); c != p.selfSigned() || served(p.SMTPConfig()) != "admin.lan" {
		t.Fatal("HTTPS=self-signed")
	}
	// HTTPS=off serves plain HTTP; SMTP keeps its certificate.
	off := newManager(t, m.st, ModeOff)
	if off.Enabled() || served(off.SMTPConfig()) != "admin.lan" || off.Status().ServedHTTPS != "" {
		t.Fatal("HTTPS=off")
	}
}

func TestMigrateEarlierBuild(t *testing.T) {
	st := openStore(t, t.TempDir())
	certPEM, keyPEM, err := generateSelfSigned([]string{"relay.example.com"}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	selfPEM, selfKey, _ := generateSelfSigned(nil, time.Now())
	for k, v := range map[string]string{kvSettings: `{"mode":"custom","names":["relay.example.com"]}`, kvCustomCert: certPEM, kvSelfCert: selfPEM} {
		if err := st.SetKV(k, v, false); err != nil {
			t.Fatal(err)
		}
	}
	_ = st.SetKV(kvCustomKey, keyPEM, true)
	_ = st.SetKV(kvSelfKey, selfKey, true)

	m := newManager(t, st, "")
	s := m.Status()
	if s.HTTPS != s.SMTP || s.HTTPS == SelfSignedID || len(s.Certificates) != 2 || len(s.SMTPNames) != 0 || st.GetSettings().SMTP.Hostname != "relay.example.com" {
		t.Fatalf("status %+v", s)
	}
	if c, _ := m.cfg.GetCertificate(nil); c.Leaf.VerifyHostname("relay.example.com") != nil {
		t.Fatal("uploaded certificate not served")
	}
	if _, ok := st.GetKV(kvCustomCert, false); ok {
		t.Fatal("old keys left in the database")
	}

	// An earlier self-signed setup, or an unknown mode, assigns the self-signed certificate.
	st2 := openStore(t, t.TempDir())
	_ = st2.SetKV(kvSettings, `{"mode":"acme","names":["relay.example.com"]}`, false)
	m2 := newManager(t, st2, "")
	if s := m2.Status(); s.HTTPS != SelfSignedID || s.SMTP != SelfSignedID || m2.selfSigned().Leaf.VerifyHostname("relay.example.com") != nil {
		t.Fatalf("status %+v", s)
	}
}

// Earlier builds had one list of names for both services: the default certificate must keep covering them.
func TestMigrateNames(t *testing.T) {
	for _, c := range []struct{ hostname, want string }{
		{settings.DefaultHostname, "relay.lan"}, {"box.lan", "box.lan"},
	} {
		st := openStore(t, t.TempDir())
		set := st.GetSettings()
		set.SMTP.Hostname = c.hostname
		if err := st.SaveSettings(set); err != nil {
			t.Fatal(err)
		}
		if err := st.SetKV(kvSettings, `{"mode":"self-signed","names":["relay.lan","10.0.0.5"]}`, false); err != nil {
			t.Fatal(err)
		}
		for range 2 { // the second start finds nothing left to move
			m := newManager(t, st, "")
			if got := st.GetSettings().SMTP.Hostname; got != c.want {
				t.Fatalf("%s: hostname %s, want %s", c.hostname, got, c.want)
			}
			if got := m.Status().SMTPNames; !slices.Equal(got, []string{"relay.lan", "10.0.0.5"}) {
				t.Fatalf("%s: SMTP names %v", c.hostname, got)
			}
			for _, n := range []string{c.want, "relay.lan", "10.0.0.5"} {
				if m.selfSigned().Leaf.VerifyHostname(n) != nil {
					t.Fatalf("%s: default certificate doesn't cover %s", c.hostname, n)
				}
			}
		}
		if raw, _ := st.GetKV(kvSettings, false); strings.Contains(raw, `"names"`) {
			t.Fatalf("old names left: %s", raw)
		}
	}
}

func TestSelfSignedRenewal(t *testing.T) {
	st := openStore(t, t.TempDir())
	m := newManager(t, st, "")
	first := m.selfSigned()
	if first.Leaf.VerifyHostname("localhost") != nil {
		t.Fatal("default self-signed certificate should cover localhost")
	}
	if m.selfSigned() != first {
		t.Fatal("certificate regenerated without reason")
	}

	// Stored across restarts.
	m2 := newManager(t, st, "")
	if m2.selfSigned().Leaf.SerialNumber.Cmp(first.Leaf.SerialNumber) != 0 {
		t.Fatal("self-signed certificate not reused after a restart")
	}

	// Replaced shortly before it expires.
	m2.now = func() time.Time { return first.Leaf.NotAfter.Add(-renewBefore + time.Hour) }
	if m2.selfSigned().Leaf.SerialNumber.Cmp(first.Leaf.SerialNumber) == 0 {
		t.Fatal("expiring self-signed certificate not replaced")
	}

	// And when the names change.
	if _, err := m2.Assign(Settings{HTTPS: SelfSignedID, SMTP: SelfSignedID, SMTPNames: []string{"relay.lan"}}); err != nil {
		t.Fatal(err)
	}
	if m2.selfSigned().Leaf.VerifyHostname("relay.lan") != nil {
		t.Fatal("names not applied")
	}
}

func TestServiceNames(t *testing.T) {
	st := openStore(t, t.TempDir())
	m := newManager(t, st, "")
	if m.Status().Certificates[0].Name != "Default" || m.selfSigned().Leaf.VerifyHostname(settings.DefaultHostname) == nil {
		t.Fatal("the placeholder hostname should not be in the default certificate")
	}
	set := st.GetSettings()
	set.SMTP.Hostname = "admin.lan"
	if err := st.SaveSettings(set); err != nil {
		t.Fatal(err)
	}
	m.HostnameChanged()
	if got := certNames(m.selfSigned().Leaf); !slices.Equal(got, []string{"admin.lan"}) {
		t.Fatalf("default certificate covers %v", got)
	}

	ca := newCA(t, "Test Root", nil)
	if _, _, err := m.Upload(Upload{Type: UploadCA, Cert: certPEM(ca.cert)}); err != nil {
		t.Fatal(err)
	}
	upload := func(names ...string) (string, string) {
		t.Helper()
		k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		tmpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: names[0]},
			DNSNames: names, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(20 * 24 * time.Hour)}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, k.Public(), ca.key)
		if err != nil {
			t.Fatal(err)
		}
		ids, w, err := m.Upload(Upload{Type: UploadPair, Cert: der, Key: keyPEM(t, k)})
		if err != nil {
			t.Fatal(err)
		}
		return ids[0], strings.Join(w, "\n")
	}
	assign := func(https, smtp string, smtpNames ...string) string {
		t.Helper()
		w, err := m.Assign(Settings{HTTPS: https, SMTP: smtp, SMTPNames: smtpNames})
		if err != nil {
			t.Fatal(err)
		}
		return strings.Join(w, "\n")
	}

	// Each service is checked against its own names, and the default certificate covers both.
	if w := assign(SelfSignedID, SelfSignedID, "mail.lan"); w != "" {
		t.Fatal(w)
	}
	if got := certNames(m.selfSigned().Leaf); !slices.Equal(got, []string{"admin.lan", "mail.lan"}) {
		t.Fatalf("default certificate covers %v", got)
	}
	mail, w := upload("mail.lan")
	if w != "" {
		t.Fatalf("covers one of the names: %s", w)
	}
	if _, w := upload("other.lan"); !strings.Contains(w, "doesn't cover any of this system's host names: admin.lan, mail.lan") {
		t.Fatalf("covers none of the names: %q", w)
	}
	if w := assign(SelfSignedID, mail, "mail.lan"); w != "" {
		t.Fatal(w)
	}
	if w := assign(mail, mail, "mail.lan"); w != "HTTPS: mail.lan doesn't cover admin.lan, so clients will warn there" {
		t.Fatal(w)
	}
	// Without its own names, SMTP is reached at the hostname.
	if w := assign(SelfSignedID, mail); w != "SMTP: mail.lan doesn't cover admin.lan, so clients will warn there" {
		t.Fatal(w)
	}
}

func TestBrokenEntryListed(t *testing.T) {
	dir := t.TempDir()
	m := newManager(t, openStore(t, dir), "")
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ids, _, err := m.Upload(Upload{Type: UploadPair, Cert: certPEM(newCA(t, "R", nil).issue(t, k.Public(), "a.lan")), Key: keyPEM(t, k)})
	if err != nil {
		t.Fatal(err)
	}
	// Another SECRET_KEY can't decrypt the key: the certificate is listed with an error, not dropped.
	st2, err := store.Open(dir, secrets.NewBox("other"), 25, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer st2.Close()
	m2 := newManager(t, st2, "")
	i := slices.IndexFunc(m2.Status().Certificates, func(c CertInfo) bool { return c.ID == ids[0] })
	if i < 0 || !strings.Contains(m2.Status().Certificates[i].Error, "SECRET_KEY") {
		t.Fatalf("%+v", m2.Status().Certificates)
	}
	var ue *UserError
	if _, err := m2.Assign(Settings{HTTPS: ids[0], SMTP: SelfSignedID}); !errors.As(err, &ue) {
		t.Fatalf("assigned a broken certificate: %v", err)
	}
}

func TestPostQuantumCSR(t *testing.T) {
	m := newManager(t, openStore(t, t.TempDir()), "")
	id, err := m.CreateCSR(CSRRequest{CommonName: "pq.lan", KeyType: "mldsa-65"})
	if err != nil {
		t.Fatal(err)
	}
	csr := m.entries[id].csr
	if csr.PublicKeyAlgorithm != x509.MLDSA || csr.CheckSignature() != nil {
		t.Fatalf("request %v", csr.PublicKeyAlgorithm)
	}
	if got := m.info(m.entries[id]).KeyType; got != "ML-DSA-65" {
		t.Fatalf("key type %q", got)
	}
	ca := newCA(t, "Root", nil)
	_, warnings, err := m.Upload(Upload{Type: UploadSigned, Cert: certPEM(ca.issue(t, csr.PublicKey, "pq.lan"))})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(warnings, func(w string) bool { return strings.Contains(w, "ML-DSA") }) {
		t.Fatalf("warnings %v", warnings)
	}
	if _, err := m.Assign(Settings{HTTPS: id, SMTP: SelfSignedID}); err != nil {
		t.Fatal(err)
	}

	// A TLS 1.3 handshake with a client that accepts ML-DSA, after a restart (the key reloads from disk).
	m2 := newManager(t, m.st, "")
	srv, cli := net.Pipe()
	defer cli.Close()
	go func() { _ = tls.Server(srv, m2.cfg).Handshake(); srv.Close() }()
	roots := x509.NewCertPool()
	roots.AddCert(ca.cert)
	c := tls.Client(cli, &tls.Config{ServerName: "pq.lan", RootCAs: roots, MinVersion: tls.VersionTLS13})
	if err := c.Handshake(); err != nil {
		t.Fatalf("handshake: %v", err)
	}
	if _, ok := c.ConnectionState().PeerCertificates[0].PublicKey.(*mldsa.PublicKey); !ok {
		t.Fatal("ML-DSA certificate not served")
	}
}
