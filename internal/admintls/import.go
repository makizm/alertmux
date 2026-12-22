package admintls

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"net"
	"slices"
	"strings"
	"unicode/utf8"
)

// Upload types, chosen in the upload dialog.
const (
	UploadPair   = "pair"   // a certificate file and its private key file (PEM or DER, the key maybe encrypted)
	UploadSigned = "signed" // the signed certificate for a CSR made here
	UploadCA     = "ca"     // trusted CA certificates
)

// Upload is a file upload from the Certificates dialog.
type Upload struct {
	Type string
	Name string
	// Cert is the certificate file.
	Cert []byte
	// Key is the private key file (pair). It may be left out when the certificate file holds the key too.
	Key []byte
	// Password opens an encrypted key.
	Password string
	// CSR is the id of the request a signed certificate is for. Left empty, it is found by its key.
	CSR string
}

func cleanLabel(s string) string {
	s = strings.Join(strings.Fields(s), " ")
	for len(s) > 80 {
		_, n := utf8.DecodeLastRuneInString(s)
		s = s[:len(s)-n]
	}
	return s
}

// Upload stores uploaded certificates. It returns the ids stored and warnings to show.
func (m *Manager) Upload(u Upload) ([]string, []string, error) {
	m.op.Lock()
	defer m.op.Unlock()
	name := cleanLabel(u.Name)
	switch u.Type {
	case UploadPair:
		key, chain, err := m.readPair(u)
		if err != nil {
			return nil, nil, err
		}
		id, w, err := m.addServer(meta{ID: newID(), Name: name, Kind: KindServer}, chain, key)
		if err != nil {
			return nil, nil, err
		}
		return []string{id}, w, nil
	case UploadSigned:
		return m.uploadSigned(u, name)
	case UploadCA:
		return m.uploadCAs(u, name)
	}
	return nil, nil, userErr("Choose what to upload")
}

func (m *Manager) readPair(u Upload) (crypto.Signer, []*x509.Certificate, error) {
	certs, keyBlock, err := parseCertificates(u.Cert)
	if err != nil {
		return nil, nil, err
	}
	var key crypto.Signer
	switch {
	case len(strings.TrimSpace(string(u.Key))) > 0:
		key, err = parsePrivateKey(u.Key, u.Password)
	case keyBlock != nil:
		key, err = keyFromBlock(keyBlock, u.Password)
	default:
		return nil, nil, userErr("Choose the private key file too. For a certificate issued for a CSR made here, choose “Signed certificate for a CSR”.")
	}
	if err != nil {
		return nil, nil, err
	}
	// The server certificate is the one the key belongs to, wherever it is in the file.
	i := slices.IndexFunc(certs, func(c *x509.Certificate) bool { return samePublicKey(key.Public(), c.PublicKey) })
	if i < 0 {
		return nil, nil, userErr("The private key doesn't belong to any certificate in the certificate file")
	}
	return key, orderChain(certs[i], slices.Delete(slices.Clone(certs), i, i+1)), nil
}

// addServer checks and stores a server certificate with its key. m.op must be held.
func (m *Manager) addServer(md meta, chain []*x509.Certificate, key crypto.Signer) (string, []string, error) {
	leaf := chain[0]
	if err := checkPublicKey(leaf.PublicKey); err != nil {
		return "", nil, err
	}
	if !samePublicKey(key.Public(), leaf.PublicKey) {
		return "", nil, userErr("The private key doesn't match the certificate")
	}
	if m.now().After(leaf.NotAfter) {
		return "", nil, userErr("The certificate expired on %s", leaf.NotAfter.UTC().Format("2006-01-02"))
	}
	if leaf.IsCA && !isSelfSigned(leaf) {
		return "", nil, userErr("This is a CA certificate, not a server certificate. Upload it as a trusted CA.")
	}
	fp := fingerprint(leaf.Raw)
	m.mu.RLock()
	for _, e := range m.entries {
		if e.Kind == KindServer && e.err == "" && e.ID != md.ID && fingerprint(e.chain[0].Raw) == fp {
			m.mu.RUnlock()
			return "", nil, userErr("This certificate is already stored as %s", e.Name)
		}
	}
	names := m.allNames()
	m.mu.RUnlock()
	if md.Name == "" {
		md.Name = displayName(leaf)
	}
	keyPEM, err := encodeKey(key)
	if err != nil {
		return "", nil, err
	}
	e, err := m.store(md, encodeCerts(chain), keyPEM, "")
	if err != nil {
		return "", nil, err
	}
	m.mu.Lock()
	m.entries[e.ID] = e
	m.rebuild()
	m.mu.Unlock()
	m.event("info", "tls.cert_added", fmt.Sprintf("Certificate %s added (%s, valid until %s)", e.Name,
		strings.Join(certNames(leaf), ", "), leaf.NotAfter.UTC().Format("2006-01-02")))
	w := certWarnings(e, m.now())
	// Which service it is for isn't known yet: Assign checks that service's names.
	if len(names) > 0 && len(uncovered(e, names)) == len(names) {
		w = append(w, fmt.Sprintf("%s doesn't cover any of this system's host names: %s", e.Name, strings.Join(names, ", ")))
	}
	return e.ID, w, nil
}

// uploadSigned completes a CSR made here with its signed certificate. m.op must be held.
func (m *Manager) uploadSigned(u Upload, name string) ([]string, []string, error) {
	certs, _, err := parseCertificates(u.Cert)
	if err != nil {
		return nil, nil, err
	}
	m.mu.RLock()
	var req *entry
	var leaf *x509.Certificate
	for _, e := range m.entries {
		if e.Kind != KindCSR || e.err != "" || (u.CSR != "" && e.ID != u.CSR) {
			continue
		}
		for _, c := range certs {
			if samePublicKey(e.key.Public(), c.PublicKey) {
				req, leaf = e, c
			}
		}
	}
	m.mu.RUnlock()
	if req == nil {
		if u.CSR != "" {
			return nil, nil, userErr("No certificate in the file matches the key of the chosen request")
		}
		return nil, nil, userErr("No certificate in the file matches a pending request made here. To upload a certificate with its own key, choose “Certificate and private key”.")
	}
	others := slices.DeleteFunc(slices.Clone(certs), func(c *x509.Certificate) bool { return c == leaf })
	md := req.meta
	md.Kind = KindServer
	if name != "" {
		md.Name = name
	}
	id, w, err := m.addServer(md, orderChain(leaf, others), req.key)
	if err != nil {
		return nil, nil, err
	}
	return []string{id}, w, nil
}

// uploadCAs stores each CA certificate of a file as a trusted CA. m.op must be held.
func (m *Manager) uploadCAs(u Upload, name string) ([]string, []string, error) {
	certs, _, err := parseCertificates(u.Cert)
	if err != nil {
		return nil, nil, err
	}
	m.mu.RLock()
	have := map[string]string{}
	for _, e := range m.entries {
		if e.Kind == KindCA && e.err == "" {
			have[fingerprint(e.chain[0].Raw)] = e.Name
		}
	}
	m.mu.RUnlock()
	var ids, warnings []string
	for _, c := range certs {
		label := displayName(c)
		if !c.IsCA {
			warnings = append(warnings, label+" is not a CA certificate: skipped")
			continue
		}
		if n, ok := have[fingerprint(c.Raw)]; ok {
			warnings = append(warnings, label+" is already trusted, as "+n)
			continue
		}
		if m.now().After(c.NotAfter) {
			warnings = append(warnings, fmt.Sprintf("%s expired on %s", label, c.NotAfter.UTC().Format("2006-01-02")))
		}
		n := label
		if name != "" && len(certs) == 1 {
			n = name
		}
		e, err := m.store(meta{ID: newID(), Name: n, Kind: KindCA}, encodeCerts([]*x509.Certificate{c}), "", "")
		if err != nil {
			return ids, warnings, err
		}
		have[fingerprint(c.Raw)] = n
		m.mu.Lock()
		m.entries[e.ID] = e
		m.mu.Unlock()
		ids = append(ids, e.ID)
		m.event("info", "tls.ca_added", "Trusted CA "+n+" added ("+c.Subject.String()+")")
	}
	if len(ids) == 0 {
		return nil, nil, &UserError{Message: "No CA certificate added", Details: warnings}
	}
	m.mu.Lock()
	m.rebuild()
	m.mu.Unlock()
	return ids, warnings, nil
}

// ---- certificate requests ----

// CSRRequest is the form of the Generate CSR dialog.
type CSRRequest struct {
	Name         string
	CommonName   string
	Names        []string
	Organization string
	OrgUnit      string
	Locality     string
	State        string
	Country      string
	KeyType      string // one of KeyTypes; ecdsa-p256 when empty
}

// KeyTypes are the key types a CSR can be made with, in the order the dialog lists them. The ML-DSA ones
// (FIPS 204) are post-quantum: TLS 1.3 only, and only clients that support ML-DSA certificates accept them.
var KeyTypes = []string{"ecdsa-p256", "ecdsa-p384", "rsa-2048", "rsa-3072", "rsa-4096", "mldsa-44", "mldsa-65", "mldsa-87"}

func newKey(kind string) (crypto.Signer, error) {
	switch kind {
	case "", "ecdsa-p256":
		return ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case "ecdsa-p384":
		return ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	case "rsa-2048":
		return rsa.GenerateKey(rand.Reader, 2048)
	case "rsa-3072":
		return rsa.GenerateKey(rand.Reader, 3072)
	case "rsa-4096":
		return rsa.GenerateKey(rand.Reader, 4096)
	case "mldsa-44":
		return mldsa.GenerateKey(mldsa.MLDSA44())
	case "mldsa-65":
		return mldsa.GenerateKey(mldsa.MLDSA65())
	case "mldsa-87":
		return mldsa.GenerateKey(mldsa.MLDSA87())
	}
	return nil, userErr("Unknown key type %q", kind)
}

// CreateCSR makes a new private key and a request for it, and stores both. The key stays on disk until the
// signed certificate is uploaded. It returns the request's id.
func (m *Manager) CreateCSR(r CSRRequest) (string, error) {
	m.op.Lock()
	defer m.op.Unlock()
	names, errs := cleanNames(r.Names)
	cn := strings.ToLower(strings.TrimSpace(r.CommonName))
	if cn == "" && len(names) > 0 {
		cn = names[0]
	}
	if cn == "" {
		errs = append(errs, "Enter a common name or at least one host name")
	} else if len(cn) > 64 {
		errs = append(errs, "The common name is at most 64 characters")
	}
	// Clients match host names against the SANs only, so the common name is listed there too.
	if cn != "" && (net.ParseIP(cn) != nil || dnsNameRe.MatchString(cn)) && !slices.Contains(names, cn) {
		names = append([]string{cn}, names...)
	}
	country := strings.ToUpper(strings.TrimSpace(r.Country))
	if country != "" && (len(country) != 2 || strings.Trim(country, "ABCDEFGHIJKLMNOPQRSTUVWXYZ") != "") {
		errs = append(errs, "The country is a two-letter code, like US")
	}
	if !slices.Contains(append(KeyTypes, ""), r.KeyType) {
		errs = append(errs, "Unknown key type")
	}
	if len(errs) > 0 {
		return "", &UserError{Message: "Request not created", Details: errs}
	}
	subject := pkix.Name{CommonName: cn}
	add := func(dst *[]string, v string) {
		if v = cleanLabel(v); v != "" {
			*dst = []string{v}
		}
	}
	add(&subject.Organization, r.Organization)
	add(&subject.OrganizationalUnit, r.OrgUnit)
	add(&subject.Locality, r.Locality)
	add(&subject.Province, r.State)
	add(&subject.Country, country)
	key, err := newKey(r.KeyType)
	if err != nil {
		return "", err
	}
	dns, ips := []string{}, []net.IP{}
	for _, n := range names {
		if ip := net.ParseIP(n); ip != nil {
			ips = append(ips, ip)
		} else {
			dns = append(dns, n)
		}
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: subject, DNSNames: dns, IPAddresses: ips}, key)
	if err != nil {
		return "", err
	}
	keyPEM, err := encodeKey(key)
	if err != nil {
		return "", err
	}
	name := cleanLabel(r.Name)
	if name == "" {
		name = cn
	}
	e, err := m.store(meta{ID: newID(), Name: name, Kind: KindCSR}, "", keyPEM,
		string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})))
	if err != nil {
		return "", err
	}
	m.mu.Lock()
	m.entries[e.ID] = e
	m.mu.Unlock()
	m.event("info", "tls.csr_created", "Certificate request "+name+" created for "+strings.Join(names, ", "))
	return e.ID, nil
}
