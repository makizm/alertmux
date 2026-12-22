// Package admintls keeps the certificates Alertmux serves and trusts, and picks the one each service uses:
// HTTPS for the admin UI, and STARTTLS / SMTPS for SMTP. They are listed under Certificates on the Settings
// page: a generated self-signed certificate (always there, renewed automatically), certificates uploaded with
// their key (PEM or DER files), certificate requests (CSRs) made here whose key waits for the
// signed certificate, and trusted CA certificates, which complete the chain a certificate is served with.
// Each service is assigned one certificate under TLS / SSL; the two can share one or differ, and a stored
// certificate can be assigned again later. Changes apply to new connections without a restart.
//
// Certificates live in DATA_DIR/certs/<id>/: meta.json, cert.pem (the certificate and the chain uploaded
// with it), csr.pem for a request, and key.pem.enc, the private key encrypted with SECRET_KEY.
//
// HTTPS for the admin UI is turned off only by HTTPS=off in the environment, for running behind a reverse
// proxy that handles HTTPS; HTTPS=self-signed is the way back in after a bad certificate. Both are about the
// admin UI only: SMTP keeps its own certificate.
//
// There is no ACME (Let's Encrypt) support: Alertmux is self-hosted for internal use, where Let's Encrypt's
// HTTP and TLS checks can't reach it. DNS-01 could, and can be added if there is demand.
package admintls

import (
	"crypto"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/makizm/alertmux/internal/secrets"
	"github.com/makizm/alertmux/internal/settings"
	"github.com/makizm/alertmux/internal/store"
)

const (
	// ModeOff (plain HTTP) and ModeSelfSigned are values of the HTTPS environment variable.
	ModeOff        = "off"
	ModeSelfSigned = "self-signed"
)

// Kinds of stored certificates.
const (
	KindServer = "server" // a certificate with its private key, which a service can use
	KindCSR    = "csr"    // a request made here: the key waits for its signed certificate
	KindCA     = "ca"     // a trusted CA certificate, without a key
)

// SelfSignedID is the generated self-signed certificate's id. It can't be deleted.
const SelfSignedID = "self-signed"

const selfSignedName = "Default"

const (
	kvSettings = "tls"
	// Where builds before the certificate list kept the self-signed and the uploaded certificate. Moved to
	// DATA_DIR/certs on start.
	kvSelfCert   = "tls.self.cert"
	kvSelfKey    = "tls.self.key"
	kvCustomCert = "tls.custom.cert"
	kvCustomKey  = "tls.custom.key"
)

// Settings is what TLS / SSL edits: the certificate of each service, and the names SMTP is reached at.
type Settings struct {
	HTTPS string `json:"https"`
	SMTP  string `json:"smtp"`
	// SMTPNames are the DNS names or IP addresses SMTP is reached at; with none, the hostname, which is also the
	// admin UI's. The self-signed certificate covers them all, and other certificates are checked against them.
	SMTPNames []string `json:"smtpNames"`
}

// CertInfo describes a stored certificate, for the UI.
type CertInfo struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Kind    string `json:"kind"`
	Builtin bool   `json:"builtin,omitempty"`
	Created int64  `json:"created"`
	// Error is set when the stored files don't load (for example after SECRET_KEY changed).
	Error       string   `json:"error,omitempty"`
	Subject     string   `json:"subject,omitempty"`
	Issuer      string   `json:"issuer,omitempty"`
	Names       []string `json:"names"`
	KeyType     string   `json:"keyType,omitempty"`
	NotBefore   int64    `json:"notBefore,omitempty"`
	NotAfter    int64    `json:"notAfter,omitempty"`
	SelfSigned  bool     `json:"selfSigned,omitempty"`
	Fingerprint string   `json:"fingerprint,omitempty"`
	// Trust (server certificates): "trusted" when the chain reaches a CA trusted by the system or listed
	// here, "self-signed", or "unknown-ca".
	Trust     string `json:"trust,omitempty"`
	TrustNote string `json:"trustNote,omitempty"`
	// Chain is how many certificates are served, the server certificate included.
	Chain int `json:"chain,omitempty"`
	// UsedBy lists the services assigned this certificate: "HTTPS", "SMTP".
	UsedBy []string `json:"usedBy"`
}

type Status struct {
	Settings
	// PinnedBy is "HTTPS" when the HTTPS environment variable overrides the admin UI's certificate (or turns
	// HTTPS off); Pinned is its value.
	PinnedBy string `json:"pinnedBy,omitempty"`
	Pinned   string `json:"pinned,omitempty"`
	// ServedHTTPS and ServedSMTP are the ids of the certificates actually served: the assigned ones, unless
	// they can't be used and the self-signed one stands in. ServedHTTPS is empty with HTTPS=off.
	ServedHTTPS  string     `json:"servedHttps"`
	ServedSMTP   string     `json:"servedSmtp"`
	Certificates []CertInfo `json:"certificates"`
}

// UserError is a problem with what was submitted, shown to the user as is.
type UserError struct {
	Message string
	Details []string
}

func (e *UserError) Error() string { return e.Message }

type meta struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Kind    string `json:"kind"`
	Created int64  `json:"created"`
}

type entry struct {
	meta
	err   string
	chain []*x509.Certificate // as stored: the certificate first, then the chain uploaded with it
	key   crypto.Signer
	csr   *x509.CertificateRequest

	// Server certificates, set by rebuild: the chain served (completed from the trusted CAs) and its trust.
	pair      *tls.Certificate
	trust     string
	trustNote string
}

type Manager struct {
	st     *store.Store
	box    *secrets.Box
	root   string
	pinned string
	now    func() time.Time

	op sync.Mutex // serializes changes (disk writes)

	mu      sync.RWMutex
	set     Settings
	entries map[string]*entry

	cfg     *tls.Config
	smtpCfg *tls.Config
}

// New loads the stored certificates and settings, moving those of earlier builds into the certificate list.
// pinned is the HTTPS environment variable.
func New(st *store.Store, pinned string) (*Manager, error) {
	m := &Manager{st: st, box: st.Box(), root: filepath.Join(st.DataDir(), "certs"), pinned: pinned, now: time.Now,
		entries: map[string]*entry{}}
	m.cfg = &tls.Config{
		MinVersion:     tls.VersionTLS12,
		NextProtos:     []string{"h2", "http/1.1"},
		GetCertificate: m.httpsCertificate,
	}
	m.smtpCfg = &tls.Config{
		MinVersion:     tls.VersionTLS12,
		GetCertificate: m.smtpCertificate,
	}
	if err := os.MkdirAll(m.root, 0o700); err != nil {
		return nil, fmt.Errorf("certificates directory: %w", err)
	}
	dirs, err := os.ReadDir(m.root)
	if err != nil {
		return nil, err
	}
	for _, d := range dirs {
		if d.IsDir() && validID.MatchString(d.Name()) {
			if e := m.load(d.Name()); e != nil {
				m.entries[e.ID] = e
			}
		}
	}
	set, err := m.migrate()
	if err != nil {
		return nil, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.set = set
	m.ensureSelfSigned()
	m.rebuild()
	return m, nil
}

// migrate reads the stored settings, moving certificates kept in the database by earlier builds into the
// certificate list, and the earlier {"mode": ...} settings to an assignment.
func (m *Manager) migrate() (Settings, error) {
	var old struct {
		Settings
		Mode  string   `json:"mode"`
		Names []string `json:"names"`
	}
	raw, found := m.st.GetKV(kvSettings, false)
	if found {
		_ = json.Unmarshal([]byte(raw), &old)
	}
	set := old.Settings
	if set.SMTPNames == nil {
		set.SMTPNames = []string{}
	}
	changed := !found
	if names, _ := cleanNames(old.Names); len(names) > 0 {
		// Earlier builds had one list of names for the admin UI and SMTP. The first becomes the hostname, unless
		// one is set, and SMTP keeps them all, so the self-signed certificate still covers them.
		st := m.st.GetSettings()
		if st.SMTP.Hostname == settings.DefaultHostname {
			st.SMTP.Hostname = names[0]
			if err := m.st.SaveSettings(st); err != nil {
				return set, err
			}
		}
		if !slices.Equal(names, []string{st.SMTP.Hostname}) {
			set.SMTPNames, _ = cleanNames(slices.Concat(names, set.SMTPNames))
		}
		changed = true
	}
	if certPEM, ok := m.st.GetKV(kvSelfCert, false); ok {
		if keyPEM, ok := m.st.GetKV(kvSelfKey, true); ok && m.entries[SelfSignedID] == nil {
			if e, err := m.store(meta{ID: SelfSignedID, Name: selfSignedName, Kind: KindServer}, certPEM, keyPEM, ""); err == nil {
				m.entries[e.ID] = e
			}
		}
		_ = m.st.DeleteKV(kvSelfCert)
		_ = m.st.DeleteKV(kvSelfKey)
	}
	uploaded := ""
	if certPEM, ok := m.st.GetKV(kvCustomCert, false); ok {
		if keyPEM, ok := m.st.GetKV(kvCustomKey, true); ok {
			e, err := m.store(meta{ID: newID(), Name: "Uploaded certificate", Kind: KindServer}, certPEM, keyPEM, "")
			if err != nil {
				return set, fmt.Errorf("moving the uploaded certificate: %w", err)
			}
			m.entries[e.ID] = e
			uploaded = e.ID
		}
		_ = m.st.DeleteKV(kvCustomCert)
		_ = m.st.DeleteKV(kvCustomKey)
	}
	if set.HTTPS == "" || set.SMTP == "" {
		// Earlier builds served one certificate everywhere: the uploaded one in "custom" mode.
		id := SelfSignedID
		if old.Mode == "custom" && uploaded != "" {
			id = uploaded
		}
		if set.HTTPS == "" {
			set.HTTPS = id
		}
		if set.SMTP == "" {
			set.SMTP = id
		}
		changed = true
	}
	if changed {
		if err := m.st.SetKV(kvSettings, mustJSON(set), false); err != nil {
			return set, err
		}
	}
	return set, nil
}

func mustJSON(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return string(b)
}

func (m *Manager) event(level, typ, msg string) { m.st.AddEvent(level, typ, msg, nil) }

var validID = regexp.MustCompile(`^[a-z0-9-]{1,40}$`)

func newID() string {
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// ---- files ----

func writeFile(path string, data []byte) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// store writes an entry's files and returns it loaded. Empty strings leave a file out; meta.json is written
// last, so a half-written entry isn't listed.
func (m *Manager) store(md meta, certPEM, keyPEM, csrPEM string) (*entry, error) {
	if md.Created == 0 {
		md.Created = m.now().UnixMilli()
	}
	dir := filepath.Join(m.root, md.ID)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	files := map[string]string{"cert.pem": certPEM, "csr.pem": csrPEM}
	if keyPEM != "" {
		files["key.pem.enc"] = m.box.Encrypt(keyPEM)
	}
	for name, data := range files {
		if data == "" {
			continue
		}
		if err := writeFile(filepath.Join(dir, name), []byte(data)); err != nil {
			return nil, err
		}
	}
	if err := writeFile(filepath.Join(dir, "meta.json"), []byte(mustJSON(md))); err != nil {
		return nil, err
	}
	e := m.load(md.ID)
	if e == nil {
		return nil, errors.New("stored certificate doesn't load")
	}
	if e.err != "" {
		return nil, errors.New(e.err)
	}
	return e, nil
}

// load reads an entry from disk. It returns nil for a directory without meta.json, and an entry with err set
// when the files don't load.
func (m *Manager) load(id string) *entry {
	dir := filepath.Join(m.root, id)
	raw, err := os.ReadFile(filepath.Join(dir, "meta.json"))
	if err != nil {
		return nil
	}
	e := &entry{}
	if err := json.Unmarshal(raw, &e.meta); err != nil || e.ID != id {
		e.meta = meta{ID: id, Name: id, Kind: KindServer}
		e.err = "meta.json doesn't load"
		return e
	}
	if id == SelfSignedID {
		e.Name = selfSignedName // earlier builds stored another name
	}
	fail := func(format string, args ...any) *entry {
		e.err = fmt.Sprintf(format, args...)
		return e
	}
	if b, err := os.ReadFile(filepath.Join(dir, "cert.pem")); err == nil {
		if e.chain, _, err = parseCertificates(b); err != nil {
			return fail("cert.pem: %v", err)
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return fail("cert.pem: %v", err)
	}
	if b, err := os.ReadFile(filepath.Join(dir, "key.pem.enc")); err == nil {
		plain, err := m.box.Decrypt(string(b))
		if err != nil {
			return fail("The private key can't be decrypted. Was SECRET_KEY changed?")
		}
		if e.key, err = parsePrivateKey([]byte(plain), ""); err != nil {
			return fail("key.pem.enc: %v", err)
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return fail("key.pem.enc: %v", err)
	}
	if b, err := os.ReadFile(filepath.Join(dir, "csr.pem")); err == nil {
		blk, _ := pem.Decode(b)
		if blk == nil {
			return fail("csr.pem isn't PEM")
		}
		if e.csr, err = x509.ParseCertificateRequest(blk.Bytes); err != nil {
			return fail("csr.pem: %v", err)
		}
	}
	switch e.Kind {
	case KindServer:
		if len(e.chain) == 0 || e.key == nil {
			return fail("The certificate or its key is missing")
		}
		if !samePublicKey(e.key.Public(), e.chain[0].PublicKey) {
			return fail("The private key doesn't match the certificate")
		}
	case KindCSR:
		if e.csr == nil || e.key == nil {
			return fail("The request or its key is missing")
		}
	case KindCA:
		if len(e.chain) == 0 {
			return fail("The certificate is missing")
		}
	default:
		return fail("Unknown kind %q", e.Kind)
	}
	return e
}

// ---- serving ----

var (
	rootsOnce   sync.Once
	systemRoots *x509.CertPool
)

func systemPool() *x509.CertPool {
	rootsOnce.Do(func() {
		if p, err := x509.SystemCertPool(); err == nil {
			systemRoots = p
		} else {
			systemRoots = x509.NewCertPool()
		}
	})
	return systemRoots.Clone()
}

// rebuild works out the chain each server certificate is served with: the chain uploaded with it, completed
// from the trusted CAs where it is short. m.mu must be held.
func (m *Manager) rebuild() {
	roots := systemPool()
	for _, e := range m.entries {
		if e.Kind == KindCA && e.err == "" {
			roots.AddCert(e.chain[0])
		}
	}
	for _, e := range m.entries {
		if e.Kind != KindServer || e.err != "" {
			continue
		}
		served, trust, note := serveChain(e.chain, roots, m.now())
		ders := make([][]byte, len(served))
		for i, c := range served {
			ders[i] = c.Raw
		}
		e.pair = &tls.Certificate{Certificate: ders, PrivateKey: e.key, Leaf: e.chain[0]}
		e.trust, e.trustNote = trust, note
	}
}

// serveChain returns the certificates to serve for a stored chain, whether it reaches a trusted CA, and why
// not when that has a known cause. A trusted chain is served without its root, which clients have anyway.
func serveChain(chain []*x509.Certificate, roots *x509.CertPool, now time.Time) ([]*x509.Certificate, string, string) {
	leaf := chain[0]
	if isSelfSigned(leaf) {
		return chain[:1], "self-signed", ""
	}
	inter := x509.NewCertPool()
	for _, c := range chain[1:] {
		inter.AddCert(c)
	}
	// Judge the chain, not the server certificate's dates, which the UI shows on their own.
	at := now
	if at.Before(leaf.NotBefore) {
		at = leaf.NotBefore
	} else if at.After(leaf.NotAfter) {
		at = leaf.NotAfter
	}
	chains, err := leaf.Verify(x509.VerifyOptions{Intermediates: inter, Roots: roots, CurrentTime: at,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}})
	if err != nil || len(chains) == 0 {
		note := ""
		if err != nil && strings.Contains(err.Error(), "insecure algorithm") {
			note = "A certificate in the chain is signed with SHA-1, which current clients reject. Have the CA sign with SHA-256."
		}
		return chain, "unknown-ca", note
	}
	best := slices.MinFunc(chains, func(a, b []*x509.Certificate) int { return len(a) - len(b) })
	if len(best) > 1 && isSelfSigned(best[len(best)-1]) {
		best = best[:len(best)-1]
	}
	return best, "trusted", ""
}

func (m *Manager) httpsCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	m.mu.RLock()
	id := m.set.HTTPS
	m.mu.RUnlock()
	if m.pinned == ModeSelfSigned {
		id = SelfSignedID
	}
	return m.certificate(id), nil
}

func (m *Manager) smtpCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	m.mu.RLock()
	id := m.set.SMTP
	m.mu.RUnlock()
	return m.certificate(id), nil
}

// usable returns the entry of a certificate a service can be served with, or nil. m.mu must be held.
func (m *Manager) usable(id string) *entry {
	if e := m.entries[id]; e != nil && e.Kind == KindServer && e.err == "" && e.pair != nil {
		return e
	}
	return nil
}

// certificate returns the certificate to serve for id: that one, or the self-signed one when it can't be used.
func (m *Manager) certificate(id string) *tls.Certificate {
	if id != SelfSignedID {
		m.mu.RLock()
		e := m.usable(id)
		m.mu.RUnlock()
		if e != nil {
			return e.pair
		}
	}
	return m.selfSigned()
}

// SMTPConfig is the TLS configuration for STARTTLS and SMTPS: the certificate assigned to SMTP, without the
// HTTP protocols. Unlike the admin UI, it never turns TLS off.
func (m *Manager) SMTPConfig() *tls.Config { return m.smtpCfg }

func (m *Manager) selfSigned() *tls.Certificate {
	m.mu.RLock()
	e := m.entries[SelfSignedID]
	m.mu.RUnlock()
	if e != nil && e.pair != nil && e.chain[0].NotAfter.Sub(m.now()) > renewBefore {
		return e.pair
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.ensureSelfSigned()
	m.rebuild()
	if e := m.entries[SelfSignedID]; e != nil && e.pair != nil {
		return e.pair
	}
	return nil
}

// webNames returns the name the admin UI is reached at: the hostname, once it is set.
func (m *Manager) webNames() []string {
	h := m.st.GetSettings().SMTP.Hostname
	if h == settings.DefaultHostname {
		return nil
	}
	// A hostname that isn't a DNS name is fine in the SMTP greeting, but can't be in a certificate.
	out, _ := cleanNames([]string{h})
	return out
}

// smtpNames returns the names SMTP is reached at. m.mu must be held.
func (m *Manager) smtpNames() []string {
	if len(m.set.SMTPNames) > 0 {
		return m.set.SMTPNames
	}
	return m.webNames()
}

// allNames returns the names of both services. m.mu must be held.
func (m *Manager) allNames() []string {
	out, _ := cleanNames(slices.Concat(m.webNames(), m.smtpNames()))
	return out
}

// HostnameChanged renews the self-signed certificate if it doesn't cover the hostname now in the settings.
func (m *Manager) HostnameChanged() {
	m.op.Lock()
	defer m.op.Unlock()
	m.mu.Lock()
	defer m.mu.Unlock()
	m.ensureSelfSigned()
	m.rebuild()
}

// ensureSelfSigned (re)generates the self-signed certificate when it is missing, about to expire or doesn't
// cover the names. m.mu must be held.
func (m *Manager) ensureSelfSigned() {
	now, names := m.now(), m.allNames()
	if e := m.entries[SelfSignedID]; e != nil && e.err == "" && e.chain[0].NotAfter.Sub(now) > renewBefore &&
		coversExactly(e.chain[0], names) {
		return
	}
	certPEM, keyPEM, err := generateSelfSigned(names, now)
	var e *entry
	if err == nil {
		e, err = m.store(meta{ID: SelfSignedID, Name: selfSignedName, Kind: KindServer, Created: now.UnixMilli()}, certPEM, keyPEM, "")
	}
	if err != nil {
		m.event("error", "tls.error", "Could not generate a self-signed certificate: "+err.Error())
		return
	}
	m.entries[SelfSignedID] = e
	m.event("info", "tls.self_signed", "Generated a self-signed certificate for "+strings.Join(certNames(e.chain[0]), ", "))
}

// Enabled reports whether the admin UI is served over HTTPS.
func (m *Manager) Enabled() bool { return m.pinned != ModeOff }

// Listener wraps the admin UI listener with TLS, unless HTTPS=off.
func (m *Manager) Listener(inner net.Listener) net.Listener {
	if !m.Enabled() {
		return inner
	}
	return tls.NewListener(inner, m.cfg)
}

// ---- status ----

func (m *Manager) info(e *entry) CertInfo {
	ci := CertInfo{ID: e.ID, Name: e.Name, Kind: e.Kind, Builtin: e.ID == SelfSignedID, Created: e.Created,
		Error: e.err, Names: []string{}, UsedBy: []string{}}
	if e.err != "" {
		return ci
	}
	switch {
	case len(e.chain) > 0:
		c := e.chain[0]
		ci.Subject, ci.Issuer, ci.Names, ci.KeyType = c.Subject.String(), c.Issuer.String(), certNames(c), keyType(c.PublicKey)
		ci.NotBefore, ci.NotAfter, ci.SelfSigned, ci.Fingerprint = c.NotBefore.UnixMilli(), c.NotAfter.UnixMilli(), isSelfSigned(c), fingerprint(c.Raw)
	case e.csr != nil:
		ci.Subject, ci.KeyType = e.csr.Subject.String(), keyType(e.csr.PublicKey)
		ci.Names = append([]string{}, e.csr.DNSNames...)
		for _, ip := range e.csr.IPAddresses {
			ci.Names = append(ci.Names, ip.String())
		}
	}
	if e.pair != nil {
		ci.Trust, ci.TrustNote, ci.Chain = e.trust, e.trustNote, len(e.pair.Certificate)
	}
	return ci
}

// Status is what Certificates and TLS / SSL show.
func (m *Manager) Status() Status {
	m.mu.RLock()
	defer m.mu.RUnlock()
	st := Status{Settings: m.set, Certificates: []CertInfo{}}
	st.SMTPNames = slices.Clone(m.set.SMTPNames)
	served := func(id string) string {
		if m.usable(id) != nil {
			return id
		}
		return SelfSignedID
	}
	st.ServedSMTP = served(m.set.SMTP)
	switch m.pinned {
	case ModeOff:
	case ModeSelfSigned:
		st.ServedHTTPS = SelfSignedID
	default:
		st.ServedHTTPS = served(m.set.HTTPS)
	}
	if m.pinned != "" {
		st.PinnedBy, st.Pinned = "HTTPS", m.pinned
	}
	for _, e := range m.entries {
		ci := m.info(e)
		if e.ID == st.ServedHTTPS {
			ci.UsedBy = append(ci.UsedBy, "HTTPS")
		}
		if e.ID == st.ServedSMTP {
			ci.UsedBy = append(ci.UsedBy, "SMTP")
		}
		st.Certificates = append(st.Certificates, ci)
	}
	order := map[string]int{KindServer: 0, KindCSR: 1, KindCA: 2}
	slices.SortFunc(st.Certificates, func(a, b CertInfo) int {
		if a.Builtin != b.Builtin {
			if a.Builtin {
				return -1
			}
			return 1
		}
		if order[a.Kind] != order[b.Kind] {
			return order[a.Kind] - order[b.Kind]
		}
		return int(b.Created - a.Created)
	})
	return st
}

// ---- changes ----

var dnsNameRe = regexp.MustCompile(`^(?i)(\*\.)?[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$`)

func cleanNames(in []string) ([]string, []string) {
	out, errs := []string{}, []string{}
	for _, n := range in {
		n = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(n), "."))
		if n == "" || slices.Contains(out, n) {
			continue
		}
		if ip := net.ParseIP(n); ip != nil {
			out = append(out, ip.String())
			continue
		}
		if len(n) > 253 || !dnsNameRe.MatchString(n) {
			errs = append(errs, "Not a host name or IP address: "+n)
			continue
		}
		out = append(out, n)
	}
	if len(out) > 20 {
		errs = append(errs, "At most 20 names")
	}
	return out, errs
}

// uncovered returns the names e's certificate isn't valid for.
func uncovered(e *entry, names []string) []string {
	return slices.DeleteFunc(slices.Clone(names), func(n string) bool {
		return strings.HasPrefix(n, "*.") || e.chain[0].VerifyHostname(n) == nil
	})
}

// certWarnings are the problems a server certificate has, shown when it is stored or assigned.
func certWarnings(e *entry, now time.Time) []string {
	var w []string
	leaf := e.chain[0]
	label := e.Name
	if now.After(leaf.NotAfter) {
		w = append(w, fmt.Sprintf("%s expired on %s", label, leaf.NotAfter.UTC().Format("2006-01-02")))
	} else if leaf.NotAfter.Sub(now) < 14*24*time.Hour {
		w = append(w, fmt.Sprintf("%s expires soon, on %s", label, leaf.NotAfter.UTC().Format("2006-01-02")))
	}
	if now.Before(leaf.NotBefore) {
		w = append(w, fmt.Sprintf("%s is only valid from %s", label, leaf.NotBefore.UTC().Format("2006-01-02 15:04 MST")))
	}
	if isPostQuantum(leaf.PublicKey) {
		w = append(w, label+" has a post-quantum ML-DSA key. It is served over TLS 1.3 only, and clients that don't "+
			"support ML-DSA certificates yet, which is still most browsers and mail clients, can't connect.")
	}
	if e.trust == "unknown-ca" && e.trustNote != "" {
		w = append(w, label+": "+e.trustNote)
	} else if e.trust == "unknown-ca" {
		w = append(w, fmt.Sprintf("%s doesn't chain to a trusted CA (issuer: %s). Upload the issuing CA certificates as trusted CAs, "+
			"which also adds them to the chain served, or upload the certificate again with its intermediates.", label, leaf.Issuer.String()))
	}
	return w
}

// Assign validates and saves TLS / SSL: the certificate of each service and the names. It returns warnings.
func (m *Manager) Assign(s Settings) ([]string, error) {
	m.op.Lock()
	defer m.op.Unlock()
	smtpNames, errs := cleanNames(s.SMTPNames)
	m.mu.RLock()
	var warnings []string
	warned := map[string]bool{}
	for _, a := range []struct{ svc, id string }{{"HTTPS", s.HTTPS}, {"SMTP", s.SMTP}} {
		if a.id == SelfSignedID {
			continue
		}
		e := m.entries[a.id]
		switch {
		case e == nil:
			errs = append(errs, a.svc+": choose a certificate")
		case e.Kind != KindServer:
			errs = append(errs, fmt.Sprintf("%s: %s has no signed certificate with a private key", a.svc, e.Name))
		case e.err != "":
			errs = append(errs, fmt.Sprintf("%s: %s doesn't load: %s", a.svc, e.Name, e.err))
		case warned[a.id] || (a.svc == "HTTPS" && m.pinned != ""):
		default:
			warned[a.id] = true
			warnings = append(warnings, certWarnings(e, m.now())...)
		}
	}
	m.mu.RUnlock()
	if len(errs) > 0 {
		return nil, &UserError{Message: "TLS settings not saved", Details: errs}
	}
	set := Settings{HTTPS: s.HTTPS, SMTP: s.SMTP, SMTPNames: smtpNames}
	if err := m.st.SetKV(kvSettings, mustJSON(set), false); err != nil {
		return nil, err
	}
	m.mu.Lock()
	m.set = set
	m.ensureSelfSigned()
	m.rebuild()
	for _, a := range []struct {
		svc, id string
		names   []string
	}{{"HTTPS", s.HTTPS, m.webNames()}, {"SMTP", s.SMTP, m.smtpNames()}} {
		if a.id == SelfSignedID || (a.svc == "HTTPS" && m.pinned != "") {
			continue
		}
		if e := m.usable(a.id); e != nil {
			if miss := uncovered(e, a.names); len(miss) > 0 {
				warnings = append(warnings, fmt.Sprintf("%s: %s doesn't cover %s, so clients will warn there", a.svc, e.Name, strings.Join(miss, ", ")))
			}
		}
	}
	m.mu.Unlock()
	return warnings, nil
}

// Delete removes a stored certificate. The self-signed one and certificates in use can't be deleted.
func (m *Manager) Delete(id string) (string, error) {
	m.op.Lock()
	defer m.op.Unlock()
	m.mu.RLock()
	e := m.entries[id]
	set := m.set
	m.mu.RUnlock()
	switch {
	case e == nil:
		return "", &UserError{Message: "No such certificate"}
	case id == SelfSignedID:
		return "", &UserError{Message: "The default certificate can't be deleted. It stands in whenever another certificate can't be used."}
	case id == set.HTTPS || id == set.SMTP:
		return "", &UserError{Message: e.Name + " is assigned under TLS / SSL. Assign another certificate there first."}
	}
	if err := os.RemoveAll(filepath.Join(m.root, id)); err != nil {
		return "", err
	}
	m.mu.Lock()
	delete(m.entries, id)
	m.rebuild()
	m.mu.Unlock()
	return e.Name, nil
}

// Download returns a stored certificate (with its chain) or request as PEM. Private keys are never returned.
func (m *Manager) Download(id, part string) (filename string, data []byte, err error) {
	m.mu.RLock()
	e := m.entries[id]
	m.mu.RUnlock()
	if e == nil || e.err != "" {
		return "", nil, &UserError{Message: "No such certificate"}
	}
	base := strings.Trim(regexp.MustCompile(`[^A-Za-z0-9._-]+`).ReplaceAllString(e.Name, "-"), "-.")
	if base == "" {
		base = e.ID
	}
	switch {
	case part == "csr" && e.csr != nil:
		return base + ".csr", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: e.csr.Raw}), nil
	case part == "cert" && len(e.chain) > 0:
		return base + ".pem", []byte(encodeCerts(e.chain)), nil
	}
	return "", nil, &UserError{Message: "Nothing to download"}
}
