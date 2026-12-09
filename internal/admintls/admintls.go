// Package admintls serves the admin UI over HTTPS on its usual port. The certificate is generated
// (self-signed), uploaded, or issued by Let's Encrypt (ACME TLS-ALPN-01, so no port 80 is needed). The mode is
// chosen in the UI and switches without a restart; ADMIN_TLS pins it, which is also the way back in after a
// bad setting. The SMTP listener serves the same certificate for STARTTLS and SMTPS (see SMTPConfig).
package admintls

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/mail"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/acme"
	"golang.org/x/crypto/acme/autocert"

	"github.com/makizm/alertmux/internal/store"
)

const (
	ModeOff        = "off"
	ModeSelfSigned = "self-signed"
	ModeCustom     = "custom"
	ModeACME       = "acme"
)

// LetsEncryptStaging is Let's Encrypt's test CA: high rate limits, certificates browsers don't trust.
const LetsEncryptStaging = "https://acme-staging-v02.api.letsencrypt.org/directory"

const (
	kvSettings   = "tls"
	kvSelfCert   = "tls.self.cert"
	kvSelfKey    = "tls.self.key"
	kvCustomCert = "tls.custom.cert"
	kvCustomKey  = "tls.custom.key"
)

// Settings is what the HTTPS page edits. Certificates and keys are stored separately.
type Settings struct {
	Mode string `json:"mode"`
	// Names the admin UI is reached at: DNS names or IP addresses. The self-signed certificate covers them,
	// and Let's Encrypt is asked for them.
	Names       []string `json:"names"`
	ACMEEmail   string   `json:"acmeEmail"`
	ACMEStaging bool     `json:"acmeStaging"`
}

// Update is a change from the HTTPS page. CertPEM and KeyPEM replace the uploaded certificate; leave them
// empty to keep the current one.
type Update struct {
	Settings
	AcceptTerms bool   `json:"acceptTerms"`
	CertPEM     string `json:"certPem"`
	KeyPEM      string `json:"keyPem"`
}

// CertInfo describes a certificate, for the UI.
type CertInfo struct {
	Source     string   `json:"source"`
	Subject    string   `json:"subject"`
	Issuer     string   `json:"issuer"`
	Names      []string `json:"names"`
	KeyType    string   `json:"keyType"`
	NotBefore  int64    `json:"notBefore"`
	NotAfter   int64    `json:"notAfter"`
	SelfSigned bool     `json:"selfSigned"`
}

type Status struct {
	Settings
	// PinnedBy is "ADMIN_TLS" when the environment sets the mode, which the UI then can't change.
	PinnedBy string `json:"pinnedBy,omitempty"`
	// Certificate is the one served for the first name (or the self-signed one), if any.
	Certificate *CertInfo `json:"certificate"`
	// Uploaded is the stored uploaded certificate, kept while another mode is active.
	Uploaded *CertInfo `json:"uploaded"`
}

// UserError is a problem with what was submitted, shown to the user as is.
type UserError struct {
	Message string
	Details []string
}

func (e *UserError) Error() string { return e.Message }

type Manager struct {
	st     *store.Store
	pinned string
	now    func() time.Time

	mu        sync.RWMutex
	set       Settings // stored settings (the UI's view)
	mode      string   // effective mode: set.Mode unless pinned
	self      *tls.Certificate
	custom    *tls.Certificate
	acm       *autocert.Manager
	acmeDir   string
	acmeErrAt map[string]time.Time

	cfg     *tls.Config
	smtpCfg *tls.Config
}

// New loads the stored settings. A database without them gets defaultMode, which is then stored. pinned
// (ADMIN_TLS) overrides the stored mode while it is set.
func New(st *store.Store, pinned, defaultMode string) (*Manager, error) {
	m := &Manager{st: st, pinned: pinned, now: time.Now, acmeErrAt: map[string]time.Time{}}
	m.cfg = &tls.Config{
		MinVersion:     tls.VersionTLS12,
		NextProtos:     []string{"h2", "http/1.1", acme.ALPNProto},
		GetCertificate: m.getCertificate,
	}
	m.smtpCfg = &tls.Config{
		MinVersion:     tls.VersionTLS12,
		GetCertificate: m.smtpCertificate,
	}
	set := Settings{Mode: defaultMode, Names: []string{}}
	if raw, ok := st.GetKV(kvSettings, false); ok {
		_ = json.Unmarshal([]byte(raw), &set)
	} else if err := st.SetKV(kvSettings, mustJSON(set), false); err != nil {
		return nil, err
	}
	if set.Names == nil {
		set.Names = []string{}
	}
	if certPEM, ok := st.GetKV(kvCustomCert, false); ok {
		if keyPEM, ok := st.GetKV(kvCustomKey, true); ok {
			m.custom, _ = loadPair(certPEM, keyPEM)
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.activate(set)
	return m, nil
}

func mustJSON(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return string(b)
}

func (m *Manager) event(level, typ, msg string) { m.st.AddEvent(level, typ, msg, nil) }

// activate makes set current. m.mu must be held. A mode that can't work falls back to self-signed, so the
// admin UI stays reachable.
func (m *Manager) activate(set Settings) {
	m.set = set
	m.mode = set.Mode
	if m.pinned != "" {
		m.mode = m.pinned
	}
	m.acm = nil
	switch m.mode {
	case ModeCustom:
		if m.custom == nil {
			m.event("error", "tls.error", "No usable uploaded certificate is stored. Serving a self-signed certificate instead.")
			m.mode = ModeSelfSigned
		}
	case ModeACME:
		m.acmeDir = acme.LetsEncryptURL
		if set.ACMEStaging {
			m.acmeDir = LetsEncryptStaging
		}
		prefix := "acme:prod:"
		if set.ACMEStaging {
			prefix = "acme:staging:"
		}
		m.acm = &autocert.Manager{
			Prompt:     autocert.AcceptTOS, // accepted on the HTTPS page before this mode can be saved
			Cache:      kvCache{st: m.st, prefix: prefix},
			HostPolicy: autocert.HostWhitelist(set.Names...),
			Email:      set.ACMEEmail,
			Client:     &acme.Client{DirectoryURL: m.acmeDir},
		}
		go m.prefetch(m.acm, set.Names)
	}
	if m.mode != ModeOff {
		m.ensureSelfSigned()
	}
}

// ensureSelfSigned loads or (re)generates the self-signed certificate: it is served in self-signed mode and as
// the fallback when Let's Encrypt has no certificate. m.mu must be held.
func (m *Manager) ensureSelfSigned() {
	now := m.now()
	if m.self == nil {
		certPEM, ok1 := m.st.GetKV(kvSelfCert, false)
		keyPEM, ok2 := m.st.GetKV(kvSelfKey, true)
		if ok1 && ok2 {
			m.self, _ = loadPair(certPEM, keyPEM)
		}
	}
	if m.self != nil && m.self.Leaf.NotAfter.Sub(now) > renewBefore && coversExactly(m.self.Leaf, m.set.Names) {
		return
	}
	certPEM, keyPEM, err := generateSelfSigned(m.set.Names, now)
	if err == nil {
		m.self, err = loadPair(certPEM, keyPEM)
	}
	if err != nil {
		m.event("error", "tls.error", "Could not generate a self-signed certificate: "+err.Error())
		return
	}
	_ = m.st.SetKV(kvSelfCert, certPEM, false)
	_ = m.st.SetKV(kvSelfKey, keyPEM, true)
	m.event("info", "tls.self_signed", "Generated a self-signed certificate for "+strings.Join(certNames(m.self.Leaf), ", "))
}

// prefetch asks Let's Encrypt for the certificates right away, so problems show up in Events now rather than
// on the first visit.
func (m *Manager) prefetch(acm *autocert.Manager, names []string) {
	for _, n := range names {
		// autocert applies its own 5-minute timeout. The hello asks for an ECDSA certificate, like browsers do.
		_, err := acm.GetCertificate(&tls.ClientHelloInfo{
			ServerName:        n,
			SignatureSchemes:  []tls.SignatureScheme{tls.ECDSAWithP256AndSHA256},
			SupportedCurves:   []tls.CurveID{tls.CurveP256},
			CipherSuites:      []uint16{tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256},
			SupportedVersions: []uint16{tls.VersionTLS13, tls.VersionTLS12},
		})
		if err != nil {
			m.acmeFailed(n, err)
		} else {
			m.event("info", "tls.acme", "Let's Encrypt certificate ready for "+n)
		}
	}
}

// acmeFailed logs a Let's Encrypt error, at most every 10 minutes per name.
func (m *Manager) acmeFailed(name string, err error) {
	m.mu.Lock()
	last := m.acmeErrAt[name]
	logIt := m.now().Sub(last) > 10*time.Minute
	if logIt {
		m.acmeErrAt[name] = m.now()
	}
	m.mu.Unlock()
	if logIt {
		m.event("error", "tls.acme_failed", fmt.Sprintf("Let's Encrypt certificate for %s failed (serving the self-signed one meanwhile): %v", name, err))
	}
}

func isChallenge(hello *tls.ClientHelloInfo) bool {
	return len(hello.SupportedProtos) == 1 && hello.SupportedProtos[0] == acme.ALPNProto
}

func (m *Manager) getCertificate(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	m.mu.RLock()
	mode, acm, custom := m.mode, m.acm, m.custom
	m.mu.RUnlock()
	switch mode {
	case ModeCustom:
		return custom, nil
	case ModeACME:
		if isChallenge(hello) {
			return acm.GetCertificate(hello)
		}
		if hello.ServerName != "" && slices.Contains(m.namesSnapshot(), strings.ToLower(hello.ServerName)) {
			c, err := acm.GetCertificate(hello)
			if err == nil {
				return c, nil
			}
			m.acmeFailed(hello.ServerName, err)
		}
	}
	return m.selfSigned(), nil
}

// errNoTLS fails an SMTP handshake: TLS is off, or the client asked for an ACME challenge certificate.
var errNoTLS = errors.New("no certificate for this connection")

// smtpCertificate picks the certificate for an SMTP connection: the one the admin UI serves. It never answers
// a TLS-ALPN-01 challenge (that is only for the HTTPS port), and only asks Let's Encrypt for names from the
// HTTPS settings. SMTP clients often send no SNI; they get the certificate for the first name.
func (m *Manager) smtpCertificate(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	if slices.Contains(hello.SupportedProtos, acme.ALPNProto) {
		return nil, errNoTLS
	}
	m.mu.RLock()
	mode, acm, custom, names := m.mode, m.acm, m.custom, m.set.Names
	m.mu.RUnlock()
	switch mode {
	case ModeOff:
		return nil, errNoTLS
	case ModeCustom:
		return custom, nil
	case ModeACME:
		name := strings.ToLower(hello.ServerName)
		if !slices.Contains(names, name) && len(names) > 0 {
			name = names[0]
		}
		if slices.Contains(names, name) {
			h := *hello
			h.ServerName = name
			c, err := acm.GetCertificate(&h)
			if err == nil {
				return c, nil
			}
			m.acmeFailed(name, err)
		}
	}
	return m.selfSigned(), nil
}

// SMTPConfig is the TLS configuration for STARTTLS and SMTPS: the admin UI's certificate, without the
// ACME challenge or HTTP protocols. Check Enabled before offering TLS; while HTTPS is off every handshake fails.
func (m *Manager) SMTPConfig() *tls.Config { return m.smtpCfg }

func (m *Manager) namesSnapshot() []string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.set.Names
}

func (m *Manager) selfSigned() *tls.Certificate {
	m.mu.RLock()
	c := m.self
	m.mu.RUnlock()
	if c != nil && c.Leaf.NotAfter.Sub(m.now()) > renewBefore {
		return c
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.ensureSelfSigned()
	return m.self
}

// Enabled reports whether new connections use TLS.
func (m *Manager) Enabled() bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.mode != ModeOff
}

// HSTS reports whether to send Strict-Transport-Security: only with a Let's Encrypt certificate, because
// browsers then refuse to bypass certificate warnings for the name, and a self-signed or internal certificate
// would lock people out.
func (m *Manager) HSTS() bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.mode == ModeACME && !m.set.ACMEStaging
}

// Listener wraps the admin UI listener: each new connection is TLS or plain depending on the mode at the time.
func (m *Manager) Listener(inner net.Listener) net.Listener { return &listener{Listener: inner, m: m} }

type listener struct {
	net.Listener
	m *Manager
}

func (l *listener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil || !l.m.Enabled() {
		return c, err
	}
	return tls.Server(c, l.m.cfg), nil
}

func certNames(leaf *x509.Certificate) []string {
	out := slices.Clone(leaf.DNSNames)
	for _, ip := range leaf.IPAddresses {
		out = append(out, ip.String())
	}
	return out
}

func info(source string, c *tls.Certificate) *CertInfo {
	if c == nil || c.Leaf == nil {
		return nil
	}
	l := c.Leaf
	return &CertInfo{
		Source: source, Subject: l.Subject.String(), Issuer: l.Issuer.String(), Names: certNames(l), KeyType: keyType(l),
		NotBefore: l.NotBefore.UnixMilli(), NotAfter: l.NotAfter.UnixMilli(), SelfSigned: isSelfSigned(l),
	}
}

// Status is what the HTTPS page shows.
func (m *Manager) Status() Status {
	m.mu.RLock()
	set, mode, self, custom, acm := m.set, m.mode, m.self, m.custom, m.acm
	m.mu.RUnlock()
	st := Status{Settings: set, Uploaded: info("uploaded", custom)}
	if m.pinned != "" {
		st.Mode = m.pinned
		st.PinnedBy = "ADMIN_TLS"
	}
	switch mode {
	case ModeCustom:
		st.Certificate = info("uploaded", custom)
	case ModeACME:
		if len(set.Names) > 0 {
			if c := cachedACME(acm, set.Names[0]); c != nil {
				st.Certificate = info("letsencrypt", c)
			}
		}
		if st.Certificate == nil {
			st.Certificate = info("self-signed fallback", self)
		}
	case ModeSelfSigned:
		st.Certificate = info("self-signed", self)
	}
	return st
}

// cachedACME returns the stored Let's Encrypt certificate for name without contacting the CA.
func cachedACME(acm *autocert.Manager, name string) *tls.Certificate {
	if acm == nil {
		return nil
	}
	data, err := acm.Cache.Get(context.Background(), name)
	if err != nil {
		return nil
	}
	// autocert stores the private key followed by the certificate chain, all PEM.
	c, err := tls.X509KeyPair(data, data)
	if err != nil {
		return nil
	}
	if c.Leaf == nil {
		if c.Leaf, err = x509.ParseCertificate(c.Certificate[0]); err != nil {
			return nil
		}
	}
	return &c
}

var dnsNameRe = regexp.MustCompile(`^(?i)[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$`)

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

// Apply validates and saves a change from the HTTPS page and switches to it. It returns warnings to show.
func (m *Manager) Apply(u Update) ([]string, error) {
	if m.pinned != "" {
		return nil, &UserError{Message: "HTTPS is set by ADMIN_TLS in the environment. Remove it to change HTTPS here."}
	}
	names, errs := cleanNames(u.Names)
	email := strings.TrimSpace(u.ACMEEmail)
	var pair *tls.Certificate
	var warnings []string
	switch u.Mode {
	case ModeOff, ModeSelfSigned:
	case ModeCustom:
		if strings.TrimSpace(u.CertPEM) != "" || strings.TrimSpace(u.KeyPEM) != "" {
			var err error
			if pair, warnings, err = checkUpload(u.CertPEM, u.KeyPEM, names, m.now()); err != nil {
				errs = append(errs, err.Error())
			}
		} else {
			// Keep the stored certificate, re-checked against the (possibly changed) names.
			certPEM, ok1 := m.st.GetKV(kvCustomCert, false)
			keyPEM, ok2 := m.st.GetKV(kvCustomKey, true)
			if !ok1 || !ok2 {
				errs = append(errs, "Paste a certificate and its private key")
			} else {
				_, warnings, _ = checkUpload(certPEM, keyPEM, names, m.now())
			}
		}
	case ModeACME:
		if len(names) == 0 {
			errs = append(errs, "Enter the DNS name the admin UI is reached at")
		}
		for _, n := range names {
			if net.ParseIP(n) != nil || !strings.Contains(n, ".") {
				errs = append(errs, "Let's Encrypt only issues certificates for public DNS names, not "+n)
			}
		}
		if email != "" {
			if a, err := mail.ParseAddress(email); err != nil || a.Address != email {
				errs = append(errs, "Invalid email address")
			}
		}
		if !u.AcceptTerms {
			errs = append(errs, "Accept the Let's Encrypt Subscriber Agreement to use Let's Encrypt")
		}
	default:
		errs = append(errs, "Unknown HTTPS mode")
	}
	if len(errs) > 0 {
		return nil, &UserError{Message: "HTTPS settings not saved", Details: errs}
	}

	set := Settings{Mode: u.Mode, Names: names, ACMEEmail: email, ACMEStaging: u.ACMEStaging}
	if pair != nil {
		if err := m.st.SetKV(kvCustomCert, strings.TrimSpace(u.CertPEM)+"\n", false); err != nil {
			return nil, err
		}
		if err := m.st.SetKV(kvCustomKey, strings.TrimSpace(u.KeyPEM)+"\n", true); err != nil {
			return nil, err
		}
	}
	if err := m.st.SetKV(kvSettings, mustJSON(set), false); err != nil {
		return nil, err
	}
	m.mu.Lock()
	if pair != nil {
		m.custom = pair
	}
	m.acmeErrAt = map[string]time.Time{}
	m.activate(set)
	m.mu.Unlock()
	return warnings, nil
}

// Mode returns the effective mode.
func (m *Manager) Mode() string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.mode
}

// kvCache stores autocert's account key and certificates in the database, encrypted with SECRET_KEY.
type kvCache struct {
	st     *store.Store
	prefix string
}

func (c kvCache) Get(_ context.Context, key string) ([]byte, error) {
	v, ok := c.st.GetKV(c.prefix+key, true)
	if !ok {
		return nil, autocert.ErrCacheMiss
	}
	return []byte(v), nil
}

func (c kvCache) Put(_ context.Context, key string, data []byte) error {
	return c.st.SetKV(c.prefix+key, string(data), true)
}

func (c kvCache) Delete(_ context.Context, key string) error { return c.st.DeleteKV(c.prefix + key) }
