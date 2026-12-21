// Package admintls serves the admin UI over HTTPS on its usual port, with a generated self-signed
// certificate (the default) or one you upload. The certificate is chosen in the UI and switches without a
// restart. HTTPS is turned off only by HTTPS=off in the environment, for running behind a reverse proxy
// that handles HTTPS; HTTPS=self-signed is the way back in after a bad uploaded certificate. The SMTP
// listener serves the same certificate for STARTTLS and SMTPS whatever the mode (see SMTPConfig).
//
// There is no ACME (Let's Encrypt) support: Alertmux is self-hosted for internal use, where Let's Encrypt's
// HTTP and TLS checks can't reach it. DNS-01 could, and can be added if there is demand.
package admintls

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"net"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/makizm/alertmux/internal/store"
)

const (
	// ModeOff (plain HTTP) is only ever set by the HTTPS environment variable, never stored.
	ModeOff        = "off"
	ModeSelfSigned = "self-signed"
	ModeCustom     = "custom"
)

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
	// and an uploaded certificate is checked against them.
	Names []string `json:"names"`
}

// Update is a change from the HTTPS page. CertPEM and KeyPEM replace the uploaded certificate; leave them
// empty to keep the current one.
type Update struct {
	Settings
	CertPEM string `json:"certPem"`
	KeyPEM  string `json:"keyPem"`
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
	// PinnedBy is "HTTPS" when the HTTPS environment variable sets the mode, which the UI then can't change.
	PinnedBy string `json:"pinnedBy,omitempty"`
	// Certificate is the one being served, if any.
	Certificate *CertInfo `json:"certificate"`
	// Uploaded is the stored uploaded certificate, kept while another mode is active.
	Uploaded *CertInfo `json:"uploaded"`
	// CertMode is the certificate chosen on the page (self-signed or custom), also while HTTPS=off.
	CertMode string `json:"certMode"`
	// SMTPCertificate is the one STARTTLS and SMTPS serve: the admin UI's, or with HTTPS=off the one it would use.
	SMTPCertificate *CertInfo `json:"smtpCertificate"`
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

	mu     sync.RWMutex
	set    Settings // stored settings (the UI's view)
	mode   string   // effective mode: set.Mode unless pinned
	self   *tls.Certificate
	custom *tls.Certificate

	cfg     *tls.Config
	smtpCfg *tls.Config
}

// New loads the stored settings. A database without them gets self-signed, which is then stored. pinned
// (HTTPS) overrides the stored mode while it is set.
func New(st *store.Store, pinned string) (*Manager, error) {
	m := &Manager{st: st, pinned: pinned, now: time.Now}
	m.cfg = &tls.Config{
		MinVersion:     tls.VersionTLS12,
		NextProtos:     []string{"h2", "http/1.1"},
		GetCertificate: m.getCertificate,
	}
	m.smtpCfg = &tls.Config{
		MinVersion:     tls.VersionTLS12,
		GetCertificate: m.smtpCertificate,
	}
	set := Settings{Mode: ModeSelfSigned, Names: []string{}}
	if raw, ok := st.GetKV(kvSettings, false); ok {
		_ = json.Unmarshal([]byte(raw), &set)
	} else if err := st.SetKV(kvSettings, mustJSON(set), false); err != nil {
		return nil, err
	}
	if set.Names == nil {
		set.Names = []string{}
	}
	if set.Mode == ModeOff {
		// Stored by a pre-release build whose HTTPS page could turn HTTPS off. Only HTTPS does that now.
		set.Mode = ModeSelfSigned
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
// admin UI stays reachable over HTTPS.
func (m *Manager) activate(set Settings) {
	m.set = set
	m.mode = set.Mode
	if m.pinned != "" {
		m.mode = m.pinned
	}
	switch m.mode {
	case ModeOff:
		if m.pinned == "" {
			m.mode = ModeSelfSigned
		}
	case ModeSelfSigned:
	case ModeCustom:
		if m.custom == nil {
			m.event("error", "tls.error", "No usable uploaded certificate is stored. Serving a self-signed certificate instead.")
			m.mode = ModeSelfSigned
		}
	default:
		m.event("error", "tls.error", "Unknown HTTPS mode "+m.mode+". Serving a self-signed certificate instead.")
		m.mode = ModeSelfSigned
	}
	// Also with HTTPS=off: SMTP's STARTTLS uses the self-signed certificate then.
	m.ensureSelfSigned()
}

// ensureSelfSigned loads or (re)generates the self-signed certificate, which is served in self-signed mode and
// whenever the uploaded certificate can't be used. m.mu must be held.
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

func (m *Manager) getCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	m.mu.RLock()
	mode, custom := m.mode, m.custom
	m.mu.RUnlock()
	if mode == ModeCustom {
		return custom, nil
	}
	return m.selfSigned(), nil
}

// smtpCertificate picks the certificate for an SMTP connection: the one the admin UI serves. With HTTPS=off
// (the admin UI behind a reverse proxy) SMTP still has TLS: the uploaded certificate if the HTTPS page is set
// to it, otherwise the self-signed one.
func (m *Manager) smtpCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	m.mu.RLock()
	mode, custom := m.mode, m.custom
	if mode == ModeOff {
		mode = m.set.Mode
	}
	m.mu.RUnlock()
	if mode == ModeCustom && custom != nil {
		return custom, nil
	}
	return m.selfSigned(), nil
}

// SMTPConfig is the TLS configuration for STARTTLS and SMTPS: the admin UI's certificate, without the HTTP
// protocols. Unlike the admin UI, it never turns TLS off.
func (m *Manager) SMTPConfig() *tls.Config { return m.smtpCfg }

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
	set, mode, self, custom := m.set, m.mode, m.self, m.custom
	m.mu.RUnlock()
	st := Status{Settings: set, Uploaded: info("uploaded", custom), CertMode: set.Mode}
	if m.pinned != "" {
		st.Mode = m.pinned
		st.PinnedBy = "HTTPS"
	}
	switch mode {
	case ModeCustom:
		st.Certificate = info("uploaded", custom)
	case ModeSelfSigned:
		st.Certificate = info("self-signed", self)
	}
	st.SMTPCertificate = st.Certificate
	if mode == ModeOff {
		if set.Mode == ModeCustom && custom != nil {
			st.SMTPCertificate = info("uploaded", custom)
		} else {
			st.SMTPCertificate = info("self-signed", self)
		}
	}
	return st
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
	// With HTTPS=off the certificate can still be chosen: STARTTLS and SMTPS use it.
	if m.pinned == ModeSelfSigned {
		return nil, &UserError{Message: "The HTTPS environment variable is set (HTTPS=self-signed), which overrides this page. Remove it and restart to choose the certificate here."}
	}
	names, errs := cleanNames(u.Names)
	var pair *tls.Certificate
	var warnings []string
	switch u.Mode {
	case ModeOff:
		errs = append(errs, "HTTPS can only be turned off with HTTPS=off in the container's environment, for running behind a reverse proxy that handles HTTPS")
	case ModeSelfSigned:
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
	default:
		errs = append(errs, "Unknown HTTPS mode")
	}
	if len(errs) > 0 {
		return nil, &UserError{Message: "HTTPS settings not saved", Details: errs}
	}

	set := Settings{Mode: u.Mode, Names: names}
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
