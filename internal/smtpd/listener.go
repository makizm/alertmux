// Package smtpd is the SMTP listener (SMTP_PORT, 25 by default). While the admin UI has HTTPS on, it offers
// STARTTLS with the same certificate, and optionally listens for SMTPS (implicit TLS) on SMTPS_PORT.
package smtpd

import (
	"bytes"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/netip"
	"reflect"
	"regexp"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/emersion/go-sasl"
	"github.com/emersion/go-smtp"
	"github.com/pires/go-proxyproto"

	"github.com/makizm/alertmux/internal/bus"
	"github.com/makizm/alertmux/internal/relay"
	"github.com/makizm/alertmux/internal/secrets"
	"github.com/makizm/alertmux/internal/settings"
	"github.com/makizm/alertmux/internal/store"
)

type Status struct {
	Running bool `json:"running"`
	Port    *int `json:"port"`
	// SMTPSPort is set while the SMTPS (implicit TLS) port is listening.
	SMTPSPort *int `json:"smtpsPort"`
	// TLS is true while STARTTLS is offered.
	TLS         bool    `json:"tls"`
	Error       *string `json:"error"`
	Connections int64   `json:"connections"`
	Since       *int64  `json:"since"`
}

// NormalizeIP turns an IPv4-mapped IPv6 address into plain IPv4.
func NormalizeIP(a netip.Addr) netip.Addr { return a.Unmap() }

// AllowList is nil when every address is allowed.
type AllowList []netip.Prefix

func BuildAllowList(networks []string) AllowList {
	if len(networks) == 0 {
		return nil
	}
	list := AllowList{}
	for _, n := range networks {
		if p, ok := settings.ParseCIDR(n); ok {
			list = append(list, p)
		}
	}
	return list
}

func (l AllowList) Allowed(ip string) bool {
	if l == nil {
		return true
	}
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return false
	}
	a = NormalizeIP(a).WithZone("")
	for _, p := range l {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

func remoteIP(addr net.Addr) string {
	if ta, ok := addr.(*net.TCPAddr); ok {
		if a, ok := netip.AddrFromSlice(ta.IP); ok {
			return NormalizeIP(a).String()
		}
	}
	host, _, err := net.SplitHostPort(addr.String())
	if err != nil {
		return addr.String()
	}
	return host
}

func smtpErr(code int, enh smtp.EnhancedCode, msg string) *smtp.SMTPError {
	return &smtp.SMTPError{Code: code, EnhancedCode: enh, Message: msg}
}

type lockout struct {
	n     int
	until time.Time
}

// TLSSource provides the certificate for STARTTLS and SMTPS: the admin UI's, managed by admintls.
type TLSSource interface {
	// Enabled reports whether TLS is on (the admin UI's HTTPS mode isn't off).
	Enabled() bool
	SMTPConfig() *tls.Config
}

type Listener struct {
	store     *store.Store
	relay     *relay.Relay
	bus       *bus.Bus
	tls       TLSSource
	smtpsPort int

	mu      sync.Mutex
	server  *smtp.Server
	current *settings.SMTP
	tlsOn   bool
	status  Status
	conns   atomic.Int64

	authMu       sync.Mutex
	authFailures map[string]lockout
}

// New creates the listener. tlsSrc may be nil (no TLS); smtpsPort 0 means no SMTPS port.
func New(s *store.Store, r *relay.Relay, b *bus.Bus, tlsSrc TLSSource, smtpsPort int) *Listener {
	return &Listener{store: s, relay: r, bus: b, tls: tlsSrc, smtpsPort: smtpsPort, authFailures: map[string]lockout{}}
}

func (l *Listener) Status() Status {
	l.mu.Lock()
	defer l.mu.Unlock()
	st := l.status
	st.Connections = l.conns.Load()
	return st
}

func (l *Listener) setStatus(s Status) {
	l.status = s
	if l.bus != nil {
		l.bus.Publish("status", l.statusLocked())
	}
}

func (l *Listener) statusLocked() Status {
	st := l.status
	st.Connections = l.conns.Load()
	return st
}

// Apply starts the listener, or restarts it if the SMTP settings changed since the last start or TLS was
// turned on or off (the certificate itself can change without a restart).
func (l *Listener) Apply(s settings.SMTP) {
	l.mu.Lock()
	defer l.mu.Unlock()
	tlsOn := l.tls != nil && l.tls.Enabled()
	if l.current != nil && reflect.DeepEqual(*l.current, s) && tlsOn == l.tlsOn && (l.server != nil || !s.Enabled) {
		return
	}
	l.tlsOn = tlsOn
	wasRunning := l.server != nil
	l.stopLocked()
	c := s
	c.AllowedNetworks = append([]string{}, s.AllowedNetworks...)
	l.current = &c
	if !s.Enabled {
		l.store.AddEvent("info", "smtp.stopped", "SMTP listener disabled in settings", nil)
		return
	}
	l.startLocked(c, wasRunning)
}

// listen binds port with the PROXY protocol and allowlist filter from s. The error is a message for the UI.
func (l *Listener) listen(s settings.SMTP, port int) (net.Listener, string) {
	ln, err := net.Listen("tcp", net.JoinHostPort(s.BindAddress, strconv.Itoa(port)))
	if err != nil {
		msg := err.Error()
		switch {
		case errors.Is(err, syscall.EACCES):
			msg = fmt.Sprintf("Permission denied binding port %d (ports below 1024 need root or CAP_NET_BIND_SERVICE)", port)
		case errors.Is(err, syscall.EADDRINUSE):
			msg = fmt.Sprintf("Port %d is already in use", port)
		}
		return nil, msg
	}
	inner := net.Listener(ln)
	if s.ProxyProtocol {
		inner = &proxyproto.Listener{Listener: ln, ReadHeaderTimeout: 10 * time.Second}
	}
	return newFilterListener(inner, BuildAllowList(s.AllowedNetworks), func(ip string) {
		l.store.AddEvent("warn", "smtp.denied", fmt.Sprintf("Connection from %s refused: not in allowed networks", ip), map[string]string{"ip": ip})
	}, func() { l.conns.Add(1) }), ""
}

func (l *Listener) serve(server *smtp.Server, ln net.Listener) {
	if err := server.Serve(ln); err != nil && !errors.Is(err, smtp.ErrServerClosed) && !errors.Is(err, net.ErrClosed) {
		l.store.AddEvent("error", "smtp.error", "SMTP server error: "+err.Error(), nil)
	}
}

func (l *Listener) startLocked(s settings.SMTP, restart bool) {
	addr := net.JoinHostPort(s.BindAddress, strconv.Itoa(s.Port))
	filtered, msg := l.listen(s, s.Port)
	if filtered == nil {
		port := s.Port
		l.setStatus(Status{Port: &port, Error: &msg})
		l.store.AddEvent("error", "smtp.start_failed", "SMTP listener could not start: "+msg, nil)
		return
	}

	server := smtp.NewServer(&backend{l: l, s: s})
	server.Domain = s.Hostname
	if l.tlsOn {
		server.TLSConfig = l.tls.SMTPConfig() // offers STARTTLS
	}
	// Without RequireTLSForAuth, AUTH works on plain connections too; the Settings page warns about that.
	server.AllowInsecureAuth = !s.RequireTLSForAuth
	server.MaxMessageBytes = int64(s.MaxMessageMb) * 1024 * 1024
	server.MaxRecipients = s.MaxRecipients
	server.ReadTimeout = 120 * time.Second
	server.WriteTimeout = 120 * time.Second
	server.ErrorLog = log.New(io.Discard, "", 0)
	go l.serve(server, filtered)
	l.server = server
	l.conns.Store(0)
	port, since := s.Port, time.Now().UnixMilli()
	st := Status{Running: true, Port: &port, Since: &since, TLS: l.tlsOn}

	// SMTPS: the same server, behind a TLS listener. go-smtp treats its connections as TLS from the start.
	var smtpsAddr string
	if l.tlsOn && l.smtpsPort > 0 {
		if ln, msg := l.listen(s, l.smtpsPort); ln == nil {
			l.store.AddEvent("error", "smtp.start_failed", "SMTPS port could not start: "+msg, nil)
		} else {
			go l.serve(server, tls.NewListener(ln, l.tls.SMTPConfig()))
			sp := l.smtpsPort
			st.SMTPSPort = &sp
			smtpsAddr = net.JoinHostPort(s.BindAddress, strconv.Itoa(sp))
		}
	}
	l.setStatus(st)

	typ := "smtp.started"
	if restart {
		typ = "smtp.restarted"
	}
	extra := ""
	if l.tlsOn {
		extra += " (STARTTLS)"
	}
	if smtpsAddr != "" {
		extra += ", SMTPS on " + smtpsAddr
	}
	if s.RequireAuth {
		extra += " (AUTH required)"
	}
	if s.RequireTLSForAuth {
		extra += " (AUTH only over TLS)"
	}
	if s.ProxyProtocol {
		extra += " (PROXY protocol)"
	}
	l.store.AddEvent("info", typ, fmt.Sprintf("SMTP listener on %s%s", addr, extra), nil)
	if s.RequireTLSForAuth && !l.tlsOn {
		l.store.AddEvent("warn", "smtp.no_tls", "AUTH is only accepted over TLS, but HTTPS is off, so SMTP has no certificate and AUTH is unavailable. Turn HTTPS on to offer STARTTLS.", nil)
	}
}

// Stop closes the listener and every open SMTP connection.
func (l *Listener) Stop() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.stopLocked()
}

func (l *Listener) stopLocked() {
	if l.server == nil {
		return
	}
	_ = l.server.Close()
	l.server = nil
	st := l.status
	st.Running, st.Since, st.SMTPSPort, st.TLS = false, nil, nil, false
	l.setStatus(st)
}

// ---- connection filter ----

// filterListener refuses clients outside the allowlist with a 554 before the SMTP greeting, and counts
// connections. The address check runs per connection so a slow PROXY header can't hold up others.
type filterListener struct {
	net.Listener
	allow   AllowList
	denied  func(ip string)
	counted func()
	ch      chan net.Conn
	errCh   chan error
	once    sync.Once
	done    chan struct{}
}

func newFilterListener(inner net.Listener, allow AllowList, denied func(string), counted func()) *filterListener {
	f := &filterListener{Listener: inner, allow: allow, denied: denied, counted: counted,
		ch: make(chan net.Conn), errCh: make(chan error, 1), done: make(chan struct{})}
	go f.loop()
	return f
}

func (f *filterListener) loop() {
	for {
		c, err := f.Listener.Accept()
		if err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				continue
			}
			if errors.Is(err, proxyproto.ErrInvalidUpstream) {
				continue
			}
			select {
			case f.errCh <- err:
			case <-f.done:
			}
			return
		}
		go func(c net.Conn) {
			ip := remoteIP(c.RemoteAddr()) // with PROXY protocol, this reads the header
			if !f.allow.Allowed(ip) {
				f.denied(ip)
				_ = c.SetWriteDeadline(time.Now().Add(5 * time.Second))
				_, _ = io.WriteString(c, "554 5.7.1 Your address is not allowed to use this relay\r\n")
				c.Close()
				return
			}
			f.counted()
			select {
			case f.ch <- c:
			case <-f.done:
				c.Close()
			}
		}(c)
	}
}

func (f *filterListener) Accept() (net.Conn, error) {
	select {
	case c := <-f.ch:
		return c, nil
	case err := <-f.errCh:
		return nil, err
	case <-f.done:
		return nil, net.ErrClosed
	}
}

func (f *filterListener) Close() error {
	f.once.Do(func() { close(f.done) })
	return f.Listener.Close()
}

// ---- SMTP session ----

type backend struct {
	l *Listener
	s settings.SMTP
}

func (b *backend) NewSession(c *smtp.Conn) (smtp.Session, error) {
	return &session{b: b, conn: c, ip: remoteIP(c.Conn().RemoteAddr())}, nil
}

var rcptRe = regexp.MustCompile(`^[^@\s]+@[^@\s]+$`)

type session struct {
	b        *backend
	conn     *smtp.Conn
	ip       string
	user     *string
	mailFrom string
	rcptTo   []string
}

func (s *session) AuthMechanisms() []string { return []string{sasl.Plain, sasl.Login} }

func (s *session) Auth(mech string) (sasl.Server, error) {
	check := func(username, password string) error { return s.authenticate(username, password) }
	switch mech {
	case sasl.Plain:
		return sasl.NewPlainServer(func(identity, username, password string) error {
			if identity != "" && identity != username {
				return smtpErr(535, smtp.EnhancedCode{5, 7, 8}, "Authentication credentials invalid")
			}
			return check(username, password)
		}), nil
	case sasl.Login:
		return &loginServer{authenticate: check}, nil
	}
	return nil, smtp.ErrAuthUnknownMechanism
}

func (s *session) authenticate(username, password string) error {
	l := s.b.l
	l.authMu.Lock()
	lock, locked := l.authFailures[s.ip]
	if locked && lock.until.After(time.Now()) && lock.n >= 5 {
		l.authMu.Unlock()
		return smtpErr(454, smtp.EnhancedCode{4, 7, 0}, "Too many failed logins, try later")
	}
	l.authMu.Unlock()

	if id, hash, ok := l.store.RelayUserHash(username); ok && secrets.VerifyPassword(password, hash) {
		l.authMu.Lock()
		delete(l.authFailures, s.ip)
		l.authMu.Unlock()
		l.store.TouchRelayUser(id)
		u := username
		s.user = &u
		return nil
	}
	l.authMu.Lock()
	n := 1
	if locked && lock.until.After(time.Now()) {
		n = lock.n + 1
	}
	l.authFailures[s.ip] = lockout{n: n, until: time.Now().Add(15 * time.Minute)}
	l.authMu.Unlock()
	l.store.AddEvent("warn", "smtp.auth_failed", fmt.Sprintf("SMTP AUTH failed for %q from %s", username, s.ip), map[string]string{"ip": s.ip})
	return smtpErr(535, smtp.EnhancedCode{5, 7, 8}, "Authentication credentials invalid")
}

func (s *session) Mail(from string, _ *smtp.MailOptions) error {
	if s.b.s.RequireAuth && s.user == nil {
		return smtpErr(530, smtp.EnhancedCode{5, 7, 0}, "Authentication required")
	}
	s.mailFrom = from
	return nil
}

func (s *session) Rcpt(to string, _ *smtp.RcptOptions) error {
	if len(s.rcptTo) >= s.b.s.MaxRecipients {
		return smtpErr(452, smtp.EnhancedCode{4, 5, 3}, "Too many recipients")
	}
	if !rcptRe.MatchString(to) {
		return smtpErr(553, smtp.EnhancedCode{5, 1, 3}, "Invalid recipient address")
	}
	s.rcptTo = append(s.rcptTo, to)
	return nil
}

func (s *session) Data(r io.Reader) error {
	var buf bytes.Buffer
	if _, err := buf.ReadFrom(r); err != nil {
		if errors.Is(err, smtp.ErrDataTooLarge) {
			return smtpErr(552, smtp.EnhancedCode{5, 3, 4}, fmt.Sprintf("Message exceeds the %d MB limit", s.b.s.MaxMessageMb))
		}
		return err
	}
	res, err := s.b.l.relay.Accept(relay.Incoming{
		ClientIP: s.ip, Helo: s.conn.Hostname(), AuthUser: s.user, MailFrom: s.mailFrom,
		RcptTo: append([]string{}, s.rcptTo...), Raw: buf.Bytes(),
	})
	if err != nil {
		log.Printf("[smtp] accept failed: %v", err)
		return smtpErr(451, smtp.EnhancedCode{4, 3, 0}, "Local error, try again later")
	}
	// go-smtp answers a nil error with a fixed "250 OK: queued"; a 250 SMTPError carries the queue id instead.
	enh, msg := splitEnhanced(res.Message)
	return smtpErr(res.Code, enh, msg)
}

// splitEnhanced separates a leading enhanced status code ("5.7.1 text") from the reply text.
func splitEnhanced(m string) (smtp.EnhancedCode, string) {
	var a, b, c int
	if n, _ := fmt.Sscanf(m, "%d.%d.%d ", &a, &b, &c); n == 3 {
		if i := bytes.IndexByte([]byte(m), ' '); i > 0 {
			return smtp.EnhancedCode{a, b, c}, m[i+1:]
		}
	}
	return smtp.NoEnhancedCode, m
}

func (s *session) Reset() {
	s.mailFrom = ""
	s.rcptTo = nil
}

func (s *session) Logout() error { return nil }

// loginServer is the server side of AUTH LOGIN (go-sasl only ships the client).
type loginServer struct {
	authenticate func(username, password string) error
	username     string
	step         int
}

func (a *loginServer) Next(response []byte) (challenge []byte, done bool, err error) {
	switch a.step {
	case 0:
		a.step = 1
		if len(response) > 0 { // initial response carries the username
			a.username = string(response)
			a.step = 2
			return []byte("Password:"), false, nil
		}
		return []byte("Username:"), false, nil
	case 1:
		a.username = string(response)
		a.step = 2
		return []byte("Password:"), false, nil
	case 2:
		a.step = 3
		return nil, true, a.authenticate(a.username, string(response))
	}
	return nil, true, sasl.ErrUnexpectedClientResponse
}
