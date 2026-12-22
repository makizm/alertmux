// Package smtpd runs the three SMTP listeners, each switched on in the UI:
//
//   - relay, SMTP_PORT (25): plain SMTP for devices, STARTTLS optional, never AUTH; the allowlist decides who
//     may relay.
//   - submission, 587: STARTTLS required before MAIL and AUTH.
//   - SMTPS, 465: TLS from the first byte.
//
// So a login never crosses the network unencrypted. TLS uses the admin UI's certificate, also when the admin UI
// itself runs with HTTPS=off. The allowlist applies on all three.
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
	"slices"
	"strconv"
	"strings"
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
	// Running is true while at least one port is listening.
	Running bool `json:"running"`
	// Port is the relay port (25) while it listens, or the one that failed (with Error).
	Port *int `json:"port"`
	// SubmissionPort and SMTPSPort are set while those ports listen.
	SubmissionPort *int    `json:"submissionPort"`
	SMTPSPort      *int    `json:"smtpsPort"`
	Error          *string `json:"error"`
	Connections    int64   `json:"connections"`
	Since          *int64  `json:"since"`
	// Ports has the state of each of the three listeners, also those that are off.
	Ports []PortStatus `json:"ports"`
}

// PortState is what one listener is doing.
type PortState string

const (
	PortListening PortState = "listening"
	PortDisabled  PortState = "disabled"
	PortFailed    PortState = "failed"
	PortStopped   PortState = "stopped"
)

// PortStatus is the state of one listener. Detail is why it isn't listening: the error when it failed,
// otherwise what follows its name in the UI ("is disabled in settings").
type PortStatus struct {
	Name   string    `json:"name"`
	Port   int       `json:"port"`
	State  PortState `json:"state"`
	Detail string    `json:"detail"`
}

// NormalizeIP turns an IPv4-mapped IPv6 address into plain IPv4.
func NormalizeIP(a netip.Addr) netip.Addr { return a.Unmap() }

// AllowList holds the client networks allowed to connect. An empty list allows no one; 0.0.0.0/0 and ::/0
// allow everyone.
type AllowList []netip.Prefix

func BuildAllowList(networks []string) AllowList {
	list := AllowList{}
	for _, n := range networks {
		if p, ok := settings.ParseCIDR(n); ok {
			list = append(list, p)
		}
	}
	return list
}

func (l AllowList) Allowed(ip string) bool {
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
	SMTPConfig() *tls.Config
}

// Bind is where the listeners bind: Host is SMTP_HOST, for all three ports; Submission and SMTPS are the ports
// inside the container, 587 and 465. The relay port is SMTP_PORT, in the settings. Port 0 picks a free port
// (tests).
type Bind struct {
	Host              string
	Submission, SMTPS int
}

// kind is what a port is for.
type kind int

const (
	kindRelay kind = iota
	kindSubmission
	kindSMTPS
)

type Listener struct {
	store *store.Store
	relay *relay.Relay
	bus   *bus.Bus
	tls   TLSSource
	bind  Bind

	mu      sync.Mutex
	servers []*smtp.Server
	current *settings.SMTP
	status  Status
	conns   atomic.Int64

	authMu       sync.Mutex
	authFailures map[string]lockout
}

// New creates the listener. tlsSrc may be nil: then only the relay port runs, without STARTTLS.
func New(s *store.Store, r *relay.Relay, b *bus.Bus, tlsSrc TLSSource, bind Bind) *Listener {
	return &Listener{store: s, relay: r, bus: b, tls: tlsSrc, bind: bind, authFailures: map[string]lockout{}}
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

// Apply starts the listener, or restarts it if the SMTP settings changed since the last start. A new
// certificate applies to new connections without a restart.
func (l *Listener) Apply(s settings.SMTP) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.current != nil && reflect.DeepEqual(*l.current, s) && l.servers != nil {
		return
	}
	wasRunning := l.servers != nil
	if l.current != nil {
		l.logModes(*l.current, s)
	}
	l.stopLocked()
	c := s
	c.AllowedNetworks = append([]string{}, s.AllowedNetworks...)
	l.current = &c
	l.startLocked(c, wasRunning)
}

// logModes adds an event for each port switched on or off, and for the login requirement.
func (l *Listener) logModes(old, cur settings.SMTP) {
	for _, m := range []struct {
		name     string
		was, now bool
	}{
		{"Relay port (25)", old.RelayEnabled, cur.RelayEnabled},
		{"Submission port (587)", old.SubmissionEnabled, cur.SubmissionEnabled},
		{"SMTPS port (465)", old.SMTPSEnabled, cur.SMTPSEnabled},
		{"Require login on 587 and 465", old.RequireLogin, cur.RequireLogin},
	} {
		if m.was != m.now {
			state := "off"
			if m.now {
				state = "on"
			}
			l.store.AddEvent("info", "smtp.mode_changed", m.name+" turned "+state, nil)
		}
	}
}

// listen binds port with the PROXY protocol and allowlist filter from s. The error is a message for the UI.
func (l *Listener) listen(s settings.SMTP, port int) (net.Listener, string) {
	ln, err := net.Listen("tcp", net.JoinHostPort(l.bind.Host, strconv.Itoa(port)))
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
		// REQUIRE: a connection that does not open with a PROXY header is dropped, so a device that reaches the
		// relay directly cannot pass the allowlist as the load balancer.
		inner = &proxyproto.Listener{Listener: ln, ConnPolicy: requireProxyHeader, ReadHeaderTimeout: 10 * time.Second}
	}
	return newFilterListener(inner, BuildAllowList(s.AllowedNetworks), func(ip string) {
		l.store.AddEvent("warn", "smtp.denied", fmt.Sprintf("Connection from %s refused: not in allowed networks", ip), map[string]string{"ip": ip})
	}, func() { l.conns.Add(1) }), ""
}

func requireProxyHeader(proxyproto.ConnPolicyOptions) (proxyproto.Policy, error) {
	return proxyproto.REQUIRE, nil
}

func (l *Listener) serve(server *smtp.Server, ln net.Listener, name string) {
	if err := server.Serve(ln); err != nil && !errors.Is(err, smtp.ErrServerClosed) && !errors.Is(err, net.ErrClosed) {
		l.store.AddEvent("error", "smtp.error", "SMTP server error: "+err.Error(), nil)
		l.serveFailed(server, name, err)
	}
}

// serveFailed marks a listener that stopped by itself as failed, unless a restart has already replaced it.
func (l *Listener) serveFailed(server *smtp.Server, name string, err error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if !slices.Contains(l.servers, server) {
		return
	}
	st := l.status
	st.Ports = slices.Clone(st.Ports) // earlier Status results share the slice
	st.Running = false
	for i := range st.Ports {
		p := &st.Ports[i]
		if p.Name == name {
			p.State, p.Detail = PortFailed, err.Error()
		}
		st.Running = st.Running || p.State == PortListening
	}
	l.setStatus(st)
}

func (l *Listener) newServer(s settings.SMTP, k kind) *smtp.Server {
	server := smtp.NewServer(&backend{l: l, s: s, kind: k})
	server.Domain = s.Hostname
	// The session decides where AUTH is offered (never on the relay port, on submission only after STARTTLS),
	// and answers AUTH elsewhere with a reply that says where to log in.
	server.AllowInsecureAuth = true
	server.MaxMessageBytes = int64(s.MaxMessageMb) * 1024 * 1024
	server.MaxRecipients = s.MaxRecipients
	server.ReadTimeout = 120 * time.Second
	server.WriteTimeout = 120 * time.Second
	server.ErrorLog = log.New(io.Discard, "", 0)
	return server
}

func (l *Listener) startLocked(s settings.SMTP, restart bool) {
	hasTLS := l.tls != nil
	var st Status
	var parts, failed []string
	for _, p := range []struct {
		k    kind
		name string
		on   bool
		port int
		tags string // as labelled in Settings
		dst  **int
	}{
		{kindRelay, "SMTP", s.RelayEnabled, s.Port, "Plain, STARTTLS", &st.Port},
		{kindSubmission, "STARTTLS", s.SubmissionEnabled, l.bind.Submission, "STARTTLS, User Auth", &st.SubmissionPort},
		{kindSMTPS, "SMTPS", s.SMTPSEnabled, l.bind.SMTPS, "SMTPS, User Auth", &st.SMTPSPort},
	} {
		ps := PortStatus{Name: p.name, Port: p.port}
		if !p.on {
			ps.State, ps.Detail = PortDisabled, "is disabled in settings"
			st.Ports = append(st.Ports, ps)
			continue
		}
		if p.k != kindRelay && !hasTLS {
			ps.State, ps.Detail = PortDisabled, "needs a TLS certificate"
			st.Ports = append(st.Ports, ps)
			continue
		}
		ln, msg := l.listen(s, p.port)
		if ln == nil {
			port := p.port
			*p.dst = &port
			if st.Error == nil {
				st.Error = &msg
			}
			ps.State, ps.Detail = PortFailed, msg
			st.Ports = append(st.Ports, ps)
			failed = append(failed, fmt.Sprintf("port %d (%s): %s", p.port, p.tags, msg))
			continue
		}
		server := l.newServer(s, p.k)
		switch {
		case p.k == kindSMTPS:
			ln = tls.NewListener(ln, l.tls.SMTPConfig()) // go-smtp treats these connections as TLS from the start
		case hasTLS:
			server.TLSConfig = l.tls.SMTPConfig() // offers STARTTLS
		}
		l.servers = append(l.servers, server)
		go l.serve(server, ln, p.name)
		port := ln.Addr().(*net.TCPAddr).Port
		*p.dst = &port
		ps.Port, ps.State = port, PortListening
		st.Ports = append(st.Ports, ps)
		parts = append(parts, fmt.Sprintf("%s (%s)", net.JoinHostPort(l.bind.Host, strconv.Itoa(port)), p.tags))
	}

	l.conns.Store(0)
	if len(l.servers) > 0 {
		since := time.Now().UnixMilli()
		st.Running, st.Since = true, &since
	}
	l.setStatus(st)
	for _, f := range failed {
		l.store.AddEvent("error", "smtp.start_failed", "SMTP listener could not start: "+f, nil)
	}
	if len(parts) == 0 {
		return
	}
	typ := "smtp.started"
	if restart {
		typ = "smtp.restarted"
	}
	extra := ""
	if s.RequireLogin {
		extra += " (login required on 587 and 465)"
	}
	if s.ProxyProtocol {
		extra += " (PROXY protocol)"
	}
	l.store.AddEvent("info", typ, "SMTP listening on "+strings.Join(parts, ", ")+extra, nil)
}

// Stop closes the listener and every open SMTP connection.
func (l *Listener) Stop() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.stopLocked()
}

func (l *Listener) stopLocked() {
	if l.servers == nil {
		return
	}
	for _, server := range l.servers {
		_ = server.Close()
	}
	l.servers = nil
	st := l.status
	st.Running, st.Since, st.SubmissionPort, st.SMTPSPort = false, nil, nil, nil
	st.Ports = slices.Clone(st.Ports)
	for i := range st.Ports {
		if p := &st.Ports[i]; p.State == PortListening {
			p.State, p.Detail = PortStopped, "is stopped"
		}
	}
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
	l    *Listener
	s    settings.SMTP
	kind kind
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

func (s *session) isTLS() bool {
	_, ok := s.conn.TLSConnectionState()
	return ok
}

// needsStartTLS is true on the submission port before STARTTLS.
func (s *session) needsStartTLS() bool { return s.b.kind == kindSubmission && !s.isTLS() }

var (
	errStartTLSFirst = smtpErr(530, smtp.EnhancedCode{5, 7, 0}, "Must issue a STARTTLS command first")
	errNoAuthOnRelay = smtpErr(503, smtp.EnhancedCode{5, 5, 1}, "AUTH is not available on this port. Log in on port 587 (STARTTLS) or 465 (SMTPS)")
)

// AuthMechanisms is empty, so EHLO doesn't offer AUTH, on the relay port and on submission before STARTTLS.
func (s *session) AuthMechanisms() []string {
	if s.b.kind == kindRelay || s.needsStartTLS() {
		return nil
	}
	return []string{sasl.Plain, sasl.Login}
}

func (s *session) Auth(mech string) (sasl.Server, error) {
	if s.b.kind == kindRelay {
		return nil, errNoAuthOnRelay
	}
	if s.needsStartTLS() {
		return nil, errStartTLSFirst
	}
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
	if s.needsStartTLS() {
		return errStartTLSFirst
	}
	if s.b.kind != kindRelay && s.b.s.RequireLogin && s.user == nil {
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
