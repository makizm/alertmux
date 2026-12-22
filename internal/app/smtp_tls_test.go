package app

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/smtp"
	"strings"
	"testing"
	"time"

	"github.com/makizm/alertmux/internal/smtpd"
	"github.com/makizm/alertmux/internal/store"
)

// smtpClient opens an SMTP session on the real listener. With implicitTLS it dials the SMTPS port.
func smtpClient(t *testing.T, port int, implicitTLS bool, cfg *tls.Config) *smtp.Client {
	t.Helper()
	addr := fmt.Sprintf("127.0.0.1:%d", port)
	var conn net.Conn
	var err error
	if implicitTLS {
		conn, err = tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", addr, cfg)
	} else {
		conn, err = net.DialTimeout("tcp", addr, 5*time.Second)
	}
	if err != nil {
		t.Fatal(err)
	}
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	c, err := smtp.NewClient(conn, "relay.lan")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	if err := c.Hello("tls.test"); err != nil {
		t.Fatal(err)
	}
	return c
}

// raw sends one command and returns the reply. net/smtp won't send AUTH the server didn't offer, so
// refusals are checked this way.
func raw(t *testing.T, c *smtp.Client, line string) (int, string) {
	t.Helper()
	id, err := c.Text.Cmd("%s", line)
	if err != nil {
		t.Fatal(err)
	}
	c.Text.StartResponse(id)
	defer c.Text.EndResponse(id)
	code, msg, _ := c.Text.ReadResponse(0)
	return code, msg
}

func authPlain(user, pass string) string {
	return "AUTH PLAIN " + base64.StdEncoding.EncodeToString([]byte("\x00"+user+"\x00"+pass))
}

// greeting reads the first line a port sends: 220, or 554 from the allowlist (written before any TLS).
func greeting(t *testing.T, port int) string {
	t.Helper()
	conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	line, _ := bufio.NewReader(conn).ReadString('\n')
	return line
}

func closed(port int) bool {
	conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), time.Second)
	if err == nil {
		conn.Close()
	}
	return err != nil
}

type portsEnv struct {
	t      *testing.T
	a      *App
	e      *httpsEnv
	scheme string
}

func (p *portsEnv) relay() int { return p.port(p.a.Listener.Status().Port, "relay") }
func (p *portsEnv) submission() int {
	return p.port(p.a.Listener.Status().SubmissionPort, "submission")
}
func (p *portsEnv) smtps() int { return p.port(p.a.Listener.Status().SMTPSPort, "SMTPS") }

func (p *portsEnv) port(v *int, name string) int {
	p.t.Helper()
	if v == nil {
		p.t.Fatalf("%s port not listening", name)
	}
	return *v
}

func (p *portsEnv) set(smtpSet map[string]any) (int, map[string]any) {
	p.t.Helper()
	res, out := p.e.do(p.scheme, "PUT", "/api/settings", map[string]any{"smtp": smtpSet})
	return res.StatusCode, out
}

func (p *portsEnv) mustSet(smtpSet map[string]any) {
	p.t.Helper()
	if code, out := p.set(smtpSet); code != 200 {
		p.t.Fatalf("PUT /api/settings %v: %d %v", smtpSet, code, out)
	}
}

func newPortsEnv(t *testing.T, httpsEnvVar string) *portsEnv {
	cfg := testConfig(t, httpsEnvVar) // SubmissionPort and SMTPSPort 0: free ports, as 587 and 465 in the container
	a, e := newHTTPSEnv(t, cfg)
	waitFor(t, 5*time.Second, func() bool { return a.Listener.Status().Running })
	scheme := "https"
	if httpsEnvVar == "off" {
		scheme = "http"
	}
	e.login(scheme)
	if res, _ := e.do(scheme, "POST", "/api/users", map[string]any{"username": "scanner", "password": "scanner-password-123"}); res.StatusCode != 200 {
		t.Fatalf("add user: %d", res.StatusCode)
	}
	pe := &portsEnv{t: t, a: a, e: e, scheme: scheme}
	pe.mustSet(map[string]any{"allowedNetworks": []string{"127.0.0.0/8"}}) // the defaults leave out loopback
	return pe
}

var tlsCfg = &tls.Config{ServerName: "relay.lan", InsecureSkipVerify: true}

// The relay (25), submission (587) and SMTPS (465) ports: all on by default, each switched without a restart.
func TestSMTPPorts(t *testing.T) {
	p := newPortsEnv(t, "")
	a, e := p.a, p.e
	auth := smtp.PlainAuth("", "scanner", "scanner-password-123", "relay.lan")

	t.Run("all three listen by default", func(t *testing.T) {
		p.t = t
		_, s := e.do("https", "GET", "/api/settings", nil)
		smtpSet, _ := s["smtp"].(map[string]any)
		if smtpSet["relayEnabled"] != true || smtpSet["submissionEnabled"] != true || smtpSet["smtpsEnabled"] != true || smtpSet["requireLogin"] != false {
			t.Fatalf("defaults %v", smtpSet)
		}
		for _, port := range []int{p.relay(), p.submission(), p.smtps()} {
			if closed(port) {
				t.Fatalf("port %d not listening", port)
			}
		}
	})

	t.Run("25: relay without login, STARTTLS optional", func(t *testing.T) {
		p.t = t
		c := smtpClient(t, p.relay(), false, nil)
		if ok, _ := c.Extension("AUTH"); ok {
			t.Fatal("AUTH offered on port 25")
		}
		if code, _ := raw(t, c, authPlain("scanner", "scanner-password-123")); code != 503 {
			t.Fatalf("AUTH on port 25: %d", code)
		}
		if ok, _ := c.Extension("STARTTLS"); !ok {
			t.Fatal("STARTTLS not offered on port 25")
		}
		if err := c.StartTLS(tlsCfg); err != nil {
			t.Fatal(err)
		}
		state, _ := c.TLSConnectionState()
		if !bytes.Equal(state.PeerCertificates[0].Raw, e.served("relay.lan").Raw) {
			t.Fatal("STARTTLS serves a different certificate than the admin UI")
		}
		if ok, _ := c.Extension("AUTH"); ok {
			t.Fatal("AUTH offered on port 25 after STARTTLS")
		}
		if code, msg := raw(t, c, authPlain("scanner", "scanner-password-123")); code != 503 || !strings.Contains(msg, "587") {
			t.Fatalf("AUTH on port 25 after STARTTLS: %d %s", code, msg)
		}
		// Plain sessions relay from an allowed network, even with login required on the other ports.
		p.mustSet(map[string]any{"requireLogin": true})
		c = smtpClient(t, p.relay(), false, nil)
		if err := c.Mail("scanner@contoso.com"); err != nil {
			t.Fatalf("MAIL on port 25: %v", err)
		}
		if err := c.Rcpt("a@contoso.com"); err != nil {
			t.Fatalf("RCPT on port 25: %v", err)
		}
		p.mustSet(map[string]any{"requireLogin": false})
	})

	t.Run("587: STARTTLS required", func(t *testing.T) {
		p.t = t
		c := smtpClient(t, p.submission(), false, nil)
		if ok, _ := c.Extension("AUTH"); ok {
			t.Fatal("AUTH offered before STARTTLS")
		}
		if err := c.Noop(); err != nil {
			t.Fatalf("NOOP before STARTTLS: %v", err)
		}
		if code, msg := raw(t, c, "MAIL FROM:<scanner@contoso.com>"); code != 530 || !strings.Contains(msg, "STARTTLS") {
			t.Fatalf("MAIL before STARTTLS: %d %s", code, msg)
		}
		if code, _ := raw(t, c, authPlain("scanner", "scanner-password-123")); code != 530 {
			t.Fatalf("AUTH before STARTTLS: %d", code)
		}
		if err := c.StartTLS(tlsCfg); err != nil {
			t.Fatal(err)
		}
		if ok, _ := c.Extension("AUTH"); !ok {
			t.Fatal("AUTH not offered after STARTTLS")
		}
		if err := c.Mail("scanner@contoso.com"); err != nil {
			t.Fatalf("MAIL after STARTTLS: %v", err)
		}

		p.mustSet(map[string]any{"requireLogin": true})
		c = smtpClient(t, p.submission(), false, nil)
		if err := c.StartTLS(tlsCfg); err != nil {
			t.Fatal(err)
		}
		if err := c.Mail("scanner@contoso.com"); err == nil || !strings.Contains(err.Error(), "530") {
			t.Fatalf("MAIL without login: %v", err)
		}
		c = smtpClient(t, p.submission(), false, nil)
		if err := c.StartTLS(tlsCfg); err != nil {
			t.Fatal(err)
		}
		if err := c.Auth(auth); err != nil {
			t.Fatal(err)
		}
		if err := c.Mail("scanner@contoso.com"); err != nil {
			t.Fatalf("MAIL after login: %v", err)
		}
		p.mustSet(map[string]any{"requireLogin": false})
	})

	t.Run("465: login available", func(t *testing.T) {
		p.t = t
		// net/smtp ends the session after a failed AUTH, so the wrong password gets its own connection.
		if err := smtpClient(t, p.smtps(), true, tlsCfg).Auth(smtp.PlainAuth("", "scanner", "wrong-password-0000", "relay.lan")); err == nil {
			t.Fatal("wrong password accepted")
		}
		c := smtpClient(t, p.smtps(), true, tlsCfg)
		if ok, _ := c.Extension("STARTTLS"); ok {
			t.Fatal("STARTTLS offered on a TLS connection")
		}
		if err := c.Auth(auth); err != nil {
			t.Fatal(err)
		}
		if err := c.Mail("scanner@contoso.com"); err != nil {
			t.Fatalf("MAIL after login: %v", err)
		}
	})

	t.Run("allowlist applies on all three ports", func(t *testing.T) {
		p.t = t
		p.mustSet(map[string]any{"allowedNetworks": []string{"10.99.0.0/16"}})
		for _, port := range []int{p.relay(), p.submission(), p.smtps()} {
			if g := greeting(t, port); !strings.HasPrefix(g, "554") {
				t.Fatalf("port %d from outside the allowlist: %q", port, g)
			}
		}
		p.mustSet(map[string]any{"allowedNetworks": []string{}})
		for _, port := range []int{p.relay(), p.submission(), p.smtps()} {
			if g := greeting(t, port); !strings.HasPrefix(g, "554") {
				t.Fatalf("port %d with an empty allowlist: %q", port, g)
			}
		}
		p.mustSet(map[string]any{"allowedNetworks": []string{"0.0.0.0/0"}})
		if g := greeting(t, p.relay()); !strings.HasPrefix(g, "220") {
			t.Fatalf("port 25 with 0.0.0.0/0: %q", g)
		}
		p.mustSet(map[string]any{"allowedNetworks": []string{"127.0.0.0/8"}})
		if g := greeting(t, p.relay()); !strings.HasPrefix(g, "220") {
			t.Fatalf("port 25 from an allowed network: %q", g)
		}
	})

	t.Run("PROXY protocol header is required when turned on", func(t *testing.T) {
		p.t = t
		p.mustSet(map[string]any{"proxyProtocol": true, "allowedNetworks": []string{"10.1.2.0/24"}})
		defer p.mustSet(map[string]any{"proxyProtocol": false, "allowedNetworks": []string{"127.0.0.0/8"}})
		first := func(port int, prefix string) string {
			conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 5*time.Second)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
			if _, err := io.WriteString(conn, prefix); err != nil {
				t.Fatal(err)
			}
			line, _ := bufio.NewReader(conn).ReadString('\n')
			return line
		}
		if g := first(p.relay(), "EHLO direct\r\n"); g != "" {
			t.Fatalf("without a PROXY header: %q, want the connection dropped", g)
		}
		if g := first(p.relay(), "PROXY TCP4 10.1.2.3 127.0.0.1 40000 25\r\n"); !strings.HasPrefix(g, "220") {
			t.Fatalf("PROXY header from an allowed network: %q", g)
		}
		if g := first(p.relay(), "PROXY TCP4 10.9.9.9 127.0.0.1 40000 25\r\n"); !strings.HasPrefix(g, "554") {
			t.Fatalf("PROXY header from outside the allowlist: %q", g)
		}
	})

	t.Run("each switch closes and reopens its port", func(t *testing.T) {
		p.t = t
		for i, sw := range []struct {
			key  string
			port func() int
		}{{"relayEnabled", p.relay}, {"submissionEnabled", p.submission}, {"smtpsEnabled", p.smtps}} {
			port := sw.port()
			p.mustSet(map[string]any{sw.key: false})
			if !closed(port) {
				t.Fatalf("%s off: port %d still listening", sw.key, port)
			}
			for j, ps := range a.Listener.Status().Ports {
				want := smtpd.PortListening
				if j == i {
					want = smtpd.PortDisabled
				}
				if ps.State != want || (ps.Detail != "") != (j == i) {
					t.Fatalf("%s off: port status %+v, want %s", sw.key, ps, want)
				}
			}
			p.mustSet(map[string]any{sw.key: true})
			if closed(sw.port()) {
				t.Fatalf("%s back on: not listening", sw.key)
			}
		}
		events, _ := a.Store.ListEvents(store.EventFilter{Q: "Submission port (587) turned off", Limit: 5})
		if len(events) != 1 {
			t.Fatalf("switch events: %v", events)
		}
	})

	t.Run("a port in use is reported on its own", func(t *testing.T) {
		busy, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer busy.Close()
		port := busy.Addr().(*net.TCPAddr).Port
		l := smtpd.New(a.Store, a.Relay, nil, a.TLS, smtpd.Bind{Host: "127.0.0.1", Submission: port})
		defer l.Stop()
		s := a.Store.GetSettings().SMTP
		s.Port = 0
		l.Apply(s)
		st := l.Status()
		if !st.Running || len(st.Ports) != 3 {
			t.Fatalf("status %+v", st)
		}
		if st.Ports[0].State != smtpd.PortListening || st.Ports[2].State != smtpd.PortListening {
			t.Fatalf("other ports %+v", st.Ports)
		}
		if ps := st.Ports[1]; ps.State != smtpd.PortFailed || ps.Port != port || !strings.Contains(ps.Detail, "already in use") {
			t.Fatalf("busy port %+v", ps)
		}
	})

	t.Run("all off refused", func(t *testing.T) {
		p.t = t
		code, out := p.set(map[string]any{"relayEnabled": false, "submissionEnabled": false, "smtpsEnabled": false})
		if code != 400 || !strings.Contains(fmt.Sprint(out["details"]), "at least one") {
			t.Fatalf("all off: %d %v", code, out)
		}
		if !a.Listener.Status().Running {
			t.Fatal("listener stopped by a refused change")
		}
	})

	t.Run("the HTTPS page moved to Settings, there is no TLS / SSL page", func(t *testing.T) {
		if res, _ := e.do("https", "GET", "/https", nil); res.StatusCode != 301 || res.Header.Get("location") != "/settings#certificates" {
			t.Fatalf("/https: %d %s", res.StatusCode, res.Header.Get("location"))
		}
		if res, _ := e.do("https", "GET", "/tls", nil); res.StatusCode != 404 {
			t.Fatalf("/tls: %d, want 404", res.StatusCode)
		}
	})
}

// HTTPS=off (the admin UI behind a reverse proxy) leaves SMTP's TLS alone.
func TestSMTPTLSWithHTTPSOff(t *testing.T) {
	p := newPortsEnv(t, "off")
	auth := smtp.PlainAuth("", "scanner", "scanner-password-123", "relay.lan")

	c := smtpClient(t, p.submission(), false, nil)
	if err := c.StartTLS(tlsCfg); err != nil {
		t.Fatal(err)
	}
	if err := c.Auth(auth); err != nil {
		t.Fatal(err)
	}
	if err := smtpClient(t, p.smtps(), true, tlsCfg).Auth(auth); err != nil {
		t.Fatalf("SMTPS with HTTPS=off: %v", err)
	}

	// The certificate can still be chosen with HTTPS=off, for STARTTLS and SMTPS.
	res, out := p.e.do("http", "PUT", "/api/tls", map[string]any{"https": "self-signed", "smtp": "self-signed", "smtpNames": []string{"relay.lan"}})
	if res.StatusCode != 200 {
		t.Fatalf("PUT /api/tls with HTTPS=off: %d %v", res.StatusCode, out)
	}
	c = smtpClient(t, p.relay(), false, nil)
	if err := c.StartTLS(tlsCfg); err != nil {
		t.Fatal(err)
	}
	if state, _ := c.TLSConnectionState(); state.PeerCertificates[0].VerifyHostname("relay.lan") != nil {
		t.Fatalf("STARTTLS certificate names %v", state.PeerCertificates[0].DNSNames)
	}
}

// A restart with an admin page open: the page gets the current status when its live updates connect, and the
// SMTP ports are free at once, not only when Shutdown has given up on the open stream.
func TestStopWithOpenStream(t *testing.T) {
	p := newPortsEnv(t, "off")
	req, _ := http.NewRequest("GET", fmt.Sprintf("http://127.0.0.1:%d/api/stream", p.e.port), nil)
	req.Header.Set("cookie", p.e.cookie)
	res, err := p.e.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	sc := bufio.NewScanner(res.Body)
	next := func() string {
		for sc.Scan() {
			if typ, ok := strings.CutPrefix(sc.Text(), "event: "); ok && sc.Scan() {
				return typ + " " + sc.Text()
			}
		}
		return ""
	}
	if ev := next(); !strings.HasPrefix(ev, "status ") || !strings.Contains(ev, `"state":"listening"`) {
		t.Fatalf("first event %q, want the current status", ev)
	}

	ports := []int{p.relay(), p.submission(), p.smtps()}
	stopped := make(chan struct{})
	go func() { p.a.Stop(); close(stopped) }()
	waitFor(t, 2*time.Second, func() bool { return closed(ports[0]) && closed(ports[1]) && closed(ports[2]) })
	select {
	case <-stopped:
		t.Fatal("the stream didn't hold up Stop, so this doesn't test the order")
	default:
	}
	if ev := next(); !strings.HasPrefix(ev, "status ") || !strings.Contains(ev, `"state":"stopped"`) {
		t.Fatalf("event on stop %q, want the stopped status", ev)
	}
	res.Body.Close()
	<-stopped
}
