package app

import (
	"bytes"
	"crypto/tls"
	"fmt"
	"net"
	"net/smtp"
	"strings"
	"testing"
	"time"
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

func TestSMTPStartTLS(t *testing.T) {
	cfg := testConfig(t, "") // a new install: self-signed HTTPS
	cfg.SMTPSPort = freePort(t)
	a, e := newHTTPSEnv(t, cfg)
	waitFor(t, 5*time.Second, func() bool { return a.Listener.Status().Running })
	e.login("https")
	if res, out := e.do("https", "PUT", "/api/tls", map[string]any{"mode": "self-signed", "names": []string{"relay.lan"}}); res.StatusCode != 200 {
		t.Fatalf("PUT /api/tls: %d %v", res.StatusCode, out)
	}
	if res, _ := e.do("https", "POST", "/api/users", map[string]any{"username": "scanner", "password": "scanner-password-123"}); res.StatusCode != 200 {
		t.Fatalf("add user: %d", res.StatusCode)
	}
	if st := a.Listener.Status(); !st.TLS || st.SMTPSPort == nil || *st.SMTPSPort != cfg.SMTPSPort {
		t.Fatalf("status %+v", st)
	}
	tlsCfg := &tls.Config{ServerName: "relay.lan", InsecureSkipVerify: true}
	auth := smtp.PlainAuth("", "scanner", "scanner-password-123", "relay.lan")

	t.Run("STARTTLS offered, AUTH still allowed on plain connections by default", func(t *testing.T) {
		c := smtpClient(t, cfg.SMTPPort, false, nil)
		if ok, _ := c.Extension("STARTTLS"); !ok {
			t.Fatal("STARTTLS not advertised")
		}
		if ok, _ := c.Extension("AUTH"); !ok {
			t.Fatal("AUTH not advertised")
		}
	})

	res, out := e.do("https", "PUT", "/api/settings", map[string]any{"smtp": map[string]any{"requireAuth": true, "requireTlsForAuth": true}})
	if res.StatusCode != 200 {
		t.Fatalf("PUT /api/settings: %d %v", res.StatusCode, out)
	}

	t.Run("AUTH only after STARTTLS", func(t *testing.T) {
		c := smtpClient(t, cfg.SMTPPort, false, nil)
		if ok, _ := c.Extension("AUTH"); ok {
			t.Fatal("AUTH advertised before STARTTLS")
		}
		id, _ := c.Text.Cmd("AUTH PLAIN AHNjYW5uZXIAc2Nhbm5lci1wYXNzd29yZC0xMjM=")
		c.Text.StartResponse(id)
		code, _, _ := c.Text.ReadResponse(235)
		c.Text.EndResponse(id)
		if code == 235 {
			t.Fatal("AUTH accepted on a plain connection")
		}
		if err := c.Mail("scanner@contoso.com"); err == nil || !strings.Contains(err.Error(), "530") {
			t.Fatalf("MAIL without AUTH: %v", err)
		}

		if err := c.StartTLS(tlsCfg); err != nil {
			t.Fatal(err)
		}
		state, _ := c.TLSConnectionState()
		if !bytes.Equal(state.PeerCertificates[0].Raw, e.served("relay.lan").Raw) {
			t.Fatal("STARTTLS serves a different certificate than the admin UI")
		}
		if ok, _ := c.Extension("AUTH"); !ok {
			t.Fatal("AUTH not advertised after STARTTLS")
		}
		if err := c.Auth(auth); err != nil {
			t.Fatal(err)
		}
		if err := c.Mail("scanner@contoso.com"); err != nil {
			t.Fatalf("MAIL after AUTH: %v", err)
		}
	})

	t.Run("SMTPS port", func(t *testing.T) {
		// net/smtp ends the session after a failed AUTH, so the wrong password gets its own connection.
		if err := smtpClient(t, cfg.SMTPSPort, true, tlsCfg).Auth(smtp.PlainAuth("", "scanner", "wrong-password-0000", "relay.lan")); err == nil {
			t.Fatal("wrong password accepted")
		}
		c := smtpClient(t, cfg.SMTPSPort, true, tlsCfg)
		if ok, _ := c.Extension("STARTTLS"); ok {
			t.Fatal("STARTTLS advertised on a TLS connection")
		}
		if err := c.Auth(auth); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("no ACME challenge answers on SMTP", func(t *testing.T) {
		conn, err := tls.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", cfg.SMTPSPort),
			&tls.Config{ServerName: "relay.lan", InsecureSkipVerify: true, NextProtos: []string{"acme-tls/1"}})
		if err == nil {
			conn.Close()
			t.Fatal("handshake with acme-tls/1 succeeded")
		}
	})

	t.Run("turning HTTPS off turns STARTTLS and SMTPS off", func(t *testing.T) {
		res, out := e.do("https", "PUT", "/api/tls", map[string]any{"mode": "off"})
		if res.StatusCode != 200 || !strings.Contains(fmt.Sprint(out["warnings"]), "SMTP AUTH is unavailable") {
			t.Fatalf("PUT /api/tls: %d %v", res.StatusCode, out)
		}
		c := smtpClient(t, cfg.SMTPPort, false, nil)
		if ok, _ := c.Extension("STARTTLS"); ok {
			t.Fatal("STARTTLS advertised with HTTPS off")
		}
		if ok, _ := c.Extension("AUTH"); ok {
			t.Fatal("AUTH advertised on a plain connection")
		}
		if conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", cfg.SMTPSPort), time.Second); err == nil {
			conn.Close()
			t.Fatal("SMTPS port still listening")
		}
		// Requiring TLS for AUTH can't be turned on while there's no certificate.
		e.do("http", "PUT", "/api/settings", map[string]any{"smtp": map[string]any{"requireTlsForAuth": false}})
		if res, _ := e.do("http", "PUT", "/api/settings", map[string]any{"smtp": map[string]any{"requireTlsForAuth": true}}); res.StatusCode != 400 {
			t.Fatalf("requireTlsForAuth with HTTPS off: %d", res.StatusCode)
		}
	})
}
