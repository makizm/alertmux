package destinations

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/emersion/go-sasl"
	"github.com/emersion/go-smtp"

	"github.com/makizm/alertmux/internal/store"
)

var testMIME = []byte("From: a@contoso.com\r\nTo: b@contoso.com\r\nSubject: t\r\n\r\nhi\r\n")

var ctx = context.Background()

func record(kind string, config map[string]any, secrets map[string]string) *store.DestinationRecord {
	return &store.DestinationRecord{ID: "d1", Name: "test", Kind: kind, Enabled: true, Config: config, Secrets: secrets}
}

func msConfig(extra ...any) map[string]any {
	c := map[string]any{"cloud": "global", "tenantId": "t", "clientId": "c", "authMethod": "secret"}
	for i := 0; i+1 < len(extra); i += 2 {
		c[extra[i].(string)] = extra[i+1]
	}
	return c
}

type call struct {
	URL    string
	Body   string
	Header http.Header
}

// fakeHTTP records requests and answers them with handler.
type fakeHTTP struct {
	mu      sync.Mutex
	calls   []call
	handler func(c call) (*http.Response, error)
}

func (f *fakeHTTP) RoundTrip(r *http.Request) (*http.Response, error) {
	var body []byte
	if r.Body != nil {
		body, _ = io.ReadAll(r.Body)
	}
	c := call{URL: r.URL.String(), Body: string(body), Header: r.Header.Clone()}
	f.mu.Lock()
	f.calls = append(f.calls, c)
	f.mu.Unlock()
	return f.handler(c)
}

func (f *fakeHTTP) client() *http.Client { return &http.Client{Transport: f} }

func (f *fakeHTTP) count(substr string) int {
	n := 0
	for _, c := range f.calls {
		if strings.Contains(c.URL, substr) {
			n++
		}
	}
	return n
}

func resp(status int, body string, headers ...string) *http.Response {
	h := http.Header{}
	for i := 0; i+1 < len(headers); i += 2 {
		h.Set(headers[i], headers[i+1])
	}
	return &http.Response{StatusCode: status, Header: h, Body: io.NopCloser(strings.NewReader(body))}
}

func tokenOK() *http.Response { return resp(200, `{"access_token":"tok","expires_in":3600}`) }

func graphOK(c call) (*http.Response, error) {
	if strings.Contains(c.URL, "/oauth2/") {
		return tokenOK(), nil
	}
	return resp(202, "", "request-id", "rid-1"), nil
}

func b64(s string) string {
	b, _ := base64.StdEncoding.DecodeString(s)
	return string(b)
}

func TestMicrosoftClouds(t *testing.T) {
	for _, cloud := range []string{"global", "usgov", "usgovdod", "china"} {
		f := &fakeHTTP{handler: graphOK}
		d := NewMicrosoft(record("microsoft-graph", msConfig("cloud", cloud, "tenantId", "contoso.onmicrosoft.com", "clientId", "cid"),
			map[string]string{"clientSecret": "s3cret"}), f.client())
		if r := d.Deliver(ctx, Envelope{From: "scanner@contoso.com", To: []string{"b@contoso.com"}}, testMIME); r.Kind != OK {
			t.Fatalf("%s: %+v", cloud, r)
		}
		preset, _ := CloudByID(cloud)
		if want := preset.Authority + "/contoso.onmicrosoft.com/oauth2/v2.0/token"; f.calls[0].URL != want {
			t.Errorf("%s token url %s", cloud, f.calls[0].URL)
		}
		form, _ := url.ParseQuery(f.calls[0].Body)
		if form.Get("scope") != preset.Graph+"/.default" || form.Get("grant_type") != "client_credentials" || form.Get("client_secret") != "s3cret" {
			t.Errorf("%s form %v", cloud, form)
		}
		if want := preset.Graph + "/v1.0/users/scanner%40contoso.com/sendMail"; f.calls[1].URL != want {
			t.Errorf("%s send url %s", cloud, f.calls[1].URL)
		}
		if b64(f.calls[1].Body) != string(testMIME) || f.calls[1].Header.Get("authorization") != "Bearer tok" {
			t.Errorf("%s send body/auth", cloud)
		}
	}
}

func TestMicrosoftTokenCached(t *testing.T) {
	f := &fakeHTTP{handler: graphOK}
	d := NewMicrosoft(record("microsoft-graph", msConfig(), map[string]string{"clientSecret": "s"}), f.client())
	d.Deliver(ctx, Envelope{From: "a@b.c", To: []string{"x@y.z"}}, testMIME)
	d.Deliver(ctx, Envelope{From: "a@b.c", To: []string{"x@y.z"}}, testMIME)
	if n := f.count("/oauth2/"); n != 1 {
		t.Fatalf("%d token requests", n)
	}
}

func TestMicrosoftStatusHandling(t *testing.T) {
	status := 429
	f := &fakeHTTP{handler: func(c call) (*http.Response, error) {
		if strings.Contains(c.URL, "/oauth2/") {
			return tokenOK(), nil
		}
		if status == 401 {
			status = 202
			return resp(401, ""), nil
		}
		if status == 202 {
			return resp(202, ""), nil
		}
		code := "ErrorAccessDenied"
		if status == 429 {
			code = "ApplicationThrottled"
		}
		return resp(status, fmt.Sprintf(`{"error":{"code":%q,"message":"nope"}}`, code), "retry-after", "7"), nil
	}}
	d := NewMicrosoft(record("microsoft-graph", msConfig(), map[string]string{"clientSecret": "s"}), f.client())
	env := Envelope{From: "a@b.c", To: []string{"x@y.z"}}
	if r := d.Deliver(ctx, env, testMIME); r.Kind != Retry || r.RetryAfter == nil || *r.RetryAfter != 7*time.Second {
		t.Fatalf("429: %+v", r)
	}
	status = 403
	if r := d.Deliver(ctx, env, testMIME); r.Kind != Permanent || !strings.Contains(r.Detail, "ErrorAccessDenied") {
		t.Fatalf("403: %+v", r)
	}
	status = 401
	before := f.count("/oauth2/")
	if r := d.Deliver(ctx, env, testMIME); r.Kind != OK {
		t.Fatalf("401: %+v", r)
	}
	if f.count("/oauth2/") != before+1 {
		t.Fatal("token not refreshed once after 401")
	}
}

func TestMicrosoftTokenFailures(t *testing.T) {
	bad := &fakeHTTP{handler: func(call) (*http.Response, error) {
		return resp(401, `{"error":"invalid_client","error_description":"AADSTS7000215: Invalid client secret"}`), nil
	}}
	env := Envelope{From: "a@b.c", To: []string{"x@y.z"}}
	r := NewMicrosoft(record("microsoft-graph", msConfig(), map[string]string{"clientSecret": "x"}), bad.client()).Deliver(ctx, env, testMIME)
	if r.Kind != Permanent || !strings.Contains(r.Detail, "AADSTS7000215") {
		t.Fatalf("bad secret: %+v", r)
	}
	down := &fakeHTTP{handler: func(call) (*http.Response, error) { return nil, errors.New("connection refused") }}
	if r := NewMicrosoft(record("microsoft-graph", msConfig(), map[string]string{"clientSecret": "x"}), down.client()).Deliver(ctx, env, testMIME); r.Kind != Retry {
		t.Fatalf("network: %+v", r)
	}
}

func TestMicrosoftSendAs(t *testing.T) {
	f := &fakeHTTP{handler: graphOK}
	d := NewMicrosoft(record("microsoft-graph", msConfig("sendAs", "alerts@contoso.com"), map[string]string{"clientSecret": "s"}), f.client())
	if r := d.Deliver(ctx, Envelope{From: "a@contoso.com", To: []string{"b@contoso.com"}}, testMIME); r.Kind != OK {
		t.Fatalf("%+v", r)
	}
	send := f.calls[len(f.calls)-1]
	if send.URL != "https://graph.microsoft.com/v1.0/users/alerts%40contoso.com/sendMail" {
		t.Fatal(send.URL)
	}
	sent := b64(send.Body)
	if !regexp.MustCompile(`(?m)^From: alerts@contoso\.com\r$`).MatchString(sent) ||
		!regexp.MustCompile(`(?m)^Reply-To: a@contoso\.com\r$`).MatchString(sent) ||
		regexp.MustCompile(`(?m)^From: a@contoso\.com`).MatchString(sent) {
		t.Fatalf("sent:\n%s", sent)
	}
}

func TestMicrosoftTestSend(t *testing.T) {
	f := &fakeHTTP{handler: graphOK}
	plain := NewMicrosoft(record("microsoft-graph", msConfig(), map[string]string{"clientSecret": "s"}), f.client())
	if r := plain.Test(ctx, TestOptions{To: "ops@contoso.com"}); r.OK || !strings.Contains(r.Detail, "Enter the From mailbox") {
		t.Fatalf("missing from: %+v", r)
	}
	r := plain.Test(ctx, TestOptions{Address: "me@contoso.com", To: "ops@contoso.com"})
	if !r.OK || !strings.Contains(r.Detail, "sent from me@contoso.com to ops@contoso.com (request-id rid-1)") {
		t.Fatalf("plain: %+v", r)
	}
	last := f.calls[len(f.calls)-1]
	if last.URL != "https://graph.microsoft.com/v1.0/users/me%40contoso.com/sendMail" || !regexp.MustCompile(`(?m)^To: ops@contoso\.com\r$`).MatchString(b64(last.Body)) {
		t.Fatalf("plain call: %s", last.URL)
	}
	over := NewMicrosoft(record("microsoft-graph", msConfig("sendAs", "alerts@contoso.com"), map[string]string{"clientSecret": "s"}), f.client())
	if r := over.Test(ctx, TestOptions{To: "ops@contoso.com"}); !r.OK || !strings.Contains(r.Detail, "sent from alerts@contoso.com to ops@contoso.com") {
		t.Fatalf("override: %+v", r)
	}
	if last := f.calls[len(f.calls)-1]; last.URL != "https://graph.microsoft.com/v1.0/users/alerts%40contoso.com/sendMail" {
		t.Fatal(last.URL)
	}
}

func TestMicrosoftValidateSendAs(t *testing.T) {
	s := "s"
	secrets := map[string]*string{"clientSecret": &s}
	if got := ValidateMicrosoftConfig(msConfig("sendAs", "not-an-email"), secrets, nil); !slices.Equal(got, []string{"Send-as mailbox must be an email address"}) {
		t.Fatal(got)
	}
	if got := ValidateMicrosoftConfig(msConfig("sendAs", ""), secrets, nil); len(got) != 0 {
		t.Fatal(got)
	}
}

func TestMicrosoftOversized(t *testing.T) {
	f := &fakeHTTP{handler: func(call) (*http.Response, error) { return tokenOK(), nil }}
	d := NewMicrosoft(record("microsoft-graph", msConfig(), map[string]string{"clientSecret": "s"}), f.client())
	if r := d.Deliver(ctx, Envelope{From: "a@b.c", To: []string{"x@y.z"}}, make([]byte, d.MaxMessageBytes()+1)); r.Kind != Permanent || len(f.calls) != 0 {
		t.Fatalf("%+v, %d calls", r, len(f.calls))
	}
}

func TestMicrosoftCheckMessage(t *testing.T) {
	f := &fakeHTTP{handler: func(c call) (*http.Response, error) {
		if strings.Contains(c.URL, "/token") {
			return tokenOK(), nil
		}
		return resp(400, `{"error":{"code":"ErrorInvalidRecipients","message":"At least one recipient is not valid."}}`), nil
	}}
	d := NewMicrosoft(record("microsoft-graph", msConfig(), map[string]string{"clientSecret": "s"}), f.client())
	bad := []byte("From: a@contoso.com\r\nTo: Smith, John <j@contoso.com>\r\nSubject: t\r\n\r\nhi\r\n")
	if p := d.CheckMessage(Envelope{From: "a@contoso.com", To: []string{"j@contoso.com"}}, bad); !strings.HasPrefix(p, `Malformed To header: "Smith" is not an email address`) {
		t.Fatal(p)
	}
	if p := d.CheckMessage(Envelope{From: "a@contoso.com", To: []string{"b@contoso.com"}}, testMIME); p != "" {
		t.Fatal(p)
	}
	r := d.Deliver(ctx, Envelope{From: "a@contoso.com", To: []string{"j@contoso.com"}}, bad)
	if f.count("/sendMail") != 1 || r.Kind != Permanent || r.Code != "400" || !regexp.MustCompile(`ErrorInvalidRecipients.*Check address headers`).MatchString(r.Detail) {
		t.Fatalf("%+v", r)
	}
	over := NewMicrosoft(record("microsoft-graph", msConfig("sendAs", "alerts@contoso.com"), map[string]string{"clientSecret": "s"}), f.client())
	if p := over.CheckMessage(Envelope{From: "x@contoso.com", To: []string{"b@contoso.com"}}, []byte("From: \"x@contoso.com\"\r\nTo: b@contoso.com\r\n\r\nhi\r\n")); p != "" {
		t.Fatal(p)
	}
}

func selfSigned(t *testing.T) (certPEM, keyPEM string, cert *x509.Certificate, key *rsa.PrivateKey) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test"}, NotBefore: time.Now(), NotAfter: time.Now().Add(24 * time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ = x509.ParseCertificate(der)
	pk, _ := x509.MarshalPKCS8PrivateKey(key)
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pk})), cert, key
}

// verifyJWT checks an RS256 signature and returns the decoded header and claims.
func verifyJWT(t *testing.T, jwt string, pub *rsa.PublicKey) (header, claims map[string]any) {
	t.Helper()
	parts := strings.Split(jwt, ".")
	if len(parts) != 3 {
		t.Fatalf("jwt has %d parts", len(parts))
	}
	sum := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	sig, _ := base64.RawURLEncoding.DecodeString(parts[2])
	if err := rsa.VerifyPKCS1v15(pub, crypto.SHA256, sum[:], sig); err != nil {
		t.Fatalf("signature: %v", err)
	}
	h, _ := base64.RawURLEncoding.DecodeString(parts[0])
	c, _ := base64.RawURLEncoding.DecodeString(parts[1])
	_ = json.Unmarshal(h, &header)
	_ = json.Unmarshal(c, &claims)
	return header, claims
}

func TestMicrosoftCertificateAssertion(t *testing.T) {
	certPEM, keyPEM, cert, key := selfSigned(t)
	f := &fakeHTTP{handler: graphOK}
	d := NewMicrosoft(record("microsoft-graph", msConfig("cloud", "usgov", "clientId", "cid", "authMethod", "certificate"),
		map[string]string{"certificatePem": certPEM, "privateKeyPem": keyPEM}), f.client())
	if r := d.Deliver(ctx, Envelope{From: "a@b.c", To: []string{"x@y.z"}}, testMIME); r.Kind != OK {
		t.Fatalf("%+v", r)
	}
	form, _ := url.ParseQuery(f.calls[0].Body)
	if form.Has("client_secret") || form.Get("client_assertion_type") != "urn:ietf:params:oauth:client-assertion-type:jwt-bearer" {
		t.Fatalf("form %v", form)
	}
	header, claims := verifyJWT(t, form.Get("client_assertion"), &key.PublicKey)
	thumb := sha1.Sum(cert.Raw)
	if header["alg"] != "RS256" || header["x5t"] != base64.RawURLEncoding.EncodeToString(thumb[:]) {
		t.Fatalf("header %v", header)
	}
	if claims["aud"] != "https://login.microsoftonline.us/t/oauth2/v2.0/token" || claims["iss"] != "cid" {
		t.Fatalf("claims %v", claims)
	}
}

// ---- Google: run against a local go-smtp server ----

type received struct {
	From string
	To   []string
	Data string
	User string
}

type mockSMTP struct {
	port     int
	mechs    []string
	authOK   func(mech, user, secret string) bool
	rcptCode int
	mu       sync.Mutex
	got      []received
}

type mockSession struct {
	m    *mockSMTP
	user string
	r    received
}

func (s *mockSession) AuthMechanisms() []string { return s.m.mechs }

func (s *mockSession) Auth(mech string) (sasl.Server, error) {
	check := func(user, secret string) error {
		if !s.m.authOK(mech, user, secret) {
			return &smtp.SMTPError{Code: 535, EnhancedCode: smtp.EnhancedCode{5, 7, 8}, Message: "bad credentials"}
		}
		s.user = user
		return nil
	}
	switch mech {
	case sasl.Plain:
		return sasl.NewPlainServer(func(_, user, pass string) error { return check(user, pass) }), nil
	case sasl.Login:
		return &loginSrv{check: check}, nil
	case "XOAUTH2":
		return &xoauthSrv{check: check}, nil
	}
	return nil, smtp.ErrAuthUnknownMechanism
}

type loginSrv struct {
	step  int
	user  string
	check func(user, pass string) error
}

func (l *loginSrv) Next(resp []byte) ([]byte, bool, error) {
	l.step++
	switch l.step {
	case 1:
		if len(resp) > 0 {
			l.user, l.step = string(resp), 2
			return []byte("Password:"), false, nil
		}
		return []byte("Username:"), false, nil
	case 2:
		l.user = string(resp)
		return []byte("Password:"), false, nil
	default:
		return nil, true, l.check(l.user, string(resp))
	}
}

type xoauthSrv struct {
	check func(user, token string) error
}

func (x *xoauthSrv) Next(resp []byte) ([]byte, bool, error) {
	var user, token string
	for _, kv := range strings.Split(string(resp), "\x01") {
		if v, ok := strings.CutPrefix(kv, "user="); ok {
			user = v
		}
		if v, ok := strings.CutPrefix(kv, "auth=Bearer "); ok {
			token = v
		}
	}
	return nil, true, x.check(user, token)
}

func (s *mockSession) Mail(from string, _ *smtp.MailOptions) error { s.r.From = from; return nil }
func (s *mockSession) Rcpt(to string, _ *smtp.RcptOptions) error {
	if c := s.m.rcptCode; c != 0 {
		return &smtp.SMTPError{Code: c, Message: "nope"}
	}
	s.r.To = append(s.r.To, to)
	return nil
}
func (s *mockSession) Data(r io.Reader) error {
	b, _ := io.ReadAll(r)
	s.r.Data, s.r.User = string(b), s.user
	s.m.mu.Lock()
	s.m.got = append(s.m.got, s.r)
	s.m.mu.Unlock()
	return nil
}
func (s *mockSession) Reset()        { s.r = received{} }
func (s *mockSession) Logout() error { return nil }

type mockBackend struct{ m *mockSMTP }

func (b mockBackend) NewSession(*smtp.Conn) (smtp.Session, error) { return &mockSession{m: b.m}, nil }

func startSMTP(t *testing.T, m *mockSMTP) *mockSMTP {
	t.Helper()
	if m.mechs == nil {
		m.mechs = []string{sasl.Plain, sasl.Login, "XOAUTH2"}
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := smtp.NewServer(mockBackend{m})
	srv.Domain = "mock.local"
	srv.AllowInsecureAuth = true
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	m.port = ln.Addr().(*net.TCPAddr).Port
	return m
}

func googleRelay(port int, extra ...any) map[string]any {
	c := map[string]any{"mode": "relay", "host": "127.0.0.1", "port": float64(port), "security": "none", "relayAuth": "password", "username": "relay@contoso.com", "ehloName": "relay.contoso.com"}
	for i := 0; i+1 < len(extra); i += 2 {
		c[extra[i].(string)] = extra[i+1]
	}
	return c
}

func TestGoogleRelayAuth(t *testing.T) {
	for _, mechs := range [][]string{{sasl.Plain, sasl.Login}, {sasl.Login}} {
		m := startSMTP(t, &mockSMTP{mechs: mechs, authOK: func(_, u, p string) bool { return u == "relay@contoso.com" && p == "app-pass" }})
		d := NewGoogle(record("google-smtp", googleRelay(m.port), map[string]string{"password": "app-pass"}), http.DefaultClient)
		if r := d.Deliver(ctx, Envelope{From: "scanner@contoso.com", To: []string{"b@contoso.com", "hidden@contoso.com"}}, testMIME); r.Kind != OK {
			t.Fatalf("%v: %+v", mechs, r)
		}
		got := m.got[0]
		if got.From != "scanner@contoso.com" || !slices.Equal(got.To, []string{"b@contoso.com", "hidden@contoso.com"}) || !strings.Contains(got.Data, "Subject: t") || got.User != "relay@contoso.com" {
			t.Fatalf("%v: %+v", mechs, got)
		}
		if r := d.Test(ctx, TestOptions{}); !r.OK {
			t.Fatalf("%v test: %+v", mechs, r)
		}
	}
}

func TestGoogleRelayErrors(t *testing.T) {
	m := startSMTP(t, &mockSMTP{authOK: func(string, string, string) bool { return false }})
	d := NewGoogle(record("google-smtp", googleRelay(m.port, "username", "u"), map[string]string{"password": "bad"}), http.DefaultClient)
	if r := d.Deliver(ctx, Envelope{From: "a@b.c", To: []string{"x@y.z"}}, testMIME); r.Kind != Permanent {
		t.Fatalf("bad password: %+v", r)
	}
	for code, kind := range map[int]ResultKind{451: Retry, 550: Permanent} {
		m := startSMTP(t, &mockSMTP{authOK: func(string, string, string) bool { return true }, rcptCode: code})
		d := NewGoogle(record("google-smtp", googleRelay(m.port, "relayAuth", "ip", "username", ""), map[string]string{}), http.DefaultClient)
		if r := d.Deliver(ctx, Envelope{From: "a@b.c", To: []string{"x@y.z"}}, testMIME); r.Kind != kind {
			t.Errorf("RCPT %d: %+v", code, r)
		}
	}
	// Nothing listening → retry.
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	d = NewGoogle(record("google-smtp", googleRelay(port, "relayAuth", "ip"), map[string]string{}), http.DefaultClient)
	if r := d.Deliver(ctx, Envelope{From: "a@b.c", To: []string{"x@y.z"}}, testMIME); r.Kind != Retry {
		t.Errorf("refused: %+v", r)
	}
}

func TestGoogleXOAUTH2(t *testing.T) {
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	pk, _ := x509.MarshalPKCS8PrivateKey(key)
	sa, _ := json.Marshal(map[string]string{
		"client_email": "relay@proj.iam.gserviceaccount.com",
		"private_key":  string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pk})),
		"token_uri":    "https://oauth2.googleapis.com/token",
	})
	f := &fakeHTTP{handler: func(call) (*http.Response, error) {
		return resp(200, `{"access_token":"ya29.tok","expires_in":3600}`), nil
	}}
	m := startSMTP(t, &mockSMTP{authOK: func(mech, u, tok string) bool {
		return mech == "XOAUTH2" && u == "scanner@contoso.com" && tok == "ya29.tok"
	}})
	d := NewGoogle(record("google-smtp", googleRelay(m.port, "mode", "xoauth2", "username", ""), map[string]string{"serviceAccountJson": string(sa)}), f.client())
	if r := d.Deliver(ctx, Envelope{From: "scanner@contoso.com", To: []string{"x@y.z"}}, testMIME); r.Kind != OK {
		t.Fatalf("%+v", r)
	}
	if f.calls[0].URL != "https://oauth2.googleapis.com/token" {
		t.Fatal(f.calls[0].URL)
	}
	form, _ := url.ParseQuery(f.calls[0].Body)
	if form.Get("grant_type") != "urn:ietf:params:oauth:grant-type:jwt-bearer" {
		t.Fatalf("form %v", form)
	}
	_, claims := verifyJWT(t, form.Get("assertion"), &key.PublicKey)
	if claims["sub"] != "scanner@contoso.com" || claims["scope"] != "https://mail.google.com/" {
		t.Fatalf("claims %v", claims)
	}
}
