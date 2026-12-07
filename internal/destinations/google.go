package destinations

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/smtp"
	"net/textproto"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/makizm/alertmux/internal/ordered"
	"github.com/makizm/alertmux/internal/store"
)

type GoogleConfig struct {
	// Mode "relay": the Google Workspace SMTP relay service (smtp-relay.gmail.com), authenticated by SMTP AUTH
	// (user + app password) or by the sending IP being allowlisted in the Admin console.
	// Mode "xoauth2": smtp.gmail.com with a service account using domain-wide delegation, sending as the
	// envelope sender.
	Mode string `json:"mode"`
	Host string `json:"host"`
	Port int    `json:"port"`
	// Security: "starttls" (587), "tls" (465), or "none" (testing only).
	Security string `json:"security"`
	// RelayAuth (relay mode only): "password" = SMTP AUTH, "ip" = rely on the IP allowlist.
	RelayAuth string `json:"relayAuth"`
	Username  string `json:"username"`
	// EhloName is sent in EHLO. Google's relay rejects generic names, so use a real hostname in your domain.
	EhloName string `json:"ehloName"`
}

type hostPort struct {
	Host string `json:"host"`
	Port int    `json:"port"`
}

var GoogleDefaults = map[string]hostPort{
	"relay":   {Host: "smtp-relay.gmail.com", Port: 587},
	"xoauth2": {Host: "smtp.gmail.com", Port: 587},
}

// GoogleDefaultsMeta is GoogleDefaults for /api/meta.
func GoogleDefaultsMeta() ordered.Map {
	return ordered.Map{}.Set("relay", GoogleDefaults["relay"]).Set("xoauth2", GoogleDefaults["xoauth2"])
}

const GoogleMaxRawBytes = 25 * 1024 * 1024

type serviceAccount struct {
	ClientEmail string `json:"client_email"`
	PrivateKey  string `json:"private_key"`
	TokenURI    string `json:"token_uri"`
}

func parseServiceAccount(s string) *serviceAccount {
	var sa serviceAccount
	if json.Unmarshal([]byte(s), &sa) != nil || sa.ClientEmail == "" || sa.PrivateKey == "" {
		return nil
	}
	return &sa
}

func ValidateGoogleConfig(config map[string]any, secrets map[string]*string, existing map[string]string) []string {
	var c GoogleConfig
	decodeConfig(config, &c)
	errs := []string{}
	if c.Mode != "relay" && c.Mode != "xoauth2" {
		errs = append(errs, "Choose a Google mode")
	}
	if strings.TrimSpace(c.Host) == "" {
		errs = append(errs, "Host is required")
	}
	if c.Port < 1 || c.Port > 65535 {
		errs = append(errs, "Port must be 1–65535")
	}
	if strings.TrimSpace(c.EhloName) == "" {
		errs = append(errs, "EHLO name is required")
	}
	if c.Mode == "relay" && c.RelayAuth == "password" {
		if strings.TrimSpace(c.Username) == "" {
			errs = append(errs, "Username is required for SMTP AUTH")
		}
		if secretValue("password", secrets, existing) == "" {
			errs = append(errs, "App password is required for SMTP AUTH")
		}
	}
	if c.Mode == "xoauth2" {
		sa := secretValue("serviceAccountJson", secrets, existing)
		if sa == "" {
			errs = append(errs, "Service account JSON key is required")
		} else if parseServiceAccount(sa) == nil {
			errs = append(errs, "Service account JSON must contain client_email and private_key")
		}
	}
	return errs
}

// ClassifySMTPError maps an SMTP error to retry vs permanent: 5xx is permanent, 4xx and network errors retry.
func ClassifySMTPError(err error) Result {
	var tp *textproto.Error
	if errors.As(err, &tp) {
		code := strconv.Itoa(tp.Code)
		if tp.Code >= 500 {
			return Result{Kind: Permanent, Code: code, Detail: tp.Error()}
		}
		if tp.Code >= 400 {
			return Result{Kind: Retry, Code: code, Detail: tp.Error()}
		}
	}
	var ae *authError
	if errors.As(err, &ae) {
		return Result{Kind: Permanent, Code: "auth", Detail: err.Error()}
	}
	return Result{Kind: Retry, Code: "network", Detail: err.Error()}
}

type authError struct{ msg string }

func (e *authError) Error() string { return e.msg }

// ---- SASL mechanisms for net/smtp (which only allows PLAIN over TLS or to localhost) ----

type plainAuth struct{ user, pass string }

func (a plainAuth) Start(*smtp.ServerInfo) (string, []byte, error) {
	return "PLAIN", []byte("\x00" + a.user + "\x00" + a.pass), nil
}
func (a plainAuth) Next(_ []byte, more bool) ([]byte, error) {
	if more {
		return nil, &authError{"unexpected server challenge during AUTH PLAIN"}
	}
	return nil, nil
}

type loginAuth struct{ user, pass string }

func (a loginAuth) Start(*smtp.ServerInfo) (string, []byte, error) { return "LOGIN", nil, nil }
func (a loginAuth) Next(from []byte, more bool) ([]byte, error) {
	if !more {
		return nil, nil
	}
	if strings.Contains(strings.ToLower(string(from)), "user") {
		return []byte(a.user), nil
	}
	return []byte(a.pass), nil
}

type xoauth2Auth struct{ user, token string }

func (a xoauth2Auth) Start(*smtp.ServerInfo) (string, []byte, error) {
	return "XOAUTH2", []byte("user=" + a.user + "\x01auth=Bearer " + a.token + "\x01\x01"), nil
}

// Next answers an error challenge with an empty response, after which the server sends the final error.
func (a xoauth2Auth) Next(_ []byte, more bool) ([]byte, error) {
	if more {
		return []byte{}, nil
	}
	return nil, nil
}

type cachedToken struct {
	value     string
	expiresAt time.Time
}

type Google struct {
	record *store.DestinationRecord
	config GoogleConfig
	client *http.Client
	mu     sync.Mutex
	tokens map[string]cachedToken
}

func NewGoogle(r *store.DestinationRecord, client *http.Client) *Google {
	g := &Google{record: r, client: client, tokens: map[string]cachedToken{}}
	decodeConfig(r.Config, &g.config)
	return g
}

func (g *Google) Record() *store.DestinationRecord { return g.record }
func (g *Google) MaxMessageBytes() int             { return GoogleMaxRawBytes }

// Token gets an OAuth2 access token for subject via the service account JWT-bearer grant (domain-wide delegation).
func (g *Google) Token(ctx context.Context, subject string) (string, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if t, ok := g.tokens[subject]; ok && time.Until(t.expiresAt) > 5*time.Minute {
		return t.value, nil
	}
	sa := parseServiceAccount(g.record.Secrets["serviceAccountJson"])
	if sa == nil {
		return "", &tokenError{status: 400, msg: "Service account JSON key is missing or invalid"}
	}
	aud := sa.TokenURI
	if aud == "" {
		aud = "https://oauth2.googleapis.com/token"
	}
	now := time.Now().Unix()
	assertion, err := signJWTRS256(nil, map[string]any{
		"iss": sa.ClientEmail, "sub": subject, "scope": "https://mail.google.com/", "aud": aud, "iat": now, "exp": now + 3600,
	}, sa.PrivateKey)
	if err != nil {
		return "", &tokenError{status: 400, msg: "Service account key: " + err.Error()}
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	form := url.Values{"grant_type": {"urn:ietf:params:oauth:grant-type:jwt-bearer"}, "assertion": {assertion}}
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, aud, strings.NewReader(form.Encode()))
	req.Header.Set("content-type", "application/x-www-form-urlencoded")
	res, err := g.client.Do(req)
	if err != nil {
		return "", err
	}
	defer res.Body.Close()
	var body struct {
		AccessToken      string  `json:"access_token"`
		ExpiresIn        float64 `json:"expires_in"`
		Error            string  `json:"error"`
		ErrorDescription string  `json:"error_description"`
	}
	_ = json.NewDecoder(io.LimitReader(res.Body, 1<<20)).Decode(&body)
	if res.StatusCode < 200 || res.StatusCode > 299 || body.AccessToken == "" {
		return "", &tokenError{status: res.StatusCode, msg: strings.TrimSpace(fmt.Sprintf("Google token request failed (%d): %s %s", res.StatusCode, body.Error, body.ErrorDescription))}
	}
	if body.ExpiresIn == 0 {
		body.ExpiresIn = 3600
	}
	g.tokens[subject] = cachedToken{body.AccessToken, time.Now().Add(time.Duration(body.ExpiresIn) * time.Second)}
	return body.AccessToken, nil
}

// connect opens an SMTP session: TLS as configured, EHLO with the configured name, then AUTH.
// A token failure is returned as *tokenError.
func (g *Google) connect(ctx context.Context, sender string) (*smtp.Client, error) {
	c := g.config
	var auth smtp.Auth
	if c.Mode == "xoauth2" {
		token, err := g.Token(ctx, sender)
		if err != nil {
			return nil, err
		}
		auth = xoauth2Auth{user: sender, token: token}
	}
	addr := net.JoinHostPort(c.Host, strconv.Itoa(c.Port))
	dialer := &net.Dialer{Timeout: 30 * time.Second}
	tlsConfig := &tls.Config{ServerName: c.Host}
	var conn net.Conn
	var err error
	if c.Security == "tls" {
		conn, err = (&tls.Dialer{NetDialer: dialer, Config: tlsConfig}).DialContext(ctx, "tcp", addr)
	} else {
		conn, err = dialer.DialContext(ctx, "tcp", addr)
	}
	if err != nil {
		return nil, err
	}
	_ = conn.SetDeadline(time.Now().Add(120 * time.Second))
	client, err := smtp.NewClient(conn, c.Host)
	if err != nil {
		conn.Close()
		return nil, err
	}
	fail := func(err error) (*smtp.Client, error) {
		client.Close()
		return nil, err
	}
	if err := client.Hello(c.EhloName); err != nil {
		return fail(err)
	}
	if c.Security == "starttls" {
		if ok, _ := client.Extension("STARTTLS"); !ok {
			return fail(errors.New("server does not offer STARTTLS"))
		}
		if err := client.StartTLS(tlsConfig); err != nil {
			return fail(err)
		}
	}
	if auth == nil && c.Mode == "relay" && c.RelayAuth == "password" {
		_, mechs := client.Extension("AUTH")
		if strings.Contains(" "+strings.ToUpper(mechs)+" ", " PLAIN ") || !strings.Contains(strings.ToUpper(mechs), "LOGIN") {
			auth = plainAuth{user: c.Username, pass: g.record.Secrets["password"]}
		} else {
			auth = loginAuth{user: c.Username, pass: g.record.Secrets["password"]}
		}
	}
	if auth != nil {
		if err := client.Auth(auth); err != nil {
			return fail(err)
		}
	}
	return client, nil
}

func (g *Google) Deliver(ctx context.Context, env Envelope, raw []byte) Result {
	if len(raw) > GoogleMaxRawBytes {
		return Result{Kind: Permanent, Code: "size", Detail: fmt.Sprintf("Message is %d bytes; Google accepts at most %d", len(raw), GoogleMaxRawBytes)}
	}
	client, err := g.connect(ctx, env.From)
	if err != nil {
		var te *tokenError
		if errors.As(err, &te) {
			return tokenFailure(err)
		}
		if _, ok := err.(net.Error); ok {
			return Result{Kind: Retry, Code: "network", Detail: err.Error()}
		}
		return ClassifySMTPError(err)
	}
	defer client.Close()
	if err := client.Mail(env.From); err != nil {
		return ClassifySMTPError(err)
	}
	for _, to := range env.To {
		if err := client.Rcpt(to); err != nil {
			return ClassifySMTPError(err)
		}
	}
	// DATA by hand, to keep the server's final reply (it carries Google's queue id).
	id, err := client.Text.Cmd("DATA")
	if err != nil {
		return ClassifySMTPError(err)
	}
	client.Text.StartResponse(id)
	_, _, err = client.Text.ReadResponse(354)
	client.Text.EndResponse(id)
	if err != nil {
		return ClassifySMTPError(err)
	}
	w := client.Text.DotWriter()
	if _, err := w.Write(raw); err != nil {
		return ClassifySMTPError(err)
	}
	if err := w.Close(); err != nil {
		return ClassifySMTPError(err)
	}
	code, msg, err := client.Text.ReadResponse(250)
	if err != nil {
		return ClassifySMTPError(err)
	}
	_ = client.Quit()
	return Result{Kind: OK, Code: strconv.Itoa(code), Detail: fmt.Sprintf("%d %s", code, msg)}
}

func (g *Google) Test(ctx context.Context, o TestOptions) TestResult {
	c := g.config
	if c.Mode == "xoauth2" && o.Address == "" {
		return TestResult{Detail: "Enter a mailbox address to impersonate for the XOAUTH2 test."}
	}
	sender := o.Address
	if sender == "" {
		sender = c.Username
	}
	client, err := g.connect(ctx, sender)
	if err != nil {
		var te *tokenError
		if errors.As(err, &te) {
			return TestResult{Detail: err.Error()}
		}
		return TestResult{Detail: ClassifySMTPError(err).Detail}
	}
	_ = client.Quit()
	client.Close()
	how := " (IP allowlist mode: relay permission is only checked when a message is sent)"
	if c.Mode == "xoauth2" {
		how = " and authenticated as " + o.Address
	} else if c.RelayAuth == "password" {
		how = " and authenticated as " + c.Username
	}
	return TestResult{OK: true, Detail: fmt.Sprintf("Connected to %s:%d%s.", c.Host, c.Port, how)}
}
