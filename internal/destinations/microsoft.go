package destinations

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/makizm/alertmux/internal/mime"
	"github.com/makizm/alertmux/internal/ordered"
	"github.com/makizm/alertmux/internal/relay/policy"
	"github.com/makizm/alertmux/internal/store"
)

type Cloud struct {
	ID        string `json:"-"`
	Label     string `json:"label"`
	Authority string `json:"authority"`
	Graph     string `json:"graph"`
}

// MicrosoftClouds are the Microsoft cloud endpoints. GCC (moderate) uses the commercial endpoints; GCC High
// and DoD use .us.
var MicrosoftClouds = []Cloud{
	{ID: "global", Label: "Commercial / GCC", Authority: "https://login.microsoftonline.com", Graph: "https://graph.microsoft.com"},
	{ID: "usgov", Label: "US Government GCC High", Authority: "https://login.microsoftonline.us", Graph: "https://graph.microsoft.us"},
	{ID: "usgovdod", Label: "US Government DoD", Authority: "https://login.microsoftonline.us", Graph: "https://dod-graph.microsoft.us"},
	{ID: "china", Label: "China (21Vianet)", Authority: "https://login.chinacloudapi.cn", Graph: "https://microsoftgraph.chinacloudapi.cn"},
	{ID: "custom", Label: "Custom endpoints"},
}

func CloudByID(id string) (Cloud, bool) {
	for _, c := range MicrosoftClouds {
		if c.ID == id {
			return c, true
		}
	}
	return Cloud{}, false
}

// MicrosoftCloudsMeta is MicrosoftClouds keyed by id, in order, for /api/meta.
func MicrosoftCloudsMeta() ordered.Map {
	var m ordered.Map
	for _, c := range MicrosoftClouds {
		m = m.Set(c.ID, c)
	}
	return m
}

type MicrosoftConfig struct {
	Cloud        string `json:"cloud"`
	AuthorityURL string `json:"authorityUrl"`
	GraphURL     string `json:"graphUrl"`
	TenantID     string `json:"tenantId"`
	ClientID     string `json:"clientId"`
	AuthMethod   string `json:"authMethod"`
	// SendAs is an optional sender override. When set, every message through this destination is sent from
	// this mailbox (Graph /users/{sendAs}/sendMail) and the From header is rewritten to it, with the original
	// From kept in Reply-To. Exchange Online rejects a From the app's mailbox has no Send As rights on
	// (ErrorSendAsDenied).
	SendAs string `json:"sendAs"`
}

var emailRe = regexp.MustCompile(`^[^@\s]+@[^@\s]+\.[^@\s]+$`)

// GraphMaxRawBytes: Graph limits the sendMail request to 4 MB; MIME is sent base64-encoded (+33%), so the raw
// message must stay under ~3 MB. Larger messages would need the draft + upload-session flow (future work).
const GraphMaxRawBytes = 3*1024*1024 - 64*1024

// secretValue is the value a secret will have after saving: a submitted non-empty value, "" when the
// submission clears it (nil), otherwise the stored value.
func secretValue(k string, secrets map[string]*string, existing map[string]string) string {
	if v, ok := secrets[k]; ok {
		if v == nil {
			return ""
		}
		if *v != "" {
			return *v
		}
	}
	return existing[k]
}

func validURL(s string) bool {
	u, err := url.Parse(s)
	return err == nil && u.Scheme != "" && u.Host != ""
}

func ValidateMicrosoftConfig(config map[string]any, secrets map[string]*string, existing map[string]string) []string {
	var c MicrosoftConfig
	decodeConfig(config, &c)
	errs := []string{}
	if _, ok := CloudByID(c.Cloud); !ok {
		errs = append(errs, "Choose a Microsoft cloud")
	}
	if c.Cloud == "custom" {
		if !validURL(c.AuthorityURL) {
			errs = append(errs, "Authority URL must be a valid URL")
		}
		if !validURL(c.GraphURL) {
			errs = append(errs, "Graph URL must be a valid URL")
		}
	}
	if strings.TrimSpace(c.TenantID) == "" {
		errs = append(errs, "Tenant ID is required")
	}
	if strings.TrimSpace(c.ClientID) == "" {
		errs = append(errs, "Client (application) ID is required")
	}
	if s := strings.TrimSpace(c.SendAs); s != "" && !emailRe.MatchString(s) {
		errs = append(errs, "Send-as mailbox must be an email address")
	}
	has := func(k string) bool { return secretValue(k, secrets, existing) != "" }
	if c.AuthMethod == "certificate" {
		if !has("certificatePem") {
			errs = append(errs, "Certificate (PEM) is required")
		}
		if !has("privateKeyPem") {
			errs = append(errs, "Private key (PEM) is required")
		}
	} else if !has("clientSecret") {
		errs = append(errs, "Client secret is required")
	}
	return errs
}

// AddEnvelopeBcc: Graph takes recipients from the MIME headers, not from an SMTP envelope. Envelope recipients
// that are not in To/Cc/Bcc (e.g. a device sending a hidden copy) are added as Bcc so they still receive it.
func AddEnvelopeBcc(raw []byte, envelopeTo []string) []byte {
	h := mime.HeadersOf(raw)
	listed := map[string]bool{}
	for _, n := range []string{"to", "cc", "bcc"} {
		for _, a := range mime.ExtractAddresses(mime.AllValues(h, n)) {
			listed[a] = true
		}
	}
	var missing []string
	for _, a := range envelopeTo {
		if !listed[strings.ToLower(a)] {
			missing = append(missing, a)
		}
	}
	if len(missing) == 0 {
		return raw
	}
	var all []string
	if existing := mime.Get(h, "bcc"); existing != "" {
		all = append(all, existing)
	}
	all = append(all, missing...)
	return mime.RewriteHeaders(raw, mime.Changes{Set: []mime.Header{{Name: "Bcc", Value: strings.Join(all, ", ")}}})
}

// InvalidRecipientsHint is appended to Graph's ErrorInvalidRecipients, which does not say which header
// Exchange could not parse.
const InvalidRecipientsHint = `Exchange could not parse an address header of this message; turn on Settings → Delivery → "Check address headers" to have the relay name the malformed header`

type tokenError struct {
	status int
	msg    string
}

func (e *tokenError) Error() string { return e.msg }

type Microsoft struct {
	record *store.DestinationRecord
	config MicrosoftConfig
	client *http.Client

	mu        sync.Mutex // serializes token requests, so concurrent callers share one
	token     string
	expiresAt time.Time
}

func NewMicrosoft(r *store.DestinationRecord, client *http.Client) *Microsoft {
	m := &Microsoft{record: r, client: client}
	decodeConfig(r.Config, &m.config)
	return m
}

func (m *Microsoft) Record() *store.DestinationRecord { return m.record }
func (m *Microsoft) MaxMessageBytes() int             { return GraphMaxRawBytes }

type msEndpoints struct{ TokenURL, Graph, Scope string }

func (m *Microsoft) endpoints() msEndpoints {
	c := m.config
	preset, ok := CloudByID(c.Cloud)
	if !ok {
		preset, _ = CloudByID("global")
	}
	authority, graph := preset.Authority, preset.Graph
	if c.Cloud == "custom" {
		authority, graph = c.AuthorityURL, c.GraphURL
	}
	authority, graph = strings.TrimRight(authority, "/"), strings.TrimRight(graph, "/")
	return msEndpoints{
		TokenURL: authority + "/" + mime.EncodeURIComponent(strings.TrimSpace(c.TenantID)) + "/oauth2/v2.0/token",
		Graph:    graph,
		Scope:    graph + "/.default",
	}
}

// SendAs is the configured sender override, or "" to send as the envelope sender.
func (m *Microsoft) SendAs() string { return strings.TrimSpace(m.config.SendAs) }

// Token returns a client-credentials token, cached until 5 minutes before expiry.
func (m *Microsoft) Token(ctx context.Context, force bool) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !force && m.token != "" && time.Until(m.expiresAt) > 5*time.Minute {
		return m.token, nil
	}
	ep := m.endpoints()
	s := m.record.Secrets
	clientID := strings.TrimSpace(m.config.ClientID)
	form := url.Values{"grant_type": {"client_credentials"}, "client_id": {clientID}, "scope": {ep.Scope}}
	if m.config.AuthMethod == "certificate" {
		assertion, err := entraClientAssertion(clientID, ep.TokenURL, s["certificatePem"], s["privateKeyPem"])
		if err != nil {
			return "", &tokenError{status: 400, msg: "Certificate credential: " + err.Error()}
		}
		form.Set("client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer")
		form.Set("client_assertion", assertion)
	} else {
		form.Set("client_secret", s["clientSecret"])
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, ep.TokenURL, strings.NewReader(form.Encode()))
	req.Header.Set("content-type", "application/x-www-form-urlencoded")
	res, err := m.client.Do(req)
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
		code := body.Error
		if code == "" {
			code = "unknown"
		}
		desc, _, _ := strings.Cut(body.ErrorDescription, "\r\n")
		return "", &tokenError{status: res.StatusCode, msg: strings.TrimSpace(fmt.Sprintf("Token request failed (%d): %s %s", res.StatusCode, code, desc))}
	}
	if body.ExpiresIn == 0 {
		body.ExpiresIn = 3600
	}
	m.token, m.expiresAt = body.AccessToken, time.Now().Add(time.Duration(body.ExpiresIn)*time.Second)
	return m.token, nil
}

func (m *Microsoft) clearToken() {
	m.mu.Lock()
	m.token = ""
	m.mu.Unlock()
}

// prepare returns the mailbox to send as and the message with this destination's From/Sender changes applied.
func (m *Microsoft) prepare(env Envelope, raw []byte) (string, []byte) {
	if sa := m.SendAs(); sa != "" {
		return sa, policy.RewriteFrom(raw, sa)
	}
	return env.From, policy.DropForeignSender(raw, env.From)
}

// CheckMessage: Exchange Online parses addresses from the MIME headers and answers a malformed one with a bare
// 400 ErrorInvalidRecipients. With "Check address headers" on, the relay calls this so the sending app gets a
// reply that names the header.
func (m *Microsoft) CheckMessage(env Envelope, raw []byte) string {
	_, body := m.prepare(env, raw)
	return mime.FindMalformedAddressHeader(body)
}

func tokenFailure(err error) Result {
	if te, ok := err.(*tokenError); ok && te.status >= 400 && te.status < 500 && te.status != 429 {
		// 400/401 from the token endpoint = bad tenant/client/secret: retrying won't help until config changes.
		return Result{Kind: Permanent, Code: fmt.Sprintf("token-%d", te.status), Detail: err.Error()}
	}
	return Result{Kind: Retry, Code: "token", Detail: err.Error()}
}

func (m *Microsoft) Deliver(ctx context.Context, env Envelope, raw []byte) Result {
	if len(raw) > GraphMaxRawBytes {
		return Result{Kind: Permanent, Code: "size", Detail: fmt.Sprintf("Message is %d bytes; Graph sendMail accepts at most %d", len(raw), GraphMaxRawBytes)}
	}
	from, body := m.prepare(env, raw)
	payload := base64.StdEncoding.EncodeToString(AddEnvelopeBcc(body, env.To))
	target := m.endpoints().Graph + "/v1.0/users/" + mime.EncodeURIComponent(from) + "/sendMail"

	for attempt := 0; attempt < 2; attempt++ {
		token, err := m.Token(ctx, attempt > 0)
		if err != nil {
			return tokenFailure(err)
		}
		rctx, cancel := context.WithTimeout(ctx, 120*time.Second)
		req, err := http.NewRequestWithContext(rctx, http.MethodPost, target, strings.NewReader(payload))
		if err != nil {
			cancel()
			return Result{Kind: Permanent, Code: "url", Detail: err.Error()}
		}
		req.Header.Set("authorization", "Bearer "+token)
		req.Header.Set("content-type", "text/plain")
		res, err := m.client.Do(req)
		if err != nil {
			cancel()
			return Result{Kind: Retry, Code: "network", Detail: err.Error()}
		}
		requestID := res.Header.Get("request-id")
		if requestID == "" {
			requestID = res.Header.Get("client-request-id")
		}
		text, _ := io.ReadAll(io.LimitReader(res.Body, 1<<20))
		res.Body.Close()
		cancel()
		if res.StatusCode == 202 || res.StatusCode == 200 {
			return Result{Kind: OK, Code: fmt.Sprint(res.StatusCode), Detail: "Accepted by Microsoft Graph", UpstreamID: requestID}
		}
		detail := truncate(string(text), 1000)
		var j struct {
			Error *struct {
				Code    string `json:"code"`
				Message string `json:"message"`
			} `json:"error"`
		}
		if json.Unmarshal(text, &j) == nil && j.Error != nil {
			detail = j.Error.Code + ": " + j.Error.Message
		}
		if requestID != "" {
			detail += " (request-id " + requestID + ")"
		}
		if strings.Contains(detail, "ErrorInvalidRecipients") {
			detail += ". " + InvalidRecipientsHint
		}
		if res.StatusCode == 401 && attempt == 0 {
			m.clearToken()
			continue
		}
		if res.StatusCode == 429 || res.StatusCode >= 500 {
			return Result{Kind: Retry, Code: fmt.Sprint(res.StatusCode), Detail: detail, RetryAfter: retryAfter(res.Header.Get("retry-after"))}
		}
		return Result{Kind: Permanent, Code: fmt.Sprint(res.StatusCode), Detail: detail}
	}
	return Result{Kind: Retry, Code: "401", Detail: "Unauthorized after token refresh"}
}

func (m *Microsoft) Test(ctx context.Context, o TestOptions) TestResult {
	if _, err := m.Token(ctx, true); err != nil {
		return TestResult{Detail: err.Error()}
	}
	if o.To != "" {
		return m.sendTest(ctx, o.Address, o.To)
	}
	address := o.Address
	if address == "" {
		address = m.SendAs()
	}
	scope := m.endpoints().Scope
	const untested = "Sending was not tested; use “Send a test message” to confirm Mail.Send and the sender mailbox."
	if address == "" {
		return TestResult{OK: true, Detail: fmt.Sprintf("Sign-in OK: got an access token for %s. %s", scope, untested)}
	}
	// Optional mailbox check: needs User.Read.All; a 403 here is informative, not fatal.
	token, err := m.Token(ctx, false)
	if err != nil {
		return TestResult{Detail: err.Error()}
	}
	rctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(rctx, http.MethodGet, m.endpoints().Graph+"/v1.0/users/"+mime.EncodeURIComponent(address)+"?$select=id,mail", nil)
	if err != nil {
		return TestResult{Detail: err.Error()}
	}
	req.Header.Set("authorization", "Bearer "+token)
	res, err := m.client.Do(req)
	if err != nil {
		return TestResult{Detail: err.Error()}
	}
	res.Body.Close()
	switch {
	case res.StatusCode >= 200 && res.StatusCode <= 299:
		return TestResult{OK: true, Detail: fmt.Sprintf("Sign-in OK and mailbox %s exists. %s", address, untested)}
	case res.StatusCode == 403:
		return TestResult{OK: true, Detail: fmt.Sprintf("Sign-in OK. Mailbox lookup for %s skipped: the app lacks User.Read.All. %s", address, untested)}
	}
	return TestResult{Detail: fmt.Sprintf("Sign-in OK, but mailbox lookup for %s returned %d.", address, res.StatusCode)}
}

// sendTest sends a real test message through Graph so the admin can see who receives it and from which mailbox.
func (m *Microsoft) sendTest(ctx context.Context, address, to string) TestResult {
	from := m.SendAs()
	if from == "" {
		from = address
	}
	if from == "" {
		return TestResult{Detail: "Enter the From mailbox, or set Send as mailbox on this destination."}
	}
	name := m.record.Name
	raw := mime.BuildTextMessage(mime.TextMessage{
		From: from, To: []string{to}, Subject: "Alertmux test: " + name, Hostname: from[strings.LastIndexByte(from, '@')+1:],
		Text: fmt.Sprintf("Test message from Alertmux destination %q, sent as %s through Microsoft Graph.", name, from),
	})
	r := m.Deliver(ctx, Envelope{From: from, To: []string{to}}, raw)
	via := ""
	if sa := m.SendAs(); sa != "" && address != "" && !strings.EqualFold(address, sa) {
		via = fmt.Sprintf(" (send-as override; %s ignored)", address)
	}
	if r.Kind == OK {
		rid := ""
		if r.UpstreamID != "" {
			rid = " (request-id " + r.UpstreamID + ")"
		}
		return TestResult{OK: true, Detail: fmt.Sprintf("Sign-in OK. Test message sent from %s%s to %s%s.", from, via, to, rid)}
	}
	return TestResult{Detail: fmt.Sprintf("Sign-in OK, but sending from %s%s to %s failed: %s: %s", from, via, to, r.Code, r.Detail)}
}
