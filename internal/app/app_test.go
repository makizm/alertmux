// End to end: real SMTP listener + admin HTTP API + SSE + queue, delivering to the mock upstream.
package app

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/textproto"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/makizm/alertmux/internal/config"
	"github.com/makizm/alertmux/internal/mockupstream"
	"github.com/makizm/alertmux/internal/store"
)

type env struct {
	t      *testing.T
	app    *App
	base   string
	smtp   string
	mock   *mockupstream.Mock
	cookie string
	csrf   string
}

type apiResult struct {
	Status int
	JSON   any
	Header http.Header
}

func (r apiResult) obj() map[string]any { m, _ := r.JSON.(map[string]any); return m }

func (e *env) call(method, path string, body any, headers ...string) apiResult {
	e.t.Helper()
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, e.base+path, rd)
	req.Header.Set("cookie", e.cookie)
	req.Header.Set("x-csrf-token", e.csrf)
	if body != nil {
		req.Header.Set("content-type", "application/json")
	}
	for i := 0; i+1 < len(headers); i += 2 {
		req.Header.Set(headers[i], headers[i+1])
	}
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	res, err := client.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer res.Body.Close()
	raw, _ := io.ReadAll(res.Body)
	var j any
	_ = json.Unmarshal(raw, &j)
	return apiResult{res.StatusCode, j, res.Header}
}

type sendOpts struct {
	from, subject, raw string
	to                 []string
	user, pass         string
}

type sendResult struct {
	ok   bool
	code int
	msg  string
}

var queuedAs = regexp.MustCompile(`queued as (\w+)`)

func (r sendResult) id(t *testing.T) string {
	t.Helper()
	m := queuedAs.FindStringSubmatch(r.msg)
	if !r.ok || m == nil {
		t.Fatalf("not queued: %+v", r)
	}
	return m[1]
}

// send speaks SMTP directly so every reply code and text can be checked.
func (e *env) send(o sendOpts) sendResult {
	if o.from == "" {
		o.from = "scanner@contoso.com"
	}
	if o.raw == "" {
		subject := o.subject
		if subject == "" {
			subject = "e2e"
		}
		o.raw = fmt.Sprintf("From: %s\r\nTo: %s\r\nSubject: %s\r\nMessage-ID: <%d@e2e>\r\n\r\nhello\r\n", o.from, strings.Join(o.to, ", "), subject, time.Now().UnixNano())
	}
	conn, err := net.DialTimeout("tcp", e.smtp, 5*time.Second)
	if err != nil {
		return sendResult{msg: err.Error()}
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	tp := textproto.NewConn(conn)
	fail := func(err error) sendResult {
		if te, ok := err.(*textproto.Error); ok {
			return sendResult{code: te.Code, msg: te.Msg}
		}
		return sendResult{msg: err.Error()}
	}
	cmd := func(expect int, format string, args ...any) error {
		id, err := tp.Cmd(format, args...)
		if err != nil {
			return err
		}
		tp.StartResponse(id)
		defer tp.EndResponse(id)
		_, _, err = tp.ReadResponse(expect)
		return err
	}
	if _, _, err := tp.ReadResponse(220); err != nil {
		return fail(err)
	}
	if err := cmd(250, "EHLO e2e.test"); err != nil {
		return fail(err)
	}
	if o.user != "" {
		ir := base64.StdEncoding.EncodeToString([]byte("\x00" + o.user + "\x00" + o.pass))
		if err := cmd(235, "AUTH PLAIN %s", ir); err != nil {
			return fail(err)
		}
	}
	if err := cmd(250, "MAIL FROM:<%s>", o.from); err != nil {
		return fail(err)
	}
	for _, to := range o.to {
		if err := cmd(250, "RCPT TO:<%s>", to); err != nil {
			return fail(err)
		}
	}
	if err := cmd(354, "DATA"); err != nil {
		return fail(err)
	}
	w := tp.DotWriter()
	_, _ = io.WriteString(w, o.raw)
	_ = w.Close()
	_, msg, err := tp.ReadResponse(250)
	if err != nil {
		return fail(err)
	}
	_ = cmd(221, "QUIT")
	return sendResult{ok: true, code: 250, msg: msg}
}

func waitFor(t *testing.T, timeout time.Duration, cond func() bool) {
	t.Helper()
	end := time.Now().Add(timeout)
	for time.Now().Before(end) {
		if cond() {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("timed out")
}

func (e *env) msg(id string) *store.MessageRow {
	m, _ := e.app.Store.GetMessage(id)
	if m == nil {
		return &store.MessageRow{}
	}
	return m
}

func (e *env) status(id string) string { return e.msg(id).Status }

func freePort(t *testing.T) int {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port
}

func TestEndToEnd(t *testing.T) {
	mock, err := mockupstream.Start("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer mock.Close()
	// freePort closes its probe before the app binds the port, so another process can take it in between.
	// The listener does not retry a failed bind, so start over on a fresh port when that happens.
	var (
		a        *App
		port     int
		smtpPort int
		cfg      config.Config
	)
	for try := 1; ; try++ {
		smtpPort = freePort(t)
		cfg = config.Config{DataDir: t.TempDir(), HTTPHost: "127.0.0.1", HTTPPort: 0, SMTPPort: smtpPort,
			AdminPassword: "e2e-password-123", SecretKey: "e2e-secret", CookieSecure: "never", HTTPS: "off"}
		if a, err = New(cfg, Options{}); err != nil {
			t.Fatal(err)
		}
		if port, err = a.Start(); err != nil {
			t.Fatal(err)
		}
		st := a.Listener.Status()
		if st.Running {
			break
		}
		a.Stop()
		if try == 3 {
			msg := "unknown error"
			if st.Error != nil {
				msg = *st.Error
			}
			t.Fatalf("SMTP listener did not start: %s", msg)
		}
	}
	defer a.Stop()
	e := &env{t: t, app: a, base: fmt.Sprintf("http://127.0.0.1:%d", port), smtp: fmt.Sprintf("127.0.0.1:%d", smtpPort), mock: mock}

	var m365 string

	t.Run("sign-in and CSRF", func(t *testing.T) {
		e.t = t
		if r := e.call("GET", "/api/settings", nil); r.Status != 401 {
			t.Fatalf("settings unauthenticated: %d", r.Status)
		}
		if r := e.call("GET", "/messages", nil); r.Status != 302 {
			t.Fatalf("page unauthenticated: %d", r.Status)
		}
		if r := e.call("POST", "/api/login", map[string]any{"password": "nope"}); r.Status != 401 {
			t.Fatalf("wrong password: %d", r.Status)
		}
		login := e.call("POST", "/api/login", map[string]any{"password": cfg.AdminPassword})
		if login.Status != 200 {
			t.Fatalf("login: %d", login.Status)
		}
		e.cookie = strings.SplitN(login.Header.Get("set-cookie"), ";", 2)[0]
		e.csrf, _ = e.call("GET", "/api/session", nil).obj()["csrf"].(string)
		if r := e.call("PUT", "/api/settings", map[string]any{}, "x-csrf-token", "bad"); r.Status != 403 {
			t.Fatalf("bad csrf: %d", r.Status)
		}
		if r := e.call("GET", "/messages", nil); r.Status != 200 {
			t.Fatalf("page: %d", r.Status)
		}
		// The default allowlist leaves out loopback, where the test clients connect from.
		if r := e.call("PUT", "/api/settings", map[string]any{"smtp": map[string]any{"allowedNetworks": []string{"127.0.0.0/8"}}}); r.Status != 200 {
			t.Fatalf("allow loopback: %d", r.Status)
		}
	})

	t.Run("no destination → 451", func(t *testing.T) {
		if r := e.send(sendOpts{to: []string{"a@contoso.com"}}); r.ok || r.code != 451 {
			t.Fatalf("%+v", r)
		}
	})

	t.Run("Microsoft destination, delivery and SSE", func(t *testing.T) {
		e.t = t
		bad := e.call("POST", "/api/destinations", map[string]any{"kind": "microsoft-graph", "name": "x", "config": map[string]any{"cloud": "global"}, "secrets": map[string]any{}})
		if details, _ := bad.obj()["details"].([]any); bad.Status != 400 || len(details) < 3 {
			t.Fatalf("invalid destination: %d %v", bad.Status, bad.JSON)
		}
		created := e.call("POST", "/api/destinations", map[string]any{
			"kind": "microsoft-graph", "name": "Mock M365",
			"config":  map[string]any{"cloud": "custom", "authorityUrl": mock.URL, "graphUrl": mock.URL, "tenantId": "contoso", "clientId": "cid", "authMethod": "secret"},
			"secrets": map[string]any{"clientSecret": "super-secret"},
		})
		raw, _ := json.Marshal(created.JSON)
		if created.Status != 200 || strings.Contains(string(raw), "super-secret") || created.obj()["secretsSet"].(map[string]any)["clientSecret"] != true {
			t.Fatalf("create: %d %s", created.Status, raw)
		}
		m365 = created.obj()["id"].(string)
		if def := e.call("GET", "/api/routes", nil).obj()["defaultDestinationId"]; def != m365 {
			t.Fatalf("default destination %v", def)
		}
		if ok := e.call("POST", "/api/destinations/"+m365+"/test", map[string]any{}).obj()["ok"]; ok != true {
			t.Fatal("destination test failed")
		}

		// Listen to SSE while sending.
		req, _ := http.NewRequest("GET", e.base+"/api/stream?types=message", nil)
		req.Header.Set("cookie", e.cookie)
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		var mu sync.Mutex
		var events []map[string]any
		go func() {
			sc := bufio.NewScanner(res.Body)
			for sc.Scan() {
				if d, ok := strings.CutPrefix(sc.Text(), "data: "); ok {
					var ev map[string]any
					if json.Unmarshal([]byte(d), &ev) == nil {
						mu.Lock()
						events = append(events, ev)
						mu.Unlock()
					}
				}
			}
		}()
		seen := func(id, status string) bool {
			mu.Lock()
			defer mu.Unlock()
			return slices.ContainsFunc(events, func(ev map[string]any) bool { return ev["id"] == id && ev["status"] == status })
		}

		r := e.send(sendOpts{to: []string{"alice@contoso.com"}, subject: "Hello e2e"})
		id := r.id(t)
		waitFor(t, 8*time.Second, func() bool { return seen(id, "sent") })
		res.Body.Close()
		if !seen(id, "queued") {
			t.Error("no queued event")
		}
		sent := mock.Sent()
		last := sent[len(sent)-1]
		if last.Sender != "scanner@contoso.com" || !strings.Contains(last.MIME, "Subject: Hello e2e") || !regexp.MustCompile(`^Received: from .* with ESMTP id `).MatchString(last.MIME) {
			t.Fatalf("sent: %+v", last)
		}
		detail := e.call("GET", "/api/messages/"+id, nil).obj()
		attempts := detail["attempts"].([]any)
		if detail["message"].(map[string]any)["status"] != "sent" || attempts[0].(map[string]any)["ok"] != true || detail["bodyStored"] != false {
			t.Fatalf("detail: %v", detail)
		}
	})

	t.Run("address-header check", func(t *testing.T) {
		e.t = t
		raw := "From: \"scanner@contoso.com\"\r\nTo: alice@contoso.com\r\nSubject: bad\r\n\r\nhi\r\n"
		offID := e.send(sendOpts{to: []string{"alice@contoso.com"}, raw: raw}).id(t)
		waitFor(t, 8*time.Second, func() bool { return e.status(offID) == "sent" })

		if r := e.call("PUT", "/api/settings", map[string]any{"delivery": map[string]any{"checkAddressHeaders": true}}); r.Status != 200 {
			t.Fatalf("settings: %d %v", r.Status, r.JSON)
		}
		before := len(mock.Sent())
		r := e.send(sendOpts{to: []string{"alice@contoso.com"}, raw: raw})
		if r.ok || r.code != 550 || !strings.Contains(r.msg, `5.6.0 Malformed From header: "scanner@contoso.com" is a quoted name with no address`) {
			t.Fatalf("%+v", r)
		}
		if len(mock.Sent()) != before {
			t.Fatal("Graph was called")
		}
		rejected, _ := e.call("GET", "/api/messages?status=rejected", nil).JSON.([]any)
		if !slices.ContainsFunc(rejected, func(m any) bool {
			s, _ := m.(map[string]any)["lastError"].(string)
			return strings.Contains(s, "Malformed From header")
		}) {
			t.Fatalf("rejected list: %v", rejected)
		}
		e.call("PUT", "/api/settings", map[string]any{"delivery": map[string]any{"checkAddressHeaders": false}})
	})

	t.Run("permanent, throttled and manual retry", func(t *testing.T) {
		e.t = t
		e.call("PUT", "/api/settings", map[string]any{"delivery": map[string]any{"maxAttempts": 2, "retryBaseSeconds": 1, "retryMaxSeconds": 1, "concurrency": 4}})
		dID := e.send(sendOpts{to: []string{"denied@contoso.com"}}).id(t)
		tID := e.send(sendOpts{to: []string{"throttle@contoso.com"}}).id(t)
		waitFor(t, 8*time.Second, func() bool { return e.status(dID) == "failed" })
		if m := e.msg(dID); m.LastError == nil || !strings.Contains(*m.LastError, "ErrorAccessDenied") || m.Attempts != 1 {
			t.Fatalf("denied: %+v", m)
		}
		waitFor(t, 10*time.Second, func() bool { return e.status(tID) == "failed" })
		if m := e.msg(tID); m.Attempts != 2 {
			t.Fatalf("throttled attempts %d", m.Attempts)
		}
		if r := e.call("POST", "/api/messages/"+tID+"/retry", nil); r.Status != 200 {
			t.Fatalf("retry: %d", r.Status)
		}
		waitFor(t, 10*time.Second, func() bool {
			at, _ := a.Store.ListAttempts(tID)
			return e.status(tID) == "failed" && e.msg(tID).Attempts == 2 && len(at) == 4
		})
	})

	t.Run("sender allow-list, AUTH and IP allow-list", func(t *testing.T) {
		e.t = t
		if r := e.call("PUT", "/api/settings", map[string]any{"sender": map[string]any{"allowed": []string{"@contoso.com"}}}); r.Status != 200 {
			t.Fatal(r.Status)
		}
		if r := e.send(sendOpts{from: "evil@elsewhere.com", to: []string{"a@contoso.com"}}); r.code != 550 {
			t.Fatalf("%+v", r)
		}
		rejected, _ := e.call("GET", "/api/messages?status=rejected", nil).JSON.([]any)
		if !slices.ContainsFunc(rejected, func(m any) bool { return m.(map[string]any)["mailFrom"] == "evil@elsewhere.com" }) {
			t.Fatal("rejection not logged")
		}
		if r := e.call("POST", "/api/users", map[string]any{"username": "printer", "password": "short"}); r.Status != 400 {
			t.Fatal(r.Status)
		}
		if r := e.call("POST", "/api/users", map[string]any{"username": "printer", "password": "long-enough-password"}); r.Status != 200 {
			t.Fatal(r.Status)
		}
		// Port 25 never takes logins (they go to 587 or 465), even with login required there.
		if r := e.call("PUT", "/api/settings", map[string]any{"smtp": map[string]any{"requireLogin": true}}); r.Status != 200 {
			t.Fatal(r.Status)
		}
		waitFor(t, 5*time.Second, func() bool { return a.Listener.Status().Running })
		if r := e.send(sendOpts{to: []string{"a@contoso.com"}, user: "printer", pass: "long-enough-password"}); r.code != 503 {
			t.Fatalf("AUTH on port 25: %+v", r)
		}
		if r := e.call("PUT", "/api/settings", map[string]any{"smtp": map[string]any{"allowedNetworks": []string{"10.99.0.0/16"}}}); r.Status != 200 {
			t.Fatal(r.Status)
		}
		if r := e.send(sendOpts{to: []string{"a@contoso.com"}}); r.ok || !strings.Contains(r.msg, "not allowed") {
			t.Fatalf("blocked: %+v", r)
		}
		e.call("PUT", "/api/settings", map[string]any{"smtp": map[string]any{"allowedNetworks": []string{"127.0.0.0/8"}, "requireLogin": false}})
	})

	t.Run("invalid settings", func(t *testing.T) {
		e.t = t
		r := e.call("PUT", "/api/settings", map[string]any{"smtp": map[string]any{"maxRecipients": 70000, "allowedNetworks": []string{"nope"}}})
		if details, _ := r.obj()["details"].([]any); r.Status != 400 || len(details) != 2 {
			t.Fatalf("%d %v", r.Status, r.JSON)
		}
	})

	t.Run("routing fan-out to Teams and Slack", func(t *testing.T) {
		e.t = t
		mk := func(body map[string]any) string {
			r := e.call("POST", "/api/destinations", body)
			raw, _ := json.Marshal(r.JSON)
			if r.Status != 200 || regexp.MustCompile(`xoxb-mock|/teams/ops`).Match(raw) {
				t.Fatalf("%d %s", r.Status, raw)
			}
			return r.obj()["id"].(string)
		}
		teams := mk(map[string]any{"kind": "teams-webhook", "name": "Mock Teams", "config": map[string]any{"includeBody": true, "maxBodyChars": 500}, "secrets": map[string]any{"webhookUrl": mock.URL + "/teams/ops"}})
		slackCfg := func(channel string) map[string]any {
			return map[string]any{"method": "bot", "channel": channel, "apiBaseUrl": mock.URL + "/slack-api", "includeBody": true, "maxBodyChars": 500}
		}
		slack := mk(map[string]any{"kind": "slack", "name": "Mock Slack", "config": slackCfg("C0ALERTS"), "secrets": map[string]any{"botToken": "xoxb-mock"}})
		if r := e.call("POST", "/api/destinations", map[string]any{"kind": "slack", "name": "x", "config": map[string]any{"method": "bot"}, "secrets": map[string]any{"botToken": "bad"}}); r.Status != 400 {
			t.Fatal(r.Status)
		}
		for _, id := range []string{teams, slack} {
			if ok := e.call("POST", "/api/destinations/"+id+"/test", map[string]any{}).obj()["ok"]; ok != true {
				t.Fatalf("test %s failed", id)
			}
		}
		if r := e.call("PUT", "/api/routes", map[string]any{"defaultDestinationId": m365, "rules": []any{map[string]any{
			"name": "UPS alerts", "match": map[string]any{"senders": []string{"ups3@contoso.com"}}, "destinationIds": []string{m365, teams, slack}, "stop": true,
		}}}); r.Status != 200 {
			t.Fatalf("routes: %d %v", r.Status, r.JSON)
		}
		before := len(mock.Chat())
		id := e.send(sendOpts{from: "ups3@contoso.com", to: []string{"ops@contoso.com"}, subject: "Battery low on UPS 3"}).id(t)
		waitFor(t, 8*time.Second, func() bool { return e.status(id) == "sent" })
		ds, _ := a.Store.ListDeliveries(id)
		var got []string
		for _, d := range ds {
			got = append(got, d.DestinationID)
			if d.Status != "sent" {
				t.Errorf("%s: %s", d.DestinationID, d.Status)
			}
		}
		want := []string{m365, teams, slack}
		slices.Sort(got)
		slices.Sort(want)
		if !slices.Equal(got, want) {
			t.Fatalf("deliveries %v", got)
		}
		posted := mock.Chat()[before:]
		var card, bot map[string]any
		for _, p := range posted {
			switch p.Path {
			case "/teams/ops":
				card = p.Body
			case "/slack-api/chat.postMessage":
				bot = p.Body
			}
		}
		cj, _ := json.Marshal(card)
		if !strings.Contains(string(cj), "Battery low on UPS 3") || bot["channel"] != "C0ALERTS" || !strings.Contains(fmt.Sprint(bot["text"]), "Battery low on UPS 3") {
			t.Fatalf("posted: %v", posted)
		}

		otherID := e.send(sendOpts{to: []string{"a@contoso.com"}, subject: "Normal mail"}).id(t)
		waitFor(t, 8*time.Second, func() bool { return e.status(otherID) == "sent" })
		if ds, _ := a.Store.ListDeliveries(otherID); len(ds) != 1 || ds[0].DestinationID != m365 {
			t.Fatalf("default route: %v", ds)
		}

		e.call("PUT", "/api/destinations/"+slack, map[string]any{"name": "Mock Slack", "config": slackCfg("missing"), "secrets": map[string]any{}})
		pID := e.send(sendOpts{from: "ups3@contoso.com", to: []string{"ops@contoso.com"}, subject: "Partial"}).id(t)
		waitFor(t, 8*time.Second, func() bool { return e.status(pID) == "partial" })
		if m := e.msg(pID); m.LastError == nil || !strings.Contains(*m.LastError, "channel_not_found") {
			t.Fatalf("partial: %+v", m)
		}
		e.call("PUT", "/api/routes", map[string]any{"defaultDestinationId": m365, "rules": []any{}})
	})

	t.Run("queue resumes interrupted deliveries", func(t *testing.T) {
		id := "zzresume0001"
		if _, err := a.Store.InsertMessage(store.MessageRow{
			ID: id, ClientIP: "127.0.0.1", Helo: "x", MailFrom: "scanner@contoso.com", SendAs: "scanner@contoso.com", RcptTo: []string{"a@contoso.com"},
			Subject: "resume", Size: 10, Status: "queued", Destinations: []string{m365},
		}, []byte("Subject: resume\r\nTo: a@contoso.com\r\n\r\nhi\r\n")); err != nil {
			t.Fatal(err)
		}
		if _, err := a.Store.DB.Exec(`UPDATE deliveries SET status = 'sending' WHERE message_id = ?`, id); err != nil {
			t.Fatal(err)
		}
		if err := a.Store.ResetSending(); err != nil {
			t.Fatal(err)
		}
		a.Relay.Kick()
		waitFor(t, 8*time.Second, func() bool { return e.status(id) == "sent" })
	})
}
