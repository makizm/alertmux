package destinations

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"regexp"
	"strings"
	"testing"
	"time"
)

func crlf(lines ...string) []byte { return []byte(strings.Join(lines, "\r\n")) }
func b64s(b []byte) string        { return base64.StdEncoding.EncodeToString(b) }

var multipart = crlf(
	`From: "UPS 3" <ups3@contoso.com>`,
	"To: ops@contoso.com",
	"Subject: =?UTF-8?Q?Battery_low_=E2=9A=A0?=",
	"Date: Thu, 20 Nov 2026 09:15:00 +0000",
	"MIME-Version: 1.0",
	`Content-Type: multipart/mixed; boundary="outer"`,
	"",
	"--outer",
	"Content-Type: multipart/alternative; boundary=inner",
	"",
	"--inner",
	"Content-Type: text/plain; charset=utf-8",
	"Content-Transfer-Encoding: quoted-printable",
	"",
	"Battery at 12% =E2=80=94 shutdown in 5 min.=",
	" Check <rack 4> & PDU.",
	"--inner",
	"Content-Type: text/html; charset=utf-8",
	"",
	"<p>Battery at <b>12%</b></p>",
	"--inner--",
	"--outer",
	`Content-Type: application/pdf; name="report.pdf"`,
	`Content-Disposition: attachment; filename="report.pdf"`,
	"Content-Transfer-Encoding: base64",
	"",
	b64s([]byte("%PDF-1.4 fake pdf bytes")),
	"--outer",
	"Content-Type: image/png",
	"Content-Disposition: attachment; filename*=utf-8''Gr%C3%A4fik.png",
	"Content-Transfer-Encoding: base64",
	"",
	b64s([]byte{0x89, 0x50, 0x4e, 0x47}),
	"--outer--",
	"",
)

var newsletter = crlf(
	"From: Acme Cloud <noreply@notifications.acme.example>",
	"Subject: New optional scopes available",
	"Content-Type: text/html; charset=utf-8",
	"",
	`<html><head><style>.x{}</style></head><body><span style="display:none">hidden preheader</span>`,
	"<h1>New optional scopes available</h1><p>Hi Alex,</p><p>"+strings.Repeat("Two connected apps added scopes. ", 12)+"</p>",
	"<ul><li>Allows activating object types</li><li>Allows renaming object types</li></ul>",
	`<p><a href="https://app.example.com/review?a=1&amp;b=(2)">Review app scopes</a></p>`,
	`<img src="https://t.example/pixel" style="display:none" width="1" height="1"></body></html>`,
	"",
)

var chatEnv = Envelope{From: "ups3@contoso.com", To: []string{"ops@contoso.com"}}

// generic round-trips a payload through JSON so tests can walk it like the receiving service would.
func generic(v any) map[string]any {
	b, _ := json.Marshal(v)
	var out map[string]any
	_ = json.Unmarshal(b, &out)
	return out
}

func jsonOf(v any) string {
	b := marshalJSON(v)
	return string(b)
}

// find searches card elements depth-first, through "items" and "columns".
func find(items []any, pred func(map[string]any) bool) map[string]any {
	for _, it := range items {
		x, ok := it.(map[string]any)
		if !ok {
			continue
		}
		if pred(x) {
			return x
		}
		var inner []any
		if v, ok := x["items"].([]any); ok {
			inner = append(inner, v...)
		}
		if v, ok := x["columns"].([]any); ok {
			inner = append(inner, v...)
		}
		if r := find(inner, pred); r != nil {
			return r
		}
	}
	return nil
}

func card(s ChatSummary) map[string]any {
	p := generic(TeamsPayload(s))
	return p["attachments"].([]any)[0].(map[string]any)["content"].(map[string]any)
}

func cardBody(s ChatSummary) []any { return card(s)["body"].([]any) }

func textIs(s string) func(map[string]any) bool {
	return func(x map[string]any) bool { return x["text"] == s }
}

func TestChatSummary(t *testing.T) {
	s := SummarizeForChat(chatEnv, multipart, ChatConfig{IncludeBody: true, MaxBodyChars: 20})
	if s.Subject != "Battery low ⚠" || s.From != `"UPS 3" <ups3@contoso.com>` || s.Body != "Battery at 12% —" || !s.Truncated {
		t.Fatalf("%+v", s)
	}
	off := SummarizeForChat(chatEnv, multipart, ChatConfig{IncludeBody: false, MaxBodyChars: 1500})
	if off.Body != "" || off.Truncated || len(off.Attachments) != 2 {
		t.Fatalf("%+v", off)
	}
}

func TestTeamsPayload(t *testing.T) {
	s := SummarizeForChat(Envelope{From: "a@b.c", To: []string{"x@y.z"}}, multipart, ChatConfig{IncludeBody: true, MaxBodyChars: 1500})
	p := generic(TeamsPayload(s))
	att := p["attachments"].([]any)[0].(map[string]any)
	if p["type"] != "message" || att["contentType"] != "application/vnd.microsoft.card.adaptive" || att["content"].(map[string]any)["type"] != "AdaptiveCard" {
		t.Fatalf("%v", p)
	}
	j := jsonOf(att["content"])
	for _, want := range []string{"Battery low ⚠", "report.pdf (23 B)", "Check <rack 4> & PDU"} {
		if !strings.Contains(j, want) {
			t.Errorf("missing %q", want)
		}
	}
}

func TestParseSender(t *testing.T) {
	for in, want := range map[string][2]string{
		`"UPS 3" <ups3@contoso.com>`:        {"UPS 3", "ups3@contoso.com"},
		"Acme Cloud <noreply@acme.example>": {"Acme Cloud", "noreply@acme.example"},
		"scanner@contoso.com":               {"scanner@contoso.com", ""},
		"<a@b.c>":                           {"a@b.c", ""},
	} {
		if n, a := ParseSender(in); n != want[0] || a != want[1] {
			t.Errorf("%s: %q %q", in, n, a)
		}
	}
}

func TestTeamsCardLayout(t *testing.T) {
	s := SummarizeForChat(Envelope{From: "bounce@acme.example", To: []string{"alex@contoso.com"}}, newsletter, ChatConfig{IncludeBody: true, MaxBodyChars: 4000})
	if s.FromName != "Acme Cloud" {
		t.Fatal(s.FromName)
	}
	if !strings.HasPrefix(s.Preview, "Hi Alex, Two connected apps") || !strings.HasSuffix(s.Preview, "…") || runeLen(s.Preview) > 201 {
		t.Fatalf("preview %q", s.Preview)
	}
	if regexp.MustCompile(`https?:|hidden preheader`).MatchString(s.Preview) {
		t.Fatal("preview has URL or hidden text")
	}
	c := card(s)
	body := c["body"].([]any)
	j := jsonOf(body)
	if regexp.MustCompile(`"title":"(From|To|Date)"`).MatchString(j) {
		t.Error("From/To/Date facts present")
	}
	if find(body, func(x map[string]any) bool { return x["text"] == "Acme Cloud" && x["weight"] == "Bolder" }) == nil ||
		find(body, textIs("noreply@notifications.acme.example")) == nil ||
		find(body, func(x map[string]any) bool {
			return x["text"] == "New optional scopes available" && x["weight"] == "Bolder"
		}) == nil {
		t.Error("sender/subject missing")
	}
	if find(body, func(x map[string]any) bool { return x["type"] == "ColumnSet" }) != nil {
		t.Error("avatar badge present")
	}
	if p := find(body, func(x map[string]any) bool { return x["maxLines"] == 3.0 && x["isSubtle"] == true }); p == nil || p["text"] != s.Preview {
		t.Errorf("preview element %v", p)
	}
	actions, _ := c["actions"].([]any)
	if len(actions) != 1 {
		t.Fatalf("actions %v", actions)
	}
	a := actions[0].(map[string]any)
	if a["type"] != "Action.ShowCard" || a["title"] != "Show full message" {
		t.Fatalf("action %v", a)
	}
	full := a["card"].(map[string]any)["body"].([]any)
	if find(full, textIs("[Review app scopes](https://app.example.com/review?a=1&b=%282%29)")) == nil ||
		find(full, textIs("• Allows activating object types")) == nil {
		t.Errorf("full body: %s", jsonOf(full))
	}
	if regexp.MustCompile(`ToggleVisibility|isVisible`).MatchString(jsonOf(c)) {
		t.Error("ToggleVisibility used")
	}
}

func TestTeamsShortAndBodyOff(t *testing.T) {
	short := crlf(`From: "UPS 3" <ups3@contoso.com>`, "Subject: On battery", "", "Input power lost.", "")
	s := SummarizeForChat(chatEnv, short, ChatConfig{IncludeBody: true, MaxBodyChars: 4000})
	if find(cardBody(s), textIs("Input power lost.")) == nil {
		t.Error("short body missing")
	}
	if _, has := card(s)["actions"]; has {
		t.Error("short body has a toggle")
	}
	off := cardBody(SummarizeForChat(chatEnv, newsletter, ChatConfig{IncludeBody: false, MaxBodyChars: 4000}))
	if find(off, func(x map[string]any) bool { return x["isSubtle"] == true && x["maxLines"] == 3.0 }) != nil {
		t.Error("preview shown with body off")
	}
	if find(off, textIs("New optional scopes available")) == nil {
		t.Error("subject missing with body off")
	}
}

func TestTeamsSizeLimit(t *testing.T) {
	link := `<a href="https://t.example/` + strings.Repeat("x", 900) + `">click</a>`
	big := crlf("From: a@b.c", "Subject: Big", "Content-Type: text/html", "", "<p>"+strings.Repeat(link+" words here. ", 60)+"</p>", "")
	s := SummarizeForChat(Envelope{From: "a@b.c", To: []string{"x@y.z"}}, big, ChatConfig{IncludeBody: true, MaxBodyChars: 10000})
	if s.MarkdownTruncated {
		t.Error("markdown truncated by URL length")
	}
	j := jsonOf(TeamsPayload(s))
	if len(j) > 26000 || strings.Contains(j, strings.Repeat("x", 900)) {
		t.Errorf("payload %d bytes", len(j))
	}
}

func TestInlineImagesAndTables(t *testing.T) {
	rich := crlf(
		`From: "UPS Rack 4" <ups3@contoso.com>`, "Subject: Daily UPS report", "Content-Type: multipart/mixed; boundary=mix", "",
		"--mix", "Content-Type: multipart/related; boundary=rel", "",
		"--rel", "Content-Type: multipart/alternative; boundary=alt", "",
		"--alt", "Content-Type: text/plain", "", "UPS switched to battery twice.",
		"--alt", "Content-Type: text/html", "",
		`<img src="cid:logo@x" alt="Logo"><h2>Daily UPS report</h2><p>The UPS switched to battery`,
		`twice today.</p><table><tr><th>Metric</th><th>Value</th></tr><tr><td>Load</td><td>68%</td></tr></table>`,
		`<p><img src="cid:chart@x" alt="Load chart"><img src="https://t.example/p.gif" alt="tracker"></p>`,
		"--alt--",
		"--rel", "Content-Type: image/png", "Content-ID: <logo@x>", `Content-Disposition: inline; filename="logo.png"`, "Content-Transfer-Encoding: base64", "", b64s(make([]byte, 300)),
		"--rel", "Content-Type: image/png", "Content-ID: <chart@x>", "Content-Transfer-Encoding: base64", "", b64s(make([]byte, 2000)),
		"--rel--",
		"--mix", `Content-Type: text/csv; name="events.csv"`, `Content-Disposition: attachment; filename="events.csv"`, "", "time,load",
		"--mix", "Content-Type: image/png", "Content-ID: <photo@x>", `Content-Disposition: attachment; filename="photo.png"`, "Content-Transfer-Encoding: base64", "", b64s(make([]byte, 10)),
		"--mix--", "",
	)
	s := SummarizeForChat(chatEnv, rich, ChatConfig{IncludeBody: true, MaxBodyChars: 4000})
	var got [][2]any
	for _, a := range s.Attachments {
		got = append(got, [2]any{a.Filename, a.Inline})
	}
	want := [][2]any{{"logo.png", true}, {"(unnamed image/png)", true}, {"events.csv", false}, {"photo.png", false}}
	if jsonOf(got) != jsonOf(want) {
		t.Fatalf("attachments %v", got)
	}
	if s.BodyMarkdown != "🖼 Logo\n\nThe UPS switched to battery twice today.\n\nMetric · Value\nLoad · 68%\n\n🖼 Load chart" {
		t.Errorf("markdown %q", s.BodyMarkdown)
	}
	if s.Preview != "The UPS switched to battery twice today. Metric · Value Load · 68%" {
		t.Errorf("preview %q", s.Preview)
	}
	line := find(cardBody(s), func(x map[string]any) bool { v, _ := x["text"].(string); return strings.HasPrefix(v, "📎") })
	if line == nil || line["text"] != "📎 events.csv (9 B), photo.png (10 B) · 🖼 2 inline images (2 KB)" {
		t.Errorf("attachment line %v", line)
	}
}

func TestSlackPayload(t *testing.T) {
	body := strings.Repeat("x", 6000) + " <b>&"
	p := generic(SlackPayload(ChatSummary{Subject: "S", From: "<a@b.c>", FromName: "a@b.c", To: "x@y.z", Body: body, BodyMarkdown: body, Truncated: true, MarkdownTruncated: true}))
	n := 0
	for _, b := range p["blocks"].([]any) {
		m := b.(map[string]any)
		if txt, ok := m["text"].(map[string]any); ok && m["type"] == "section" {
			n++
			if runeLen(txt["text"].(string)) > 3000 {
				t.Error("section over 3000 chars")
			}
		}
	}
	if n != 3 {
		t.Errorf("%d sections", n)
	}
	j := jsonOf(p["blocks"])
	for _, want := range []string{"&lt;a@b.c&gt;", "&lt;b&gt;&amp;", "message truncated"} {
		if !strings.Contains(j, want) {
			t.Errorf("missing %q", want)
		}
	}
	if p["text"] != "📧 S — from <a@b.c>" {
		t.Errorf("text %v", p["text"])
	}
}

func TestChatValidation(t *testing.T) {
	for u, ok := range map[string]bool{
		"https://prod-12.westus.logic.azure.com/workflows/abc": true, "http://127.0.0.1:4010/teams/x": true,
		"http://example.com/hook": false, "not a url": false,
	} {
		if ValidWebhookURL(u) != ok {
			t.Errorf("%s", u)
		}
	}
	sp := func(s string) *string { return &s }
	common := map[string]any{"includeBody": true, "maxBodyChars": 1500.0}
	with := func(extra map[string]any) map[string]any {
		out := map[string]any{}
		for k, v := range common {
			out[k] = v
		}
		for k, v := range extra {
			out[k] = v
		}
		return out
	}
	check := func(name string, got []string, n int) {
		if len(got) != n {
			t.Errorf("%s: %v", name, got)
		}
	}
	check("teams ok", ValidateTeamsConfig(common, map[string]*string{"webhookUrl": sp("https://x.example/hook")}, nil), 0)
	check("stored", ValidateTeamsConfig(common, map[string]*string{}, map[string]string{"webhookUrl": "https://stored.example"}), 0)
	check("cleared", ValidateTeamsConfig(common, map[string]*string{"webhookUrl": nil}, map[string]string{"webhookUrl": "https://stored.example"}), 1)
	check("max", ValidateTeamsConfig(with(map[string]any{"maxBodyChars": 99999.0}), map[string]*string{"webhookUrl": sp("https://x.example")}, nil), 1)
	bot := with(map[string]any{"method": "bot", "channel": "#alerts", "apiBaseUrl": "https://slack-gov.com/api"})
	check("bot", ValidateSlackConfig(bot, map[string]*string{"botToken": sp("xoxb-1")}, nil), 0)
	check("bad token", ValidateSlackConfig(bot, map[string]*string{"botToken": sp("nope")}, nil), 1)
	noChan := with(map[string]any{"method": "bot", "channel": "", "apiBaseUrl": "https://slack-gov.com/api"})
	check("no channel", ValidateSlackConfig(noChan, map[string]*string{"botToken": sp("xoxb-1")}, nil), 1)
	hook := with(map[string]any{"method": "webhook", "channel": "", "apiBaseUrl": ""})
	check("webhook", ValidateSlackConfig(hook, map[string]*string{"webhookUrl": sp("https://hooks.slack.com/services/T/B/x")}, nil), 0)
}

func chatRec(config map[string]any) map[string]any {
	c := map[string]any{"includeBody": true, "maxBodyChars": 1500.0}
	for k, v := range config {
		c[k] = v
	}
	return c
}

func TestTeamsDelivery(t *testing.T) {
	status := 202
	f := &fakeHTTP{handler: func(call) (*http.Response, error) {
		if status == 202 {
			return resp(202, ""), nil
		}
		return resp(status, "nope", "retry-after", "3"), nil
	}}
	d := NewTeams(record("teams-webhook", chatRec(nil), map[string]string{"webhookUrl": "https://flow.example/hook"}), f.client())
	if r := d.Deliver(ctx, chatEnv, multipart); r.Kind != OK {
		t.Fatalf("%+v", r)
	}
	var sent map[string]any
	_ = json.Unmarshal([]byte(f.calls[0].Body), &sent)
	if f.calls[0].URL != "https://flow.example/hook" || sent["attachments"].([]any)[0].(map[string]any)["content"].(map[string]any)["type"] != "AdaptiveCard" {
		t.Fatalf("%s %v", f.calls[0].URL, sent)
	}
	status = 429
	if r := d.Deliver(ctx, chatEnv, multipart); r.Kind != Retry || r.RetryAfter == nil || *r.RetryAfter != 3*time.Second {
		t.Fatalf("429: %+v", r)
	}
	status = 404
	if r := d.Deliver(ctx, chatEnv, multipart); r.Kind != Permanent {
		t.Fatalf("404: %+v", r)
	}
	down := &fakeHTTP{handler: func(call) (*http.Response, error) { return nil, errors.New("fetch failed") }}
	if r := NewTeams(record("teams-webhook", chatRec(nil), map[string]string{"webhookUrl": "https://flow.example/hook"}), down.client()).Deliver(ctx, chatEnv, multipart); r.Kind != Retry {
		t.Fatalf("network: %+v", r)
	}
}

func TestSlackWebhook(t *testing.T) {
	status := 200
	f := &fakeHTTP{handler: func(call) (*http.Response, error) {
		if status == 200 {
			return resp(200, "ok"), nil
		}
		return resp(status, "channel_is_archived"), nil
	}}
	d := NewSlack(record("slack", chatRec(map[string]any{"method": "webhook"}), map[string]string{"webhookUrl": "https://hooks.slack.com/services/T/B/x"}), f.client())
	if r := d.Deliver(ctx, chatEnv, multipart); r.Kind != OK {
		t.Fatalf("%+v", r)
	}
	var sent map[string]any
	_ = json.Unmarshal([]byte(f.calls[0].Body), &sent)
	if sent["blocks"].([]any)[0].(map[string]any)["type"] != "header" {
		t.Fatalf("%v", sent)
	}
	if _, has := sent["channel"]; has {
		t.Fatal("webhook payload has channel")
	}
	status = 410
	if r := d.Deliver(ctx, chatEnv, multipart); r.Kind != Permanent || !strings.Contains(r.Detail, "channel_is_archived") {
		t.Fatalf("410: %+v", r)
	}
}

func TestSlackBot(t *testing.T) {
	reply := `{"ok":true,"channel":"C123","ts":"1.2"}`
	f := &fakeHTTP{handler: func(call) (*http.Response, error) { return resp(200, reply), nil }}
	d := NewSlack(record("slack", chatRec(map[string]any{"method": "bot", "channel": "C123", "apiBaseUrl": "https://slack-gov.com/api/"}), map[string]string{"botToken": "xoxb-abc"}), f.client())
	r := d.Deliver(ctx, chatEnv, multipart)
	if r.Kind != OK || r.UpstreamID != "1.2" {
		t.Fatalf("%+v", r)
	}
	var sent map[string]any
	_ = json.Unmarshal([]byte(f.calls[0].Body), &sent)
	if f.calls[0].URL != "https://slack-gov.com/api/chat.postMessage" || f.calls[0].Header.Get("authorization") != "Bearer xoxb-abc" || sent["channel"] != "C123" {
		t.Fatalf("%s %v", f.calls[0].URL, sent)
	}
	reply = `{"ok":false,"error":"not_in_channel"}`
	if r := d.Deliver(ctx, chatEnv, multipart); r.Kind != Permanent || !strings.Contains(r.Detail, "invite the bot") {
		t.Fatalf("not_in_channel: %+v", r)
	}
	reply = `{"ok":false,"error":"ratelimited"}`
	if r := d.Deliver(ctx, chatEnv, multipart); r.Kind != Retry {
		t.Fatalf("ratelimited: %+v", r)
	}
}
