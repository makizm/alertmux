package destinations

// Chat destinations post a summary of each email (subject, sender, recipients, attachment names and the
// readable body) to a Microsoft Teams channel or a Slack channel.
//
// Teams: a Workflows (Power Automate) "When a Teams webhook request is received" URL. Office 365 connectors
// were retired, and app-only Graph can't post normal channel messages, so a webhook is the supported path.
// Slack: an incoming-webhook URL, or a bot token + channel via chat.postMessage (also GovSlack).

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/makizm/alertmux/internal/mime"
	"github.com/makizm/alertmux/internal/ordered"
	"github.com/makizm/alertmux/internal/store"
)

// ChatMaxRawBytes: chat posts render text, so the only size limit is the SMTP listener's own.
const ChatMaxRawBytes = 150 * 1024 * 1024

type ChatConfig struct {
	// IncludeBody includes the message body (trimmed to MaxBodyChars). Off = subject, sender and attachments only.
	IncludeBody  bool `json:"includeBody"`
	MaxBodyChars int  `json:"maxBodyChars"`
	// Slack only.
	Method string `json:"method"`
	// Channel (bot mode): channel ID (C0123…) or name (#alerts). The bot must be a member of the channel.
	Channel string `json:"channel"`
	// APIBaseURL (bot mode): https://slack.com/api, or https://slack-gov.com/api for GovSlack.
	APIBaseURL string `json:"apiBaseUrl"`
}

// SlackAPIBasesMeta is for /api/meta.
func SlackAPIBasesMeta() ordered.Map {
	return ordered.Map{}.Set("https://slack.com/api", "Slack (slack.com)").Set("https://slack-gov.com/api", "GovSlack (slack-gov.com)")
}

// ValidWebhookURL accepts HTTPS only, except plain HTTP to this machine (for local testing with a mock).
func ValidWebhookURL(u string) bool {
	p, err := url.Parse(u)
	if err != nil || p.Host == "" {
		return false
	}
	if p.Scheme == "https" {
		return true
	}
	h := p.Hostname()
	return p.Scheme == "http" && (h == "localhost" || h == "127.0.0.1" || h == "::1")
}

func validateChatCommon(c ChatConfig) []string {
	if c.MaxBodyChars < 0 || c.MaxBodyChars > 10_000 {
		return []string{"Max body length must be 0–10000 characters"}
	}
	return []string{}
}

func ValidateTeamsConfig(config map[string]any, secrets map[string]*string, existing map[string]string) []string {
	var c ChatConfig
	decodeConfig(config, &c)
	errs := validateChatCommon(c)
	u := secretValue("webhookUrl", secrets, existing)
	if u == "" {
		errs = append(errs, "Workflows webhook URL is required")
	} else if !ValidWebhookURL(u) {
		errs = append(errs, "Webhook URL must be an https:// URL")
	}
	return errs
}

var slackTokenRe = regexp.MustCompile(`^xox[bp]-`)

func ValidateSlackConfig(config map[string]any, secrets map[string]*string, existing map[string]string) []string {
	var c ChatConfig
	decodeConfig(config, &c)
	errs := validateChatCommon(c)
	if c.Method == "bot" {
		if strings.TrimSpace(c.Channel) == "" {
			errs = append(errs, "Channel is required for bot mode")
		}
		if c.APIBaseURL == "" || !ValidWebhookURL(c.APIBaseURL) {
			errs = append(errs, "Slack API base URL must be an https:// URL")
		}
		token := secretValue("botToken", secrets, existing)
		if token == "" {
			errs = append(errs, "Bot token is required")
		} else if !slackTokenRe.MatchString(token) {
			errs = append(errs, "Bot token should start with xoxb- (bot) or xoxp- (user)")
		}
	} else {
		u := secretValue("webhookUrl", secrets, existing)
		if u == "" {
			errs = append(errs, "Incoming webhook URL is required")
		} else if !ValidWebhookURL(u) {
			errs = append(errs, "Webhook URL must be an https:// URL")
		}
	}
	return errs
}

// ---- message summary shared by both ----

type ChatSummary struct {
	Subject string
	// From is the raw From header (or envelope sender).
	From string
	// FromName is the display name from the From header, or the address when there is none.
	FromName string
	// FromAddress is the sender address, or "" when it is the same as FromName.
	FromAddress string
	To          string
	Date        string
	// Body is plain text, links written as "text (url)". Capped at MaxBodyChars.
	Body string
	// BodyMarkdown is the same body with markdown links, for Teams. Capped at MaxBodyChars of visible text.
	BodyMarkdown string
	// Preview is one paragraph (no URLs), like a mail client's message list.
	Preview string
	// Truncated: Body was cut at MaxBodyChars. MarkdownTruncated: BodyMarkdown was.
	Truncated         bool
	MarkdownTruncated bool
	Attachments       []mime.Attachment
}

const PreviewChars = 200

var (
	senderRe = regexp.MustCompile(`^\s*(?:"?([^"<]*?)"?\s*)?<([^>]*)>\s*$`)
	unescape = regexp.MustCompile(`\\(.)`)
	spaceRun = regexp.MustCompile(`[\t\n\v\f\r \x{00a0}\x{1680}\x{2000}-\x{200a}\x{2028}\x{2029}\x{202f}\x{205f}\x{3000}\x{feff}]+`)
	tailWord = regexp.MustCompile(`[\t\n\v\f\r \x{00a0}\x{1680}\x{2000}-\x{200a}\x{2028}\x{2029}\x{202f}\x{205f}\x{3000}\x{feff}]+[^\t\n\v\f\r \x{00a0}\x{1680}\x{2000}-\x{200a}\x{2028}\x{2029}\x{202f}\x{205f}\x{3000}\x{feff}]*$`)
	mdToken  = regexp.MustCompile(`\[[^\]]*\]\([^)]*\)|\s+|[^\s\[]+|\[`)
	linkURL  = regexp.MustCompile(` \((?:https?|mailto):[^)\s]*\)`)
)

// ParseSender splits `"Name" <a@b.c>` / `Name <a@b.c>` / `a@b.c` into a display name and address.
func ParseSender(from string) (name, address string) {
	m := senderRe.FindStringSubmatch(from)
	address = strings.TrimSpace(from)
	if m != nil {
		address = strings.TrimSpace(m[2])
		name = strings.TrimSpace(unescape.ReplaceAllString(m[1], "$1"))
	}
	if name != "" && !strings.EqualFold(name, address) {
		return name, address
	}
	if address == "" {
		return "(unknown sender)", ""
	}
	return address, ""
}

func trimSpaceJS(s string) string { return strings.TrimSpace(strings.Trim(s, " \uFEFF")) }

// cut cuts on a word boundary at or before max characters.
func cut(text string, max int) string {
	if runeLen(text) <= max {
		return text
	}
	return tailWord.ReplaceAllString(truncate(text, max), "")
}

// cutMarkdown caps markdown by visible length: link URLs don't count, and a link is never cut in half.
func cutMarkdown(md string, max int) string {
	visible := 0
	var out strings.Builder
	for _, tok := range mdToken.FindAllString(md, -1) {
		n := runeLen(tok)
		if strings.HasPrefix(tok, "[") && strings.Contains(tok, "](") {
			n = runeLen(tok[:strings.Index(tok, "](")]) - 1
		}
		if visible+n > max {
			break
		}
		out.WriteString(tok)
		visible += n
	}
	return strings.TrimRight(out.String(), " \t\r\n")
}

// SummarizeForChat builds what both chat destinations post.
func SummarizeForChat(env Envelope, raw []byte, c ChatConfig) ChatSummary {
	s := mime.Summarize(raw)
	headers := mime.HeadersOf(raw)
	read := mime.ReadMessage(raw)
	maxChars := 0
	if c.IncludeBody {
		maxChars = c.MaxBodyChars
	}
	subject := s.Subject
	if subject == "" {
		subject = "(no subject)"
	}
	from := s.HeaderFrom
	if from == "" {
		from = env.From
	}
	if from == "" {
		from = "<>"
	}
	name, address := ParseSender(from)

	// Preview: links reduced to their text, whitespace collapsed, and a leading copy of the subject (common in
	// HTML newsletters) skipped. Prefer the HTML part (links, embedded images) unless it is clearly thinner
	// than the text/plain part.
	var htmlFlat string
	useHTML := false
	if read.HTML != nil {
		htmlFlat = mime.HTMLToText(*read.HTML, mime.LinksNone)
		useHTML = read.FromHTML || runeLen(htmlFlat) >= runeLen(read.Text)/2
	}
	flatSrc := read.Text
	if useHTML {
		flatSrc = htmlFlat
	}
	flat := trimSpaceJS(spaceRun.ReplaceAllString(flatSrc, " "))
	if fr, n := []rune(flat), runeLen(subject); len(fr) >= n && strings.EqualFold(string(fr[:n]), subject) {
		flat = trimSpaceJS(string(fr[n:]))
	}
	preview := flat
	if runeLen(flat) > PreviewChars {
		preview = cut(flat, PreviewChars) + "…"
	}

	markdown := read.Text
	if useHTML {
		markdown = mime.HTMLToText(*read.HTML, mime.LinksMarkdown)
	}
	// The card already shows the subject, so drop it when the body opens with it as a heading.
	// Look past a leading logo or two.
	lines := strings.Split(markdown, "\n")
	for i := 0; i < len(lines) && i < 4; i++ {
		if strings.EqualFold(strings.TrimSpace(lines[i]), subject) {
			lines = append(lines[:i:i], lines[i+1:]...)
			markdown = strings.TrimSpace(strings.Join(lines, "\n"))
			break
		}
	}
	out := ChatSummary{
		Subject: subject, From: from, FromName: name, FromAddress: address,
		To: strings.Join(env.To, ", "), Date: mime.Get(headers, "date"), Attachments: read.Attachments,
	}
	if maxChars > 0 {
		out.Body = cut(read.Text, maxChars)
		out.BodyMarkdown = cutMarkdown(markdown, maxChars)
		out.Preview = preview
		out.Truncated = runeLen(read.Text) > maxChars
		out.MarkdownTruncated = len(out.BodyMarkdown) < len(strings.TrimRight(markdown, " \t\r\n"))
	}
	return out
}

func fmtSize(n int) string {
	switch {
	case n < 1024:
		return fmt.Sprintf("%d B", n)
	case n < 1048576:
		return fmt.Sprintf("%.0f KB", float64(n)/1024)
	}
	return fmt.Sprintf("%.1f MB", float64(n)/1048576)
}

// attachmentLine is "📎 a.pdf (2 KB), b.csv (1 KB) · 🖼 2 inline images (88 KB)", or "" when there are none.
func attachmentLine(a []mime.Attachment) string {
	var files []string
	images, imageBytes := 0, 0
	for _, x := range a {
		if x.Inline {
			images++
			imageBytes += x.Size
		} else {
			files = append(files, fmt.Sprintf("%s (%s)", x.Filename, fmtSize(x.Size)))
		}
	}
	var parts []string
	if len(files) > 0 {
		parts = append(parts, "📎 "+strings.Join(files, ", "))
	}
	if images > 0 {
		plural := ""
		if images > 1 {
			plural = "s"
		}
		parts = append(parts, fmt.Sprintf("🖼 %d inline image%s (%s)", images, plural, fmtSize(imageBytes)))
	}
	return strings.Join(parts, " · ")
}

type httpResult struct {
	status int
	header http.Header
	body   []byte
}

func postJSON(ctx context.Context, client *http.Client, target string, payload any, headers map[string]string) (*httpResult, *Result) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target, bytes.NewReader(marshalJSON(payload)))
	if err != nil {
		return nil, &Result{Kind: Permanent, Code: "url", Detail: err.Error()}
	}
	req.Header.Set("content-type", "application/json; charset=utf-8")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	res, err := client.Do(req)
	if err != nil {
		return nil, &Result{Kind: Retry, Code: "network", Detail: err.Error()}
	}
	defer res.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	return &httpResult{status: res.StatusCode, header: res.Header, body: body}, nil
}

// classify maps a webhook/API response to a delivery result.
func classify(r *httpResult, okDetail string) Result {
	text := truncate(string(r.body), 500)
	if text == "" {
		text = http.StatusText(r.status)
	}
	code := fmt.Sprint(r.status)
	switch {
	case r.status >= 200 && r.status <= 299:
		return Result{Kind: OK, Code: code, Detail: okDetail}
	case r.status == 429 || r.status >= 500:
		return Result{Kind: Retry, Code: code, Detail: text, RetryAfter: retryAfter(r.header.Get("retry-after"))}
	}
	return Result{Kind: Permanent, Code: code, Detail: text}
}

// ---- Teams ----

type obj = map[string]any

const (
	// teamsMaxCardBytes: Teams rejects cards much over 28 KB, so the card is rebuilt smaller when it would not fit.
	teamsMaxCardBytes = 26_000
	// teamsMaxLines is how many paragraph lines the expanded view renders.
	teamsMaxLines = 200
)

// bodyBlocks renders the expanded body as one TextBlock per line. Teams clients differ in how they treat
// single newlines inside one TextBlock, so separate blocks render the same everywhere. Blank lines become
// extra spacing.
func bodyBlocks(text string) []any {
	blocks := []any{}
	gap := false
	for _, line := range strings.Split(text, "\n") {
		if strings.TrimSpace(line) == "" {
			gap = true
			continue
		}
		if len(blocks) >= teamsMaxLines {
			break
		}
		spacing := "Small"
		if len(blocks) == 0 {
			spacing = "None"
		} else if gap {
			spacing = "Medium"
		}
		blocks = append(blocks, obj{"type": "TextBlock", "text": line, "wrap": true, "spacing": spacing})
		gap = false
	}
	return blocks
}

func teamsCard(s ChatSummary, body string) obj {
	items := []any{obj{"type": "TextBlock", "text": s.FromName, "weight": "Bolder", "size": "Medium", "wrap": true}}
	if s.FromAddress != "" {
		items = append(items, obj{"type": "TextBlock", "text": s.FromAddress, "isSubtle": true, "size": "Small", "spacing": "None", "wrap": true})
	}
	items = append(items, obj{"type": "TextBlock", "text": s.Subject, "weight": "Bolder", "wrap": true, "spacing": "Medium"})

	lines := bodyBlocks(body)
	// A short body is shown whole; a longer one shows the preview with a toggle to the full text.
	expandable := s.Preview != "" && (strings.HasSuffix(s.Preview, "…") || len(lines) > 3)
	if !expandable && len(lines) > 0 {
		items = append(items, obj{"type": "Container", "spacing": "Small", "items": lines})
	} else if expandable {
		items = append(items, obj{"type": "TextBlock", "text": s.Preview, "isSubtle": true, "wrap": true, "maxLines": 3, "spacing": "Small"})
	}
	if len(s.Attachments) > 0 {
		items = append(items, obj{"type": "TextBlock", "text": attachmentLine(s.Attachments), "isSubtle": true, "size": "Small", "wrap": true, "spacing": "Medium"})
	}
	content := obj{
		"$schema": "http://adaptivecards.io/schemas/adaptive-card.json", "type": "AdaptiveCard", "version": "1.4",
		"body": items, "msteams": obj{"width": "Full"},
	}
	// Action.ShowCard rather than Action.ToggleVisibility: the Teams mobile apps don't reliably toggle
	// isVisible, but every client supports ShowCard (Adaptive Cards 1.0). Tapping it again collapses the card.
	if expandable {
		full := append([]any{}, lines...)
		if s.MarkdownTruncated {
			full = append(full, obj{"type": "TextBlock", "text": "…message truncated", "isSubtle": true, "size": "Small", "wrap": true})
		}
		content["actions"] = []any{obj{
			"type": "Action.ShowCard", "title": "Show full message",
			"card": obj{"type": "AdaptiveCard", "body": full},
		}}
	}
	return obj{
		"type": "message",
		"attachments": []any{obj{
			"contentType": "application/vnd.microsoft.card.adaptive",
			"contentUrl":  nil,
			"content":     content,
		}},
	}
}

// TeamsPayload is an Adaptive Card laid out like a mail list entry: sender, subject, preview, and an
// expandable full body.
func TeamsPayload(s ChatSummary) obj {
	card := teamsCard(s, s.BodyMarkdown)
	// Long tracking URLs can push the card past Teams' limit: drop link targets first, then halve the body.
	if len(marshalJSON(card)) > teamsMaxCardBytes {
		s2 := s
		s2.MarkdownTruncated = s.Truncated
		card = teamsCard(s2, linkURL.ReplaceAllString(s.Body, ""))
	}
	for text := s.Body; len(marshalJSON(card)) > teamsMaxCardBytes && runeLen(text) > 200; {
		text = cut(text, runeLen(text)/2)
		s2 := s
		s2.MarkdownTruncated = true
		card = teamsCard(s2, text)
	}
	return card
}

const chatTestBody = "If you can read this, the relay can post to this channel."

func testSummary(to string) ChatSummary {
	return ChatSummary{
		Subject: "Alertmux test", From: "Alertmux", FromName: "Alertmux", To: to, Date: time.Now().UTC().Format(http.TimeFormat),
		Body: chatTestBody, BodyMarkdown: chatTestBody, Preview: chatTestBody, Attachments: []mime.Attachment{},
	}
}

type Teams struct {
	record *store.DestinationRecord
	config ChatConfig
	client *http.Client
}

func NewTeams(r *store.DestinationRecord, client *http.Client) *Teams {
	t := &Teams{record: r, client: client}
	decodeConfig(r.Config, &t.config)
	return t
}

func (t *Teams) Record() *store.DestinationRecord { return t.record }
func (t *Teams) MaxMessageBytes() int             { return ChatMaxRawBytes }

func (t *Teams) post(ctx context.Context, s ChatSummary, okDetail string) Result {
	res, fail := postJSON(ctx, t.client, t.record.Secrets["webhookUrl"], TeamsPayload(s), nil)
	if fail != nil {
		return *fail
	}
	return classify(res, okDetail)
}

func (t *Teams) Deliver(ctx context.Context, env Envelope, raw []byte) Result {
	return t.post(ctx, SummarizeForChat(env, raw, t.config), "Posted to Teams")
}

func (t *Teams) Test(ctx context.Context, _ TestOptions) TestResult {
	r := t.post(ctx, testSummary(t.record.Name), "Posted a test card to the channel.")
	if r.Kind == OK {
		return TestResult{OK: true, Detail: r.Detail}
	}
	if r.Code == "network" {
		return TestResult{Detail: r.Detail}
	}
	return TestResult{Detail: r.Code + ": " + r.Detail}
}

// ---- Slack ----

// slackEscape escapes &, < and > for Slack mrkdwn.
func slackEscape(s string) string {
	return strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;").Replace(s)
}

// SlackPayload is a Block Kit message with a plain-text fallback.
func SlackPayload(s ChatSummary) obj {
	blocks := []any{
		obj{"type": "header", "text": obj{"type": "plain_text", "text": truncate(s.Subject, 150), "emoji": true}},
		obj{"type": "section", "fields": []any{
			obj{"type": "mrkdwn", "text": "*From*\n" + slackEscape(s.From)},
			obj{"type": "mrkdwn", "text": "*To*\n" + truncate(slackEscape(s.To), 1900)},
		}},
	}
	// Section text is limited to 3000 characters, so long bodies become several sections.
	body := []rune(s.Body)
	for i := 0; i < len(body) && len(blocks) < 45; i += 2900 {
		chunk := string(body[i:min(i+2900, len(body))])
		blocks = append(blocks, obj{"type": "section", "text": obj{"type": "mrkdwn", "text": slackEscape(chunk)}})
	}
	var context []string
	if len(s.Attachments) > 0 {
		context = append(context, slackEscape(attachmentLine(s.Attachments)))
	}
	if s.Truncated {
		context = append(context, "…message truncated")
	}
	if s.Date != "" {
		context = append(context, slackEscape(s.Date))
	}
	if len(context) > 0 {
		var elems []any
		for _, t := range context {
			elems = append(elems, obj{"type": "mrkdwn", "text": truncate(t, 2000)})
		}
		blocks = append(blocks, obj{"type": "context", "elements": elems})
	}
	return obj{"text": truncate("📧 "+s.Subject+" — from "+s.From, 3000), "blocks": blocks, "unfurl_links": false, "unfurl_media": false}
}

// slackRetryable lists Slack Web API errors worth retrying; everything else (channel_not_found,
// invalid_auth, …) is permanent.
var slackRetryable = map[string]bool{"ratelimited": true, "internal_error": true, "fatal_error": true, "request_timeout": true, "service_unavailable": true}

type Slack struct {
	record *store.DestinationRecord
	config ChatConfig
	client *http.Client
}

func NewSlack(r *store.DestinationRecord, client *http.Client) *Slack {
	s := &Slack{record: r, client: client}
	decodeConfig(r.Config, &s.config)
	return s
}

func (s *Slack) Record() *store.DestinationRecord { return s.record }
func (s *Slack) MaxMessageBytes() int             { return ChatMaxRawBytes }

func (s *Slack) send(ctx context.Context, payload obj) Result {
	c := s.config
	if c.Method != "bot" {
		res, fail := postJSON(ctx, s.client, s.record.Secrets["webhookUrl"], payload, nil)
		if fail != nil {
			return *fail
		}
		return classify(res, "Posted to Slack")
	}
	payload["channel"] = strings.TrimSpace(c.Channel)
	res, fail := postJSON(ctx, s.client, strings.TrimRight(c.APIBaseURL, "/")+"/chat.postMessage", payload,
		map[string]string{"authorization": "Bearer " + s.record.Secrets["botToken"]})
	if fail != nil {
		return *fail
	}
	if res.status < 200 || res.status > 299 {
		return classify(res, "")
	}
	var body struct {
		OK      bool   `json:"ok"`
		Error   string `json:"error"`
		TS      string `json:"ts"`
		Channel string `json:"channel"`
	}
	_ = json.Unmarshal(res.body, &body)
	if body.OK {
		ch := body.Channel
		if ch == "" {
			ch = c.Channel
		}
		return Result{Kind: OK, Code: "200", Detail: "Posted to Slack channel " + ch, UpstreamID: body.TS}
	}
	e := body.Error
	if e == "" {
		e = "unknown_error"
	}
	if slackRetryable[e] {
		return Result{Kind: Retry, Code: e, Detail: e}
	}
	hint := ""
	switch e {
	case "not_in_channel":
		hint = " (invite the bot to the channel)"
	case "channel_not_found":
		hint = " (check the channel ID; private channels need the bot invited)"
	}
	return Result{Kind: Permanent, Code: e, Detail: e + hint}
}

func (s *Slack) Deliver(ctx context.Context, env Envelope, raw []byte) Result {
	return s.send(ctx, SlackPayload(SummarizeForChat(env, raw, s.config)))
}

func (s *Slack) Test(ctx context.Context, _ TestOptions) TestResult {
	r := s.send(ctx, SlackPayload(testSummary(s.record.Name)))
	if r.Kind == OK {
		return TestResult{OK: true, Detail: "Posted a test message to the channel."}
	}
	return TestResult{Detail: r.Code + ": " + r.Detail}
}
