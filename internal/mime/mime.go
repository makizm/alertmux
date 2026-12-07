// Package mime is minimal RFC 5322/2045 handling: enough to show messages in the log, add or replace a few
// headers without touching the body, check address headers, and read a readable body for chat posts.
// Not a general-purpose MIME library. Header blocks are handled as raw bytes (Go strings), so 8-bit
// header values pass through unchanged.
package mime

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"
)

type Header struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// Split separates the raw header block (including the blank separator line) from the body.
func Split(raw []byte) (head string, body []byte, eol string) {
	idx := bytes.Index(raw, []byte("\r\n\r\n"))
	eol = "\r\n"
	lf := bytes.Index(raw, []byte("\n\n"))
	if idx == -1 || (lf != -1 && lf < idx) {
		if lf != -1 {
			idx, eol = lf, "\n"
		}
	}
	if idx == -1 {
		return string(raw) + "\r\n\r\n", nil, "\r\n"
	}
	sep := len(eol) * 2
	return string(raw[:idx+sep]), raw[idx+sep:], eol
}

var lineSplit = regexp.MustCompile(`\r?\n`)

// ParseHeaders returns headers in order, with folded lines joined. Names keep their original case.
func ParseHeaders(head string) []Header {
	out := []Header{}
	for _, line := range lineSplit.Split(head, -1) {
		if line == "" {
			break
		}
		if (line[0] == ' ' || line[0] == '\t') && len(out) > 0 {
			out[len(out)-1].Value += " " + strings.TrimSpace(line)
			continue
		}
		if i := strings.IndexByte(line, ':'); i > 0 {
			out = append(out, Header{Name: strings.TrimSpace(line[:i]), Value: strings.TrimSpace(line[i+1:])})
		}
	}
	return out
}

// HeadersOf parses the headers of a raw message.
func HeadersOf(raw []byte) []Header {
	head, _, _ := Split(raw)
	return ParseHeaders(head)
}

func Get(headers []Header, name string) string {
	for _, h := range headers {
		if strings.EqualFold(h.Name, name) {
			return h.Value
		}
	}
	return ""
}

func getAll(headers []Header, name string) []string {
	var out []string
	for _, h := range headers {
		if strings.EqualFold(h.Name, name) {
			out = append(out, h.Value)
		}
	}
	return out
}

var (
	encodedGap  = regexp.MustCompile(`\?=\s+=\?`)
	encodedWord = regexp.MustCompile(`=\?([^?]+)\?([bBqQ])\?([^?]*)\?=`)
	qpHex       = regexp.MustCompile(`=([0-9A-Fa-f]{2})`)
)

// DecodeWords decodes RFC 2047 encoded-words (=?charset?B|Q?...?=) for display.
func DecodeWords(value string) string {
	value = encodedGap.ReplaceAllString(value, "?==?")
	return encodedWord.ReplaceAllStringFunc(value, func(m string) string {
		p := encodedWord.FindStringSubmatch(m)
		charset, enc, text := p[1], p[2], p[3]
		var raw []byte
		if strings.EqualFold(enc, "B") {
			b, err := decodeBase64Loose(text)
			if err != nil {
				return text
			}
			raw = b
		} else {
			s := strings.ReplaceAll(text, "_", " ")
			s = qpHex.ReplaceAllStringFunc(s, func(h string) string {
				n, _ := strconv.ParseUint(h[1:], 16, 8)
				return string([]byte{byte(n)})
			})
			raw = []byte(s)
		}
		if i := strings.IndexByte(charset, '*'); i >= 0 { // RFC 2231 language suffix
			charset = charset[:i]
		}
		out, ok := decodeCharset(raw, charset)
		if !ok {
			return text
		}
		return out
	})
}

var addressRe = regexp.MustCompile(`[^\s<>"',;:()]+@[^\s<>"',;:()]+`)

// ExtractAddresses returns the bare email addresses in an address-list header value, lowercased.
func ExtractAddresses(value string) []string {
	found := addressRe.FindAllString(value, -1)
	for i := range found {
		found[i] = strings.ToLower(found[i])
	}
	return found
}

type Summary struct {
	HeaderFrom string
	Subject    string
	MessageID  string
}

// Summarize extracts what the message log shows.
func Summarize(raw []byte) Summary {
	h := HeadersOf(raw)
	return Summary{
		HeaderFrom: truncate(DecodeWords(Get(h, "from")), 500),
		Subject:    truncate(DecodeWords(Get(h, "subject")), 500),
		MessageID:  truncate(Get(h, "message-id"), 500),
	}
}

// Changes to apply with RewriteHeaders. Set replaces every header of that name (or adds it), Add only adds
// when the header isn't present, Remove drops every header of those names.
type Changes struct {
	Set    []Header
	Add    []Header
	Remove []string
}

// RewriteHeaders returns a copy of the message with headers changed. Body bytes are untouched.
func RewriteHeaders(raw []byte, ch Changes) []byte {
	head, body, eol := Split(raw)
	lines := lineSplit.Split(head, -1)
	for len(lines) > 0 && lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}
	// Header units: a header line plus its continuation lines.
	var units [][]string
	for _, l := range lines {
		if l != "" && (l[0] == ' ' || l[0] == '\t') && len(units) > 0 {
			units[len(units)-1] = append(units[len(units)-1], l)
		} else {
			units = append(units, []string{l})
		}
	}
	nameOf := func(u []string) string {
		i := strings.IndexByte(u[0], ':')
		if i < 0 {
			return ""
		}
		return strings.ToLower(strings.TrimSpace(u[0][:i]))
	}
	drop := map[string]bool{}
	for _, n := range ch.Remove {
		drop[strings.ToLower(n)] = true
	}
	for _, h := range ch.Set {
		drop[strings.ToLower(h.Name)] = true
	}
	var kept [][]string
	present := map[string]bool{}
	for _, u := range units {
		if !drop[nameOf(u)] {
			kept = append(kept, u)
			present[nameOf(u)] = true
		}
	}
	var extra []string
	for _, h := range ch.Set {
		extra = append(extra, h.Name+": "+h.Value)
	}
	for _, h := range ch.Add {
		if !present[strings.ToLower(h.Name)] {
			extra = append(extra, h.Name+": "+h.Value)
		}
	}
	var all []string
	all = append(all, extra...)
	for _, u := range kept {
		all = append(all, strings.Join(u, eol))
	}
	var b bytes.Buffer
	b.WriteString(strings.Join(all, eol) + eol + eol)
	b.Write(body)
	return b.Bytes()
}

// RFC5322Date formats t the way the relay writes Date and Received headers.
func RFC5322Date(t time.Time) string { return t.UTC().Format("Mon, 02 Jan 2006 15:04:05 +0000") }

func isPrintableASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] > 0x7e {
			return false
		}
	}
	return true
}

type TextMessage struct {
	From     string
	To       []string
	Subject  string
	Text     string
	Hostname string
}

// BuildTextMessage builds a simple text/plain message (used by Test send and destination tests).
func BuildTextMessage(o TextMessage) []byte {
	subject := o.Subject
	if !isPrintableASCII(subject) {
		subject = "=?UTF-8?B?" + base64.StdEncoding.EncodeToString([]byte(subject)) + "?="
	}
	rnd := make([]byte, 6)
	_, _ = rand.Read(rnd)
	id := fmt.Sprintf("<%s.%s@%s>", strconv.FormatInt(time.Now().UnixMilli(), 36), hex.EncodeToString(rnd), o.Hostname)
	head := strings.Join([]string{
		"From: " + o.From,
		"To: " + strings.Join(o.To, ", "),
		"Subject: " + subject,
		"Date: " + RFC5322Date(time.Now()),
		"Message-ID: " + id,
		"MIME-Version: 1.0",
		"Content-Type: text/plain; charset=utf-8",
		"Content-Transfer-Encoding: base64",
	}, "\r\n")
	enc := base64.StdEncoding.EncodeToString([]byte(o.Text))
	var lines []string
	for len(enc) > 76 {
		lines = append(lines, enc[:76])
		enc = enc[76:]
	}
	lines = append(lines, enc)
	return []byte(head + "\r\n\r\n" + strings.Join(lines, "\r\n") + "\r\n")
}

// ---- address header checks ----

var (
	addrSpec       = regexp.MustCompile(`^[^@\s<>()",;:\\\[\]]+@[^@\s<>()",;:\\\[\]]+\.[^@\s<>()",;:\\\[\]]+$`)
	commentRe      = regexp.MustCompile(`\((?:\\.|[^()\\])*\)`)
	quotedRe       = regexp.MustCompile(`"(?:\\.|[^"\\])*"`)
	wholeQuotedRe  = regexp.MustCompile(`^"(?:\\.|[^"\\])*"$`)
	nameSpecialsRe = regexp.MustCompile(`[@<>\[\]:;\\"]`)
)

// splitAddressList splits an address-list value at top-level separators, keeping quoted strings, comments
// and <...> intact. Returns the mailbox elements and any problem with the list syntax itself.
func splitAddressList(value string) (parts []string, problem string) {
	var cur strings.Builder
	quote, angle, group := false, false, false
	depth := 0
	for i := 0; i < len(value); i++ {
		c := value[i]
		if quote {
			cur.WriteByte(c)
			if c == '\\' && i+1 < len(value) {
				i++
				cur.WriteByte(value[i])
			} else if c == '"' {
				quote = false
			}
			continue
		}
		if depth > 0 {
			cur.WriteByte(c)
			if c == '\\' && i+1 < len(value) {
				i++
				cur.WriteByte(value[i])
			} else if c == '(' {
				depth++
			} else if c == ')' {
				depth--
			}
			continue
		}
		switch {
		case c == '"':
			quote = true
		case c == '(':
			depth = 1
		case c == '<':
			if angle {
				return parts, `has a "<" inside <...>`
			}
			angle = true
		case c == '>':
			if !angle {
				return parts, `has a ">" without a matching "<"`
			}
			angle = false
		case !angle && c == ':' && !group: // "name:" starts a group
			group = true
			cur.Reset()
			continue
		case !angle && c == ';':
			if !group {
				return parts, `separates addresses with ";" (use ",")`
			}
			group = false
			parts = append(parts, cur.String())
			cur.Reset()
			continue
		case !angle && c == ',':
			parts = append(parts, cur.String())
			cur.Reset()
			continue
		}
		cur.WriteByte(c)
	}
	switch {
	case quote:
		return parts, "has an unterminated quoted string"
	case depth > 0:
		return parts, "has an unterminated (comment)"
	case angle:
		return parts, `has a "<" without a matching ">"`
	case group:
		return parts, `starts a group ("name:") that is not closed with ";"`
	}
	return append(parts, cur.String()), ""
}

// mailboxProblem says why one mailbox element is not a valid address, or "" when it is.
func mailboxProblem(raw string) string {
	noComments := strings.TrimSpace(commentRe.ReplaceAllString(raw, " "))
	if lt := strings.IndexByte(noComments, '<'); lt != -1 {
		gt := strings.IndexByte(noComments, '>')
		if gt < lt { // a "<" inside a quoted display name with no <address> after it
			return fmt.Sprintf(`"%s" is not an email address`, strings.TrimSpace(raw))
		}
		addr := strings.TrimSpace(noComments[lt+1 : gt])
		name := strings.TrimSpace(quotedRe.ReplaceAllString(noComments[:lt], ""))
		if strings.TrimSpace(noComments[gt+1:]) != "" {
			return fmt.Sprintf(`"%s" has text after the <address>`, strings.TrimSpace(raw))
		}
		if !addrSpec.MatchString(addr) {
			return fmt.Sprintf("<%s> is not an email address", addr)
		}
		if nameSpecialsRe.MatchString(name) {
			return fmt.Sprintf(`"%s" has a display name that must be in quotes`, strings.TrimSpace(raw))
		}
		return ""
	}
	if wholeQuotedRe.MatchString(noComments) {
		inner := noComments[1 : len(noComments)-1]
		if addrSpec.MatchString(inner) {
			return fmt.Sprintf(`%s is a quoted name with no address (write %s or "Name" <%s>)`, noComments, inner, inner)
		}
		return noComments + " is a name with no address"
	}
	if !addrSpec.MatchString(noComments) {
		if strings.Contains(noComments, "@") {
			return fmt.Sprintf(`"%s" is not an email address`, noComments)
		}
		return fmt.Sprintf(`"%s" is not an email address (a display name with a comma must be in quotes)`, noComments)
	}
	return ""
}

// AddressListProblem says why an address-list header value is malformed, or "" when it parses.
func AddressListProblem(value string) string {
	parts, problem := splitAddressList(value)
	if problem != "" {
		return "it " + problem
	}
	for _, p := range parts {
		if strings.TrimSpace(p) == "" {
			continue
		}
		if why := mailboxProblem(p); why != "" {
			return why
		}
	}
	return ""
}

// AddressHeaders carry addresses Exchange Online / Graph parses from the MIME.
var AddressHeaders = []string{"From", "Sender", "Reply-To", "To", "Cc", "Bcc"}

// FindMalformedAddressHeader describes the first malformed address header, or returns "".
// Empty groups (`undisclosed-recipients:;`) and empty elements from a trailing comma are accepted.
func FindMalformedAddressHeader(raw []byte) string {
	headers := HeadersOf(raw)
	for _, name := range AddressHeaders {
		for _, v := range getAll(headers, name) {
			if why := AddressListProblem(v); why != "" {
				shown := v
				if len(shown) > 200 {
					shown = truncate(shown, 200) + "…"
				}
				return fmt.Sprintf("Malformed %s header: %s (%s: %s)", name, why, name, shown)
			}
		}
	}
	return ""
}

// AllValues returns every value of the named header, joined with ", ".
func AllValues(headers []Header, name string) string {
	return strings.Join(getAll(headers, name), ", ")
}

// truncate cuts s to at most n characters (runes).
func truncate(s string, n int) string {
	i := 0
	for pos := range s {
		if i == n {
			return s[:pos]
		}
		i++
	}
	return s
}
