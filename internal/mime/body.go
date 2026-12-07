package mime

import (
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode"
)

type Attachment struct {
	Filename    string `json:"filename"`
	ContentType string `json:"contentType"`
	// Size is the decoded size in bytes.
	Size int `json:"size"`
	// Inline marks an image embedded in the HTML body (has a Content-ID and isn't marked as an attachment),
	// not a file attachment.
	Inline bool `json:"inline"`
}

type Readable struct {
	Text string
	// FromHTML is true when Text came from HTML (there was no usable text/plain part).
	FromHTML bool
	// HTML is the decoded HTML part, if any (also when Text came from text/plain), so callers can render it
	// their own way.
	HTML        *string
	Attachments []Attachment
}

var rfc2231Key = regexp.MustCompile(`^([^*]+)\*(\d+)?\*?$`)
var rfc2231Value = regexp.MustCompile(`^([^']*)'[^']*'(.*)$`)
var pctHex = regexp.MustCompile(`%([0-9A-Fa-f]{2})`)
var backslashEscape = regexp.MustCompile(`\\(.)`)

// ParseHeaderParams parses `type/subtype; a=1; b="x;y"` into the lowercased value and lowercase-keyed
// params. Handles RFC 2231 `name*=` and `name*0*=` continuations.
func ParseHeaderParams(value string) (string, map[string]string) {
	var parts []string
	var cur strings.Builder
	quoted := false
	for _, ch := range value {
		if ch == '"' {
			quoted = !quoted
		}
		if ch == ';' && !quoted {
			parts = append(parts, cur.String())
			cur.Reset()
			continue
		}
		cur.WriteRune(ch)
	}
	parts = append(parts, cur.String())
	params := map[string]string{}
	continued := map[string]map[int]string{}
	for _, p := range parts[1:] {
		i := strings.IndexByte(p, '=')
		if i < 0 {
			continue
		}
		key := strings.ToLower(strings.TrimSpace(p[:i]))
		v := strings.TrimSpace(p[i+1:])
		if len(v) >= 2 && strings.HasPrefix(v, `"`) && strings.HasSuffix(v, `"`) {
			v = backslashEscape.ReplaceAllString(v[1:len(v)-1], "$1")
		}
		if m := rfc2231Key.FindStringSubmatch(key); m != nil {
			n, _ := strconv.Atoi(m[2])
			if continued[m[1]] == nil {
				continued[m[1]] = map[int]string{}
			}
			continued[m[1]][n] = v
		} else {
			params[key] = v
		}
	}
	for k, pieces := range continued {
		idx := make([]int, 0, len(pieces))
		for i := range pieces {
			idx = append(idx, i)
		}
		sort.Ints(idx)
		var joined strings.Builder
		for _, i := range idx {
			joined.WriteString(pieces[i])
		}
		j := joined.String()
		params[k] = j
		if m := rfc2231Value.FindStringSubmatch(j); m != nil {
			raw := pctHex.ReplaceAllStringFunc(m[2], func(h string) string {
				n, _ := strconv.ParseUint(h[1:], 16, 8)
				return string([]byte{byte(n)})
			})
			if s, ok := decodeCharset([]byte(raw), m[1]); ok {
				params[k] = s
			}
		}
	}
	return strings.ToLower(strings.TrimSpace(parts[0])), params
}

var softBreak = regexp.MustCompile(`=\r?\n`)

func isHex(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
}

func decodeQuotedPrintable(s string) []byte {
	src := softBreak.ReplaceAllString(s, "")
	out := make([]byte, 0, len(src))
	for i := 0; i < len(src); i++ {
		if src[i] == '=' && i+2 < len(src) && isHex(src[i+1]) && isHex(src[i+2]) {
			n, _ := strconv.ParseUint(src[i+1:i+3], 16, 8)
			out = append(out, byte(n))
			i += 2
			continue
		}
		out = append(out, src[i])
	}
	return out
}

func decodeBody(body []byte, encoding string) []byte {
	switch strings.ToLower(strings.TrimSpace(encoding)) {
	case "base64":
		b, err := decodeBase64Loose(string(body))
		if err != nil {
			return nil
		}
		return b
	case "quoted-printable":
		return decodeQuotedPrintable(string(body))
	}
	return body
}

func toText(b []byte, charset string) string {
	if s, ok := decodeCharset(b, charset); ok {
		return s
	}
	return latin1(b)
}

// jsSpace is JavaScript's \s, which also covers Unicode spaces such as U+00A0; Go's \s is ASCII only.
const jsSpace = `[\t\n\v\f\r \x{00a0}\x{1680}\x{2000}-\x{200a}\x{2028}\x{2029}\x{202f}\x{205f}\x{3000}\x{feff}]`

func trimJS(s string) string {
	return strings.TrimFunc(s, func(r rune) bool { return unicode.IsSpace(r) || r == '\uFEFF' })
}

// LinkStyle says how links come out of HTMLToText.
type LinkStyle int

const (
	// LinksInline writes `text (url)`, for plain-text destinations.
	LinksInline LinkStyle = iota
	// LinksMarkdown writes `[text](url)`, for renderers that make links clickable (Teams Adaptive Cards).
	LinksMarkdown
	// LinksNone keeps just the link text, for short previews.
	LinksNone
)

var (
	hiddenBlocks = func() []*regexp.Regexp {
		var out []*regexp.Regexp
		for _, t := range []string{"head", "style", "script", "title", "noscript"} {
			out = append(out, regexp.MustCompile(`(?is)<`+t+`.*?</`+t+`>`))
		}
		return out
	}()
	displayNone = func() []*regexp.Regexp {
		var out []*regexp.Regexp
		for _, t := range []string{"span", "div", "p", "td"} {
			out = append(out, regexp.MustCompile(`(?is)<`+t+`\b[^>]*style=["'][^"']*display:\s*none[^>]*>.*?</`+t+`>`))
		}
		return out
	}()
	htmlComment  = regexp.MustCompile(`(?s)<!--.*?-->`)
	preBlock     = regexp.MustCompile(`(?is)<pre\b[^>]*>(.*?)</pre>`)
	anyNewline   = regexp.MustCompile(`\r?\n`)
	jsSpaces     = regexp.MustCompile(jsSpace + `+`)
	imgTag       = regexp.MustCompile(`(?i)<img\b[^>]*>`)
	cidSrc       = regexp.MustCompile(`(?i)\ssrc=["']cid:`)
	altAttr      = regexp.MustCompile(`(?i)\salt=["']([^"']*)["']`)
	anchor       = regexp.MustCompile(`(?is)<a\s[^>]*href=["']([^"']+)["'][^>]*>(.*?)</a>`)
	anyTag       = regexp.MustCompile(`<[^>]+>`)
	brTag        = regexp.MustCompile(`(?i)<br\s*/?>`)
	liTag        = regexp.MustCompile(`(?i)<li[^>]*>`)
	blockEnd     = regexp.MustCompile(`(?i)</(p|h[1-6]|ul|ol|table|blockquote)>`)
	rowEnd       = regexp.MustCompile(`(?i)</(div|tr)>`)
	cellBoundary = regexp.MustCompile(`(?i)</t[dh]>` + jsSpace + `*(<t[dh][\s>])`)
	cellStart    = regexp.MustCompile(`(?i)<(td|th)[^>]*>`)
	entity       = regexp.MustCompile(`(?i)&(#x[0-9a-f]+|#\d+|\w+);`)
	hSpaces      = regexp.MustCompile(`[ \t\x{00a0}]+`)
	lineEdges    = regexp.MustCompile(` *\n *`)
	manyBreaks   = regexp.MustCompile(`\n{3,}`)
	brackets     = regexp.MustCompile(`[\[\]]`)
)

var entities = map[string]string{"nbsp": " ", "amp": "&", "lt": "<", "gt": ">", "quot": `"`, "apos": "'", "#39": "'"}

// HTMLToText converts HTML to readable plain text: paragraphs, line breaks, list items, table cells
// separated by " · ", embedded (cid:) images as a marker line, and links per the style.
func HTMLToText(html string, links LinkStyle) string {
	s := html
	for _, re := range hiddenBlocks {
		s = re.ReplaceAllString(s, "")
	}
	s = htmlComment.ReplaceAllString(s, "")
	// Source line breaks are just whitespace in HTML (except inside <pre>); structure comes from the tags.
	s = preBlock.ReplaceAllStringFunc(s, func(m string) string {
		return anyNewline.ReplaceAllString(preBlock.FindStringSubmatch(m)[1], "<br>")
	})
	s = jsSpaces.ReplaceAllString(s, " ")
	// Preheader text and tracking pixels that mail clients never show.
	for _, re := range displayNone {
		s = re.ReplaceAllString(s, "")
	}
	// Embedded (cid:) images become a marker line; remote images (logos, trackers) are dropped.
	s = imgTag.ReplaceAllStringFunc(s, func(tag string) string {
		if links == LinksNone || !cidSrc.MatchString(tag) {
			return ""
		}
		alt := ""
		if m := altAttr.FindStringSubmatch(tag); m != nil {
			alt = trimJS(m[1])
		}
		if alt == "" {
			alt = "image"
		}
		return "\n🖼 " + alt + "\n"
	})
	s = anchor.ReplaceAllStringFunc(s, func(m string) string {
		p := anchor.FindStringSubmatch(m)
		href, text := p[1], p[2]
		t := trimJS(jsSpaces.ReplaceAllString(anyTag.ReplaceAllString(text, ""), " "))
		u := strings.ReplaceAll(href, "&amp;", "&")
		if t == "" {
			if links == LinksNone {
				return ""
			}
			return u
		}
		if links == LinksNone || t == u || strings.HasPrefix(u, "mailto:") {
			return t
		}
		if links == LinksMarkdown {
			esc := strings.NewReplacer("(", "%28", ")", "%29", " ", "%20").Replace(u)
			return "[" + brackets.ReplaceAllString(t, "") + "](" + esc + ")"
		}
		return t + " (" + u + ")"
	})
	s = brTag.ReplaceAllString(s, "\n")
	s = liTag.ReplaceAllString(s, "\n• ")
	// Paragraph-level blocks get a blank line after them; rows and divs a single break.
	s = blockEnd.ReplaceAllString(s, "\n\n")
	s = rowEnd.ReplaceAllString(s, "\n")
	s = cellBoundary.ReplaceAllString(s, " · $1")
	s = cellStart.ReplaceAllString(s, " ")
	s = anyTag.ReplaceAllString(s, "")
	s = entity.ReplaceAllStringFunc(s, func(m string) string {
		k := strings.ToLower(m[1 : len(m)-1])
		switch {
		case strings.HasPrefix(k, "#x"):
			if n, err := strconv.ParseUint(k[2:], 16, 32); err == nil && n <= unicode.MaxRune {
				return string(rune(n))
			}
			return m
		case strings.HasPrefix(k, "#") && k != "#39":
			if n, err := strconv.ParseUint(k[1:], 10, 32); err == nil && n <= unicode.MaxRune {
				return string(rune(n))
			}
			return m
		}
		if v, ok := entities[k]; ok {
			return v
		}
		return m
	})
	s = hSpaces.ReplaceAllString(s, " ")
	s = lineEdges.ReplaceAllString(s, "\n")
	s = manyBreaks.ReplaceAllString(s, "\n\n")
	return trimJS(s)
}

// ReadMessage walks the MIME tree and pulls out the first text/plain, the first text/html, and every attachment.
func ReadMessage(raw []byte) Readable {
	var plain, html *string
	attachments := []Attachment{}

	var walk func(part []byte, depth int)
	walk = func(part []byte, depth int) {
		head, body, _ := Split(part)
		headers := ParseHeaders(head)
		ctHeader := Get(headers, "content-type")
		if ctHeader == "" {
			ctHeader = "text/plain"
		}
		ct, ctParams := ParseHeaderParams(ctHeader)
		cd, cdParams := ParseHeaderParams(Get(headers, "content-disposition"))
		name := cdParams["filename"]
		if name == "" {
			name = ctParams["name"]
		}
		filename := DecodeWords(name)
		encoding := Get(headers, "content-transfer-encoding")
		if encoding == "" {
			encoding = "7bit"
		}

		if strings.HasPrefix(ct, "multipart/") && ctParams["boundary"] != "" && depth < 10 {
			boundary := regexp.QuoteMeta("--" + ctParams["boundary"])
			re := regexp.MustCompile(`(?:^|\r?\n)` + boundary + `(?:--)?[ \t]*(?:\r?\n|$)`)
			pieces := re.Split(string(body), -1)
			// pieces[0] is the preamble, the last one the epilogue after the closing boundary.
			for _, p := range pieces[1:] {
				if strings.TrimSpace(p) != "" {
					walk([]byte(p), depth+1)
				}
			}
			return
		}
		isAttachment := cd == "attachment" || filename != "" || ct == "message/rfc822" ||
			!(strings.HasPrefix(ct, "text/") || strings.HasPrefix(ct, "multipart/"))
		if isAttachment {
			inline := strings.HasPrefix(ct, "image/") && Get(headers, "content-id") != "" && cd != "attachment"
			if filename == "" {
				filename = fmt.Sprintf("(unnamed %s)", ct)
			}
			attachments = append(attachments, Attachment{Filename: filename, ContentType: ct, Size: len(decodeBody(body, encoding)), Inline: inline})
			return
		}
		if ct == "text/plain" && plain == nil {
			t := toText(decodeBody(body, encoding), ctParams["charset"])
			plain = &t
		} else if ct == "text/html" && html == nil {
			t := toText(decodeBody(body, encoding), ctParams["charset"])
			html = &t
		}
	}

	walk(raw, 0)
	if plain != nil && trimJS(*plain) != "" {
		return Readable{Text: trimJS(strings.ReplaceAll(*plain, "\r\n", "\n")), HTML: html, Attachments: attachments}
	}
	if html != nil {
		return Readable{Text: HTMLToText(*html, LinksInline), FromHTML: true, HTML: html, Attachments: attachments}
	}
	text := ""
	if plain != nil {
		text = trimJS(*plain)
	}
	return Readable{Text: text, Attachments: attachments}
}

// EncodeURIComponent escapes like JavaScript's encodeURIComponent.
func EncodeURIComponent(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || strings.IndexByte("-_.!~*'()", c) >= 0 {
			b.WriteByte(c)
		} else {
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return b.String()
}
