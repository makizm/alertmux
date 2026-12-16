package mime

import (
	"encoding/base64"
	"maps"
	"strings"
	"testing"
)

func crlf(lines ...string) []byte { return []byte(strings.Join(lines, "\r\n")) }

func b64s(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }

// Multipart is shared with the chat tests through testdata-like construction in each package.
var multipart = crlf(
	`From: "UPS 3" <ups3@contoso.com>`,
	"To: ops@contoso.com",
	"Subject: =?UTF-8?Q?Battery_low_=E2=9A=A0?=",
	"Date: Thu, 20 Nov 2026 09:15:00 +0000",
	"MIME-Version: 1.0",
	`Content-Type: multipart/mixed; boundary="outer"`,
	"",
	"preamble",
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
	b64s("%PDF-1.4 fake pdf bytes"),
	"--outer",
	"Content-Type: image/png",
	"Content-Disposition: attachment; filename*=utf-8''Gr%C3%A4fik.png",
	"Content-Transfer-Encoding: base64",
	"",
	b64s("\x89PNG"),
	"--outer--",
	"epilogue",
	"",
)

func TestReadMultipart(t *testing.T) {
	m := ReadMessage(multipart)
	if m.FromHTML || m.Text != "Battery at 12% — shutdown in 5 min. Check <rack 4> & PDU." {
		t.Fatalf("%+v", m)
	}
	want := []Attachment{{"report.pdf", "application/pdf", 23, false}, {"Gräfik.png", "image/png", 4, false}}
	if len(m.Attachments) != 2 || m.Attachments[0] != want[0] || m.Attachments[1] != want[1] {
		t.Fatalf("%+v", m.Attachments)
	}
}

func TestReadHTMLLatin1(t *testing.T) {
	html := "<html><head><style>p{}</style></head><body><p>Caf\xe9&nbsp;&amp; scan<br>ready</p><ul><li>one</li><li>two</li></ul><a href=\"https://x.example/d\">Download</a></body></html>"
	m := ReadMessage(crlf("From: scanner@contoso.com", "Subject: Scan", "Content-Type: text/html; charset=iso-8859-1",
		"Content-Transfer-Encoding: base64", "", b64s(html), ""))
	if !m.FromHTML || m.Text != "Café & scan\nready\n\n• one\n• two\n\nDownload (https://x.example/d)" {
		t.Fatalf("%q", m.Text)
	}
}

func TestPlainAndHelpers(t *testing.T) {
	if got := ReadMessage([]byte("Subject: x\r\n\r\nhello\r\nworld\r\n")).Text; got != "hello\nworld" {
		t.Fatalf("%q", got)
	}
	v, p := ParseHeaderParams(`text/plain; charset="utf-8"; format=flowed`)
	if v != "text/plain" || !maps.Equal(p, map[string]string{"charset": "utf-8", "format": "flowed"}) {
		t.Fatalf("%s %v", v, p)
	}
	if got := HTMLToText("a&#39;b &#x263A; &unknown;", LinksInline); got != "a'b ☺ &unknown;" {
		t.Fatalf("%q", got)
	}
}
