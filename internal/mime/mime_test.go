package mime

import (
	"regexp"
	"strings"
	"testing"
)

var msg = []byte(strings.Join([]string{
	`From: "Scanner" <scanner@contoso.com>`,
	"To: alice@contoso.com,",
	" bob@contoso.com",
	"Subject: =?UTF-8?B?SGVsbG8g8J+Riw==?=",
	"Message-ID: <abc@contoso.com>",
	"",
	"Body line",
	"",
}, "\r\n"))

func TestParsesFoldedHeadersAndEncodedWords(t *testing.T) {
	h := HeadersOf(msg)
	if got := Get(h, "to"); got != "alice@contoso.com, bob@contoso.com" {
		t.Fatalf("to = %q", got)
	}
	if got := DecodeWords(Get(h, "subject")); got != "Hello 👋" {
		t.Fatalf("subject = %q", got)
	}
	want := Summary{HeaderFrom: `"Scanner" <scanner@contoso.com>`, Subject: "Hello 👋", MessageID: "<abc@contoso.com>"}
	if got := Summarize(msg); got != want {
		t.Fatalf("summary = %+v", got)
	}
}

func TestRewriteKeepsBody(t *testing.T) {
	out := RewriteHeaders(msg, Changes{
		Set: []Header{{"From", "noreply@contoso.com"}},
		Add: []Header{{"Reply-To", "x@y.z"}, {"Message-ID", "<ignored>"}},
	})
	head, body, _ := Split(out)
	h := ParseHeaders(head)
	if Get(h, "from") != "noreply@contoso.com" || Get(h, "reply-to") != "x@y.z" || Get(h, "message-id") != "<abc@contoso.com>" {
		t.Fatalf("headers: %+v", h)
	}
	n := 0
	for _, x := range h {
		if strings.EqualFold(x.Name, "from") {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("%d From headers", n)
	}
	_, orig, _ := Split(msg)
	if string(body) != string(orig) {
		t.Fatalf("body changed: %q", body)
	}
}

func TestLFOnly(t *testing.T) {
	lf := []byte("Subject: hi\nTo: a@b.c\n\nbody\n")
	if Get(HeadersOf(lf), "subject") != "hi" {
		t.Fatal("subject")
	}
	_, body, _ := Split(RewriteHeaders(lf, Changes{Set: []Header{{"From", "x@y.z"}}}))
	if string(body) != "body\n" {
		t.Fatalf("body = %q", body)
	}
}

func TestMalformedAddressHeaders(t *testing.T) {
	check := func(h string) string {
		return FindMalformedAddressHeader([]byte(h + "\r\nSubject: x\r\n\r\nbody\r\n"))
	}
	for _, ok := range []string{
		`From: "Scanner" <scanner@contoso.com>`,
		`From: scanner@contoso.com (Lobby scanner)`,
		`To: "Smith, John" <j@contoso.com>, bob@contoso.com,`,
		`To: undisclosed-recipients:;`,
		`To: Team: a@contoso.com, b@contoso.com;, c@contoso.com`,
		`Reply-To: =?UTF-8?B?w4lxdWlwZQ==?= <ops@contoso.com>`,
	} {
		if p := check(ok); p != "" {
			t.Errorf("%s: unexpected %q", ok, p)
		}
	}
	cases := []struct{ h, re string }{
		{`From: "alerts@contoso.com"`, `^Malformed From header: "alerts@contoso.com" is a quoted name with no address`},
		{`To: Smith, John <j@contoso.com>`, `^Malformed To header: "Smith" is not an email address \(a display name with a comma`},
		{`To: a@contoso.com; b@contoso.com`, `^Malformed To header: it separates addresses with ";"`},
		{`To: undisclosed-recipients`, `"undisclosed-recipients" is not an email address`},
		{`Cc: <bob>`, `^Malformed Cc header: <bob> is not an email address`},
		{`To: Ops <a@contoso.com`, `without a matching ">"`},
		{`To: ops@contoso.com <a@contoso.com>`, `display name that must be in quotes`},
		{`Sender: "Device"`, `^Malformed Sender header: "Device" is a name with no address`},
		{`To: a@contoso.com; b@contoso.com`, `\(To: a@contoso.com; b@contoso.com\)$`},
	}
	for _, c := range cases {
		if got := check(c.h); !regexp.MustCompile(c.re).MatchString(got) {
			t.Errorf("%s: got %q, want /%s/", c.h, got, c.re)
		}
	}
}
