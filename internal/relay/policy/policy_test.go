package policy

import (
	"testing"

	"github.com/makizm/alertmux/internal/mime"
	"github.com/makizm/alertmux/internal/settings"
)

var msg = []byte("From: \"Scanner\" <scanner@contoso.com>\r\nTo: alice@contoso.com\r\nSubject: x\r\n\r\nBody\r\n")

func mk(h string) []byte { return []byte(h + "\r\nSubject: x\r\n\r\nbody\r\n") }

func TestSenderPolicy(t *testing.T) {
	s := settings.Default(25).Sender
	if sendAs, reason := CheckSender(s, "a@x.com"); sendAs != "a@x.com" || reason != "" {
		t.Fatalf("got %q %q", sendAs, reason)
	}
	if _, reason := CheckSender(s, ""); reason == "" {
		t.Fatal("empty sender accepted")
	}
	r := s
	r.Allowed = []string{"@contoso.com", "ops@fabrikam.com"}
	for addr, ok := range map[string]bool{"scanner@CONTOSO.com": true, "ops@fabrikam.com": true, "x@evilcontoso.com": false} {
		if _, reason := CheckSender(r, addr); (reason == "") != ok {
			t.Errorf("%s: reason %q", addr, reason)
		}
	}
	f := s
	f.Mode, f.FixedAddress = "fixed", "noreply@contoso.com"
	if sendAs, reason := CheckSender(f, ""); sendAs != "noreply@contoso.com" || reason != "" {
		t.Fatalf("fixed: %q %q", sendAs, reason)
	}
	f.RewriteFrom = true
	h := mime.HeadersOf(ApplySenderRewrite(f, msg))
	if mime.Get(h, "from") != "noreply@contoso.com" || mime.Get(h, "reply-to") != `"Scanner" <scanner@contoso.com>` {
		t.Fatalf("rewrite: %+v", h)
	}
}

func TestRewriteFrom(t *testing.T) {
	sub := mime.HeadersOf(RewriteFrom(mk("From: bob.noreply@contoso.com"), "noreply@contoso.com"))
	if mime.Get(sub, "from") != "noreply@contoso.com" || mime.Get(sub, "reply-to") != "bob.noreply@contoso.com" {
		t.Fatalf("substring: %+v", sub)
	}
	same := mk(`From: "Alerts" <NoReply@contoso.com>`)
	if string(RewriteFrom(same, "noreply@contoso.com")) != string(same) {
		t.Fatal("same mailbox was rewritten")
	}
	ws := mime.HeadersOf(RewriteFrom(mk("From: scanner@contoso.com\r\nSender: device@contoso.com"), "noreply@contoso.com"))
	if mime.Get(ws, "sender") != "" {
		t.Fatal("foreign sender kept")
	}
	ok := mime.HeadersOf(RewriteFrom(mk("From: noreply@contoso.com\r\nSender: device@contoso.com"), "noreply@contoso.com"))
	if mime.Get(ok, "sender") != "" || mime.Get(ok, "reply-to") != "" {
		t.Fatalf("from ok: %+v", ok)
	}
	own := mk("From: a@contoso.com\r\nSender: <a@contoso.com>")
	if string(DropForeignSender(own, "a@contoso.com")) != string(own) {
		t.Fatal("own sender dropped")
	}
}

func TestRewriteFromMalformedNotCopied(t *testing.T) {
	h := mime.HeadersOf(RewriteFrom([]byte("From: \"scanner@contoso.com\"\r\n\r\nb\r\n"), "noreply@contoso.com"))
	if mime.Get(h, "from") != "noreply@contoso.com" || mime.Get(h, "reply-to") != "" {
		t.Fatalf("%+v", h)
	}
}
