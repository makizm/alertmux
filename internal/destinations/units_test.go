package destinations

import (
	"errors"
	"net/http"
	"net/textproto"
	"testing"
	"time"

	"github.com/makizm/alertmux/internal/mime"
)

var unitMsg = []byte("From: \"Scanner\" <scanner@contoso.com>\r\nTo: alice@contoso.com,\r\n bob@contoso.com\r\nSubject: x\r\n\r\nBody\r\n")

func TestEnvelopeBcc(t *testing.T) {
	out := AddEnvelopeBcc(unitMsg, []string{"alice@contoso.com", "Hidden@Contoso.com"})
	if got := mime.Get(mime.HeadersOf(out), "bcc"); got != "Hidden@Contoso.com" {
		t.Fatalf("bcc = %q", got)
	}
	if string(AddEnvelopeBcc(unitMsg, []string{"bob@contoso.com"})) != string(unitMsg) {
		t.Fatal("changed when all recipients are in headers")
	}
}

func TestRetryAfter(t *testing.T) {
	if d := retryAfter("5"); d == nil || *d != 5*time.Second {
		t.Fatalf("5: %v", d)
	}
	if retryAfter("") != nil {
		t.Fatal("empty")
	}
	d := retryAfter(time.Now().Add(10 * time.Second).UTC().Format(http.TimeFormat))
	if d == nil || *d < 8*time.Second || *d > 10*time.Second {
		t.Fatalf("date: %v", d)
	}
}

func TestClassifySMTPError(t *testing.T) {
	cases := []struct {
		err  error
		want ResultKind
	}{
		{&textproto.Error{Code: 550, Msg: "no"}, Permanent},
		{&textproto.Error{Code: 421, Msg: "later"}, Retry},
		{errors.New("dial tcp: connection refused"), Retry},
		{&authError{"bad"}, Permanent},
	}
	for _, c := range cases {
		if got := ClassifySMTPError(c.err).Kind; got != c.want {
			t.Errorf("%v: got %v", c.err, got)
		}
	}
}
