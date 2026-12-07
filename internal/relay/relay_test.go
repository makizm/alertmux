package relay

import (
	"slices"
	"testing"
	"time"

	"github.com/makizm/alertmux/internal/store"
)

func TestRouting(t *testing.T) {
	rule := func(r store.RouteRule) store.RouteRule {
		r.Enabled = !r.Enabled // callers pass Enabled=true to disable
		return r
	}
	rules := []store.RouteRule{
		rule(store.RouteRule{Match: store.RouteMatch{SenderDomains: []string{"fabrikam.com"}}, DestinationIDs: []string{"google"}, Stop: true}),
		rule(store.RouteRule{Match: store.RouteMatch{RecipientDomains: []string{"@partner.org"}}, DestinationIDs: []string{"m365", "archive"}}),
		rule(store.RouteRule{Enabled: true, DestinationIDs: []string{"never"}}),
	}
	def := "m365"
	cases := []struct {
		def  *string
		from string
		to   string
		want []string
	}{
		{&def, "a@fabrikam.com", "x@partner.org", []string{"google"}},
		{&def, "a@contoso.com", "x@partner.org", []string{"m365", "archive"}},
		{&def, "a@contoso.com", "x@other.org", []string{"m365"}},
		{nil, "a@contoso.com", "x@other.org", []string{}},
	}
	for _, c := range cases {
		got := ResolveDestinations(rules, c.def, c.from, []string{c.to})
		if !slices.Equal(got, c.want) && !(len(got) == 0 && len(c.want) == 0) {
			t.Errorf("%s → %s: got %v, want %v", c.from, c.to, got, c.want)
		}
	}
}

func TestBackoff(t *testing.T) {
	for range 20 {
		if a := Backoff(1, 30, 3600); a < 24*time.Second || a > 36*time.Second {
			t.Fatalf("attempt 1: %v", a)
		}
		if a := Backoff(3, 30, 3600); a < 96*time.Second || a > 144*time.Second {
			t.Fatalf("attempt 3: %v", a)
		}
		if a := Backoff(20, 30, 3600); a > 3600*1200*time.Millisecond {
			t.Fatalf("attempt 20: %v", a)
		}
	}
}
