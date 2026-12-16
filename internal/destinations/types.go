// Package destinations delivers messages upstream: Microsoft 365 (Graph), Google Workspace (SMTP), and chat
// channels (Teams, Slack).
package destinations

import (
	"context"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/makizm/alertmux/internal/store"
)

type Envelope struct {
	// From is the mailbox to send as (MAIL FROM, or the fixed sender after policy).
	From string
	To   []string
}

type ResultKind int

const (
	OK ResultKind = iota
	// Retry is a temporary failure: try again. RetryAfter, when set, overrides the backoff.
	Retry
	Permanent
)

type Result struct {
	Kind       ResultKind
	Code       string
	Detail     string
	UpstreamID string
	RetryAfter *time.Duration
}

type TestResult struct {
	OK     bool   `json:"ok"`
	Detail string `json:"detail"`
}

type TestOptions struct {
	// Address is the mailbox to check or send as.
	Address string
	// To, if set (mail destinations that support it), sends a real test message there.
	To string
}

// Destination is a place a message can be delivered to.
type Destination interface {
	Record() *store.DestinationRecord
	// MaxMessageBytes is the largest raw message this destination accepts.
	MaxMessageBytes() int
	Deliver(ctx context.Context, env Envelope, mime []byte) Result
	Test(ctx context.Context, opts TestOptions) TestResult
}

// MessageChecker is implemented by destinations with an optional message check, run only when Settings →
// Delivery → "Check address headers" is on (at SMTP accept time and before delivery). It returns why this
// destination would reject the message, or "".
type MessageChecker interface {
	CheckMessage(env Envelope, mime []byte) string
}

// decodeConfig converts a stored config map into a typed config struct.
func decodeConfig(m map[string]any, out any) {
	b, _ := json.Marshal(m)
	_ = json.Unmarshal(b, out)
}

// retryAfter parses Retry-After (seconds or an HTTP date).
func retryAfter(h string) *time.Duration {
	h = strings.TrimSpace(h)
	if h == "" {
		return nil
	}
	if s, err := strconv.ParseFloat(h, 64); err == nil {
		d := time.Duration(max(0, s) * float64(time.Second))
		return &d
	}
	if t, err := http.ParseTime(h); err == nil {
		d := max(0, time.Until(t))
		return &d
	}
	return nil
}

// marshalJSON encodes without HTML escaping, so payloads carry "<" and "&" as is.
func marshalJSON(v any) []byte {
	var b strings.Builder
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(v)
	return []byte(strings.TrimSuffix(b.String(), "\n"))
}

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

func runeLen(s string) int { return len([]rune(s)) }
