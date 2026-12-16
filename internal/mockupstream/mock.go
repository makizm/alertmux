// Package mockupstream is a local stand-in for the Microsoft identity platform + Graph sendMail, Teams and
// Slack webhooks, and the Slack Web API, for development and tests.
//
//	Microsoft: cloud "Custom endpoints", Authority URL and Graph URL = http://127.0.0.1:4010.
//	Teams:     webhook URL http://127.0.0.1:4010/teams/alerts   (any path; "/gone" → 404)
//	Slack:     webhook URL http://127.0.0.1:4010/slack/alerts, or bot mode with API base
//	           http://127.0.0.1:4010/slack-api and token xoxb-mock (channel "missing" → channel_not_found).
//
// Graph behaviour is picked from the recipient addresses in the MIME headers:
//
//	contains "throttle" → 429 with Retry-After: 2
//	contains "denied"   → 403 ErrorAccessDenied
//	anything else       → 202 Accepted
package mockupstream

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"
)

type Sent struct {
	Sender string
	MIME   string
}

type ChatPost struct {
	Path string
	Body map[string]any
}

type Mock struct {
	URL    string
	server *http.Server
	mu     sync.Mutex
	sent   []Sent
	chat   []ChatPost
}

func (m *Mock) Sent() []Sent {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]Sent{}, m.sent...)
}

func (m *Mock) Chat() []ChatPost {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]ChatPost{}, m.chat...)
}

func (m *Mock) Close() error { return m.server.Close() }

var (
	tokenPath    = regexp.MustCompile(`/oauth2/v2\.0/token$`)
	sendMailPath = regexp.MustCompile(`^/v1\.0/users/([^/]+)/sendMail$`)
	throttleRe   = regexp.MustCompile(`(?i)throttle`)
	deniedRe     = regexp.MustCompile(`(?i)denied`)
	headerEnd    = regexp.MustCompile(`\r?\n\r?\n`)
)

func writeJSON(w http.ResponseWriter, status int, v any, headers ...string) {
	w.Header().Set("content-type", "application/json")
	for i := 0; i+1 < len(headers); i += 2 {
		w.Header().Set(headers[i], headers[i+1])
	}
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// Start listens on addr ("127.0.0.1:4010", or "127.0.0.1:0" for any port).
func Start(addr string) (*Mock, error) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	m := &Mock{URL: "http://" + ln.Addr().String()}
	m.server = &http.Server{Handler: http.HandlerFunc(m.handle), ReadHeaderTimeout: 10 * time.Second}
	go func() { _ = m.server.Serve(ln) }()
	return m, nil
}

func (m *Mock) handle(w http.ResponseWriter, r *http.Request) {
	raw, _ := io.ReadAll(r.Body)
	body := string(raw)
	p := r.URL.EscapedPath()

	if r.Method == "POST" && tokenPath.MatchString(p) {
		form, _ := url.ParseQuery(body)
		if form.Get("client_secret") == "wrong" {
			writeJSON(w, 401, map[string]any{"error": "invalid_client", "error_description": "AADSTS7000215: Invalid client secret provided."})
			return
		}
		writeJSON(w, 200, map[string]any{"access_token": "mock-token", "expires_in": 3600, "token_type": "Bearer"})
		return
	}

	if mm := sendMailPath.FindStringSubmatch(p); r.Method == "POST" && mm != nil {
		if r.Header.Get("authorization") != "Bearer mock-token" {
			w.WriteHeader(401)
			return
		}
		decoded, _ := base64.StdEncoding.DecodeString(body)
		mime := string(decoded)
		headerBlock := headerEnd.Split(mime, 2)[0]
		if throttleRe.MatchString(headerBlock) {
			writeJSON(w, 429, map[string]any{"error": map[string]any{"code": "ApplicationThrottled", "message": "Too many requests"}}, "retry-after", "2")
			return
		}
		if deniedRe.MatchString(headerBlock) {
			writeJSON(w, 403, map[string]any{"error": map[string]any{"code": "ErrorAccessDenied", "message": "Access is denied. Check credentials and try again."}}, "request-id", "mock-req-403")
			return
		}
		sender, _ := url.PathUnescape(mm[1])
		m.mu.Lock()
		m.sent = append(m.sent, Sent{Sender: sender, MIME: mime})
		n := len(m.sent)
		m.mu.Unlock()
		w.Header().Set("request-id", fmt.Sprintf("mock-%d", n))
		w.WriteHeader(202)
		return
	}

	// Chat webhooks: /teams/<anything> and /slack/<anything>; "/gone" in the path → 404.
	if r.Method == "POST" && (strings.HasPrefix(p, "/teams/") || strings.HasPrefix(p, "/slack/")) {
		if strings.Contains(p, "/gone") {
			w.WriteHeader(404)
			_, _ = io.WriteString(w, "no_service")
			return
		}
		var payload map[string]any
		_ = json.Unmarshal(raw, &payload)
		m.mu.Lock()
		m.chat = append(m.chat, ChatPost{Path: p, Body: payload})
		m.mu.Unlock()
		w.Header().Set("content-type", "text/plain")
		if strings.HasPrefix(p, "/teams") {
			w.WriteHeader(202)
			return
		}
		w.WriteHeader(200)
		_, _ = io.WriteString(w, "ok")
		return
	}

	// Slack Web API: token "xoxb-mock"; channel "missing" → channel_not_found.
	if r.Method == "POST" && p == "/slack-api/chat.postMessage" {
		var payload map[string]any
		_ = json.Unmarshal(raw, &payload)
		channel, _ := payload["channel"].(string)
		var reply map[string]any
		switch {
		case r.Header.Get("authorization") != "Bearer xoxb-mock":
			reply = map[string]any{"ok": false, "error": "invalid_auth"}
		case channel == "missing":
			reply = map[string]any{"ok": false, "error": "channel_not_found"}
		default:
			m.mu.Lock()
			m.chat = append(m.chat, ChatPost{Path: p, Body: payload})
			m.mu.Unlock()
			reply = map[string]any{"ok": true, "channel": channel, "ts": fmt.Sprintf("%.6f", float64(time.Now().UnixMicro())/1e6)}
		}
		writeJSON(w, 200, reply)
		return
	}

	if r.Method == "GET" && strings.HasPrefix(p, "/v1.0/users/") {
		parts := strings.Split(p, "/")
		mail, _ := url.PathUnescape(parts[3])
		writeJSON(w, 200, map[string]any{"id": "1", "mail": mail})
		return
	}
	w.WriteHeader(404)
}
