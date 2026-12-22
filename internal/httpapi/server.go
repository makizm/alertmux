// Package httpapi is the admin web server: sign-in, the JSON API, the SSE stream and the embedded UI.
package httpapi

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"net"
	"net/http"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/makizm/alertmux/internal/bus"
	"github.com/makizm/alertmux/internal/config"
	"github.com/makizm/alertmux/internal/store"
)

var securityHeaders = map[string]string{
	"content-security-policy": "default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
	"x-content-type-options":  "nosniff",
	"referrer-policy":         "no-referrer",
	"x-frame-options":         "DENY",
}

var publicPages = map[string]bool{"/login": true, "/login.html": true, "/app.css": true, "/favicon.svg": true, "/logo.svg": true, "/login.js": true}

func clientIP(r *http.Request, trustProxy bool) string {
	if trustProxy {
		if xff := r.Header.Get("x-forwarded-for"); xff != "" {
			first, _, _ := strings.Cut(xff, ",")
			return strings.TrimSpace(first)
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	return strings.TrimPrefix(host, "::ffff:")
}

func isHTTPS(r *http.Request, trustProxy bool) bool {
	return r.TLS != nil || (trustProxy && r.Header.Get("x-forwarded-proto") == "https")
}

type Server struct {
	cfg    config.Config
	deps   Deps
	auth   *Auth
	router *Router
	bus    *bus.Bus
	static *staticFiles
}

func New(cfg config.Config, deps Deps, b *bus.Bus, ui fs.FS) *Server {
	rt := &Router{}
	apiRoutes(rt, deps)
	return &Server{cfg: cfg, deps: deps, auth: NewAuth(cfg.SecretKey, cfg.AdminPassword), router: rt, bus: b, static: newStaticFiles(ui, cfg.UIDir != "")}
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	for k, v := range securityHeaders {
		w.Header().Set(k, v)
	}
	ip := clientIP(r, s.cfg.TrustProxy)
	secure := s.cfg.CookieSecure == "always" || (s.cfg.CookieSecure == "auto" && isHTTPS(r, s.cfg.TrustProxy))
	p := r.URL.Path
	ctx := &Ctx{W: w, R: r, IP: ip}

	fail := func(err error) {
		var he *HTTPError
		if errors.As(err, &he) {
			body := map[string]any{"error": he.Message}
			if he.Details != nil {
				body["details"] = he.Details
			}
			sendJSON(w, he.Status, body)
			return
		}
		log.Printf("[http] %s %s: %v", r.Method, p, err)
		sendJSON(w, 500, map[string]any{"error": "Internal error"})
	}

	if p == "/healthz" {
		sendJSON(w, 200, map[string]any{"ok": true, "smtp": s.deps.Listener.Status().Running})
		return
	}

	// ---- sign-in ----
	if p == "/api/login" && r.Method == http.MethodPost {
		body, err := ctx.JSON()
		if err != nil {
			fail(err)
			return
		}
		password, _ := body["password"].(string)
		cookie, err := s.auth.Login(password, ip)
		if err != nil {
			s.deps.Store.AddEvent("warn", "admin.login_failed", "Failed admin sign-in from "+ip, nil)
			sendJSON(w, 401, map[string]any{"error": err.Error()})
			return
		}
		w.Header().Set("set-cookie", s.auth.Cookie(cookie, secure, false))
		s.deps.Store.AddEvent("info", "admin.login", "Admin signed in from "+ip, nil)
		sendJSON(w, 200, map[string]any{"ok": true})
		return
	}

	session := s.auth.Session(r)

	if strings.HasPrefix(p, "/api/") {
		if session == "" {
			sendJSON(w, 401, map[string]any{"error": "Not signed in"})
			return
		}
		if p == "/api/session" {
			sendJSON(w, 200, map[string]any{"csrf": s.auth.CSRFFor(session)})
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead && !s.auth.CheckCSRF(r, session) {
			sendJSON(w, 403, map[string]any{"error": "Missing or invalid CSRF token. Reload the page."})
			return
		}
		if p == "/api/logout" && r.Method == http.MethodPost {
			w.Header().Set("set-cookie", s.auth.Cookie("", secure, true))
			sendJSON(w, 200, map[string]any{"ok": true})
			return
		}
		if p == "/api/stream" && r.Method == http.MethodGet {
			s.stream(w, r)
			return
		}
		handled, err := s.router.Dispatch(ctx)
		if err != nil {
			fail(err)
			return
		}
		if !handled {
			sendJSON(w, 404, map[string]any{"error": "Not found"})
		}
		return
	}

	// ---- static admin UI ----
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		sendJSON(w, 405, map[string]any{"error": "Method not allowed"})
		return
	}
	if session == "" && !publicPages[p] {
		http.Redirect(w, r, "/login", http.StatusFound)
		return
	}
	if p == "/https" || p == "/https.html" {
		// The HTTPS page moved to Certificates and TLS / SSL on the Settings page.
		http.Redirect(w, r, "/settings#certificates", http.StatusMovedPermanently)
		return
	}
	s.static.serve(w, r)
}

// stream is Server-Sent Events: message status changes, system events and listener status. On reconnect the
// browser sends Last-Event-ID and missed system events are replayed from the database.
func (s *Server) stream(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		sendJSON(w, 500, map[string]any{"error": "Streaming not supported"})
		return
	}
	types := r.URL.Query().Get("types")
	if types == "" {
		types = "message,event,status"
	}
	want := map[string]bool{}
	for _, t := range strings.Split(types, ",") {
		want[t] = true
	}
	events, unsubscribe := s.bus.Subscribe(256)
	defer unsubscribe()

	h := w.Header()
	h.Set("content-type", "text/event-stream; charset=utf-8")
	h.Set("cache-control", "no-cache, no-transform")
	h.Set("connection", "keep-alive")
	h.Set("x-accel-buffering", "no")
	w.WriteHeader(200)
	rc := http.NewResponseController(w)
	write := func(typ string, data any, id int64) bool {
		b, err := json.Marshal(data)
		if err != nil {
			return true
		}
		var sb strings.Builder
		if id > 0 {
			fmt.Fprintf(&sb, "id: %d\n", id)
		}
		fmt.Fprintf(&sb, "event: %s\ndata: %s\n\n", typ, b)
		_ = rc.SetWriteDeadline(time.Now().Add(30 * time.Second))
		if _, err := w.Write([]byte(sb.String())); err != nil {
			return false
		}
		flusher.Flush()
		return true
	}
	if _, err := w.Write([]byte("retry: 3000\n\n")); err != nil {
		return
	}
	flusher.Flush()
	// The current status first: a page that reconnects after a restart would keep showing the old one.
	if want["status"] && !write("status", s.deps.Listener.Status(), 0) {
		return
	}

	lastID := r.Header.Get("last-event-id")
	if lastID == "" {
		lastID = r.URL.Query().Get("lastEventId")
	}
	if n, err := strconv.ParseInt(lastID, 10, 64); err == nil && n > 0 && want["event"] {
		missed, _ := s.deps.Store.ListEvents(store.EventFilter{AfterID: &n, Limit: 500})
		for _, ev := range missed {
			if !write("event", ev, ev.ID) {
				return
			}
		}
	}
	ping := time.NewTicker(15 * time.Second)
	defer ping.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case <-ping.C:
			_ = rc.SetWriteDeadline(time.Now().Add(30 * time.Second))
			if _, err := w.Write([]byte(": ping\n\n")); err != nil {
				return
			}
			flusher.Flush()
		case e, ok := <-events:
			if !ok || !want[e.Type] {
				if !ok {
					return
				}
				continue
			}
			var id int64
			if ev, ok := e.Data.(store.EventRow); ok {
				id = ev.ID
			}
			if !write(e.Type, e.Data, id) {
				return
			}
		}
	}
}

// ---- static files ----

var contentTypes = map[string]string{
	".html": "text/html; charset=utf-8", ".css": "text/css; charset=utf-8", ".js": "text/javascript; charset=utf-8",
	".svg": "image/svg+xml", ".png": "image/png", ".ico": "image/x-icon", ".json": "application/json",
}

type staticFile struct {
	data []byte
	etag string
	ext  string
}

// staticFiles serves the admin UI. Every response revalidates (cheap 304s), so a new version of the UI is
// picked up right after an upgrade. The embedded UI is loaded into memory once; in live mode (UI_DIR) each request
// reads the file from disk, so edits show up on a refresh.
type staticFiles struct {
	ui    fs.FS
	live  bool
	files map[string]staticFile
}

func newStaticFiles(ui fs.FS, live bool) *staticFiles {
	sf := &staticFiles{ui: ui, live: live, files: map[string]staticFile{}}
	if live {
		return sf
	}
	_ = fs.WalkDir(ui, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		if f, ok := loadStatic(ui, p); ok {
			sf.files["/"+p] = f
		}
		return nil
	})
	return sf
}

func loadStatic(ui fs.FS, p string) (staticFile, bool) {
	data, err := fs.ReadFile(ui, p)
	if err != nil {
		return staticFile{}, false
	}
	sum := sha256.Sum256(data)
	return staticFile{data: data, etag: `W/"` + hex.EncodeToString(sum[:8]) + `"`, ext: path.Ext(p)}, true
}

// resolve maps a URL path to a file ("/messages" → /messages.html, "/" → /index.html).
func (sf *staticFiles) resolve(p string) (staticFile, bool) {
	if p == "/" || p == "" {
		p = "/index.html"
	}
	p = path.Clean(p)
	if path.Ext(p) == "" {
		p += ".html"
	}
	if sf.live {
		// fs.ValidPath rejects "..", so a live UI_DIR can't be escaped.
		name := strings.TrimPrefix(p, "/")
		if !fs.ValidPath(name) {
			return staticFile{}, false
		}
		return loadStatic(sf.ui, name)
	}
	f, ok := sf.files[p]
	return f, ok
}

func (sf *staticFiles) serve(w http.ResponseWriter, r *http.Request) {
	f, ok := sf.resolve(r.URL.Path)
	if !ok {
		w.Header().Set("content-type", "text/plain")
		w.WriteHeader(404)
		_, _ = w.Write([]byte("Not found"))
		return
	}
	h := w.Header()
	h.Set("etag", f.etag)
	h.Set("cache-control", "no-cache")
	if r.Header.Get("if-none-match") == f.etag {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	ct, ok := contentTypes[f.ext]
	if !ok {
		ct = "application/octet-stream"
	}
	h.Set("content-type", ct)
	h.Set("content-length", strconv.Itoa(len(f.data)))
	w.WriteHeader(200)
	if r.Method != http.MethodHead {
		_, _ = w.Write(f.data)
	}
}
