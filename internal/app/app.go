// Package app wires up storage, the relay worker, the SMTP listener and the admin HTTP server.
package app

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"strconv"
	"time"

	"github.com/makizm/alertmux/internal/admintls"
	"github.com/makizm/alertmux/internal/bus"
	"github.com/makizm/alertmux/internal/config"
	"github.com/makizm/alertmux/internal/destinations"
	"github.com/makizm/alertmux/internal/httpapi"
	"github.com/makizm/alertmux/internal/relay"
	"github.com/makizm/alertmux/internal/secrets"
	"github.com/makizm/alertmux/internal/smtpd"
	"github.com/makizm/alertmux/internal/store"
	"github.com/makizm/alertmux/web"
)

type Options struct {
	// HTTPClient is used for upstream calls (Graph, Google, Teams, Slack). Default: a plain http.Client.
	HTTPClient *http.Client
}

type App struct {
	Config   config.Config
	Bus      *bus.Bus
	Store    *store.Store
	Registry *destinations.Registry
	Relay    *relay.Relay
	Listener *smtpd.Listener
	TLS      *admintls.Manager
	HTTP     *http.Server
	httpLn   net.Listener
}

func New(cfg config.Config, opts Options) (*App, error) {
	b := bus.New()
	st, err := store.Open(cfg.DataDir, secrets.NewBox(cfg.SecretKey), cfg.SMTPPort, b)
	if err != nil {
		return nil, err
	}
	// New installs start with a self-signed certificate, so the admin password never crosses the network in
	// clear text. Existing ones keep plain HTTP until HTTPS is turned on, so upgrades don't break bookmarks.
	defaultTLS := admintls.ModeOff
	if st.IsNew() {
		defaultTLS = admintls.ModeSelfSigned
	}
	tm, err := admintls.New(st, cfg.AdminTLS, defaultTLS)
	if err != nil {
		_ = st.Close()
		return nil, fmt.Errorf("https: %w", err)
	}
	reg := destinations.NewRegistry(st, opts.HTTPClient)
	rl := relay.New(st, reg)
	ln := smtpd.New(st, rl, b, tm, cfg.SMTPSPort)
	ui := web.Public
	if cfg.UIDir != "" {
		ui = os.DirFS(cfg.UIDir)
	}
	handler := httpapi.New(cfg, httpapi.Deps{Store: st, Registry: reg, Relay: rl, Listener: ln, TLS: tm}, b, ui)
	return &App{
		Config: cfg, Bus: b, Store: st, Registry: reg, Relay: rl, Listener: ln, TLS: tm,
		HTTP: &http.Server{Handler: handler, ReadHeaderTimeout: 15 * time.Second, IdleTimeout: 2 * time.Minute,
			ErrorLog: log.New(quietTLS{}, "", 0)},
	}, nil
}

// quietTLS drops the server's "TLS handshake error" lines: browsers abort a handshake on every visit until a
// self-signed certificate is trusted, and plain HTTP sent to the HTTPS port gets an answer anyway. Other server
// errors still go to stderr.
type quietTLS struct{}

func (quietTLS) Write(p []byte) (int, error) {
	if !bytes.Contains(p, []byte("TLS handshake error")) {
		_, _ = os.Stderr.Write(p)
	}
	return len(p), nil
}

// Start listens for HTTP, starts the relay worker and the SMTP listener. It returns the HTTP port (useful with
// port 0 in tests).
func (a *App) Start() (int, error) {
	ln, err := net.Listen("tcp", net.JoinHostPort(a.Config.HTTPHost, strconv.Itoa(a.Config.HTTPPort)))
	if err != nil {
		return 0, fmt.Errorf("admin UI: %w", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	// Each connection is TLS or plain HTTP depending on the HTTPS mode when it arrives, so a change on the
	// HTTPS page takes effect without a restart.
	ln = a.TLS.Listener(ln)
	a.httpLn = ln
	go func() {
		if err := a.HTTP.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			a.Store.AddEvent("error", "http.error", "Admin UI server stopped: "+err.Error(), nil)
		}
	}()
	scheme := "http"
	if a.TLS.Enabled() {
		scheme = "https"
	}
	a.Store.AddEvent("info", "http.started", fmt.Sprintf("Admin UI on %s://%s", scheme, net.JoinHostPort(a.Config.HTTPHost, strconv.Itoa(port))), nil)
	a.Relay.Start()
	a.Listener.Apply(a.Store.GetSettings().SMTP)
	return port, nil
}

// Stop closes the listeners, waits for in-flight deliveries and closes the database.
func (a *App) Stop() {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = a.HTTP.Shutdown(ctx)
	_ = a.HTTP.Close()
	a.Listener.Stop()
	a.Relay.Stop()
	_ = a.Store.Close()
}
