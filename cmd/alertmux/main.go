// Command alertmux is the SMTP relay with its admin web UI.
//
//	alertmux               run the relay (configured by environment variables)
//	alertmux healthcheck   exit 0 when the admin UI on HTTP_PORT answers /healthz (for container health checks)
//	alertmux version       print the version
package main

import (
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/makizm/alertmux/internal/app"
	"github.com/makizm/alertmux/internal/config"
	"github.com/makizm/alertmux/internal/ordered"
	"github.com/makizm/alertmux/internal/store"
)

// version is set at build time: -ldflags "-X main.version=1.2.3".
var version = "dev"

func main() {
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "healthcheck":
			os.Exit(healthcheck())
		case "version", "--version", "-v":
			fmt.Println(version)
			return
		default:
			fmt.Fprintf(os.Stderr, "unknown command %q (commands: healthcheck, version)\n", os.Args[1])
			os.Exit(2)
		}
	}
	log.SetFlags(0)
	cfg, err := config.Load()
	if err != nil {
		log.Fatalf("config: %v", err)
	}
	a, err := app.New(cfg, app.Options{})
	if err != nil {
		log.Fatalf("start: %v", err)
	}

	// Mirror system events to stdout as JSON lines so container log collectors get them too.
	events, unsubscribe := a.Bus.Subscribe(4096)
	logged := make(chan struct{})
	go func() {
		defer close(logged)
		enc := json.NewEncoder(os.Stdout)
		for e := range events {
			if ev, ok := e.Data.(store.EventRow); ok && e.Type == "event" {
				_ = enc.Encode(ordered.Map{}.Set("ts", time.UnixMilli(ev.At).UTC().Format("2006-01-02T15:04:05.000Z")).
					Set("level", ev.Level).Set("type", ev.Type).Set("msg", ev.Message))
			}
		}
	}()

	a.Store.AddEvent("info", "startup", "Alertmux "+version+" starting", nil)
	if _, err := a.Start(); err != nil {
		log.Fatalf("start: %v", err)
	}

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGTERM, syscall.SIGINT)
	s := <-sig
	a.Store.AddEvent("info", "shutdown", fmt.Sprintf("Received %s, shutting down", s), nil)
	a.Stop()
	unsubscribe()
	<-logged
}

func healthcheck() int {
	port := os.Getenv("HTTP_PORT")
	if port == "" {
		port = "8080"
	}
	client := &http.Client{Timeout: 4 * time.Second}
	res, err := client.Get("http://127.0.0.1:" + port + "/healthz")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	res.Body.Close()
	if res.StatusCode != 200 {
		fmt.Fprintln(os.Stderr, "status", res.StatusCode)
		return 1
	}
	return 0
}
