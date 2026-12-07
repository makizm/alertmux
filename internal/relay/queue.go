// Package relay is the relay pipeline: accept (policy → route → size → spool) and a worker that delivers
// queued messages, retrying temporary failures with backoff. The queue lives in SQLite, so it survives restarts.
package relay

import (
	"context"
	"fmt"
	"log"
	"math"
	"math/rand/v2"
	"runtime/debug"
	"sync"
	"time"

	"github.com/makizm/alertmux/internal/destinations"
	"github.com/makizm/alertmux/internal/mime"
	"github.com/makizm/alertmux/internal/relay/policy"
	"github.com/makizm/alertmux/internal/store"
)

type Incoming struct {
	ClientIP string
	Helo     string
	AuthUser *string
	MailFrom string
	RcptTo   []string
	Raw      []byte
}

// AcceptResult is the SMTP reply for the end of DATA.
type AcceptResult struct {
	OK bool `json:"ok"`
	// Code is the SMTP reply code (250, 451, 550, 552).
	Code    int    `json:"code"`
	Message string `json:"message"`
	ID      string `json:"id,omitempty"`
}

// Backoff for attempt n (1-based): base * 2^(n-1), capped at maxSec, ±20% jitter.
func Backoff(attempt, baseSec, maxSec int) time.Duration {
	sec := math.Min(float64(baseSec)*math.Pow(2, float64(max(0, attempt-1))), float64(maxSec))
	return time.Duration(sec * (0.8 + rand.Float64()*0.4) * float64(time.Second))
}

type Relay struct {
	store    *store.Store
	registry *destinations.Registry

	kickCh   chan struct{}
	mu       sync.Mutex
	inFlight int
	wg       sync.WaitGroup
	ctx      context.Context
	cancel   context.CancelFunc
	loopDone chan struct{}
}

func New(s *store.Store, r *destinations.Registry) *Relay {
	return &Relay{store: s, registry: r, kickCh: make(chan struct{}, 1)}
}

func (r *Relay) reject(base store.MessageRow, code int, message string) AcceptResult {
	base.Status = store.StatusRejected
	base.LastError = &message
	if _, err := r.store.InsertMessage(base, nil); err != nil {
		log.Printf("[relay] storing rejected message: %v", err)
	}
	from := base.MailFrom
	if from == "" {
		from = "<>"
	}
	r.store.AddEvent("warn", "message.rejected", fmt.Sprintf("Rejected message from %s (%s): %s", from, base.ClientIP, message), map[string]string{"id": base.ID})
	return AcceptResult{OK: false, Code: code, Message: message, ID: base.ID}
}

// Accept applies policy and routing, then stores and queues the message.
func (r *Relay) Accept(m Incoming) (AcceptResult, error) {
	st := r.store.GetSettings()
	info := mime.Summarize(m.Raw)
	id := store.NewMessageID()
	base := store.MessageRow{
		ID: id, ClientIP: m.ClientIP, Helo: m.Helo, AuthUser: m.AuthUser, MailFrom: m.MailFrom, RcptTo: m.RcptTo,
		HeaderFrom: info.HeaderFrom, Subject: info.Subject, MessageID: info.MessageID, Size: int64(len(m.Raw)),
	}

	sendAs, reason := policy.CheckSender(st.Sender, m.MailFrom)
	if reason != "" {
		return r.reject(base, 550, "5.7.1 "+reason), nil
	}

	rules, err := r.store.ListRoutes()
	if err != nil {
		return AcceptResult{}, err
	}
	var dests []destinations.Destination
	for _, id := range ResolveDestinations(rules, st.Routing.DefaultDestinationID, m.MailFrom, m.RcptTo) {
		if d := r.registry.Get(id); d != nil && d.Record().Enabled {
			dests = append(dests, d)
		}
	}
	if len(dests) == 0 {
		return r.reject(base, 451, "4.3.0 No delivery destination is configured for this message; try again later"), nil
	}

	limit := math.MaxInt
	for _, d := range dests {
		limit = min(limit, d.MaxMessageBytes())
	}
	if len(m.Raw) > limit {
		return r.reject(base, 552, fmt.Sprintf("5.3.4 Message size %d exceeds the %d byte limit of the destination", len(m.Raw), limit)), nil
	}

	helo := m.Helo
	if helo == "" {
		helo = "unknown"
	}
	received := fmt.Sprintf("Received: from %s ([%s]) by %s with ESMTP id %s; %s\r\n", helo, m.ClientIP, st.SMTP.Hostname, id, mime.RFC5322Date(time.Now()))
	body := append([]byte(received), policy.ApplySenderRewrite(st.Sender, m.Raw)...)

	if st.Delivery.CheckAddressHeaders {
		env := destinations.Envelope{From: sendAs, To: m.RcptTo}
		for _, d := range dests {
			if c, ok := d.(destinations.MessageChecker); ok {
				if problem := c.CheckMessage(env, body); problem != "" {
					return r.reject(base, 550, "5.6.0 "+problem), nil
				}
			}
		}
	}

	base.SendAs = sendAs
	base.Status = store.StatusQueued
	for _, d := range dests {
		base.Destinations = append(base.Destinations, d.Record().ID)
	}
	if _, err := r.store.InsertMessage(base, body); err != nil {
		return AcceptResult{}, err
	}
	r.Kick()
	return AcceptResult{OK: true, Code: 250, Message: "2.0.0 Ok: queued as " + id, ID: id}, nil
}

// Start resets deliveries interrupted by a crash and starts the worker and the hourly retention purge.
func (r *Relay) Start() {
	r.ctx, r.cancel = context.WithCancel(context.Background())
	r.loopDone = make(chan struct{})
	if err := r.store.ResetSending(); err != nil {
		log.Printf("[relay] reset sending: %v", err)
	}
	purge := func() {
		n, err := r.store.Purge(r.store.GetSettings())
		if err != nil {
			log.Printf("[purge] %v", err)
		} else if n > 0 {
			r.store.AddEvent("info", "retention", fmt.Sprintf("Purged %d old messages", n), nil)
		}
	}
	purge()
	go func() {
		defer close(r.loopDone)
		tick := time.NewTicker(2 * time.Second)
		defer tick.Stop()
		hourly := time.NewTicker(time.Hour)
		defer hourly.Stop()
		r.poll()
		for {
			select {
			case <-r.ctx.Done():
				return
			case <-tick.C:
				r.poll()
			case <-r.kickCh:
				r.poll()
			case <-hourly.C:
				purge()
			}
		}
	}()
}

// Stop stops picking up new work and waits for in-flight deliveries to finish.
func (r *Relay) Stop() {
	if r.cancel == nil {
		return
	}
	r.cancel()
	<-r.loopDone
	r.wg.Wait()
}

// Kick asks the worker to check for due deliveries now.
func (r *Relay) Kick() {
	select {
	case r.kickCh <- struct{}{}:
	default:
	}
}

func (r *Relay) poll() {
	if r.ctx.Err() != nil {
		return
	}
	st := r.store.GetSettings()
	r.mu.Lock()
	free := st.Delivery.Concurrency - r.inFlight
	r.mu.Unlock()
	if free <= 0 {
		return
	}
	due, err := r.store.ClaimDue(free)
	if err != nil {
		log.Printf("[relay] claim: %v", err)
		return
	}
	for _, d := range due {
		r.mu.Lock()
		r.inFlight++
		r.mu.Unlock()
		r.wg.Add(1)
		go func(d store.DeliveryRow) {
			defer func() {
				if p := recover(); p != nil {
					log.Printf("[relay] delivery crashed: %v\n%s", p, debug.Stack())
				}
				r.mu.Lock()
				r.inFlight--
				r.mu.Unlock()
				r.wg.Done()
				r.Kick()
			}()
			r.deliver(d)
		}(d)
	}
}

// Idle waits until the queue has no due or in-flight work (used by tests).
func (r *Relay) Idle(timeout time.Duration) {
	end := time.Now().Add(timeout)
	for time.Now().Before(end) {
		r.Kick()
		time.Sleep(20 * time.Millisecond)
		r.mu.Lock()
		n := r.inFlight
		r.mu.Unlock()
		if n == 0 {
			return
		}
	}
}

func (r *Relay) deliver(d store.DeliveryRow) {
	st := r.store.GetSettings()
	msg, err := r.store.GetMessage(d.MessageID)
	if err != nil || msg == nil {
		return
	}
	started := time.Now()
	attemptNo := d.Attempts + 1
	record := func(ok bool, code, detail string, next store.NextState) *store.MessageRow {
		row, err := r.store.RecordAttempt(store.AttemptRow{
			MessageID: d.MessageID, DestinationID: d.DestinationID, At: started.UnixMilli(), OK: ok, Code: code, Detail: detail,
			DurationMs: time.Since(started).Milliseconds(),
		}, next)
		if err != nil {
			log.Printf("[relay] record attempt: %v", err)
		}
		return row
	}
	strp := func(s string) *string { return &s }

	dest := r.registry.Get(d.DestinationID)
	body := r.store.ReadBody(d.MessageID)
	if dest == nil || !dest.Record().Enabled || body == nil {
		why := "Destination was removed or disabled"
		if body == nil {
			why = "Stored message body is missing"
		}
		record(false, "internal", why, store.NextState{Status: store.StatusFailed, LastError: &why})
		r.store.AddEvent("error", "delivery.failed", fmt.Sprintf("%s: %s", msg.ID, why), map[string]string{"id": msg.ID})
		return
	}

	env := destinations.Envelope{From: msg.SendAs, To: msg.RcptTo}
	var result destinations.Result
	// Messages queued before the check was turned on (or retried by hand) get it here.
	problem := ""
	if c, ok := dest.(destinations.MessageChecker); ok && st.Delivery.CheckAddressHeaders {
		problem = c.CheckMessage(env, body)
	}
	if problem != "" {
		result = destinations.Result{Kind: destinations.Permanent, Code: "header", Detail: problem}
	} else {
		func() {
			defer func() {
				if p := recover(); p != nil {
					result = destinations.Result{Kind: destinations.Retry, Code: "exception", Detail: fmt.Sprint(p)}
				}
			}()
			result = dest.Deliver(context.Background(), env, body) // not r.ctx: let in-flight deliveries finish on shutdown
		}()
	}

	name := dest.Record().Name
	maxAttempts := st.Delivery.MaxAttempts
	var updated *store.MessageRow
	switch {
	case result.Kind == destinations.OK:
		var up *string
		if result.UpstreamID != "" {
			up = &result.UpstreamID
		}
		updated = record(true, result.Code, result.Detail, store.NextState{Status: store.StatusSent, UpstreamID: up})
	case result.Kind == destinations.Retry && attemptNo < maxAttempts:
		wait := Backoff(attemptNo, st.Delivery.RetryBaseSeconds, st.Delivery.RetryMaxSeconds)
		if result.RetryAfter != nil {
			wait = *result.RetryAfter
		}
		updated = record(false, result.Code, result.Detail, store.NextState{
			Status: store.StatusRetrying, NextAttemptAt: time.Now().Add(wait).UnixMilli(),
			LastError: strp(fmt.Sprintf("[%s] %s: %s", name, result.Code, result.Detail)),
		})
		r.store.AddEvent("warn", "delivery.retry", fmt.Sprintf("%s to %s failed temporarily (attempt %d/%d), retrying in %ds: %s",
			msg.ID, name, attemptNo, maxAttempts, int(math.Round(wait.Seconds())), result.Detail), map[string]string{"id": msg.ID})
	default:
		updated = record(false, result.Code, result.Detail, store.NextState{
			Status: store.StatusFailed, LastError: strp(fmt.Sprintf("[%s] %s: %s", name, result.Code, result.Detail)),
		})
		after := ""
		if result.Kind == destinations.Retry {
			after = fmt.Sprintf(" after %d attempts", attemptNo)
		}
		r.store.AddEvent("error", "delivery.failed", fmt.Sprintf("%s to %s failed%s: %s", msg.ID, name, after, result.Detail), map[string]string{"id": msg.ID})
	}
	if updated != nil && updated.Status == store.StatusSent && st.Retention.DeleteBodiesAfterSend {
		r.store.DeleteBody(msg.ID)
	}
}
