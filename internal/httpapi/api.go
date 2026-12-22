package httpapi

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"math"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/makizm/alertmux/internal/admintls"
	"github.com/makizm/alertmux/internal/destinations"
	"github.com/makizm/alertmux/internal/mime"
	"github.com/makizm/alertmux/internal/ordered"
	"github.com/makizm/alertmux/internal/relay"
	"github.com/makizm/alertmux/internal/secrets"
	"github.com/makizm/alertmux/internal/settings"
	"github.com/makizm/alertmux/internal/smtpd"
	"github.com/makizm/alertmux/internal/store"
)

type Deps struct {
	Store    *store.Store
	Registry *destinations.Registry
	Relay    *relay.Relay
	Listener *smtpd.Listener
	TLS      *admintls.Manager
}

// ---- loose JSON helpers (the UI sends form values as they are) ----

func str(v any, maxLen int) string {
	s, ok := v.(string)
	if !ok {
		return ""
	}
	s = strings.TrimSpace(s)
	if r := []rune(s); len(r) > maxLen {
		s = string(r[:maxLen])
	}
	return s
}

var listSep = regexp.MustCompile(`[\s,]+`)

func strList(v any) []string {
	var raw []string
	switch x := v.(type) {
	case []any:
		for _, e := range x {
			if e != nil {
				raw = append(raw, fmt.Sprint(e))
			}
		}
	case string:
		raw = listSep.Split(x, -1)
	}
	out := []string{}
	for _, s := range raw {
		if s = strings.TrimSpace(s); s != "" {
			out = append(out, s)
		}
	}
	return out
}

func intOr(v any, fallback int) int {
	switch x := v.(type) {
	case float64:
		if math.IsNaN(x) || math.IsInf(x, 0) {
			return fallback
		}
		return int(x)
	case string:
		s := strings.TrimSpace(x)
		if s == "" {
			return 0
		}
		if f, err := strconv.ParseFloat(s, 64); err == nil && !math.IsInf(f, 0) {
			return int(f)
		}
	case bool:
		if x {
			return 1
		}
		return 0
	}
	return fallback
}

func obj(v any) map[string]any {
	if m, ok := v.(map[string]any); ok {
		return m
	}
	return map[string]any{}
}

var emailish = regexp.MustCompile(`^[^@\s]+@[^@\s]+$`)

// publicDestination is a destination as shown to the browser: secrets replaced by "is set" flags.
func publicDestination(d *store.DestinationRecord) map[string]any {
	set := map[string]bool{}
	if k, ok := destinations.KindByID(d.Kind); ok {
		for _, key := range k.SecretKeys {
			set[key] = d.Secrets[key] != ""
		}
	}
	return map[string]any{
		"id": d.ID, "name": d.Name, "kind": d.Kind, "enabled": d.Enabled, "config": d.Config, "secretsSet": set,
		"createdAt": d.CreatedAt, "updatedAt": d.UpdatedAt,
	}
}

// sanitizeConfig keeps only known config fields per destination kind, with types coerced.
func sanitizeConfig(kind string, c map[string]any) map[string]any {
	switch kind {
	case "microsoft-graph":
		cloud := str(c["cloud"], 500)
		if cloud == "" {
			cloud = "global"
		}
		method := "secret"
		if c["authMethod"] == "certificate" {
			method = "certificate"
		}
		return map[string]any{
			"cloud": cloud, "authorityUrl": str(c["authorityUrl"], 500), "graphUrl": str(c["graphUrl"], 500),
			"tenantId": str(c["tenantId"], 500), "clientId": str(c["clientId"], 500), "authMethod": method,
			"sendAs": str(c["sendAs"], 254),
		}
	case "teams-webhook", "slack":
		out := map[string]any{"includeBody": c["includeBody"] != false, "maxBodyChars": intOr(c["maxBodyChars"], 4000)}
		if kind == "slack" {
			method := "webhook"
			if c["method"] == "bot" {
				method = "bot"
			}
			base := strings.TrimRight(str(c["apiBaseUrl"], 500), "/")
			if base == "" {
				base = "https://slack.com/api"
			}
			out["method"], out["channel"], out["apiBaseUrl"] = method, str(c["channel"], 200), base
		}
		return out
	}
	mode := "relay"
	if c["mode"] == "xoauth2" {
		mode = "xoauth2"
	}
	def := destinations.GoogleDefaults[mode]
	host := str(c["host"], 500)
	if host == "" {
		host = def.Host
	}
	security := "starttls"
	if s, _ := c["security"].(string); s == "tls" || s == "none" {
		security = s
	}
	relayAuth := "password"
	if c["relayAuth"] == "ip" {
		relayAuth = "ip"
	}
	return map[string]any{
		"mode": mode, "host": host, "port": intOr(c["port"], def.Port), "security": security, "relayAuth": relayAuth,
		"username": str(c["username"], 500), "ehloName": str(c["ehloName"], 500),
	}
}

func dateParam(v string, endOfDay bool) int64 {
	if v == "" {
		return 0
	}
	suffix := "T00:00:00"
	if endOfDay {
		suffix = "T23:59:59.999"
	}
	t, err := time.ParseInLocation("2006-01-02T15:04:05", v+suffix, time.Local)
	if err != nil {
		return 0
	}
	return t.UnixMilli()
}

func apiRoutes(rt *Router, d Deps) {
	s := d.Store

	// ---- status / meta ----
	rt.Handle("GET", "/api/status", func(c *Ctx) (any, error) {
		last, err := s.LastAttemptByDestination()
		if err != nil {
			return nil, err
		}
		pending, err := s.PendingDeliveries()
		if err != nil {
			return nil, err
		}
		dests, err := s.ListDestinations()
		if err != nil {
			return nil, err
		}
		list := []any{}
		for _, x := range dests {
			var l any
			if a, ok := last[x.ID]; ok {
				l = a
			}
			list = append(list, map[string]any{"id": x.ID, "name": x.Name, "kind": x.Kind, "enabled": x.Enabled, "last": l})
		}
		now := time.Now().UnixMilli()
		day, err := s.Stats(now - 86_400_000)
		if err != nil {
			return nil, err
		}
		week, err := s.Stats(now - 7*86_400_000)
		if err != nil {
			return nil, err
		}
		return map[string]any{
			"listener":     d.Listener.Status(),
			"queue":        map[string]int{"pending": pending},
			"destinations": list,
			"stats":        map[string]any{"last24h": day, "last7d": week},
		}, nil
	})

	rt.Handle("GET", "/api/meta", func(c *Ctx) (any, error) {
		return ordered.Map{}.
			Set("destinationKinds", destinations.KindLabels()).
			Set("destinationCategories", destinations.KindCategories()).
			Set("microsoftClouds", destinations.MicrosoftCloudsMeta()).
			Set("googleDefaults", destinations.GoogleDefaultsMeta()).
			Set("slackApiBases", destinations.SlackAPIBasesMeta()), nil
	})

	// ---- settings ----
	rt.Handle("GET", "/api/settings", func(c *Ctx) (any, error) { return s.GetSettings(), nil })
	rt.Handle("PUT", "/api/settings", func(c *Ctx) (any, error) {
		body, err := c.JSON()
		if err != nil {
			return nil, err
		}
		current := s.GetSettings()
		patch := map[string]any{}
		for k, v := range body {
			if k != "routing" { // routing is edited on its own page
				patch[k] = v
			}
		}
		// Lists may arrive as text; normalize before merging.
		if smtp, ok := patch["smtp"].(map[string]any); ok {
			if v, ok := smtp["allowedNetworks"]; ok {
				smtp["allowedNetworks"] = anyList(strList(v))
			}
		}
		if sender, ok := patch["sender"].(map[string]any); ok {
			if v, ok := sender["allowed"]; ok {
				sender["allowed"] = anyList(strList(v))
			}
		}
		next, errs := settings.Merge(current, patch)
		errs = append(errs, settings.Validate(next)...)
		if len(errs) > 0 {
			return nil, httpErr(400, "Settings not saved", errs)
		}
		if err := s.SaveSettings(next); err != nil {
			return nil, err
		}
		s.AddEvent("info", "settings.changed", "Settings updated", map[string]string{"ip": c.IP})
		d.Listener.Apply(next.SMTP)
		if next.SMTP.Hostname != current.SMTP.Hostname {
			d.TLS.HostnameChanged()
		}
		return next, nil
	})

	// ---- certificates and TLS ----
	tlsErr := func(err error) error {
		var ue *admintls.UserError
		if errors.As(err, &ue) {
			return httpErr(400, ue.Message, ue.Details)
		}
		return err
	}
	rt.Handle("GET", "/api/tls", func(c *Ctx) (any, error) { return d.TLS.Status(), nil })
	rt.Handle("PUT", "/api/tls", func(c *Ctx) (any, error) {
		body, err := c.JSON()
		if err != nil {
			return nil, err
		}
		warnings, err := d.TLS.Assign(admintls.Settings{
			HTTPS:     str(body["https"], 40),
			SMTP:      str(body["smtp"], 40),
			SMTPNames: strList(body["smtpNames"]),
		})
		if err != nil {
			return nil, tlsErr(err)
		}
		st := d.TLS.Status()
		s.AddEvent("info", "tls.changed", "TLS certificates assigned: HTTPS "+certName(st, st.HTTPS)+", SMTP "+certName(st, st.SMTP),
			map[string]string{"ip": c.IP})
		return map[string]any{"status": st, "warnings": append([]string{}, warnings...)}, nil
	})
	rt.Handle("POST", "/api/certs", func(c *Ctx) (any, error) {
		body, err := c.JSON()
		if err != nil {
			return nil, err
		}
		file := func(k string) ([]byte, error) {
			v, _ := body[k].(string)
			b, err := base64.StdEncoding.DecodeString(v)
			if err != nil {
				return nil, httpErr(400, "The file couldn't be read")
			}
			return b, nil
		}
		u := admintls.Upload{Type: str(body["type"], 20), Name: str(body["name"], 200), CSR: str(body["csr"], 40)}
		u.Password, _ = body["password"].(string)
		if u.Cert, err = file("cert"); err != nil {
			return nil, err
		}
		if u.Key, err = file("key"); err != nil {
			return nil, err
		}
		ids, warnings, err := d.TLS.Upload(u)
		if err != nil {
			return nil, tlsErr(err)
		}
		return map[string]any{"ids": ids, "status": d.TLS.Status(), "warnings": append([]string{}, warnings...)}, nil
	})
	rt.Handle("POST", "/api/certs/csr", func(c *Ctx) (any, error) {
		body, err := c.JSON()
		if err != nil {
			return nil, err
		}
		id, err := d.TLS.CreateCSR(admintls.CSRRequest{
			Name: str(body["name"], 200), CommonName: str(body["commonName"], 200), Names: strList(body["names"]),
			Organization: str(body["organization"], 200), OrgUnit: str(body["orgUnit"], 200),
			Locality: str(body["locality"], 200), State: str(body["state"], 200), Country: str(body["country"], 10),
			KeyType: str(body["keyType"], 20),
		})
		if err != nil {
			return nil, tlsErr(err)
		}
		return map[string]any{"id": id, "status": d.TLS.Status()}, nil
	})
	rt.Handle("GET", "/api/certs/:id/:part", func(c *Ctx) (any, error) {
		name, data, err := d.TLS.Download(c.Params["id"], c.Params["part"])
		if err != nil {
			return nil, httpErr(404, "Not found")
		}
		h := c.W.Header()
		h.Set("content-type", "application/x-pem-file")
		h.Set("content-disposition", fmt.Sprintf("attachment; filename=%q", name))
		h.Set("cache-control", "no-store")
		_, _ = c.W.Write(data)
		c.Wrote = true
		return nil, nil
	})
	rt.Handle("DELETE", "/api/certs/:id", func(c *Ctx) (any, error) {
		name, err := d.TLS.Delete(c.Params["id"])
		if err != nil {
			return nil, tlsErr(err)
		}
		s.AddEvent("info", "tls.cert_deleted", "Certificate "+name+" deleted", map[string]string{"ip": c.IP})
		return d.TLS.Status(), nil
	})

	// ---- destinations ----
	rt.Handle("GET", "/api/destinations", func(c *Ctx) (any, error) {
		list, err := s.ListDestinations()
		if err != nil {
			return nil, err
		}
		out := []any{}
		for _, x := range list {
			out = append(out, publicDestination(x))
		}
		return out, nil
	})
	rt.Handle("GET", "/api/destinations/:id", func(c *Ctx) (any, error) {
		x, err := s.GetDestination(c.Params["id"])
		if err != nil {
			return nil, err
		}
		if x == nil {
			return nil, httpErr(404, "Destination not found")
		}
		return publicDestination(x), nil
	})

	save := func(c *Ctx, id string) (any, error) {
		body, err := c.JSON()
		if err != nil {
			return nil, err
		}
		var existing *store.DestinationRecord
		if id != "" {
			if existing, err = s.GetDestination(id); err != nil {
				return nil, err
			}
			if existing == nil {
				return nil, httpErr(404, "Destination not found")
			}
		}
		kindID, _ := body["kind"].(string)
		if existing != nil {
			kindID = existing.Kind
		}
		kind, ok := destinations.KindByID(kindID)
		if !ok {
			return nil, httpErr(400, "Unknown destination type")
		}
		name := str(body["name"], 100)
		config := sanitizeConfig(kind.ID, obj(body["config"]))
		submitted := obj(body["secrets"])
		secretsIn := map[string]*string{}
		for _, k := range kind.SecretKeys {
			v, present := submitted[k]
			if !present {
				continue
			}
			if v == nil {
				secretsIn[k] = nil
			} else if sv, ok := v.(string); ok {
				t := strings.TrimSpace(sv)
				secretsIn[k] = &t
			}
		}
		var stored map[string]string
		if existing != nil {
			stored = existing.Secrets
		}
		errs := []string{}
		if name == "" {
			errs = append(errs, "Name is required")
		}
		errs = append(errs, destinations.Validate(kind.ID, config, secretsIn, stored)...)
		if len(errs) > 0 {
			return nil, httpErr(400, "Destination not saved", errs)
		}
		savedID, err := s.SaveDestination(store.SaveDestination{ID: id, Name: name, Kind: kind.ID, Enabled: body["enabled"] != false, Config: config, Secrets: secretsIn})
		if err != nil {
			return nil, err
		}
		// The first destination becomes the default route automatically.
		st := s.GetSettings()
		if st.Routing.DefaultDestinationID == nil || *st.Routing.DefaultDestinationID == "" {
			st.Routing.DefaultDestinationID = &savedID
			if err := s.SaveSettings(st); err != nil {
				return nil, err
			}
		}
		verb := "created"
		if existing != nil {
			verb = "updated"
		}
		s.AddEvent("info", "destination.saved", fmt.Sprintf("Destination %q %s", name, verb), map[string]string{"id": savedID})
		rec, err := s.GetDestination(savedID)
		if err != nil || rec == nil {
			return nil, fmt.Errorf("destination %s missing after save: %v", savedID, err)
		}
		return publicDestination(rec), nil
	}
	rt.Handle("POST", "/api/destinations", func(c *Ctx) (any, error) { return save(c, "") })
	rt.Handle("PUT", "/api/destinations/:id", func(c *Ctx) (any, error) { return save(c, c.Params["id"]) })

	rt.Handle("DELETE", "/api/destinations/:id", func(c *Ctx) (any, error) {
		x, err := s.GetDestination(c.Params["id"])
		if err != nil {
			return nil, err
		}
		if x == nil {
			return nil, httpErr(404, "Destination not found")
		}
		if err := s.DeleteDestination(x.ID); err != nil {
			return nil, err
		}
		st := s.GetSettings()
		if st.Routing.DefaultDestinationID != nil && *st.Routing.DefaultDestinationID == x.ID {
			st.Routing.DefaultDestinationID = nil
			if err := s.SaveSettings(st); err != nil {
				return nil, err
			}
		}
		rules, err := s.ListRoutes()
		if err != nil {
			return nil, err
		}
		for i := range rules {
			kept := []string{}
			for _, id := range rules[i].DestinationIDs {
				if id != x.ID {
					kept = append(kept, id)
				}
			}
			rules[i].DestinationIDs = kept
		}
		if err := s.ReplaceRoutes(rules); err != nil {
			return nil, err
		}
		s.AddEvent("info", "destination.deleted", fmt.Sprintf("Destination %q deleted", x.Name), nil)
		return nil, nil
	})

	rt.Handle("POST", "/api/destinations/:id/test", func(c *Ctx) (any, error) {
		dest := d.Registry.Get(c.Params["id"])
		if dest == nil {
			return nil, httpErr(404, "Destination not found")
		}
		body, err := c.JSON()
		if err != nil {
			return nil, err
		}
		// mode "access" checks credentials only; mode "send" sends a real test message (Microsoft 365).
		send := body["mode"] == "send"
		address := str(body["address"], 500)
		to := ""
		if send {
			to = str(body["to"], 500)
		}
		if send && dest.Record().Kind != "microsoft-graph" {
			return nil, httpErr(400, "This destination type does not support sending a test message here; use Test send")
		}
		if send && to == "" {
			return nil, httpErr(400, "Enter the To address")
		}
		for _, f := range []struct{ label, v string }{{"Mailbox", address}, {"To", to}} {
			if f.v != "" && !emailish.MatchString(f.v) {
				return nil, httpErr(400, f.label+" must be an email address")
			}
		}
		ctx, cancel := context.WithTimeout(c.R.Context(), 3*time.Minute)
		defer cancel()
		result := dest.Test(ctx, destinations.TestOptions{Address: address, To: to})
		level := "warn"
		if result.OK {
			level = "info"
		}
		s.AddEvent(level, "destination.test", fmt.Sprintf("Test of %q: %s", dest.Record().Name, result.Detail), nil)
		return result, nil
	})

	// ---- routing ----
	rt.Handle("GET", "/api/routes", func(c *Ctx) (any, error) {
		rules, err := s.ListRoutes()
		if err != nil {
			return nil, err
		}
		return map[string]any{"rules": rules, "defaultDestinationId": s.GetSettings().Routing.DefaultDestinationID}, nil
	})
	rt.Handle("PUT", "/api/routes", func(c *Ctx) (any, error) {
		body, err := c.JSON()
		if err != nil {
			return nil, err
		}
		dests, err := s.ListDestinations()
		if err != nil {
			return nil, err
		}
		ids := map[string]bool{}
		for _, x := range dests {
			ids[x.ID] = true
		}
		errs := []string{}
		rules := []store.RouteRule{}
		in, _ := body["rules"].([]any)
		for i, raw := range in {
			r := obj(raw)
			destIDs := []string{}
			for _, id := range strList(r["destinationIds"]) {
				if ids[id] {
					destIDs = append(destIDs, id)
				}
			}
			if len(destIDs) == 0 {
				errs = append(errs, fmt.Sprintf("Rule %d: choose at least one destination", i+1))
			}
			name := str(r["name"], 100)
			if name == "" {
				name = fmt.Sprintf("Rule %d", i+1)
			}
			m := obj(r["match"])
			stop, _ := r["stop"].(bool)
			rules = append(rules, store.RouteRule{
				Name: name, Enabled: r["enabled"] != false, Stop: stop, DestinationIDs: destIDs,
				Match: store.RouteMatch{Senders: strList(m["senders"]), SenderDomains: strList(m["senderDomains"]), RecipientDomains: strList(m["recipientDomains"])},
			})
		}
		var def *string
		if v, ok := body["defaultDestinationId"]; ok && v != nil && v != "" && v != false {
			sv := fmt.Sprint(v)
			def = &sv
			if !ids[sv] {
				errs = append(errs, "Default destination does not exist")
			}
		}
		if len(errs) > 0 {
			return nil, httpErr(400, "Routing not saved", errs)
		}
		if err := s.ReplaceRoutes(rules); err != nil {
			return nil, err
		}
		st := s.GetSettings()
		st.Routing.DefaultDestinationID = def
		if err := s.SaveSettings(st); err != nil {
			return nil, err
		}
		s.AddEvent("info", "routing.changed", fmt.Sprintf("Routing updated (%d rules)", len(rules)), nil)
		saved, err := s.ListRoutes()
		if err != nil {
			return nil, err
		}
		return map[string]any{"rules": saved, "defaultDestinationId": def}, nil
	})

	// ---- relay users ----
	usernameRe := regexp.MustCompile(`^[\w.@+-]{2,200}$`)
	rt.Handle("GET", "/api/users", func(c *Ctx) (any, error) { return s.ListRelayUsers() })
	rt.Handle("POST", "/api/users", func(c *Ctx) (any, error) {
		b, err := c.JSON()
		if err != nil {
			return nil, err
		}
		username := str(b["username"], 200)
		password, _ := b["password"].(string)
		if !usernameRe.MatchString(username) {
			return nil, httpErr(400, "Username may contain letters, digits and . _ @ + -")
		}
		if len([]rune(password)) < 12 {
			return nil, httpErr(400, "Password must be at least 12 characters")
		}
		if _, _, exists := s.RelayUserHash(username); exists {
			return nil, httpErr(409, "That username already exists")
		}
		if err := s.AddRelayUser(username, secrets.HashPassword(password), str(b["note"], 200)); err != nil {
			return nil, err
		}
		s.AddEvent("info", "user.created", fmt.Sprintf("Relay user %q created", username), nil)
		return s.ListRelayUsers()
	})
	userID := func(c *Ctx) (int64, error) {
		id, err := strconv.ParseInt(c.Params["id"], 10, 64)
		if err != nil {
			return 0, httpErr(400, "Invalid user id")
		}
		return id, nil
	}
	rt.Handle("PUT", "/api/users/:id/password", func(c *Ctx) (any, error) {
		id, err := userID(c)
		if err != nil {
			return nil, err
		}
		b, err := c.JSON()
		if err != nil {
			return nil, err
		}
		password, ok := b["password"].(string)
		if !ok || len([]rune(password)) < 12 {
			return nil, httpErr(400, "Password must be at least 12 characters")
		}
		if err := s.SetRelayUserPassword(id, secrets.HashPassword(password)); err != nil {
			return nil, err
		}
		s.AddEvent("info", "user.password", fmt.Sprintf("Relay user #%d password changed", id), nil)
		return nil, nil
	})
	rt.Handle("DELETE", "/api/users/:id", func(c *Ctx) (any, error) {
		id, err := userID(c)
		if err != nil {
			return nil, err
		}
		if err := s.DeleteRelayUser(id); err != nil {
			return nil, err
		}
		s.AddEvent("info", "user.deleted", fmt.Sprintf("Relay user #%d deleted", id), nil)
		return nil, nil
	})

	// ---- messages ----
	rt.Handle("GET", "/api/messages", func(c *Ctx) (any, error) {
		q := c.R.URL.Query()
		return s.ListMessages(store.MessageFilter{
			Status: q.Get("status"), Q: q.Get("q"), Since: dateParam(q.Get("from"), false), Until: dateParam(q.Get("to"), true),
			Before: q.Get("before"), Limit: intOr(q.Get("limit"), 50),
		})
	})
	rt.Handle("GET", "/api/messages/:id", func(c *Ctx) (any, error) {
		m, err := s.GetMessage(c.Params["id"])
		if err != nil {
			return nil, err
		}
		if m == nil {
			return nil, httpErr(404, "Message not found")
		}
		dests, err := s.ListDestinations()
		if err != nil {
			return nil, err
		}
		names := map[string]string{}
		for _, x := range dests {
			names[x.ID] = x.Name
		}
		nameOf := func(id string) string {
			if n, ok := names[id]; ok {
				return n
			}
			return "(deleted)"
		}
		type deliveryOut struct {
			store.DeliveryRow
			DestinationName string `json:"destinationName"`
		}
		type attemptOut struct {
			store.AttemptRow
			DestinationName string `json:"destinationName"`
		}
		ds, err := s.ListDeliveries(m.ID)
		if err != nil {
			return nil, err
		}
		as, err := s.ListAttempts(m.ID)
		if err != nil {
			return nil, err
		}
		outD, outA := []deliveryOut{}, []attemptOut{}
		for _, x := range ds {
			outD = append(outD, deliveryOut{x, nameOf(x.DestinationID)})
		}
		for _, x := range as {
			outA = append(outA, attemptOut{x, nameOf(x.DestinationID)})
		}
		body := s.ReadBody(m.ID)
		var headers any
		if body != nil {
			headers = mime.HeadersOf(body)
		}
		return map[string]any{"message": m, "deliveries": outD, "attempts": outA, "headers": headers, "bodyStored": body != nil}, nil
	})
	rt.Handle("GET", "/api/messages/:id/raw", func(c *Ctx) (any, error) {
		body := s.ReadBody(c.Params["id"])
		if body == nil {
			return nil, httpErr(404, "Message body is not stored")
		}
		c.W.Header().Set("content-type", "message/rfc822")
		c.W.Header().Set("content-disposition", fmt.Sprintf(`attachment; filename="%s.eml"`, strings.Map(func(r rune) rune {
			if r == '"' || r == '\\' || r < 0x20 {
				return '_'
			}
			return r
		}, c.Params["id"])))
		c.W.WriteHeader(200)
		_, _ = c.W.Write(body)
		c.Wrote = true
		return nil, nil
	})
	rt.Handle("POST", "/api/messages/:id/retry", func(c *Ctx) (any, error) {
		m, err := s.GetMessage(c.Params["id"])
		if err != nil {
			return nil, err
		}
		if m == nil {
			return nil, httpErr(404, "Message not found")
		}
		if s.ReadBody(m.ID) == nil {
			return nil, httpErr(409, "The message body is no longer stored, so it cannot be retried")
		}
		ok, err := s.RetryMessage(m.ID)
		if err != nil {
			return nil, err
		}
		if !ok {
			return nil, httpErr(409, "Nothing to retry for this message")
		}
		s.AddEvent("info", "message.retry", "Manual retry of "+m.ID, nil)
		d.Relay.Kick()
		return s.GetMessage(m.ID)
	})
	rt.Handle("DELETE", "/api/messages/:id", func(c *Ctx) (any, error) {
		if err := s.DeleteMessage(c.Params["id"]); err != nil {
			return nil, err
		}
		s.AddEvent("info", "message.deleted", fmt.Sprintf("Message %s deleted", c.Params["id"]), nil)
		return nil, nil
	})

	// ---- events ----
	rt.Handle("GET", "/api/events", func(c *Ctx) (any, error) {
		q := c.R.URL.Query()
		f := store.EventFilter{Level: q.Get("level"), Q: q.Get("q"), Limit: intOr(q.Get("limit"), 100)}
		if b := q.Get("before"); b != "" {
			v := int64(intOr(b, 0))
			f.BeforeID = &v
		}
		return s.ListEvents(f)
	})

	// ---- test send ----
	rt.Handle("POST", "/api/test-send", func(c *Ctx) (any, error) {
		b, err := c.JSON()
		if err != nil {
			return nil, err
		}
		from := str(b["from"], 500)
		to := strList(b["to"])
		if !emailish.MatchString(from) {
			return nil, httpErr(400, "Enter a valid From address")
		}
		valid := len(to) > 0
		for _, a := range to {
			valid = valid && emailish.MatchString(a)
		}
		if !valid {
			return nil, httpErr(400, "Enter valid To addresses")
		}
		subject := str(b["subject"], 500)
		if subject == "" {
			subject = "Alertmux test"
		}
		text, ok := b["text"].(string)
		if !ok {
			text = "Test message from the Alertmux admin UI."
		}
		raw := mime.BuildTextMessage(mime.TextMessage{From: from, To: to, Subject: subject, Text: text, Hostname: s.GetSettings().SMTP.Hostname})
		admin := "admin"
		res, err := d.Relay.Accept(relay.Incoming{ClientIP: c.IP, Helo: "admin-ui", AuthUser: &admin, MailFrom: from, RcptTo: to, Raw: raw})
		if err != nil {
			return nil, err
		}
		return res, nil
	})
}

func anyList(l []string) []any {
	out := make([]any, len(l))
	for i, v := range l {
		out[i] = v
	}
	return out
}

// certName is the name of a stored certificate, for events.
func certName(st admintls.Status, id string) string {
	for _, c := range st.Certificates {
		if c.ID == id {
			return c.Name
		}
	}
	return id
}
