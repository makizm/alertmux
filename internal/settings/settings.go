// Package settings holds the global relay settings, stored as one JSON document and edited on the Settings page.
package settings

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"regexp"
	"sort"
	"strings"
)

type SMTP struct {
	// Port comes from SMTP_PORT and is not editable in the UI: in Docker the published host port is set by
	// the port mapping, so changing the in-container port would only break that mapping. The bind address
	// (SMTP_HOST) is likewise set in the environment only.
	Port int `json:"-"`
	// Hostname is the system's name: where the admin UI is opened, and what the SMTP banner and Received header show.
	Hostname string `json:"hostname"`
	// AllowedNetworks lists client networks allowed to connect (CIDR or single IP). Empty refuses every
	// connection; 0.0.0.0/0 and ::/0 accept any address.
	AllowedNetworks []string `json:"allowedNetworks"`
	// The three listeners, each switched on its own. The ports inside the container are fixed; the published
	// ports come from the Docker port mapping. At least one must be on.
	//
	// RelayEnabled: port 25 (SMTP_PORT), plain SMTP for devices, STARTTLS optional, never AUTH. The allowlist
	// decides who may relay.
	RelayEnabled bool `json:"relayEnabled"`
	// SubmissionEnabled: port 587, STARTTLS required before MAIL and AUTH; AUTH offered after STARTTLS.
	SubmissionEnabled bool `json:"submissionEnabled"`
	// SMTPSEnabled: port 465, TLS from the first byte, AUTH available.
	SMTPSEnabled bool `json:"smtpsEnabled"`
	// RequireLogin refuses MAIL without a successful AUTH on 587 and 465. Port 25 never takes logins, so
	// passwords never cross the network in clear text.
	RequireLogin bool `json:"requireLogin"`
	// ProxyProtocol requires a PROXY protocol header (e.g. behind AWS NLB / Spectrum) to learn the real client IP.
	ProxyProtocol bool `json:"proxyProtocol"`
	MaxMessageMb  int  `json:"maxMessageMb"`
	MaxRecipients int  `json:"maxRecipients"`
}

type Sender struct {
	// Mode "envelope" sends as the MAIL FROM address; "fixed" always sends as FixedAddress.
	Mode string `json:"mode"`
	// Allowed MAIL FROM values: full addresses or "@domain". Empty = any sender.
	Allowed      []string `json:"allowed"`
	FixedAddress string   `json:"fixedAddress"`
	// RewriteFrom: in fixed mode, rewrite the From header to FixedAddress (original goes to Reply-To if none set).
	RewriteFrom bool `json:"rewriteFrom"`
}

type Delivery struct {
	MaxAttempts      int `json:"maxAttempts"`
	RetryBaseSeconds int `json:"retryBaseSeconds"`
	RetryMaxSeconds  int `json:"retryMaxSeconds"`
	Concurrency      int `json:"concurrency"`
	// CheckAddressHeaders (troubleshooting) parses the address headers (From, Sender, Reply-To, To, Cc, Bcc)
	// of every message for destinations that support it and rejects malformed ones with a reply naming the
	// header. Off by default.
	CheckAddressHeaders bool `json:"checkAddressHeaders"`
}

type Routing struct {
	// DefaultDestinationID is used when no routing rule matches.
	DefaultDestinationID *string `json:"defaultDestinationId"`
}

type Retention struct {
	MessagesDays int `json:"messagesDays"`
	EventsDays   int `json:"eventsDays"`
	// DeleteBodiesAfterSend deletes the stored message body once every destination has accepted it.
	DeleteBodiesAfterSend bool `json:"deleteBodiesAfterSend"`
}

type Settings struct {
	SMTP      SMTP      `json:"smtp"`
	Sender    Sender    `json:"sender"`
	Delivery  Delivery  `json:"delivery"`
	Routing   Routing   `json:"routing"`
	Retention Retention `json:"retention"`
}

// DefaultHostname is a placeholder until a real hostname is set.
const DefaultHostname = "alertmux.local"

func Default(smtpPort int) Settings {
	return Settings{
		SMTP: SMTP{
			Port: smtpPort, Hostname: DefaultHostname,
			AllowedNetworks: []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7"},
			MaxMessageMb:    25, MaxRecipients: 100,
			RelayEnabled: true, SubmissionEnabled: true, SMTPSEnabled: true,
		},
		Sender:    Sender{Mode: "envelope", Allowed: []string{}, RewriteFrom: true},
		Delivery:  Delivery{MaxAttempts: 8, RetryBaseSeconds: 30, RetryMaxSeconds: 3600, Concurrency: 4},
		Retention: Retention{MessagesDays: 30, EventsDays: 30, DeleteBodiesAfterSend: true},
	}
}

// Clone returns a deep copy.
func (s Settings) Clone() Settings {
	c := s
	c.SMTP.AllowedNetworks = append([]string{}, s.SMTP.AllowedNetworks...)
	c.Sender.Allowed = append([]string{}, s.Sender.Allowed...)
	if s.Routing.DefaultDestinationID != nil {
		v := *s.Routing.DefaultDestinationID
		c.Routing.DefaultDestinationID = &v
	}
	return c
}

// Merge overlays patch (a JSON object of sections) onto base, so stored settings get defaults for fields
// added after upgrades and the UI can send partial updates. Unknown sections and fields are ignored.
// Values of the wrong type are skipped and reported as errors.
func Merge(base Settings, patch map[string]any) (Settings, []string) {
	var doc map[string]map[string]any
	b, _ := json.Marshal(base)
	_ = json.Unmarshal(b, &doc)
	var errs []string
	sections := make([]string, 0, len(patch))
	for k := range patch {
		sections = append(sections, k)
	}
	sort.Strings(sections)
	for _, section := range sections {
		values, ok := patch[section].(map[string]any)
		cur, known := doc[section]
		if !ok || !known {
			continue
		}
		keys := make([]string, 0, len(values))
		for k := range values {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			old, exists := cur[k]
			if !exists {
				continue
			}
			v := values[k]
			if v == nil && !(section == "routing" && k == "defaultDestinationId") {
				errs = append(errs, fmt.Sprintf("Invalid value for %s.%s", section, k))
				continue
			}
			cur[k] = v
			var probe Settings
			if b, err := json.Marshal(doc); err != nil || json.Unmarshal(b, &probe) != nil {
				cur[k] = old
				errs = append(errs, fmt.Sprintf("Invalid value for %s.%s", section, k))
			}
		}
	}
	var out Settings
	b, _ = json.Marshal(doc)
	_ = json.Unmarshal(b, &out)
	out.SMTP.Port = base.SMTP.Port
	if out.SMTP.AllowedNetworks == nil {
		out.SMTP.AllowedNetworks = []string{}
	}
	if out.Sender.Allowed == nil {
		out.Sender.Allowed = []string{}
	}
	return out, errs
}

var (
	allowedSenderRe = regexp.MustCompile(`^([^@\s]+)?@[^@\s]+\.[^@\s]+$`)
	addressRe       = regexp.MustCompile(`^[^@\s]+@[^@\s]+$`)
)

// Validate returns human-readable errors for settings submitted from the UI.
func Validate(s Settings) []string {
	errs := []string{}
	num := func(v, min, max int, label string) {
		if v < min || v > max {
			errs = append(errs, fmt.Sprintf("%s must be a whole number between %d and %d", label, min, max))
		}
	}
	num(s.SMTP.MaxMessageMb, 1, 150, "Max message size (MB)")
	num(s.SMTP.MaxRecipients, 1, 1000, "Max recipients")
	num(s.Delivery.MaxAttempts, 1, 100, "Max attempts")
	num(s.Delivery.RetryBaseSeconds, 1, 86400, "Retry base delay")
	num(s.Delivery.RetryMaxSeconds, 1, 604800, "Retry max delay")
	num(s.Delivery.Concurrency, 1, 32, "Concurrency")
	num(s.Retention.MessagesDays, 1, 3650, "Message retention")
	num(s.Retention.EventsDays, 1, 3650, "Event retention")
	for _, n := range s.SMTP.AllowedNetworks {
		if _, ok := ParseCIDR(n); !ok {
			errs = append(errs, "Invalid network: "+n)
		}
	}
	for _, a := range s.Sender.Allowed {
		if !allowedSenderRe.MatchString(a) {
			errs = append(errs, "Invalid allowed sender: "+a)
		}
	}
	if s.Sender.Mode != "envelope" && s.Sender.Mode != "fixed" {
		errs = append(errs, "Sender mode must be envelope or fixed")
	}
	if s.Sender.Mode == "fixed" && !addressRe.MatchString(s.Sender.FixedAddress) {
		errs = append(errs, "Fixed sender address is required in fixed mode")
	}
	if !s.SMTP.RelayEnabled && !s.SMTP.SubmissionEnabled && !s.SMTP.SMTPSEnabled {
		errs = append(errs, "Turn on at least one of the relay (25), submission (587) and SMTPS (465) ports")
	}
	if strings.TrimSpace(s.SMTP.Hostname) == "" {
		errs = append(errs, "Hostname is required")
	}
	return errs
}

// ParseCIDR accepts "a.b.c.d/n", "ipv6/n" or a single address (a /32 or /128 network).
func ParseCIDR(input string) (netip.Prefix, bool) {
	s := strings.TrimSpace(input)
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return netip.Prefix{}, false
		}
		return p.Masked(), true
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, false
	}
	return netip.PrefixFrom(a, a.BitLen()), true
}
