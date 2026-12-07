package relay

import (
	"slices"
	"strings"

	"github.com/makizm/alertmux/internal/store"
)

func domainOf(a string) string { return strings.ToLower(a[strings.LastIndexByte(a, '@')+1:]) }

func normDomain(d string) string {
	return strings.TrimPrefix(strings.ToLower(strings.TrimSpace(d)), "@")
}

// RuleMatches: a rule matches when every non-empty condition matches (any value within a condition).
// An empty rule matches everything.
func RuleMatches(r store.RouteRule, mailFrom string, rcptTo []string) bool {
	m := r.Match
	if len(m.Senders) > 0 && !slices.ContainsFunc(m.Senders, func(s string) bool { return strings.EqualFold(strings.TrimSpace(s), mailFrom) }) {
		return false
	}
	if len(m.SenderDomains) > 0 && !slices.ContainsFunc(m.SenderDomains, func(d string) bool { return normDomain(d) == domainOf(mailFrom) }) {
		return false
	}
	if len(m.RecipientDomains) > 0 {
		hit := false
		for _, r := range rcptTo {
			if slices.ContainsFunc(m.RecipientDomains, func(d string) bool { return normDomain(d) == domainOf(r) }) {
				hit = true
				break
			}
		}
		if !hit {
			return false
		}
	}
	return true
}

// ResolveDestinations walks the rules in order and collects the destinations of each matching rule (fan-out)
// until a matching rule has "stop". If nothing matched, the default destination is used.
func ResolveDestinations(rules []store.RouteRule, defaultID *string, mailFrom string, rcptTo []string) []string {
	out := []string{}
	matched := false
	for _, r := range rules {
		if !r.Enabled || !RuleMatches(r, mailFrom, rcptTo) {
			continue
		}
		matched = true
		for _, id := range r.DestinationIDs {
			if !slices.Contains(out, id) {
				out = append(out, id)
			}
		}
		if r.Stop {
			break
		}
	}
	if !matched && defaultID != nil && *defaultID != "" {
		out = append(out, *defaultID)
	}
	return out
}
