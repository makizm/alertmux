package policy

import (
	"strings"

	"github.com/makizm/alertmux/internal/mime"
	"github.com/makizm/alertmux/internal/settings"
)

// AddressMatches reports whether address matches an allow-list entry ("user@domain" exactly, or "@domain").
func AddressMatches(address, entry string) bool {
	a := strings.ToLower(address)
	e := strings.ToLower(strings.TrimSpace(entry))
	if strings.HasPrefix(e, "@") {
		return strings.HasSuffix(a, e)
	}
	return a == e
}

// CheckSender decides whether MAIL FROM may relay and which mailbox the message is sent as.
// reason is non-empty when the sender is refused.
func CheckSender(s settings.Sender, mailFrom string) (sendAs, reason string) {
	from := strings.TrimSpace(mailFrom)
	if len(s.Allowed) > 0 {
		ok := false
		for _, e := range s.Allowed {
			if AddressMatches(from, e) {
				ok = true
				break
			}
		}
		if !ok {
			shown := from
			if shown == "" {
				shown = "<>"
			}
			return "", "Sender " + shown + " is not allowed to relay"
		}
	}
	if s.Mode == "fixed" {
		return strings.TrimSpace(s.FixedAddress), ""
	}
	if from == "" {
		return "", "Empty sender (<>) needs fixed-sender mode"
	}
	return from, ""
}

// ApplySenderRewrite: in fixed-sender mode the upstream mailbox must match the From header (Graph returns
// ErrorSendAsDenied otherwise), so From is rewritten and the original author stays reachable through Reply-To.
func ApplySenderRewrite(s settings.Sender, raw []byte) []byte {
	if s.Mode != "fixed" || !s.RewriteFrom {
		return raw
	}
	return RewriteFrom(raw, s.FixedAddress)
}

// isOnly reports whether value (a From/Sender header) is exactly the single mailbox address.
func isOnly(value, address string) bool {
	found := mime.ExtractAddresses(value)
	return len(found) == 1 && found[0] == strings.ToLower(strings.TrimSpace(address))
}

// DropForeignSender removes a Sender header that names a mailbox other than address. Exchange Online treats
// a foreign Sender as send-on-behalf and rejects the message (ErrorSendAsDenied) unless the mailbox has that right.
func DropForeignSender(raw []byte, address string) []byte {
	sender := mime.Get(mime.HeadersOf(raw), "sender")
	if sender == "" || isOnly(sender, address) {
		return raw
	}
	return mime.RewriteHeaders(raw, mime.Changes{Remove: []string{"Sender"}})
}

// RewriteFrom sets the From header to address. The original From (if different and well-formed) is kept as
// Reply-To unless one exists. A Sender header naming another mailbox is removed.
func RewriteFrom(raw []byte, address string) []byte {
	headers := mime.HeadersOf(raw)
	original := mime.Get(headers, "from")
	if isOnly(original, address) {
		return DropForeignSender(raw, address)
	}
	var ch mime.Changes
	ch.Set = []mime.Header{{Name: "From", Value: address}}
	// A malformed original From is not copied: Exchange would reject the message over the Reply-To instead.
	if original != "" && mime.AddressListProblem(original) == "" {
		ch.Add = []mime.Header{{Name: "Reply-To", Value: original}}
	}
	if sender := mime.Get(headers, "sender"); sender != "" && !isOnly(sender, address) {
		ch.Remove = []string{"Sender"}
	}
	return mime.RewriteHeaders(raw, ch)
}
