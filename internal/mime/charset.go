package mime

import (
	"encoding/base64"
	"regexp"
	"strings"
	"unicode/utf8"

	"golang.org/x/text/encoding/htmlindex"
)

// decodeCharset converts bytes in the named charset to UTF-8. Invalid UTF-8 becomes U+FFFD.
// ok is false for an unknown charset.
func decodeCharset(b []byte, charset string) (string, bool) {
	cs := strings.ToLower(strings.TrimSpace(charset))
	if cs == "" || cs == "utf-8" || cs == "utf8" || cs == "us-ascii" || cs == "ascii" {
		return toValidUTF8(b), true
	}
	enc, err := htmlindex.Get(cs)
	if err != nil {
		return "", false
	}
	out, err := enc.NewDecoder().Bytes(b)
	if err != nil {
		return "", false
	}
	return toValidUTF8(out), true
}

func toValidUTF8(b []byte) string {
	if utf8.Valid(b) {
		return string(b)
	}
	return strings.ToValidUTF8(string(b), "�")
}

// latin1 maps each byte to the code point of the same value.
func latin1(b []byte) string {
	r := make([]rune, len(b))
	for i, c := range b {
		r[i] = rune(c)
	}
	return string(r)
}

var nonBase64 = regexp.MustCompile(`[^A-Za-z0-9+/]`)

// decodeBase64Loose decodes base64 the forgiving way mail clients do: other characters and padding are
// ignored, and a dangling final character is dropped.
func decodeBase64Loose(s string) ([]byte, error) {
	s = nonBase64.ReplaceAllString(s, "")
	if len(s)%4 == 1 {
		s = s[:len(s)-1]
	}
	return base64.RawStdEncoding.DecodeString(s)
}
