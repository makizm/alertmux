// Package secrets encrypts stored credentials and hashes passwords. The formats match the earlier Node.js
// release, so databases created by it keep working.
package secrets

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"strings"

	"golang.org/x/crypto/scrypt"
)

// Box is AES-256-GCM for credentials stored in the database: "v1:" + base64(iv[12] | tag[16] | ciphertext).
type Box struct{ aead cipher.AEAD }

func NewBox(secretKey string) *Box {
	key := sha256.Sum256([]byte("smtp-relay:secrets:" + secretKey))
	block, err := aes.NewCipher(key[:])
	if err != nil {
		panic(err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		panic(err)
	}
	return &Box{aead: aead}
}

func (b *Box) Encrypt(plain string) string {
	iv := make([]byte, 12)
	if _, err := rand.Read(iv); err != nil {
		panic(err)
	}
	sealed := b.aead.Seal(nil, iv, []byte(plain), nil) // ciphertext | tag
	ct, tag := sealed[:len(sealed)-16], sealed[len(sealed)-16:]
	out := make([]byte, 0, 12+16+len(ct))
	out = append(append(append(out, iv...), tag...), ct...)
	return "v1:" + base64.StdEncoding.EncodeToString(out)
}

func (b *Box) Decrypt(box string) (string, error) {
	if !strings.HasPrefix(box, "v1:") {
		return "", errors.New("unknown secret format")
	}
	raw, err := base64.StdEncoding.DecodeString(box[3:])
	if err != nil {
		return "", err
	}
	if len(raw) < 28 {
		return "", errors.New("secret too short")
	}
	iv, tag, ct := raw[:12], raw[12:28], raw[28:]
	plain, err := b.aead.Open(nil, iv, append(append([]byte{}, ct...), tag...), nil)
	if err != nil {
		return "", err
	}
	return string(plain), nil
}

// scrypt parameters of Node's crypto.scryptSync defaults.
const scryptN, scryptR, scryptP = 16384, 8, 1

// HashPassword returns "scrypt$<salt>$<hash>".
func HashPassword(password string) string {
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		panic(err)
	}
	hash, err := scrypt.Key([]byte(password), salt, scryptN, scryptR, scryptP, 32)
	if err != nil {
		panic(err)
	}
	return "scrypt$" + base64.StdEncoding.EncodeToString(salt) + "$" + base64.StdEncoding.EncodeToString(hash)
}

func VerifyPassword(password, stored string) bool {
	parts := strings.Split(stored, "$")
	if len(parts) != 3 || parts[0] != "scrypt" || parts[1] == "" || parts[2] == "" {
		return false
	}
	salt, err1 := base64.StdEncoding.DecodeString(parts[1])
	expected, err2 := base64.StdEncoding.DecodeString(parts[2])
	if err1 != nil || err2 != nil || len(expected) == 0 {
		return false
	}
	actual, err := scrypt.Key([]byte(password), salt, scryptN, scryptR, scryptP, len(expected))
	if err != nil {
		return false
	}
	return subtle.ConstantTimeCompare(expected, actual) == 1
}
