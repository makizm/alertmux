// Package config reads the environment variables the relay starts with. Everything else is set in the UI.
package config

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

type Config struct {
	DataDir  string
	HTTPHost string
	HTTPPort int
	// SMTPPort is the port the SMTP listener binds inside the container (not editable in the admin UI).
	SMTPPort int
	// SMTPSPort, when not 0, listens for SMTPS (TLS from the first byte, usually port 465) while HTTPS is on.
	SMTPSPort     int
	AdminPassword string
	SecretKey     string
	// CookieSecure: "auto" sets the Secure cookie flag when the request arrived over HTTPS
	// (directly or via X-Forwarded-Proto), "always" or "never".
	CookieSecure string
	TrustProxy   bool
	// AdminTLS ("off" or "self-signed"), when set, pins the admin UI's HTTPS mode and overrides the HTTPS
	// page. It is also the way back in after an HTTPS setting that locks you out.
	AdminTLS string
	// UIDir, when set, serves the admin UI from this directory, read on every request, instead of the copy
	// embedded in the binary. For UI development: edits show up on a browser refresh.
	UIDir string
}

func portEnv(name string, fallback int) (int, error) {
	v := os.Getenv(name)
	if v == "" {
		return fallback, nil
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < 0 || n > 65535 {
		return 0, fmt.Errorf("%s must be a port number, got %q", name, v)
	}
	return n, nil
}

// loadSecretKey returns SECRET_KEY, or a key generated on first start and kept in DATA_DIR/secret.key so
// stored secrets stay readable across restarts.
func loadSecretKey(dataDir string) (string, error) {
	if k := os.Getenv("SECRET_KEY"); k != "" {
		return k, nil
	}
	file := filepath.Join(dataDir, "secret.key")
	if b, err := os.ReadFile(file); err == nil {
		return strings.TrimSpace(string(b)), nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	key := base64.RawURLEncoding.EncodeToString(buf)
	if err := os.WriteFile(file, []byte(key+"\n"), 0o600); err != nil {
		return "", err
	}
	log.Printf("[config] SECRET_KEY not set; generated one at %s. Back it up with the database.", file)
	return key, nil
}

func Load() (Config, error) {
	dataDir := os.Getenv("DATA_DIR")
	if dataDir == "" {
		dataDir = "./data"
	}
	dataDir, err := filepath.Abs(dataDir)
	if err != nil {
		return Config{}, err
	}
	if err := os.MkdirAll(filepath.Join(dataDir, "spool"), 0o700); err != nil {
		return Config{}, err
	}

	adminPassword := os.Getenv("ADMIN_PASSWORD")
	if len(adminPassword) < 8 {
		return Config{}, errors.New("ADMIN_PASSWORD must be set (at least 8 characters)")
	}
	cookieSecure := os.Getenv("COOKIE_SECURE")
	if cookieSecure == "" {
		cookieSecure = "auto"
	}
	if cookieSecure != "auto" && cookieSecure != "always" && cookieSecure != "never" {
		return Config{}, errors.New("COOKIE_SECURE must be auto, always or never")
	}
	httpPort, err := portEnv("HTTP_PORT", 8080)
	if err != nil {
		return Config{}, err
	}
	smtpPort, err := portEnv("SMTP_PORT", 25)
	if err != nil {
		return Config{}, err
	}
	smtpsPort, err := portEnv("SMTPS_PORT", 0)
	if err != nil {
		return Config{}, err
	}
	adminTLS := os.Getenv("ADMIN_TLS")
	if adminTLS != "" && adminTLS != "off" && adminTLS != "self-signed" {
		return Config{}, errors.New("ADMIN_TLS must be off or self-signed (or unset to choose on the HTTPS page)")
	}
	httpHost := os.Getenv("HTTP_HOST")
	if httpHost == "" {
		httpHost = "0.0.0.0"
	}
	secretKey, err := loadSecretKey(dataDir)
	if err != nil {
		return Config{}, fmt.Errorf("secret key: %w", err)
	}
	return Config{
		DataDir:       dataDir,
		HTTPHost:      httpHost,
		HTTPPort:      httpPort,
		SMTPPort:      smtpPort,
		SMTPSPort:     smtpsPort,
		AdminPassword: adminPassword,
		SecretKey:     secretKey,
		CookieSecure:  cookieSecure,
		TrustProxy:    os.Getenv("TRUST_PROXY") == "true",
		AdminTLS:      adminTLS,
		UIDir:         os.Getenv("UI_DIR"),
	}, nil
}
