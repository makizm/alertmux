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
	// SMTPHost is the address all three SMTP ports bind (SMTP_HOST, default 0.0.0.0: every interface, IPv4
	// and IPv6). Not editable in the admin UI.
	SMTPHost string
	// SubmissionPort and SMTPSPort are fixed inside the container: 587 (STARTTLS required) and 465 (TLS from
	// the first byte); the Docker port mapping publishes them. DEV_SUBMISSION_PORT and DEV_SMTPS_PORT move them,
	// for development and tests only (ports below 1024 may need privileges outside a container). 0, for tests
	// that build a Config directly, picks a free port.
	SubmissionPort int
	SMTPSPort      int
	AdminPassword  string
	SecretKey      string
	// CookieSecure: "auto" sets the Secure cookie flag when the request arrived over HTTPS
	// (directly or via X-Forwarded-Proto), "always" or "never".
	CookieSecure string
	TrustProxy   bool
	// HTTPS, when set, overrides the admin UI's certificate assigned in Settings: "off" serves the admin UI
	// over plain HTTP, for running behind a reverse proxy that handles HTTPS; "self-signed" is the way back in
	// after a bad certificate. Unset, the admin UI is served over HTTPS with the assigned certificate.
	HTTPS string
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
	submissionPort, err := portEnv("DEV_SUBMISSION_PORT", 587)
	if err != nil {
		return Config{}, err
	}
	smtpsPort, err := portEnv("DEV_SMTPS_PORT", 465)
	if err != nil {
		return Config{}, err
	}
	httpsEnv := os.Getenv("HTTPS")
	if httpsEnv != "" && httpsEnv != "off" && httpsEnv != "self-signed" {
		return Config{}, errors.New("HTTPS (admin UI) must be off or self-signed, or unset to serve HTTPS with the certificate assigned in Settings")
	}
	httpHost := os.Getenv("HTTP_HOST")
	if httpHost == "" {
		httpHost = "0.0.0.0"
	}
	smtpHost := os.Getenv("SMTP_HOST")
	if smtpHost == "" {
		smtpHost = "0.0.0.0"
	}
	secretKey, err := loadSecretKey(dataDir)
	if err != nil {
		return Config{}, fmt.Errorf("secret key: %w", err)
	}
	return Config{
		DataDir:        dataDir,
		HTTPHost:       httpHost,
		HTTPPort:       httpPort,
		SMTPPort:       smtpPort,
		SMTPHost:       smtpHost,
		SubmissionPort: submissionPort,
		SMTPSPort:      smtpsPort,
		AdminPassword:  adminPassword,
		SecretKey:      secretKey,
		CookieSecure:   cookieSecure,
		TrustProxy:     os.Getenv("TRUST_PROXY") == "true",
		HTTPS:          httpsEnv,
		UIDir:          os.Getenv("UI_DIR"),
	}, nil
}
