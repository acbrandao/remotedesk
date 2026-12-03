// Package config loads process configuration from environment variables.
// Everything that differs between deployments lives here; nothing in the
// application is tied to a specific hostname.
package config

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

type Config struct {
	Listen       string
	DataDir      string
	GuacdAddr    string
	ProxyHops    int      // number of trusted reverse proxies in front of the app (0 = none)
	CookieSecure string   // "auto", "true", "false"
	AllowedHosts []string // optional Host allowlist; empty = any host (same-origin still enforced)
	PublicURL    string   // optional, used for password-reset links
	WebDomain    string   // parent domain for web pass-through hosts, e.g. web.example.com
	MasterKey    []byte   // 32 bytes, AES-256-GCM key for stored credentials

	SMTPHost string
	SMTPPort int
	SMTPUser string
	SMTPPass string
	SMTPFrom string

	BootstrapAdminUser     string
	BootstrapAdminEmail    string
	BootstrapAdminPassword string
}

func env(key, def string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return def
}

// Load reads the environment. The master key is taken from RD_MASTER_KEY
// (base64), RD_MASTER_KEY_FILE, or - as a convenience for single-host
// installs - generated once into <data>/master.key with 0600 permissions.
// The key never enters the database.
func Load() (*Config, error) {
	c := &Config{
		Listen:                 env("RD_LISTEN", ":8080"),
		DataDir:                env("RD_DATA_DIR", "./data"),
		GuacdAddr:              env("RD_GUACD_ADDR", "127.0.0.1:4822"),
		CookieSecure:           strings.ToLower(env("RD_COOKIE_SECURE", "auto")),
		PublicURL:              strings.TrimRight(env("RD_PUBLIC_URL", ""), "/"),
		WebDomain:              strings.Trim(strings.ToLower(env("RD_WEB_DOMAIN", "")), "."),
		SMTPHost:               env("RD_SMTP_HOST", ""),
		SMTPUser:               env("RD_SMTP_USER", ""),
		SMTPPass:               os.Getenv("RD_SMTP_PASS"),
		SMTPFrom:               env("RD_SMTP_FROM", ""),
		BootstrapAdminUser:     env("RD_ADMIN_USER", ""),
		BootstrapAdminEmail:    env("RD_ADMIN_EMAIL", ""),
		BootstrapAdminPassword: os.Getenv("RD_ADMIN_PASSWORD"),
	}
	c.SMTPPort, _ = strconv.Atoi(env("RD_SMTP_PORT", "587"))
	c.ProxyHops, _ = strconv.Atoi(env("RD_PROXY_HOPS", "0"))
	if c.ProxyHops < 0 || c.ProxyHops > 10 {
		return nil, errors.New("RD_PROXY_HOPS must be between 0 and 10")
	}
	for _, h := range strings.Split(env("RD_ALLOWED_HOSTS", ""), ",") {
		if h = strings.ToLower(strings.TrimSpace(h)); h != "" {
			c.AllowedHosts = append(c.AllowedHosts, h)
		}
	}
	if err := os.MkdirAll(c.DataDir, 0o700); err != nil {
		return nil, fmt.Errorf("data dir: %w", err)
	}
	key, err := loadMasterKey(c.DataDir)
	if err != nil {
		return nil, err
	}
	c.MasterKey = key
	return c, nil
}

func loadMasterKey(dataDir string) ([]byte, error) {
	decode := func(s string) ([]byte, error) {
		s = strings.TrimSpace(s)
		for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
			if b, err := enc.DecodeString(s); err == nil && len(b) == 32 {
				return b, nil
			}
		}
		return nil, errors.New("master key must be 32 bytes, base64 encoded (generate with: openssl rand -base64 32)")
	}
	if v := os.Getenv("RD_MASTER_KEY"); strings.TrimSpace(v) != "" {
		return decode(v)
	}
	path := env("RD_MASTER_KEY_FILE", filepath.Join(dataDir, "master.key"))
	if b, err := os.ReadFile(path); err == nil {
		return decode(string(b))
	} else if !os.IsNotExist(err) {
		return nil, fmt.Errorf("master key file: %w", err)
	}
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	if err := os.WriteFile(path, []byte(base64.StdEncoding.EncodeToString(key)+"\n"), 0o600); err != nil {
		return nil, fmt.Errorf("writing master key: %w", err)
	}
	return key, nil
}

func (c *Config) SMTPEnabled() bool { return c.SMTPHost != "" && c.SMTPFrom != "" }
