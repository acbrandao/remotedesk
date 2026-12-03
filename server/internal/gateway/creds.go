package gateway

import (
	"encoding/json"
	"fmt"

	"remotedesk/internal/security"
	"remotedesk/internal/store"
)

// Secrets is the decrypted credential material of one connection. It exists
// only in memory for the duration of a connection attempt.
type Secrets struct {
	Password   string `json:"password,omitempty"`
	Passphrase string `json:"passphrase,omitempty"`
	PrivateKey string `json:"-"`
}

func credAAD(userID int64, field string) string { return fmt.Sprintf("u%d:%s", userID, field) }

// SealSecrets encrypts credentials into the two connection columns.
func SealSecrets(sealer *security.Sealer, userID int64, s Secrets) (creds, key string, err error) {
	if s.Password != "" || s.Passphrase != "" {
		raw, _ := json.Marshal(s)
		if creds, err = sealer.Seal(string(raw), credAAD(userID, "cred")); err != nil {
			return "", "", err
		}
	}
	key, err = sealer.Seal(s.PrivateKey, credAAD(userID, "key"))
	return creds, key, err
}

// OpenSecrets decrypts a connection's stored credentials.
func OpenSecrets(sealer *security.Sealer, c *store.Connection) (Secrets, error) {
	var s Secrets
	raw, err := sealer.Open(c.EncCredentials, credAAD(c.UserID, "cred"))
	if err != nil {
		return s, err
	}
	if raw != "" {
		if err := json.Unmarshal([]byte(raw), &s); err != nil {
			return s, err
		}
	}
	s.PrivateKey, err = sealer.Open(c.EncPrivateKey, credAAD(c.UserID, "key"))
	return s, err
}

// Options is the per-connection protocol option bag (stored as JSON).
type Options map[string]any

func ParseOptions(raw string) Options {
	o := Options{}
	_ = json.Unmarshal([]byte(raw), &o)
	return o
}

func (o Options) Str(key, def string) string {
	if v, ok := o[key].(string); ok && v != "" {
		return v
	}
	return def
}

func (o Options) Bool(key string, def bool) bool {
	if v, ok := o[key].(bool); ok {
		return v
	}
	return def
}

func (o Options) Int(key string, def int) int {
	if v, ok := o[key].(float64); ok {
		return int(v)
	}
	return def
}

// optionSpec lists the options each protocol accepts: name -> kind
// ("s" string, "b" bool, "n" number). Anything else is dropped on save.
var optionSpec = map[string]map[string]string{
	"ssh": {"auth_method": "s", "font_size": "n", "scrollback": "n", "keepalive_sec": "n"},
	"rdp": {"domain": "s", "security": "s", "ignore_cert": "b", "color_depth": "n", "dynamic_resize": "b",
		"width": "n", "height": "n", "dpi": "n", "performance": "s", "enable_wallpaper": "b", "enable_font_smoothing": "b",
		"enable_theming": "b", "enable_full_window_drag": "b", "enable_desktop_composition": "b", "enable_menu_animations": "b",
		"disable_audio": "b", "clipboard": "s", "server_layout": "s", "console": "b", "prompt_credentials": "b"},
	"vnc": {"color_depth": "n", "cursor": "s", "read_only": "b", "swap_red_blue": "b", "clipboard": "s", "prompt_credentials": "b"},
	"web": {"scheme": "s", "path": "s", "ignore_cert": "b"},
}

// SanitizeOptions keeps only known, correctly typed options for protocol.
func SanitizeOptions(protocol string, in map[string]any) string {
	out := map[string]any{}
	for k, kind := range optionSpec[protocol] {
		switch v := in[k].(type) {
		case string:
			if kind == "s" && len(v) <= 100 {
				out[k] = v
			}
		case bool:
			if kind == "b" {
				out[k] = v
			}
		case float64:
			if kind == "n" && v >= 0 && v <= 100000 {
				out[k] = v
			}
		}
	}
	raw, _ := json.Marshal(out)
	return string(raw)
}
