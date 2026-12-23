package wardfix

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"strings"
	"time"

	"github.com/imlittledoo/wardfix-sdks/sdk/go/internal/core"
)

// Version of this SDK.
const Version = "1.0.0"

// PublicKey is one of the protocol keys built into the program.
type PublicKey struct {
	Kid string `json:"kid"`
	Key string `json:"key"`
}

// Config holds the public settings the dashboard fills in (sdk-config.json). Ship them with the program; never load
// them from the server at run time.
type Config struct {
	ServerURL        string      `json:"server_url"`
	Domain           string      `json:"domain,omitempty"` // replaces ServerURL; so does WARDFIX_DOMAIN in the environment
	OwnerID          string      `json:"owner_id"`
	AppID            string      `json:"app_id"`
	Protocol         int         `json:"protocol"`
	PublicKeys       []PublicKey `json:"public_keys"`
	ReleasePublicKey string      `json:"release_public_key,omitempty"` // empty: every update check fails with NO_RELEASE_KEY
	Channel          string      `json:"channel,omitempty"`            // "stable" (default) or "beta"
}

// ParseConfig reads sdk-config.json strictly: every field must have the right kind.
func ParseConfig(data []byte) (Config, error) {
	var c Config
	m, err := core.ParseObject(data)
	if err != nil {
		return c, &SDKError{"the configuration is not a JSON object"}
	}
	bad := &SDKError{"invalid config: server_url, owner_id, app_id and public_keys are required"}
	text := func(name string, required bool) (string, bool) {
		v, has := m[name]
		if !has || v == nil {
			return "", !required
		}
		s, ok := v.(string)
		return s, ok
	}
	var ok [7]bool
	c.ServerURL, ok[0] = text("server_url", false)
	c.Domain, ok[1] = text("domain", false)
	c.OwnerID, ok[2] = text("owner_id", true)
	c.AppID, ok[3] = text("app_id", true)
	c.ReleasePublicKey, ok[4] = text("release_public_key", false)
	c.Channel, ok[5] = text("channel", false)
	c.Protocol, ok[6] = 1, true
	if v, has := m["protocol"]; has {
		p, good := core.Int(v, -1<<31, 1<<31-1)
		c.Protocol, ok[6] = int(p), good
	}
	for _, good := range ok {
		if !good {
			return c, bad
		}
	}
	keys, isList := m["public_keys"].([]any)
	if !isList {
		return c, bad
	}
	for _, item := range keys {
		k, isObj := item.(map[string]any)
		kid, ok1 := k["kid"].(string)
		key, ok2 := k["key"].(string)
		if !isObj || !ok1 || !ok2 {
			return c, bad
		}
		c.PublicKeys = append(c.PublicKeys, PublicKey{kid, key})
	}
	return c, nil
}

// LoadConfig reads the dashboard's sdk-config.json.
func LoadConfig(path string) (Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Config{}, &SDKError{"cannot read the configuration file"}
	}
	return ParseConfig(data)
}

// Heartbeat settings.
const (
	HeartbeatDefault = 0                // every 60 s
	HeartbeatNone    = -1 * time.Second // no heartbeat: the program calls Check itself
)

// Options are what the program adds to the configuration. The zero value is usable except for Version.
type Options struct {
	Version  string // this program's version, [0-9A-Za-z.+-]{1,32}; required
	Platform string // e.g. "windows-x64"; found out when empty
	Channel  string // "stable" or "beta"; from the configuration when empty
	// Timeout is the limit of one wait (connect, next data); a whole call gets three times this. Default 10 s.
	Timeout time.Duration
	// HeartbeatInterval: how often Check runs after a sign-in. 0 = every 60 s, HeartbeatNone = never.
	HeartbeatInterval time.Duration
	// StateDir is the folder of the state file. Empty: the usual folder of the system (SPEC section 13).
	StateDir string
	// InMemory keeps the state in memory only: nothing works offline after a restart.
	InMemory bool
	// Fingerprint replaces the fingerprint of this computer (SPEC section 4).
	Fingerprint []byte
	// ClientHash is sent as the hex SHA-256 of the program. Empty: the SDK hashes its own executable.
	ClientHash string
	// NoClientHash sends no client_hash.
	NoClientHash bool
	// Proxy: "" uses the proxy of the environment (HTTPS_PROXY, HTTP_PROXY, NO_PROXY), "direct" none, a URL that one.
	Proxy string
	// CAFile names extra certificates (PEM) to trust, for a company network. The system's own are trusted already.
	CAFile string
	// OnInvalid is called once, from the heartbeat, when access ends; the reason is a code such as OFFLINE_EXPIRED,
	// NETWORK, KEY_BANNED or IntegrityError. Without one the process ends with status 1.
	OnInvalid func(reason string)
	// Logger receives warnings; never secrets. Default: slog.Default().
	Logger *slog.Logger
}

// TierInfo is one tier of a user.
type TierInfo struct {
	Name      string
	Level     int64
	ExpiresAt *int64
	Active    bool
}

// UserInfo is the signed-in user.
type UserInfo struct {
	Username  string
	Level     int64
	Tiers     []TierInfo
	CreatedAt *int64
	LastLogin *int64
	Offline   bool // read from the offline pass, because the server could not be reached
}

// Tier is the user's tier with this name, or nil.
func (u *UserInfo) Tier(name string) *TierInfo {
	for i := range u.Tiers {
		if u.Tiers[i].Name == name {
			return &u.Tiers[i]
		}
	}
	return nil
}

// HasLevel: the user's level reaches level.
func (u *UserInfo) HasLevel(level int64) bool { return u.Level >= level }

// AppInfo is what the server says about the product in the handshake. DownloadURL, MinVersion and Message come from
// the server without a signature of the company.
type AppInfo struct {
	Name, Status, LatestVersion, MinVersion, DownloadURL, Message string
}

// LatestHint is the `latest` of a check: a hint that CheckUpdate is worth a call, nothing more.
type LatestHint struct {
	Version  any
	Sequence any
	Security any
}

// OfflineStatus says whether this program could go on without a connection, and for how long.
type OfflineStatus struct {
	Usable      bool
	Reason      string // "valid", "no_pass", "expired", "clock_turned_back", ...
	Until       *int64
	SecondsLeft int64
	Level       int64
}

// SupportInfo is what the server says about the end of support.
type SupportInfo struct {
	EndsAt *int64
	Ended  bool
}

// Notice is a message from the company about a security flaw. Subject and Body are plain text: never show them as HTML.
type Notice struct {
	ID        string   `json:"id"`
	CreatedAt int64    `json:"created_at"`
	Severity  string   `json:"severity"`
	Exploited bool     `json:"exploited"`
	Subject   string   `json:"subject"`
	Body      string   `json:"body"`
	Versions  []string `json:"versions"`
	FixedIn   string   `json:"fixed_in"`
	ReleaseID string   `json:"release_id"`
}

// Update is a newer version whose signature was checked. Notes and PublishedAt are not covered by that signature.
type Update struct {
	ID              string
	Version         string
	Sequence        int64
	Channel         string
	Security        bool
	FileName        string
	Size            int64
	Sha256          string
	ExpiresAt       int64
	Notes           string
	PublishedAt     *int64
	DownloadRefused string         // "", "LOGIN_REQUIRED" or "LICENSE_EXPIRED"
	offer           map[string]any // holds the download link, which is private
}

// CanDownload: the server offers the file to this customer.
func (u *Update) CanDownload() bool { return u.DownloadRefused == "" }

// String never shows the download link.
func (u Update) String() string {
	return fmt.Sprintf("Update{%s %s #%d %s}", u.ID, u.Version, u.Sequence, u.FileName)
}

// GoString never shows the download link.
func (u Update) GoString() string { return u.String() }

// ProxyResponse is the answer of one of the company's proxy endpoints.
type ProxyResponse struct {
	Status      int64
	ContentType string
	Body        []byte
}

// Text is the body as text.
func (p *ProxyResponse) Text() string { return strings.ToValidUTF8(string(p.Body), "\uFFFD") }

// JSON reads the body into v.
func (p *ProxyResponse) JSON(v any) error { return json.Unmarshal(p.Body, v) }
