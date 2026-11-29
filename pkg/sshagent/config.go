package sshagent

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/BurntSushi/toml"
)

// Config models ~/.config/enpass-cli/agent.toml (inspired by 1Password's agent.toml).
type Config struct {
	Socket          string          `toml:"socket"`
	AutoLock        string          `toml:"auto_lock"`
	Approval        string          `toml:"approval"`
	ApprovalTTL     string          `toml:"approval_ttl"`
	CachePublicKeys *bool           `toml:"cache_public_keys"`
	Vaults          []VaultConfig   `toml:"vaults"`
	SSHKeys         []KeyRuleConfig `toml:"ssh-keys"`
}

// VaultConfig describes one Enpass vault to load SSH keys from.
type VaultConfig struct {
	Name    string `toml:"name"`
	Path    string `toml:"path"`
	Keyfile string `toml:"keyfile"`
	Unlock  string `toml:"unlock"` // "biometric" | "pin" | "prompt"
}

// KeyRuleConfig is one [[ssh-keys]] selector/ordering rule.
// All non-empty fields in a rule act as an AND filter.
type KeyRuleConfig struct {
	Item     string `toml:"item"`     // Item title or UUID (case-insensitive)
	Vault    string `toml:"vault"`    // Vault name (case-insensitive)
	Tag      string `toml:"tag"`      // Enpass tag (case-insensitive)
	Category string `toml:"category"` // Enpass category (case-insensitive)
}

// DefaultConfigPath returns the platform-standard path for agent.toml.
func DefaultConfigPath() string {
	if runtime.GOOS == "windows" {
		if appData := os.Getenv("LOCALAPPDATA"); appData != "" {
			return filepath.Join(appData, "enpass-cli", "agent.toml")
		}
	}
	if xdg := os.Getenv("XDG_CONFIG_HOME"); xdg != "" {
		return filepath.Join(xdg, "enpass-cli", "agent.toml")
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	return filepath.Join(home, ".config", "enpass-cli", "agent.toml")
}

// LoadConfig reads and validates an agent.toml file from path.
func LoadConfig(path string) (*Config, error) {
	expanded := ExpandPath(path)
	data, err := os.ReadFile(expanded)
	if err != nil {
		return nil, fmt.Errorf("could not read agent config %q: %w", expanded, err)
	}
	return ParseConfig(data)
}

// ParseConfig parses and validates TOML bytes into a Config.
func ParseConfig(data []byte) (*Config, error) {
	var cfg Config
	if err := toml.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("could not parse agent.toml: %w", err)
	}

	if cfg.Socket != "" {
		cfg.Socket = ExpandPath(cfg.Socket)
	}
	for i := range cfg.Vaults {
		cfg.Vaults[i].Path = ExpandPath(cfg.Vaults[i].Path)
		if cfg.Vaults[i].Keyfile != "" {
			cfg.Vaults[i].Keyfile = ExpandPath(cfg.Vaults[i].Keyfile)
		}
		if cfg.Vaults[i].Name == "" && cfg.Vaults[i].Path != "" {
			cfg.Vaults[i].Name = filepath.Base(cfg.Vaults[i].Path)
		}
	}

	if _, err := cfg.ApprovalMode(); err != nil {
		return nil, err
	}
	if _, err := cfg.AutoLockDuration(); err != nil {
		return nil, err
	}
	if _, err := cfg.ApprovalTTLDuration(); err != nil {
		return nil, err
	}

	return &cfg, nil
}

// ApprovalMode returns the parsed approval mode (default: per-app).
func (c *Config) ApprovalMode() (ApprovalMode, error) {
	return ParseApprovalMode(c.Approval)
}

// AutoLockDuration returns the parsed auto_lock duration (default: 4h; "0" or "never" disables).
func (c *Config) AutoLockDuration() (time.Duration, error) {
	s := strings.TrimSpace(strings.ToLower(c.AutoLock))
	if s == "" {
		return 4 * time.Hour, nil
	}
	if s == "0" || s == "never" || s == "none" {
		return 0, nil
	}
	d, err := time.ParseDuration(s)
	if err != nil {
		return 0, fmt.Errorf("invalid auto_lock duration %q: %w", c.AutoLock, err)
	}
	return d, nil
}

// ApprovalTTLDuration returns the parsed approval_ttl duration (0 means "until-lock").
func (c *Config) ApprovalTTLDuration() (time.Duration, error) {
	s := strings.TrimSpace(strings.ToLower(c.ApprovalTTL))
	if s == "" || s == "until-lock" || s == "0" {
		return 0, nil
	}
	d, err := time.ParseDuration(s)
	if err != nil {
		return 0, fmt.Errorf("invalid approval_ttl duration %q: %w", c.ApprovalTTL, err)
	}
	return d, nil
}

// ShouldCachePublicKeys returns whether public keys remain visible when locked (default: true).
func (c *Config) ShouldCachePublicKeys() bool {
	if c.CachePublicKeys == nil {
		return true
	}
	return *c.CachePublicKeys
}

// ApplyKeyRules filters and orders keys according to [[ssh-keys]] rules.
// If rules is empty, all keys are returned sorted by CreatedAt ASC (deduplicated by fingerprint).
func ApplyKeyRules(keys []LoadedKey, rules []KeyRuleConfig) []LoadedKey {
	// Sort base keys deterministically by CreatedAt ASC, then Title ASC (matches 1Password).
	sorted := make([]LoadedKey, len(keys))
	copy(sorted, keys)
	sort.SliceStable(sorted, func(i, j int) bool {
		if sorted[i].CreatedAt != sorted[j].CreatedAt {
			return sorted[i].CreatedAt < sorted[j].CreatedAt
		}
		return strings.ToLower(sorted[i].ItemTitle) < strings.ToLower(sorted[j].ItemTitle)
	})

	seen := make(map[string]struct{}, len(sorted))
	result := make([]LoadedKey, 0, len(sorted))

	if len(rules) == 0 {
		for _, k := range sorted {
			if _, ok := seen[k.Fingerprint]; ok {
				continue
			}
			seen[k.Fingerprint] = struct{}{}
			result = append(result, k)
		}
		return result
	}

	for _, rule := range rules {
		if rule.Item == "" && rule.Vault == "" && rule.Tag == "" && rule.Category == "" {
			continue
		}
		for _, k := range sorted {
			if _, ok := seen[k.Fingerprint]; ok {
				continue
			}
			if matchesRule(k, rule) {
				seen[k.Fingerprint] = struct{}{}
				result = append(result, k)
			}
		}
	}
	return result
}

func matchesRule(k LoadedKey, rule KeyRuleConfig) bool {
	if rule.Item != "" {
		if !strings.EqualFold(k.ItemTitle, rule.Item) && !strings.EqualFold(k.ItemUUID, rule.Item) {
			return false
		}
	}
	if rule.Vault != "" && !strings.EqualFold(k.VaultName, rule.Vault) {
		return false
	}
	if rule.Category != "" && !strings.EqualFold(k.Category, rule.Category) {
		return false
	}
	if rule.Tag != "" {
		found := false
		for _, t := range k.Tags {
			if strings.EqualFold(t, rule.Tag) {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}

// ExpandPath expands a leading "~" or "~/" to the current user's home directory.
func ExpandPath(p string) string {
	if p == "" {
		return ""
	}
	if p == "~" {
		if home, err := os.UserHomeDir(); err == nil {
			return home
		}
		return p
	}
	if strings.HasPrefix(p, "~/") || strings.HasPrefix(p, "~\\") {
		if home, err := os.UserHomeDir(); err == nil {
			return filepath.Join(home, p[2:])
		}
	}
	return p
}
