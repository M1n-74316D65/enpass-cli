package config

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/BurntSushi/toml"
)

// Config represents ~/.config/enpass-cli/config.toml (and remains backwards
// compatible with standalone agent.toml files).
type Config struct {
	DefaultVault   string `toml:"default_vault"`
	Sort           bool   `toml:"sort"`
	ClipboardClear string `toml:"clipboard_clear"` // e.g. "45s", "0" to disable
	Output         string `toml:"output"`          // "table" | "compact" | "json"

	// Top-level legacy agent.toml fields (still honored if [ssh-agent] is omitted).
	Socket          string `toml:"socket"`
	AutoLock        string `toml:"auto_lock"`
	Approval        string `toml:"approval"`
	ApprovalTTL     string `toml:"approval_ttl"`
	CachePublicKeys *bool  `toml:"cache_public_keys"`

	SSHAgent SSHAgentConfig  `toml:"ssh-agent"`
	Vaults   []VaultConfig   `toml:"vaults"`
	SSHKeys  []KeyRuleConfig `toml:"ssh-keys"`
}

// SSHAgentConfig holds [ssh-agent] settings inside config.toml.
type SSHAgentConfig struct {
	Socket          string `toml:"socket"`
	AutoLock        string `toml:"auto_lock"`
	Approval        string `toml:"approval"`
	ApprovalTTL     string `toml:"approval_ttl"`
	CachePublicKeys *bool  `toml:"cache_public_keys"`
}

// VaultConfig describes one named Enpass vault.
type VaultConfig struct {
	Name    string `toml:"name"`
	Path    string `toml:"path"`
	Keyfile string `toml:"keyfile"`
	Unlock  string `toml:"unlock"` // "biometric" | "keyring" | "pin" | "prompt"
}

// KeyRuleConfig is one [[ssh-keys]] selector/ordering rule.
type KeyRuleConfig struct {
	Item     string   `toml:"item"`
	Vault    string   `toml:"vault"`
	Tag      string   `toml:"tag"`
	Category string   `toml:"category"`
	Hosts    []string `toml:"hosts"` // Optional SSH Bookmarks host aliases
	HostName string   `toml:"hostname"`
	User     string   `toml:"user"`
	Port     int      `toml:"port"`
}

// DefaultConfigPath returns the standard location of config.toml.
func DefaultConfigPath() string {
	if env := os.Getenv("ENPASS_CONFIG"); env != "" {
		return ExpandPath(env)
	}
	return filepath.Join(ConfigDir(), "config.toml")
}

// LegacyAgentConfigPath returns the legacy agent.toml path.
func LegacyAgentConfigPath() string {
	return filepath.Join(ConfigDir(), "agent.toml")
}

// ConfigDir returns the platform-standard directory for enpass-cli config files.
func ConfigDir() string {
	if runtime.GOOS == "windows" {
		if appData := os.Getenv("LOCALAPPDATA"); appData != "" {
			return filepath.Join(appData, "enpass-cli")
		}
	}
	if xdg := os.Getenv("XDG_CONFIG_HOME"); xdg != "" {
		return filepath.Join(xdg, "enpass-cli")
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "."
	}
	return filepath.Join(home, ".config", "enpass-cli")
}

// Load reads config from explicitPath, or falls back to DefaultConfigPath() and
// LegacyAgentConfigPath(). If no config file exists and explicitPath is empty,
// it returns an empty default Config and nil error.
func Load(explicitPath string) (*Config, string, error) {
	if explicitPath != "" {
		p := ExpandPath(explicitPath)
		data, err := os.ReadFile(p)
		if err != nil {
			return nil, p, fmt.Errorf("could not read config %q: %w", p, err)
		}
		cfg, err := Parse(data)
		return cfg, p, err
	}

	if envCfg := strings.TrimSpace(os.Getenv("ENPASS_CONFIG")); envCfg != "" {
		p := ExpandPath(envCfg)
		data, err := os.ReadFile(p)
		if err != nil {
			return nil, p, fmt.Errorf("could not read ENPASS_CONFIG %q: %w", p, err)
		}
		cfg, err := Parse(data)
		return cfg, p, err
	}

	for _, candidate := range []string{DefaultConfigPath(), LegacyAgentConfigPath()} {
		if candidate == "" {
			continue
		}
		data, err := os.ReadFile(candidate)
		if err == nil {
			cfg, perr := Parse(data)
			return cfg, candidate, perr
		}
		if !errors.Is(err, os.ErrNotExist) {
			return nil, candidate, fmt.Errorf("could not read config %q: %w", candidate, err)
		}
	}

	return &Config{}, "", nil
}

// Parse parses TOML bytes into a normalized Config.
func Parse(data []byte) (*Config, error) {
	var cfg Config
	if err := toml.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("could not parse config TOML: %w", err)
	}

	// Normalize legacy top-level agent.toml keys into cfg.SSHAgent when unset.
	if cfg.SSHAgent.Socket == "" {
		cfg.SSHAgent.Socket = cfg.Socket
	}
	if cfg.SSHAgent.AutoLock == "" {
		cfg.SSHAgent.AutoLock = cfg.AutoLock
	}
	if cfg.SSHAgent.Approval == "" {
		cfg.SSHAgent.Approval = cfg.Approval
	}
	if cfg.SSHAgent.ApprovalTTL == "" {
		cfg.SSHAgent.ApprovalTTL = cfg.ApprovalTTL
	}
	if cfg.SSHAgent.CachePublicKeys == nil {
		cfg.SSHAgent.CachePublicKeys = cfg.CachePublicKeys
	}

	if cfg.SSHAgent.Socket != "" {
		cfg.SSHAgent.Socket = ExpandPath(cfg.SSHAgent.Socket)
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

	if _, err := cfg.ClipboardClearDuration(); err != nil {
		return nil, err
	}
	return &cfg, nil
}

// Save writes cfg to path atomically with 0600 permissions.
func Save(path string, cfg *Config) error {
	p := ExpandPath(path)
	dir := filepath.Dir(p)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("could not create config directory %q: %w", dir, err)
	}

	tmp, err := os.CreateTemp(dir, ".config.toml.*")
	if err != nil {
		return fmt.Errorf("could not create temp config file: %w", err)
	}
	tmpName := tmp.Name()
	enc := toml.NewEncoder(tmp)
	if err := enc.Encode(cfg); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return fmt.Errorf("could not encode config TOML: %w", err)
	}
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	if err := os.Rename(tmpName, p); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	return nil
}

// ClipboardClearDuration returns the clipboard auto-clear timeout (default 45s; 0 disables).
func (c *Config) ClipboardClearDuration() (time.Duration, error) {
	s := strings.TrimSpace(strings.ToLower(c.ClipboardClear))
	if s == "" {
		return 45 * time.Second, nil
	}
	if s == "0" || s == "never" || s == "none" || s == "false" {
		return 0, nil
	}
	d, err := time.ParseDuration(s)
	if err != nil || d < 0 {
		if err != nil {
			return 0, fmt.Errorf("invalid clipboard_clear duration %q: %w", c.ClipboardClear, err)
		}
		return 0, fmt.Errorf("invalid clipboard_clear duration %q: must be non-negative", c.ClipboardClear)
	}
	return d, nil
}

// FindVault looks up a configured vault by name (case-insensitive) or normalized path.
func (c *Config) FindVault(nameOrPath string) (VaultConfig, bool) {
	if c == nil || nameOrPath == "" {
		return VaultConfig{}, false
	}
	expanded := ExpandPath(nameOrPath)
	for _, v := range c.Vaults {
		if strings.EqualFold(v.Name, nameOrPath) || v.Path == expanded {
			return v, true
		}
	}
	return VaultConfig{}, false
}

// DefaultVaultConfig returns the configured default vault, if any.
func (c *Config) DefaultVaultConfig() (VaultConfig, bool) {
	if c == nil || len(c.Vaults) == 0 {
		return VaultConfig{}, false
	}
	if c.DefaultVault != "" {
		if v, ok := c.FindVault(c.DefaultVault); ok {
			return v, true
		}
	}
	return c.Vaults[0], true
}

// ResolveVault resolves the effective VaultConfig from:
//  1. explicit vaultFlag (matching either a configured vault name or filesystem path)
//  2. ENPASS_VAULT environment variable
//  3. config.toml default_vault / first vault
//  4. OS auto-discovery (DiscoverVaults)
func (c *Config) ResolveVault(vaultFlag string) (VaultConfig, error) {
	// 1. Explicit flag
	if strings.TrimSpace(vaultFlag) != "" {
		if v, ok := c.FindVault(vaultFlag); ok {
			return v, nil
		}
		p := ExpandPath(vaultFlag)
		return VaultConfig{Name: filepath.Base(p), Path: p}, nil
	}

	// 2. ENPASS_VAULT env var
	if envVault := strings.TrimSpace(os.Getenv("ENPASS_VAULT")); envVault != "" {
		if v, ok := c.FindVault(envVault); ok {
			return v, nil
		}
		p := ExpandPath(envVault)
		return VaultConfig{Name: filepath.Base(p), Path: p}, nil
	}

	// 3. Configured default vault
	if v, ok := c.DefaultVaultConfig(); ok {
		return v, nil
	}

	// 4. Auto-discovery
	discovered := DiscoverVaults()
	if len(discovered) > 0 {
		d := discovered[0]
		return VaultConfig{Name: d.Name, Path: d.Path}, nil
	}

	return VaultConfig{}, fmt.Errorf("no vault specified (pass -vault=PATH, set ENPASS_VAULT, or run 'enpass-cli init')")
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
