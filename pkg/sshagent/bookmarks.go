package sshagent

import (
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"

	"golang.org/x/crypto/ssh"
)

// SSHBookmark describes a managed ~/.ssh/enpass/config Host block bound to a key.
type SSHBookmark struct {
	Aliases  []string
	HostName string
	User     string
	Port     int
	Key      PublicKeyInfo
}

// BuildBookmarks merges host bookmarks from both [[ssh-keys]] config rules and
// any host/hostname/user/port metadata discovered on loaded keys.
func BuildBookmarks(keys []LoadedKey, rules []KeyRuleConfig) []SSHBookmark {
	var bookmarks []SSHBookmark
	seenAlias := make(map[string]struct{})

	for _, k := range keys {
		// Check matching rules for explicit hosts = [...].
		for _, rule := range rules {
			if len(rule.Hosts) == 0 {
				continue
			}
			if !matchesRule(k, rule) {
				continue
			}
			var aliases []string
			for _, h := range rule.Hosts {
				h = strings.TrimSpace(h)
				if h == "" {
					continue
				}
				if _, dup := seenAlias[strings.ToLower(h)]; dup {
					continue
				}
				seenAlias[strings.ToLower(h)] = struct{}{}
				aliases = append(aliases, h)
			}
			if len(aliases) > 0 {
				bookmarks = append(bookmarks, SSHBookmark{
					Aliases:  aliases,
					HostName: rule.HostName,
					User:     rule.User,
					Port:     rule.Port,
					Key:      k.PublicKeyInfo,
				})
			}
		}

		// Also check item-level bookmarks extracted from Enpass fields (Host / ssh:// URL).
		for _, bm := range k.Bookmarks {
			var aliases []string
			for _, h := range bm.Aliases {
				h = strings.TrimSpace(h)
				if h == "" {
					continue
				}
				if _, dup := seenAlias[strings.ToLower(h)]; dup {
					continue
				}
				seenAlias[strings.ToLower(h)] = struct{}{}
				aliases = append(aliases, h)
			}
			if len(aliases) > 0 {
				bm.Aliases = aliases
				bm.Key = k.PublicKeyInfo
				bookmarks = append(bookmarks, bm)
			}
		}
	}

	return bookmarks
}

// ParseSSHURL parses `ssh://user@hostname:port` into (user, host, port, ok).
func ParseSSHURL(raw string) (user, host string, port int, ok bool) {
	s := strings.TrimSpace(raw)
	if !strings.HasPrefix(strings.ToLower(s), "ssh://") {
		return "", "", 0, false
	}
	u, err := url.Parse(s)
	if err != nil || u.Hostname() == "" {
		return "", "", 0, false
	}
	if u.User != nil {
		user = u.User.Username()
	}
	host = u.Hostname()
	if p := u.Port(); p != "" {
		if n, err := strconv.Atoi(p); err == nil && n > 0 {
			port = n
		}
	}
	return user, host, port, true
}

// SyncSSHConfig exports .pub files into <sshDir>/enpass/keys/, generates
// <sshDir>/enpass/config with IdentityAgent + bookmark Host blocks, and
// idempotently prepends `Include ~/.ssh/enpass/config` to <sshDir>/config.
func SyncSSHConfig(keys []LoadedKey, rules []KeyRuleConfig, socketPath, sshDir string) (managedConfigPath string, keyCount int, err error) {
	if sshDir == "" {
		home, herr := os.UserHomeDir()
		if herr != nil {
			return "", 0, herr
		}
		sshDir = filepath.Join(home, ".ssh")
	}
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		return "", 0, fmt.Errorf("could not create %q: %w", sshDir, err)
	}

	enpassDir := filepath.Join(sshDir, "enpass")
	keysDir := filepath.Join(enpassDir, "keys")
	if err := os.MkdirAll(keysDir, 0o700); err != nil {
		return "", 0, fmt.Errorf("could not create %q: %w", keysDir, err)
	}

	pubPaths := make(map[string]string, len(keys))
	for _, k := range keys {
		fileName := sanitizeKeyFilename(k.ItemTitle, k.Fingerprint) + ".pub"
		pubPath := filepath.Join(keysDir, fileName)
		pubLine := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k.PublicKey)))
		if k.Comment != "" {
			pubLine += " " + k.Comment
		}
		if err := os.WriteFile(pubPath, []byte(pubLine+"\n"), 0o644); err != nil {
			return "", 0, fmt.Errorf("could not write %q: %w", pubPath, err)
		}
		pubPaths[k.Fingerprint] = pubPath
	}

	bookmarks := BuildBookmarks(keys, rules)

	var b strings.Builder
	b.WriteString("# Managed by enpass-cli (do not edit manually; run `enpass-cli ssh-sync-config` to refresh)\n\n")

	for _, bm := range bookmarks {
		b.WriteString("Host " + strings.Join(bm.Aliases, " ") + "\n")
		if bm.HostName != "" {
			b.WriteString("    HostName " + bm.HostName + "\n")
		}
		if bm.User != "" {
			b.WriteString("    User " + bm.User + "\n")
		}
		if bm.Port > 0 {
			b.WriteString(fmt.Sprintf("    Port %d\n", bm.Port))
		}
		if pubPath, ok := pubPaths[bm.Key.Fingerprint]; ok {
			b.WriteString(fmt.Sprintf("    IdentityFile %q\n", pubPath))
			b.WriteString("    IdentitiesOnly yes\n")
		}
		b.WriteString("\n")
	}

	if runtime.GOOS != "windows" && socketPath != "" {
		b.WriteString("Host *\n")
		b.WriteString(fmt.Sprintf("    IdentityAgent %q\n", socketPath))
	}

	managedConfigPath = filepath.Join(enpassDir, "config")
	if err := os.WriteFile(managedConfigPath, []byte(b.String()), 0o600); err != nil {
		return "", 0, fmt.Errorf("could not write %q: %w", managedConfigPath, err)
	}

	if err := ensureSSHConfigInclude(filepath.Join(sshDir, "config"), managedConfigPath); err != nil {
		return managedConfigPath, len(keys), err
	}

	return managedConfigPath, len(keys), nil
}

func ensureSSHConfigInclude(mainConfigPath, includePath string) error {
	includeLine := fmt.Sprintf("Include %q", includePath)
	if home, err := os.UserHomeDir(); err == nil {
		if rel, err := filepath.Rel(home, includePath); err == nil && !strings.HasPrefix(rel, "..") {
			includeLine = "Include ~/" + filepath.ToSlash(rel)
		}
	}

	existing, err := os.ReadFile(mainConfigPath)
	if err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("could not read %q: %w", mainConfigPath, err)
	}

	content := string(existing)
	if strings.Contains(content, includeLine) || strings.Contains(content, includePath) {
		return nil
	}

	updated := includeLine + "\n\n" + content
	if len(existing) == 0 {
		updated = includeLine + "\n"
	}
	return os.WriteFile(mainConfigPath, []byte(updated), 0o600)
}

func sanitizeKeyFilename(title, fp string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(title) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			b.WriteRune(r)
		} else if r == ' ' || r == '/' || r == '.' {
			b.WriteByte('_')
		}
	}
	name := strings.Trim(b.String(), "_-")
	if name == "" {
		name = "key"
	}
	shortFP := strings.TrimPrefix(fp, "SHA256:")
	shortFP = strings.NewReplacer("/", "_", "+", "-", "=", "").Replace(shortFP)
	if len(shortFP) > 8 {
		shortFP = shortFP[:8]
	}
	return name + "-" + shortFP
}
