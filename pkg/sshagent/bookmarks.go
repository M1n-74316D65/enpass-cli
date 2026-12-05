package sshagent

import (
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"unicode"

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

// IsSafeSSHConfigToken reports whether s is safe to emit as a token in ~/.ssh/enpass/config.
func IsSafeSSHConfigToken(s string) bool {
	return isSafeSSHConfigToken(s)
}

func isSafeSSHConfigToken(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r <= 0x1f || r == 0x7f || unicode.IsSpace(r) || r == '"' || r == '\'' || r == '#' {
			return false
		}
	}
	return true
}

func isSafeSSHConfigPath(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r == '\r' || r == '\n' || r == 0 || r == '"' {
			return false
		}
	}
	return true
}

func sanitizePubComment(s string) string {
	s = strings.ToValidUTF8(s, "")
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if r == '\r' || r == '\n' || r == '\t' {
			b.WriteByte(' ')
			continue
		}
		if r < 0x20 || r == 0x7f {
			continue
		}
		b.WriteRune(r)
	}
	return strings.TrimSpace(b.String())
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
				if !isSafeSSHConfigToken(h) {
					continue
				}
				if _, dup := seenAlias[strings.ToLower(h)]; dup {
					continue
				}
				seenAlias[strings.ToLower(h)] = struct{}{}
				aliases = append(aliases, h)
			}
			if len(aliases) > 0 {
				hostName := strings.TrimSpace(rule.HostName)
				if hostName != "" && !isSafeSSHConfigToken(hostName) {
					hostName = ""
				}
				user := strings.TrimSpace(rule.User)
				if user != "" && !isSafeSSHConfigToken(user) {
					user = ""
				}
				port := rule.Port
				if port < 1 || port > 65535 {
					port = 0
				}
				bookmarks = append(bookmarks, SSHBookmark{
					Aliases:  aliases,
					HostName: hostName,
					User:     user,
					Port:     port,
					Key:      k.PublicKeyInfo,
				})
			}
		}

		// Also check item-level bookmarks extracted from Enpass fields (Host / ssh:// URL).
		for _, bm := range k.Bookmarks {
			var aliases []string
			for _, h := range bm.Aliases {
				h = strings.TrimSpace(h)
				if !isSafeSSHConfigToken(h) {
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
				bm.HostName = strings.TrimSpace(bm.HostName)
				if bm.HostName != "" && !isSafeSSHConfigToken(bm.HostName) {
					bm.HostName = ""
				}
				bm.User = strings.TrimSpace(bm.User)
				if bm.User != "" && !isSafeSSHConfigToken(bm.User) {
					bm.User = ""
				}
				if bm.Port < 1 || bm.Port > 65535 {
					bm.Port = 0
				}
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
		if user != "" && !isSafeSSHConfigToken(user) {
			return "", "", 0, false
		}
	}
	host = u.Hostname()
	if !isSafeSSHConfigToken(host) {
		return "", "", 0, false
	}
	if p := u.Port(); p != "" {
		if n, err := strconv.Atoi(p); err == nil && n >= 1 && n <= 65535 {
			port = n
		} else {
			return "", "", 0, false
		}
	}
	return user, host, port, true
}

func validateSyncInputs(keys []LoadedKey, rules []KeyRuleConfig, socketPath string) error {
	if socketPath != "" && !isSafeSSHConfigPath(socketPath) {
		return fmt.Errorf("unsafe ssh-agent socket path %q", socketPath)
	}
	for _, rule := range rules {
		for _, h := range rule.Hosts {
			h = strings.TrimSpace(h)
			if h != "" && !isSafeSSHConfigToken(h) {
				return fmt.Errorf("unsafe SSH host alias %q in rule", h)
			}
		}
		if hn := strings.TrimSpace(rule.HostName); hn != "" && !isSafeSSHConfigToken(hn) {
			return fmt.Errorf("unsafe SSH HostName %q in rule", hn)
		}
		if u := strings.TrimSpace(rule.User); u != "" && !isSafeSSHConfigToken(u) {
			return fmt.Errorf("unsafe SSH User %q in rule", u)
		}
		if rule.Port != 0 && (rule.Port < 1 || rule.Port > 65535) {
			return fmt.Errorf("invalid SSH port %d in rule", rule.Port)
		}
	}
	for _, k := range keys {
		for _, bm := range k.Bookmarks {
			for _, h := range bm.Aliases {
				h = strings.TrimSpace(h)
				if h != "" && !isSafeSSHConfigToken(h) {
					return fmt.Errorf("unsafe SSH host alias %q in item %q", h, k.ItemTitle)
				}
			}
			if hn := strings.TrimSpace(bm.HostName); hn != "" && !isSafeSSHConfigToken(hn) {
				return fmt.Errorf("unsafe SSH HostName %q in item %q", hn, k.ItemTitle)
			}
			if u := strings.TrimSpace(bm.User); u != "" && !isSafeSSHConfigToken(u) {
				return fmt.Errorf("unsafe SSH User %q in item %q", u, k.ItemTitle)
			}
			if bm.Port != 0 && (bm.Port < 1 || bm.Port > 65535) {
				return fmt.Errorf("invalid SSH port %d in item %q", bm.Port, k.ItemTitle)
			}
		}
	}
	return nil
}

func ensureNonSymlinkDir(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("could not create %q: %w", dir, err)
	}
	info, err := os.Lstat(dir)
	if err != nil {
		return fmt.Errorf("could not lstat %q: %w", dir, err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return fmt.Errorf("%q is not a regular directory", dir)
	}
	return nil
}

func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".enpass-tmp-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}

// SyncSSHConfig exports .pub files into <sshDir>/enpass/keys/, generates
// <sshDir>/enpass/config with IdentityAgent + bookmark Host blocks, and
// idempotently prepends `Include ~/.ssh/enpass/config` to <sshDir>/config.
func SyncSSHConfig(keys []LoadedKey, rules []KeyRuleConfig, socketPath, sshDir string) (managedConfigPath string, keyCount int, err error) {
	if err := validateSyncInputs(keys, rules, socketPath); err != nil {
		return "", 0, err
	}

	if sshDir == "" {
		home, herr := os.UserHomeDir()
		if herr != nil {
			return "", 0, herr
		}
		sshDir = filepath.Join(home, ".ssh")
	}
	if err := ensureNonSymlinkDir(sshDir); err != nil {
		return "", 0, err
	}

	enpassDir := filepath.Join(sshDir, "enpass")
	if err := ensureNonSymlinkDir(enpassDir); err != nil {
		return "", 0, err
	}
	keysDir := filepath.Join(enpassDir, "keys")
	if err := ensureNonSymlinkDir(keysDir); err != nil {
		return "", 0, err
	}

	pubPaths := make(map[string]string, len(keys))
	activePubFiles := make(map[string]struct{}, len(keys))
	for _, k := range keys {
		fileName := sanitizeKeyFilename(k.ItemTitle, k.Fingerprint) + ".pub"
		pubPath := filepath.Join(keysDir, fileName)
		if !isSafeSSHConfigPath(pubPath) {
			return "", 0, fmt.Errorf("unsafe public key path %q", pubPath)
		}
		pubLine := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k.PublicKey)))
		if comment := sanitizePubComment(k.Comment); comment != "" {
			pubLine += " " + comment
		}
		if err := writeFileAtomic(pubPath, []byte(pubLine+"\n"), 0o600); err != nil {
			return "", 0, fmt.Errorf("could not write %q: %w", pubPath, err)
		}
		pubPaths[k.Fingerprint] = pubPath
		activePubFiles[pubPath] = struct{}{}
	}

	if len(keys) > 0 {
		if entries, derr := os.ReadDir(keysDir); derr == nil {
			for _, ent := range entries {
				if ent.IsDir() || !strings.HasSuffix(ent.Name(), ".pub") {
					continue
				}
				full := filepath.Join(keysDir, ent.Name())
				if _, keep := activePubFiles[full]; !keep {
					_ = os.Remove(full)
				}
			}
		}
	}

	bookmarks := BuildBookmarks(keys, rules)

	var b strings.Builder
	b.WriteString("# Managed by enpasscli (do not edit manually; run `enpasscli ssh-sync-config` to refresh)\n\n")

	for _, bm := range bookmarks {
		if len(bm.Aliases) == 0 {
			continue
		}
		for _, a := range bm.Aliases {
			if !isSafeSSHConfigToken(a) {
				return "", 0, fmt.Errorf("unsafe SSH host alias %q", a)
			}
		}
		if bm.HostName != "" && !isSafeSSHConfigToken(bm.HostName) {
			return "", 0, fmt.Errorf("unsafe SSH HostName %q", bm.HostName)
		}
		if bm.User != "" && !isSafeSSHConfigToken(bm.User) {
			return "", 0, fmt.Errorf("unsafe SSH User %q", bm.User)
		}
		if bm.Port != 0 && (bm.Port < 1 || bm.Port > 65535) {
			return "", 0, fmt.Errorf("invalid SSH port %d", bm.Port)
		}

		b.WriteString("Host " + strings.Join(bm.Aliases, " ") + "\n")
		if bm.HostName != "" && !strings.ContainsAny(bm.HostName, "*?") {
			b.WriteString("    HostName " + bm.HostName + "\n")
		}
		if bm.User != "" {
			b.WriteString("    User " + bm.User + "\n")
		}
		if bm.Port > 0 {
			b.WriteString(fmt.Sprintf("    Port %d\n", bm.Port))
		}
		if pubPath, ok := pubPaths[bm.Key.Fingerprint]; ok {
			b.WriteString(fmt.Sprintf("    IdentityFile \"%s\"\n", pubPath))
			b.WriteString("    IdentitiesOnly yes\n")
		}
		b.WriteString("\n")
	}

	if runtime.GOOS != "windows" && socketPath != "" {
		b.WriteString("Host *\n")
		b.WriteString(fmt.Sprintf("    IdentityAgent \"%s\"\n", socketPath))
	}

	managedConfigPath = filepath.Join(enpassDir, "config")
	if err := writeFileAtomic(managedConfigPath, []byte(b.String()), 0o600); err != nil {
		return "", 0, fmt.Errorf("could not write %q: %w", managedConfigPath, err)
	}

	if err := ensureSSHConfigInclude(filepath.Join(sshDir, "config"), managedConfigPath); err != nil {
		return managedConfigPath, len(keys), err
	}

	return managedConfigPath, len(keys), nil
}

// EnsureSSHConfigInclude idempotently ensures `<sshDir>/config` has a top-level
// `Include` directive pointing to `<sshDir>/enpass/config` without rewriting
// `<sshDir>/enpass/config` itself.
func EnsureSSHConfigInclude(sshDir string) error {
	if sshDir == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return err
		}
		sshDir = filepath.Join(home, ".ssh")
	}
	if err := ensureNonSymlinkDir(sshDir); err != nil {
		return err
	}
	managedConfigPath := filepath.Join(sshDir, "enpass", "config")
	return ensureSSHConfigInclude(filepath.Join(sshDir, "config"), managedConfigPath)
}

func formatIncludeDirective(target string) string {
	if strings.ContainsAny(target, " \t") {
		return fmt.Sprintf("Include \"%s\"", target)
	}
	return "Include " + target
}

func ensureSSHConfigInclude(mainConfigPath, includePath string) error {
	if !isSafeSSHConfigPath(includePath) {
		return fmt.Errorf("unsafe include path %q", includePath)
	}

	candidates := []string{includePath}
	includeTarget := includePath
	if home, err := os.UserHomeDir(); err == nil {
		if rel, err := filepath.Rel(home, includePath); err == nil && !strings.HasPrefix(rel, "..") {
			tilde := "~/" + filepath.ToSlash(rel)
			if isSafeSSHConfigPath(tilde) {
				includeTarget = tilde
				candidates = append(candidates, tilde)
			}
		}
	}
	includeLine := formatIncludeDirective(includeTarget)

	existing, err := os.ReadFile(mainConfigPath)
	if err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("could not read %q: %w", mainConfigPath, err)
	}

	content := string(existing)
	if hasTopLevelInclude(content, candidates) {
		return nil
	}

	updated := includeLine + "\n\n" + content
	if len(existing) == 0 {
		updated = includeLine + "\n"
	}
	return writeFileAtomic(mainConfigPath, []byte(updated), 0o600)
}

func hasTopLevelInclude(content string, targets []string) bool {
	lines := strings.Split(strings.ReplaceAll(content, "\r\n", "\n"), "\n")
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		fields := strings.Fields(trimmed)
		if len(fields) == 0 {
			continue
		}
		kw := strings.ToLower(fields[0])
		if kw == "host" || kw == "match" {
			// Any Include after the first Host/Match block is conditional in OpenSSH.
			return false
		}
		if kw == "include" && len(fields) >= 2 {
			arg := strings.TrimSpace(trimmed[len(fields[0]):])
			arg = strings.Trim(arg, `"`)
			for _, t := range targets {
				if arg == t {
					return true
				}
			}
		}
	}
	return false
}

// ExportedPubFilename returns the deterministic .pub filename generated under ~/.ssh/enpass/keys/.
func ExportedPubFilename(title, fp string) string {
	return sanitizeKeyFilename(title, fp) + ".pub"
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
