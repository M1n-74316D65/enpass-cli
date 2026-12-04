package secretref

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/hazcod/enpass-cli/pkg/enpass"
)

const Scheme = "enpass://"

// Ref represents a parsed enpass://<vault>/<item>/<field>[?totp=1] secret reference.
type Ref struct {
	Raw   string
	Vault string // empty means default vault
	Item  string // item title (case-insensitive) or UUID
	Field string // field label or type ("password", "username", "totp", "notes", ...)
	TOTP  bool
}

// Parse parses an enpass:// secret reference URI.
// Accepted forms:
//
//	enpass://<vault>/<item>/<field>
//	enpass:///<item>/<field>          (uses default vault)
//	enpass://<vault>/<item>/<field>?totp=1
func Parse(raw string) (Ref, error) {
	trimmed := strings.TrimSpace(raw)
	if !strings.HasPrefix(trimmed, Scheme) {
		return Ref{}, fmt.Errorf("secret reference must start with %q", Scheme)
	}

	rest := strings.TrimPrefix(trimmed, Scheme)
	queryStr := ""
	if qIdx := strings.IndexByte(rest, '?'); qIdx >= 0 {
		queryStr = rest[qIdx+1:]
		rest = rest[:qIdx]
	}

	parts := strings.SplitN(rest, "/", 3)
	if len(parts) != 3 {
		return Ref{}, fmt.Errorf("invalid secret reference %q: expected enpass://<vault>/<item>/<field>", raw)
	}

	unescape := func(s string) string {
		if u, err := url.PathUnescape(s); err == nil {
			return u
		}
		return s
	}

	ref := Ref{
		Raw:   trimmed,
		Vault: strings.TrimSpace(unescape(parts[0])),
		Item:  strings.TrimSpace(unescape(parts[1])),
		Field: strings.TrimSpace(unescape(parts[2])),
	}
	if ref.Item == "" || ref.Field == "" {
		return Ref{}, fmt.Errorf("invalid secret reference %q: item and field must be non-empty", raw)
	}

	if queryStr != "" {
		vals, err := url.ParseQuery(queryStr)
		if err != nil {
			return Ref{}, fmt.Errorf("invalid query in secret reference %q: %w", raw, err)
		}
		if v := strings.ToLower(vals.Get("totp")); v == "1" || v == "true" || v == "yes" {
			ref.TOTP = true
		}
	}
	if strings.EqualFold(ref.Field, "totp") {
		ref.TOTP = true
	}

	return ref, nil
}

// IsRef reports whether s starts with enpass://.
func IsRef(s string) bool {
	return strings.HasPrefix(strings.TrimSpace(s), Scheme)
}

// VaultOpener opens and returns an *enpass.Vault for a named vault (empty string = default).
// The caller closes the returned vault after reading.
type VaultOpener func(vaultName string) (*enpass.Vault, error)

type cachedItem struct {
	uuid   string
	title  string
	note   string
	fields []enpass.Card
}

// Resolver resolves enpass:// references while caching decrypted item metadata
// per vault for the duration of a single CLI invocation.
type Resolver struct {
	openVault VaultOpener
	now       func() time.Time
	mu        sync.Mutex
	vaultData map[string][]cachedItem
}

// NewResolver creates a Resolver backed by openVault.
func NewResolver(openVault VaultOpener) *Resolver {
	return &Resolver{
		openVault: openVault,
		now:       time.Now,
		vaultData: make(map[string][]cachedItem),
	}
}

func (r *Resolver) loadVault(vaultName string) ([]cachedItem, error) {
	key := strings.ToLower(strings.TrimSpace(vaultName))
	r.mu.Lock()
	if items, ok := r.vaultData[key]; ok {
		r.mu.Unlock()
		return items, nil
	}
	r.mu.Unlock()

	v, err := r.openVault(vaultName)
	if err != nil {
		return nil, err
	}
	defer v.Close()

	cards, err := v.GetAllFields("", nil)
	if err != nil {
		return nil, fmt.Errorf("could not read vault %q: %w", vaultName, err)
	}

	groups := make(map[string]*cachedItem)
	order := make([]string, 0)
	for _, c := range cards {
		if c.IsDeleted() || c.IsTrashed() || c.IsArchived() {
			continue
		}
		g, ok := groups[c.UUID]
		if !ok {
			g = &cachedItem{uuid: c.UUID, title: c.Title, note: c.Note}
			groups[c.UUID] = g
			order = append(order, c.UUID)
		}
		g.fields = append(g.fields, c)
	}

	items := make([]cachedItem, 0, len(order))
	for _, id := range order {
		items = append(items, *groups[id])
	}

	r.mu.Lock()
	r.vaultData[key] = items
	r.mu.Unlock()
	return items, nil
}

// Resolve resolves a parsed Ref to its plaintext secret (or live TOTP code).
func (r *Resolver) Resolve(ref Ref) (string, error) {
	items, err := r.loadVault(ref.Vault)
	if err != nil {
		return "", err
	}

	var matched []cachedItem
	for _, it := range items {
		if strings.EqualFold(it.title, ref.Item) || strings.EqualFold(it.uuid, ref.Item) {
			matched = append(matched, it)
		}
	}
	if len(matched) == 0 {
		return "", fmt.Errorf("item %q not found in vault %q", ref.Item, ref.Vault)
	}
	if len(matched) > 1 {
		return "", fmt.Errorf("multiple items match %q in vault %q; reference by UUID instead", ref.Item, ref.Vault)
	}

	item := matched[0]
	if strings.EqualFold(ref.Field, "notes") || strings.EqualFold(ref.Field, "note") {
		return item.note, nil
	}

	// Priority 1: exact label match (case-insensitive).
	var chosen *enpass.Card
	for i := range item.fields {
		if strings.EqualFold(item.fields[i].Label, ref.Field) {
			chosen = &item.fields[i]
			break
		}
	}
	// Priority 2: exact field type match (e.g. "password", "username", "email", "url", "totp").
	if chosen == nil {
		for i := range item.fields {
			if strings.EqualFold(item.fields[i].Type, ref.Field) {
				chosen = &item.fields[i]
				break
			}
		}
	}
	if chosen == nil {
		return "", fmt.Errorf("field %q not found in item %q", ref.Field, item.title)
	}

	val, err := chosen.Decrypt()
	if err != nil {
		return "", fmt.Errorf("could not decrypt %s/%s: %w", item.title, ref.Field, err)
	}
	if ref.TOTP {
		code, err := enpass.ComputeTOTP(val, r.now())
		if err != nil {
			return "", fmt.Errorf("could not compute TOTP for %s/%s: %w", item.title, ref.Field, err)
		}
		return code, nil
	}
	return val, nil
}

// ResolveURI parses and resolves an enpass:// URI in one call.
func (r *Resolver) ResolveURI(uri string) (string, error) {
	ref, err := Parse(uri)
	if err != nil {
		return "", err
	}
	return r.Resolve(ref)
}

var templatePattern = regexp.MustCompile(`\{\{\s*(enpass://[^}\s][^}]*?)\s*\}\}`)

// RenderTemplate replaces all `{{ enpass://vault/item/field }}` placeholders in tmpl.
// It returns the rendered output and the slice of resolved secret values.
func (r *Resolver) RenderTemplate(tmpl string) (string, []string, error) {
	var secrets []string
	var firstErr error

	rendered := templatePattern.ReplaceAllStringFunc(tmpl, func(match string) string {
		if firstErr != nil {
			return match
		}
		sub := templatePattern.FindStringSubmatch(match)
		if len(sub) < 2 {
			return match
		}
		val, err := r.ResolveURI(strings.TrimSpace(sub[1]))
		if err != nil {
			firstErr = err
			return match
		}
		secrets = append(secrets, val)
		return val
	})
	if firstErr != nil {
		return "", nil, firstErr
	}
	return rendered, secrets, nil
}

// EnvEntry is a KEY=VALUE pair parsed from a .env file.
type EnvEntry struct {
	Key   string
	Value string
}

// ParseEnvFile parses a .env file supporting comments, `export KEY=VAL`,
// single-quoted values, and double-quoted values.
func ParseEnvFile(path string) ([]EnvEntry, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	var entries []EnvEntry
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 64*1024), 1024*1024)
	lineNo := 0
	for scanner.Scan() {
		lineNo++
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if len(line) > 6 && strings.HasPrefix(line, "export") && (line[6] == ' ' || line[6] == '\t') {
			line = strings.TrimSpace(line[6:])
		}
		eq := strings.IndexByte(line, '=')
		if eq < 1 {
			return nil, fmt.Errorf("%s:%d: invalid env assignment", path, lineNo)
		}
		key := strings.TrimSpace(line[:eq])
		val := strings.TrimSpace(line[eq+1:])
		if len(val) >= 2 {
			if val[0] == '"' && val[len(val)-1] == '"' {
				val = unescapeDoubleQuotedEnv(val[1 : len(val)-1])
			} else if val[0] == '\'' && val[len(val)-1] == '\'' {
				val = val[1 : len(val)-1]
			}
		}
		entries = append(entries, EnvEntry{Key: key, Value: val})
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	return entries, nil
}

func unescapeDoubleQuotedEnv(s string) string {
	if !strings.ContainsRune(s, '\\') {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+1 < len(s) {
			switch s[i+1] {
			case 'n':
				b.WriteByte('\n')
				i++
				continue
			case 'r':
				b.WriteByte('\r')
				i++
				continue
			case 't':
				b.WriteByte('\t')
				i++
				continue
			case '"', '\\':
				b.WriteByte(s[i+1])
				i++
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// MaskingWriter wraps an io.Writer and replaces any occurrence of known secret
// values (length >= 4) with "<concealed by enpass-cli>", safely across chunk
// boundaries and overlapping/substring secrets. Callers must call Flush() after
// writing completes.
type MaskingWriter struct {
	dst     io.Writer
	secrets [][]byte
	pending []byte
	mu      sync.Mutex
}

const maskedPlaceholder = "<concealed by enpass-cli>"

// NewMaskingWriter constructs a MaskingWriter redacting all non-trivial secrets.
func NewMaskingWriter(dst io.Writer, secrets []string) *MaskingWriter {
	seen := make(map[string]struct{}, len(secrets))
	filtered := make([][]byte, 0, len(secrets))
	for _, s := range secrets {
		if len(s) < 4 {
			continue
		}
		if _, dup := seen[s]; dup {
			continue
		}
		seen[s] = struct{}{}
		filtered = append(filtered, []byte(s))
	}
	sort.Slice(filtered, func(i, j int) bool {
		return len(filtered[i]) > len(filtered[j])
	})
	return &MaskingWriter{dst: dst, secrets: filtered}
}

func (m *MaskingWriter) Write(p []byte) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if len(m.secrets) == 0 {
		return m.dst.Write(p)
	}

	buf := make([]byte, len(m.pending)+len(p))
	copy(buf, m.pending)
	copy(buf[len(m.pending):], p)

	var out []byte
	i := 0
	for i < len(buf) {
		rem := buf[i:]
		matchedLen := 0
		needMore := false

		for _, s := range m.secrets {
			if len(rem) >= len(s) {
				if bytes.HasPrefix(rem, s) {
					matchedLen = len(s)
					break
				}
			} else if bytes.HasPrefix(s, rem) {
				needMore = true
			}
		}

		if needMore {
			break
		}
		if matchedLen > 0 {
			out = append(out, maskedPlaceholder...)
			i += matchedLen
			continue
		}
		out = append(out, buf[i])
		i++
	}

	if i < len(buf) {
		m.pending = append(m.pending[:0], buf[i:]...)
	} else {
		m.pending = m.pending[:0]
	}

	if len(out) > 0 {
		if _, err := m.dst.Write(out); err != nil {
			return 0, err
		}
	}
	return len(p), nil
}

// Flush processes and writes any buffered trailing bytes that were held back
// for chunk-boundary secret matching.
func (m *MaskingWriter) Flush() error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if len(m.pending) == 0 {
		return nil
	}
	buf := m.pending
	m.pending = nil

	var out []byte
	i := 0
	for i < len(buf) {
		rem := buf[i:]
		matchedLen := 0
		for _, s := range m.secrets {
			if len(rem) >= len(s) && bytes.HasPrefix(rem, s) {
				matchedLen = len(s)
				break
			}
		}
		if matchedLen > 0 {
			out = append(out, maskedPlaceholder...)
			i += matchedLen
			continue
		}
		out = append(out, buf[i])
		i++
	}
	if len(out) > 0 {
		_, err := m.dst.Write(out)
		return err
	}
	return nil
}
