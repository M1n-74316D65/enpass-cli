package secretref

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"net/url"
	"os"
	"regexp"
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
	lineNo := 0
	for scanner.Scan() {
		lineNo++
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		line = strings.TrimPrefix(line, "export ")
		line = strings.TrimSpace(line)
		eq := strings.IndexByte(line, '=')
		if eq < 1 {
			return nil, fmt.Errorf("%s:%d: invalid env assignment", path, lineNo)
		}
		key := strings.TrimSpace(line[:eq])
		val := strings.TrimSpace(line[eq+1:])
		if len(val) >= 2 {
			if (val[0] == '"' && val[len(val)-1] == '"') || (val[0] == '\'' && val[len(val)-1] == '\'') {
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

// MaskingWriter wraps an io.Writer and replaces any occurrence of known secret
// values (length >= 4) with "<concealed by enpass-cli>".
type MaskingWriter struct {
	dst     io.Writer
	secrets [][]byte
	mu      sync.Mutex
}

const maskedPlaceholder = "<concealed by enpass-cli>"

// NewMaskingWriter constructs a MaskingWriter redacting all non-trivial secrets.
func NewMaskingWriter(dst io.Writer, secrets []string) *MaskingWriter {
	filtered := make([][]byte, 0, len(secrets))
	for _, s := range secrets {
		if len(s) >= 4 {
			filtered = append(filtered, []byte(s))
		}
	}
	return &MaskingWriter{dst: dst, secrets: filtered}
}

func (m *MaskingWriter) Write(p []byte) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if len(m.secrets) == 0 {
		return m.dst.Write(p)
	}
	out := append([]byte(nil), p...)
	for _, s := range m.secrets {
		out = bytes.ReplaceAll(out, s, []byte(maskedPlaceholder))
	}
	if _, err := m.dst.Write(out); err != nil {
		return 0, err
	}
	return len(p), nil
}
