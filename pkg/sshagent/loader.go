package sshagent

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/pem"
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/hazcod/enpass-cli/pkg/enpass"
	"golang.org/x/crypto/ssh"
)

var pemPrivateKeyHeaders = []string{
	"-----BEGIN OPENSSH PRIVATE KEY-----",
	"-----BEGIN RSA PRIVATE KEY-----",
	"-----BEGIN EC PRIVATE KEY-----",
	"-----BEGIN PRIVATE KEY-----",
	"-----BEGIN ENCRYPTED PRIVATE KEY-----",
	"-----BEGIN DSA PRIVATE KEY-----",
}

// ContainsPrivateKeyPEM reports whether s contains a recognized SSH private key PEM header.
func ContainsPrivateKeyPEM(s string) bool {
	for _, h := range pemPrivateKeyHeaders {
		if strings.Contains(s, h) {
			return true
		}
	}
	return false
}

// ExtractPrivateKeyPEM extracts the first PEM private key block from text.
func ExtractPrivateKeyPEM(text string) []byte {
	normalized := strings.ReplaceAll(text, "\r\n", "\n")
	for _, header := range pemPrivateKeyHeaders {
		idx := strings.Index(normalized, header)
		if idx < 0 {
			continue
		}
		rest := []byte(normalized[idx:])
		block, _ := pem.Decode(rest)
		if block != nil {
			return pem.EncodeToMemory(block)
		}
	}
	return nil
}

// ParsePrivateKey parses a PEM-encoded SSH private key (optionally using passphrase),
// returning an ssh.Signer. Callers should zero pemBytes and passphrase after use.
func ParsePrivateKey(pemBytes, passphrase []byte) (ssh.Signer, error) {
	rawKey, err := ssh.ParseRawPrivateKey(pemBytes)
	if err != nil {
		var missingErr *ssh.PassphraseMissingError
		if errors.As(err, &missingErr) {
			if len(passphrase) == 0 {
				return nil, err
			}
			rawKey, err = ssh.ParseRawPrivateKeyWithPassphrase(pemBytes, passphrase)
			if err != nil {
				return nil, fmt.Errorf("could not decrypt private key with passphrase: %w", err)
			}
		} else {
			return nil, fmt.Errorf("could not parse private key: %w", err)
		}
	}

	signer, err := ssh.NewSignerFromKey(rawKey)
	if err != nil {
		return nil, fmt.Errorf("could not create ssh signer: %w", err)
	}
	return signer, nil
}

// GenerateSSHKey generates a new SSH keypair in memory and returns the OpenSSH
// private key PEM, authorized_keys public key string, and SHA-256 fingerprint.
func GenerateSSHKey(algo, comment string) (privatePEM, publicKey, fingerprint string, err error) {
	var rawKey any
	switch strings.ToLower(strings.TrimSpace(algo)) {
	case "", "ed25519":
		_, priv, genErr := ed25519.GenerateKey(rand.Reader)
		if genErr != nil {
			return "", "", "", fmt.Errorf("could not generate ed25519 key: %w", genErr)
		}
		rawKey = priv
	case "ecdsa", "ecdsa256", "p256":
		priv, genErr := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if genErr != nil {
			return "", "", "", fmt.Errorf("could not generate ecdsa key: %w", genErr)
		}
		rawKey = priv
	case "rsa", "rsa4096":
		priv, genErr := rsa.GenerateKey(rand.Reader, 4096)
		if genErr != nil {
			return "", "", "", fmt.Errorf("could not generate rsa4096 key: %w", genErr)
		}
		rawKey = priv
	case "rsa2048":
		priv, genErr := rsa.GenerateKey(rand.Reader, 2048)
		if genErr != nil {
			return "", "", "", fmt.Errorf("could not generate rsa2048 key: %w", genErr)
		}
		rawKey = priv
	default:
		return "", "", "", fmt.Errorf("unsupported algorithm %q (expected ed25519, ecdsa, rsa4096, or rsa2048)", algo)
	}

	pemBlock, err := ssh.MarshalPrivateKey(rawKey, comment)
	if err != nil {
		return "", "", "", fmt.Errorf("could not marshal private key: %w", err)
	}
	pemBytes := pem.EncodeToMemory(pemBlock)
	defer clear(pemBytes)

	signer, err := ssh.NewSignerFromKey(rawKey)
	if err != nil {
		return "", "", "", fmt.Errorf("could not create signer from generated key: %w", err)
	}

	pubLine := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer.PublicKey())))
	if comment != "" {
		pubLine += " " + comment
	}
	fp := ssh.FingerprintSHA256(signer.PublicKey())
	return string(pemBytes), pubLine, fp, nil
}

type itemGroup struct {
	uuid      string
	title     string
	note      string
	category  string
	createdAt int64
	fields    []enpass.Card
}

// LoadKeysFromVault scans an open Enpass vault and returns all valid SSH private keys
// matching opts, sorted deterministically by CreatedAt ASC and deduplicated by fingerprint.
func LoadKeysFromVault(vault *enpass.Vault, opts LoadOptions) ([]LoadedKey, error) {
	cards, err := vault.GetAllFields("", nil)
	if err != nil {
		return nil, fmt.Errorf("could not read vault fields: %w", err)
	}

	tagMap, err := vault.GetItemTags()
	if err != nil {
		return nil, fmt.Errorf("could not read vault tags: %w", err)
	}

	attByItem := make(map[string][]enpass.Attachment)
	if atts, aerr := vault.GetAttachments(); aerr == nil {
		for _, a := range atts {
			attByItem[a.ItemUUID] = append(attByItem[a.ItemUUID], a)
		}
	}

	vaultName := opts.VaultName
	if vaultName == "" {
		vaultName = vault.VaultInfo().VaultName
	}

	groups := make(map[string]*itemGroup)
	order := make([]string, 0)
	for _, c := range cards {
		if c.IsDeleted() || c.IsTrashed() || c.IsArchived() {
			continue
		}
		g, ok := groups[c.UUID]
		if !ok {
			g = &itemGroup{
				uuid:      c.UUID,
				title:     c.Title,
				note:      c.Note,
				category:  c.Category,
				createdAt: c.CreatedAt,
			}
			groups[c.UUID] = g
			order = append(order, c.UUID)
		}
		g.fields = append(g.fields, c)
	}

	loaded := make([]LoadedKey, 0)
	seen := make(map[string]struct{})

	for _, id := range order {
		g := groups[id]
		tags := tagMap[id]
		if !matchesLoadOptions(g, tags, opts) {
			continue
		}

		signer, ok := extractSignerFromItem(vault, g, attByItem[id])
		if !ok {
			continue
		}

		pub := signer.PublicKey()
		fp := ssh.FingerprintSHA256(pub)
		if _, dup := seen[fp]; dup {
			continue
		}
		seen[fp] = struct{}{}

		comment := g.title
		if vaultName != "" && comment != "" {
			comment = vaultName + "/" + g.title
		} else if comment == "" {
			comment = fp
		}

		loaded = append(loaded, LoadedKey{
			PublicKeyInfo: PublicKeyInfo{
				VaultName:   vaultName,
				ItemUUID:    g.uuid,
				ItemTitle:   g.title,
				KeyType:     pub.Type(),
				Fingerprint: fp,
				Comment:     comment,
				CreatedAt:   g.createdAt,
				Category:    g.category,
				Tags:        tags,
				PublicKey:   pub,
			},
			Signer:    signer,
			Bookmarks: extractBookmarksFromItem(g),
		})
	}

	sort.SliceStable(loaded, func(i, j int) bool {
		if loaded[i].CreatedAt != loaded[j].CreatedAt {
			return loaded[i].CreatedAt < loaded[j].CreatedAt
		}
		return strings.ToLower(loaded[i].ItemTitle) < strings.ToLower(loaded[j].ItemTitle)
	})

	return loaded, nil
}

func matchesLoadOptions(g *itemGroup, tags []string, opts LoadOptions) bool {
	if len(opts.Tags) > 0 {
		matched := false
		for _, want := range opts.Tags {
			for _, have := range tags {
				if strings.EqualFold(want, have) {
					matched = true
					break
				}
			}
			if matched {
				break
			}
		}
		if !matched {
			return false
		}
	}
	if len(opts.Items) > 0 {
		matched := false
		for _, want := range opts.Items {
			if strings.EqualFold(g.title, want) || strings.EqualFold(g.uuid, want) {
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}
	if len(opts.Categories) > 0 {
		matched := false
		for _, want := range opts.Categories {
			if strings.EqualFold(g.category, want) {
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}
	return true
}

func extractSignerFromItem(vault *enpass.Vault, g *itemGroup, attachments []enpass.Attachment) (ssh.Signer, bool) {
	type candidate struct {
		priority int
		pemBytes []byte
	}
	var candidates []candidate
	var passphrases [][]byte

	for _, f := range g.fields {
		val, err := f.Decrypt()
		if err != nil || val == "" {
			continue
		}
		labelLower := strings.ToLower(f.Label)
		if ContainsPrivateKeyPEM(val) {
			if pemBytes := ExtractPrivateKeyPEM(val); len(pemBytes) > 0 {
				prio := 1
				if strings.Contains(labelLower, "private") || strings.Contains(labelLower, "ssh") {
					prio = 0
				}
				candidates = append(candidates, candidate{priority: prio, pemBytes: pemBytes})
			}
			continue
		}
		if strings.Contains(labelLower, "passphrase") {
			passphrases = append([][]byte{[]byte(val)}, passphrases...)
		} else if f.Type == "password" {
			passphrases = append(passphrases, []byte(val))
		}
	}

	if g.note != "" && ContainsPrivateKeyPEM(g.note) {
		if pemBytes := ExtractPrivateKeyPEM(g.note); len(pemBytes) > 0 {
			candidates = append(candidates, candidate{priority: 2, pemBytes: pemBytes})
		}
	}

	for _, att := range attachments {
		if strings.HasSuffix(strings.ToLower(att.Name), ".pub") || att.Size > 64*1024 {
			continue
		}
		raw, err := vault.ReadAttachment(att)
		if err != nil || len(raw) == 0 {
			continue
		}
		if ContainsPrivateKeyPEM(string(raw)) {
			if pemBytes := ExtractPrivateKeyPEM(string(raw)); len(pemBytes) > 0 {
				candidates = append(candidates, candidate{priority: 3, pemBytes: pemBytes})
			}
		}
		clear(raw)
	}

	defer func() {
		for _, c := range candidates {
			clear(c.pemBytes)
		}
		for _, p := range passphrases {
			clear(p)
		}
	}()

	if len(candidates) == 0 {
		return nil, false
	}

	sort.SliceStable(candidates, func(i, j int) bool {
		return candidates[i].priority < candidates[j].priority
	})

	for _, c := range candidates {
		// Try unencrypted first.
		if signer, err := ParsePrivateKey(c.pemBytes, nil); err == nil {
			return signer, true
		}
		// Try item passphrases.
		for _, pass := range passphrases {
			if signer, err := ParsePrivateKey(c.pemBytes, pass); err == nil {
				return signer, true
			}
		}
	}
	return nil, false
}

func extractBookmarksFromItem(g *itemGroup) []SSHBookmark {
	var (
		aliases  []string
		hostName string
		user     string
		port     int
		urlBMs   []SSHBookmark
	)

	for _, f := range g.fields {
		if f.Sensitive {
			continue
		}
		val, err := f.Decrypt()
		if err != nil {
			continue
		}
		val = strings.TrimSpace(val)
		if val == "" {
			continue
		}
		if u, h, p, ok := ParseSSHURL(val); ok {
			urlBMs = append(urlBMs, SSHBookmark{
				Aliases:  []string{h},
				HostName: h,
				User:     u,
				Port:     p,
			})
			continue
		}
		switch strings.ToLower(strings.TrimSpace(f.Label)) {
		case "host", "ssh host", "hosts":
			for _, tok := range strings.FieldsFunc(val, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' }) {
				if tok != "" {
					aliases = append(aliases, tok)
				}
			}
		case "hostname", "host name":
			hostName = val
		case "user", "ssh user":
			user = val
		case "port", "ssh port":
			var p int
			if _, err := fmt.Sscanf(val, "%d", &p); err == nil && p > 0 {
				port = p
			}
		}
		if user == "" && (f.Type == "username" || f.Type == "email") {
			user = val
		}
	}

	var out []SSHBookmark
	if len(aliases) > 0 {
		out = append(out, SSHBookmark{
			Aliases:  aliases,
			HostName: hostName,
			User:     user,
			Port:     port,
		})
	} else if hostName != "" {
		out = append(out, SSHBookmark{
			Aliases:  []string{hostName},
			HostName: hostName,
			User:     user,
			Port:     port,
		})
	}
	out = append(out, urlBMs...)
	return out
}
