package tui

import (
	"sort"
	"strings"
)

// FuzzyScore computes a simple, fast subsequence fuzzy match score for query
// against target. Returns (score, true) when every rune of query appears in
// order in target (case-insensitive), favoring prefix, word-boundary, and
// contiguous matches.
func FuzzyScore(query, target string) (int, bool) {
	q := strings.ToLower(strings.TrimSpace(query))
	if q == "" {
		return 1, true
	}
	t := strings.ToLower(target)
	if idx := strings.Index(t, q); idx >= 0 {
		score := 100 - idx
		if idx == 0 {
			score += 50
		}
		return score, true
	}

	qRunes := []rune(q)
	tRunes := []rune(t)
	qi := 0
	score := 0
	prevMatch := -2
	for ti, r := range tRunes {
		if qi >= len(qRunes) {
			break
		}
		if r == qRunes[qi] {
			score += 10
			if ti == prevMatch+1 {
				score += 15 // contiguous bonus
			}
			if ti == 0 || tRunes[ti-1] == ' ' || tRunes[ti-1] == '-' || tRunes[ti-1] == '_' || tRunes[ti-1] == '.' || tRunes[ti-1] == '/' {
				score += 12 // word boundary bonus
			}
			prevMatch = ti
			qi++
		}
	}
	if qi < len(qRunes) {
		return 0, false
	}
	return score, true
}

// Entry represents one grouped Enpass item rendered in the 2-pane TUI.
type Entry struct {
	UUID     string
	Title    string
	Subtitle string
	Category string
	Note     string
	Tags     []string
	Trashed  bool
	Archived bool
	Fields   []Field
}

// Field is one decrypted field of an Entry.
type Field struct {
	Type      string
	Label     string
	Sensitive bool
	Value     string
}

// HasTOTP reports whether e contains a non-empty TOTP field.
func (e Entry) HasTOTP() bool {
	return e.TOTPSecret() != ""
}

// TOTPSecret returns the raw TOTP secret value, if any.
func (e Entry) TOTPSecret() string {
	for _, f := range e.Fields {
		if f.Type == "totp" && f.Value != "" {
			return f.Value
		}
	}
	return ""
}

// PrimaryPassword returns the main password value for e.
func (e Entry) PrimaryPassword() string {
	for _, f := range e.Fields {
		if f.Type == "password" && f.Value != "" {
			return f.Value
		}
	}
	for _, f := range e.Fields {
		if f.Sensitive && f.Type != "totp" && f.Value != "" {
			return f.Value
		}
	}
	return ""
}

// PrimaryUsername returns the username/email/subtitle for e.
func (e Entry) PrimaryUsername() string {
	for _, f := range e.Fields {
		if (f.Type == "username" || f.Type == "email") && f.Value != "" {
			return f.Value
		}
	}
	return e.Subtitle
}

// SSHPublicKey returns the Public Key field value, if any.
func (e Entry) SSHPublicKey() string {
	for _, f := range e.Fields {
		if strings.EqualFold(f.Label, "Public Key") && f.Value != "" {
			return f.Value
		}
	}
	return ""
}

// FilterEntries returns entries matching query sorted by fuzzy score DESC, then Title ASC.
func FilterEntries(entries []Entry, query string, includeTrashed, includeArchived bool) []Entry {
	type scored struct {
		entry Entry
		score int
	}
	var out []scored
	for _, e := range entries {
		if e.Trashed && !includeTrashed {
			continue
		}
		if e.Archived && !includeArchived {
			continue
		}
		haystack := e.Title + " " + e.Subtitle + " " + e.Category + " " + strings.Join(e.Tags, " ")
		if s, ok := FuzzyScore(query, haystack); ok {
			// Boost title-specific matches.
			if ts, tok := FuzzyScore(query, e.Title); tok {
				s += ts
			}
			out = append(out, scored{entry: e, score: s})
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].score != out[j].score {
			return out[i].score > out[j].score
		}
		return strings.ToLower(out[i].entry.Title) < strings.ToLower(out[j].entry.Title)
	})
	res := make([]Entry, len(out))
	for i, s := range out {
		res[i] = s.entry
	}
	return res
}
