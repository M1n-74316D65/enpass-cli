package tui

import (
	"strings"
	"testing"
	"time"
)

func TestFuzzyScoreAndFilterEntries(t *testing.T) {
	entries := []Entry{
		{UUID: "1", Title: "GitHub Personal", Subtitle: "me@home.dev", Category: "login", Tags: []string{"ssh"}},
		{UUID: "2", Title: "AWS Production", Subtitle: "admin@corp.io", Category: "login", Archived: true},
		{UUID: "3", Title: "Google Cloud", Subtitle: "ops@corp.io", Category: "login", Trashed: true},
		{UUID: "4", Title: "GitLab Work", Subtitle: "me@corp.io", Category: "login", Fields: []Field{{Type: "totp", Value: "JBSWY3DPEHPK3PXP"}}},
	}

	// Default excludes archived and trashed.
	all := FilterEntries(entries, "", false, false)
	if len(all) != 2 {
		t.Fatalf("expected 2 active entries, got %d", len(all))
	}

	// Fuzzy query "ghp" should match "GitHub Personal".
	matched := FilterEntries(entries, "ghp", false, false)
	if len(matched) != 1 || matched[0].Title != "GitHub Personal" {
		t.Fatalf("expected GitHub Personal for 'ghp', got %+v", matched)
	}

	// Detail formatting masks secrets when reveal=false and reveals when reveal=true.
	e := Entry{
		Title: "GitHub",
		Fields: []Field{
			{Type: "username", Label: "Username", Value: "alice"},
			{Type: "password", Label: "Password", Sensitive: true, Value: "s3cr3t"},
			{Type: "totp", Label: "One-time code", Sensitive: true, Value: "JBSWY3DPEHPK3PXP"},
		},
	}
	masked := FormatEntryDetail(e, false, time.Unix(1700000000, 0))
	if strings.Contains(masked, "s3cr3t") || !strings.Contains(masked, "••••••••••••") {
		t.Errorf("expected masked password in detail view:\n%s", masked)
	}
	if strings.Contains(masked, "[white]") || strings.Contains(masked, "[-]") {
		t.Errorf("unexpected tview color tags in detail view:\n%s", masked)
	}
	revealed := FormatEntryDetail(e, true, time.Unix(1700000000, 0))
	if !strings.Contains(revealed, "s3cr3t") {
		t.Errorf("expected revealed password in detail view:\n%s", revealed)
	}
}
