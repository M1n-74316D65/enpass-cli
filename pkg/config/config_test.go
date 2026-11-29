package config

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestParse_Save_And_ResolveVault(t *testing.T) {
	raw := []byte(`
default_vault = "Work"
sort = true
clipboard_clear = "30s"
output = "table"

[[vaults]]
name = "Personal"
path = "~/Vaults/personal"
unlock = "biometric"

[[vaults]]
name = "Work"
path = "~/Vaults/work"
keyfile = "~/work.keyfile"
unlock = "keyring"

[ssh-agent]
socket = "~/.enpass-cli/agent.sock"
auto_lock = "2h"
approval = "per-app"
`)

	cfg, err := Parse(raw)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if d, err := cfg.ClipboardClearDuration(); err != nil || d != 30*time.Second {
		t.Fatalf("ClipboardClearDuration = (%v, %v), want 30s", d, err)
	}
	if !cfg.Sort || cfg.Output != "table" {
		t.Fatalf("unexpected sort/output: %v / %q", cfg.Sort, cfg.Output)
	}

	// Resolve default vault (Work)
	v, err := cfg.ResolveVault("")
	if err != nil {
		t.Fatalf("ResolveVault default: %v", err)
	}
	if v.Name != "Work" || v.Unlock != "keyring" {
		t.Fatalf("unexpected default vault: %+v", v)
	}

	// Resolve by name (case-insensitive)
	v, err = cfg.ResolveVault("personal")
	if err != nil {
		t.Fatalf("ResolveVault by name: %v", err)
	}
	if v.Name != "Personal" || v.Unlock != "biometric" {
		t.Fatalf("unexpected named vault: %+v", v)
	}

	// Save & Load round-trip
	cfgPath := filepath.Join(t.TempDir(), "config.toml")
	if err := Save(cfgPath, cfg); err != nil {
		t.Fatalf("Save: %v", err)
	}
	reloaded, usedPath, err := Load(cfgPath)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if usedPath != cfgPath || reloaded.DefaultVault != "Work" || len(reloaded.Vaults) != 2 {
		t.Fatalf("reloaded mismatch: path=%s cfg=%+v", usedPath, reloaded)
	}
}

func TestDiscoverVaultsInDirs(t *testing.T) {
	root := t.TempDir()
	primary := filepath.Join(root, "primary")
	secondary := filepath.Join(root, "work")
	notAVault := filepath.Join(root, "empty")

	for _, d := range []string{primary, secondary, notAVault} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	_ = os.WriteFile(filepath.Join(primary, "vault.enpassdb"), []byte("db"), 0o600)
	_ = os.WriteFile(filepath.Join(primary, "vault.json"), []byte(`{"vault_name":"Primary","vault_items_count":42}`), 0o600)
	_ = os.WriteFile(filepath.Join(secondary, "vault.enpassdb"), []byte("db"), 0o600)
	_ = os.WriteFile(filepath.Join(secondary, "vault.json"), []byte(`{"vault_name":"Work","vault_items_count":7,"have_keyfile":1}`), 0o600)

	found := DiscoverVaultsInDirs([]string{root})
	if len(found) != 2 {
		t.Fatalf("expected 2 discovered vaults, got %d: %+v", len(found), found)
	}
	if found[0].Name != "Primary" || found[0].ItemsCount != 42 {
		t.Errorf("expected Primary vault first, got %+v", found[0])
	}
	if found[1].Name != "Work" || !found[1].HasKeyfile {
		t.Errorf("expected Work vault with keyfile second, got %+v", found[1])
	}
}
