package enpass

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/sirupsen/logrus"
)

const (
	testPassword = "absolutely-No-clue"
	vaultPath    = "../../test/"
)

func openCopiedTestVault(t *testing.T) *Vault {
	t.Helper()
	dir := t.TempDir()
	for _, name := range []string{"vault.enpassdb", "vault.json"} {
		data, err := os.ReadFile(filepath.Join(vaultPath, name))
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
	}
	vault, err := NewVault(dir, logrus.ErrorLevel)
	if err != nil {
		t.Fatalf("vault initialization failed: %+v", err)
	}
	t.Cleanup(vault.Close)
	credentials := &VaultCredentials{Password: testPassword}
	if err := vault.OpenReadOnly(credentials); err != nil {
		t.Fatalf("opening vault failed: %+v", err)
	}
	return vault
}

func TestVault_Initialize(t *testing.T) {
	_ = openCopiedTestVault(t)
}

func TestVault_GetEntries(t *testing.T) {
	vault := openCopiedTestVault(t)
	Assert_GetEntries(t, vault, nil, 1)
}

func TestVault_GetEntries_Filter_OR(t *testing.T) {
	vault := openCopiedTestVault(t)
	vault.FilterAnd = false

	Assert_GetEntries(t, vault, []string{"Whatever"}, 1)              // matches title
	Assert_GetEntries(t, vault, []string{"johndoe@whatever.com"}, 1)  // matches subtitle
	Assert_GetEntries(t, vault, []string{"inexistent"}, 0)            // matches nothing
	Assert_GetEntries(t, vault, []string{"Whatever", "johndoe"}, 1)
	Assert_GetEntries(t, vault, []string{"Whatever", "inexistent"}, 1)
	Assert_GetEntries(t, vault, []string{"inexistent", "alsoinexistent"}, 0)
}

func TestVault_GetEntries_Filter_AND(t *testing.T) {
	vault := openCopiedTestVault(t)
	vault.FilterAnd = true

	Assert_GetEntries(t, vault, []string{"Whatever"}, 1)              // matches title
	Assert_GetEntries(t, vault, []string{"johndoe@whatever.com"}, 1)  // matches subtitle
	Assert_GetEntries(t, vault, []string{"inexistent"}, 0)            // matches nothing
	Assert_GetEntries(t, vault, []string{"Whatever", "johndoe"}, 1)
	Assert_GetEntries(t, vault, []string{"Whatever", "inexistent"}, 0)
	Assert_GetEntries(t, vault, []string{"inexistent", "alsoinexistent"}, 0)
}

func TestVault_GetEntries_Filter_Exact(t *testing.T) {
	vault := openCopiedTestVault(t)
	vault.FilterExact = true

	Assert_GetEntries(t, vault, []string{"Whatever"}, 1)              // matches full title
	Assert_GetEntries(t, vault, []string{"whatever"}, 1)              // case-insensitive
	Assert_GetEntries(t, vault, []string{"What"}, 0)                  // substring no longer matches
	Assert_GetEntries(t, vault, []string{"johndoe@whatever.com"}, 1)  // matches full subtitle
	Assert_GetEntries(t, vault, []string{"johndoe"}, 0)               // subtitle substring no longer matches
	Assert_GetEntries(t, vault, []string{"What", "Whatever"}, 1)      // OR: one exact match suffices
}

func TestVault_GetEntries_Filter_Fields(t *testing.T) {
	vault := openCopiedTestVault(t)
	vault.FilterAnd = false

	vault.FilterFields = []string{"title"}
	Assert_GetEntries(t, vault, []string{"Whatever"}, 1)              // matches title
	Assert_GetEntries(t, vault, []string{"johndoe@whatever.com"}, 0)  // matches subtitle
	Assert_GetEntries(t, vault, []string{"Whatever", "johndoe"}, 1)

	vault.FilterFields = []string{"subtitle"}
	Assert_GetEntries(t, vault, []string{"Whatever"}, 1)              // subtitle contains "whatever" in domain
	Assert_GetEntries(t, vault, []string{"johndoe@whatever.com"}, 1)  // matches subtitle exactly
	Assert_GetEntries(t, vault, []string{"johndoe"}, 1)               // matches subtitle username part

	vault.FilterFields = []string{"title", "subtitle"}
	Assert_GetEntries(t, vault, []string{"Whatever"}, 1)              // matches title
	Assert_GetEntries(t, vault, []string{"johndoe@whatever.com"}, 1)  // matches subtitle
	Assert_GetEntries(t, vault, []string{"Whatever", "johndoe"}, 1)
}

func Assert_GetEntries(t *testing.T, vault *Vault, filters []string, expectedCount int) {
	entries, err := vault.GetEntries("password", filters)
	if err != nil {
		t.Errorf("vault get entries failed: %+v", err)
	} else if len(entries) != expectedCount {
		t.Error("wrong number of entries returned")
	}
}
