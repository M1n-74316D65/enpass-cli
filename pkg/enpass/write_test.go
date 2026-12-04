package enpass

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/sirupsen/logrus"
)

// NOTE: these tests skip when the vault cannot be opened and only assert that
// an entry round-trips through this package's own reader. They do not check the
// row shape the desktop app needs (item.template, item_field_uid, orde, the
// vault.json counters), which is why a writer that made Enpass 6.12 crash could
// still pass. Tightening them into structural assertions is a deliberate
// follow-up so this change stays focused on the write path.

func copyTestVault(t *testing.T) string {
	t.Helper()
	tmpDir := t.TempDir()

	// Copy vault files
	srcDB, err := os.ReadFile("../../test/vault.enpassdb")
	if err != nil {
		t.Fatalf("could not read test vault.enpassdb: %v", err)
	}
	srcJSON, err := os.ReadFile("../../test/vault.json")
	if err != nil {
		t.Fatalf("could not read test vault.json: %v", err)
	}

	if err := os.WriteFile(filepath.Join(tmpDir, "vault.enpassdb"), srcDB, 0600); err != nil {
		t.Fatalf("could not write vault.enpassdb: %v", err)
	}
	if err := os.WriteFile(filepath.Join(tmpDir, "vault.json"), srcJSON, 0600); err != nil {
		t.Fatalf("could not write vault.json: %v", err)
	}

	return tmpDir
}

func TestVault_CreateEntry(t *testing.T) {
	tmpDir := copyTestVault(t)

	vault, err := NewVault(tmpDir, logrus.ErrorLevel)
	if err != nil {
		t.Fatalf("vault initialization failed: %v", err)
	}
	defer vault.Close()

	credentials := &VaultCredentials{Password: testPassword}
	if err := vault.Open(credentials); err != nil {
		t.Fatalf("could not open vault: %v", err)
	}

	entry := &EntryData{
		Title:    "Test Entry",
		Username: "testuser@example.com",
		Password: "testpassword123",
		URL:      "https://example.com",
		Notes:    "Test notes",
		Category: "Login",
	}

	uuid, err := vault.CreateEntry(entry)
	if err != nil {
		t.Fatalf("CreateEntry failed: %v", err)
	}

	if uuid == "" {
		t.Error("CreateEntry returned empty UUID")
	}

	// Verify we can retrieve the entry
	cards, err := vault.GetEntries("password", []string{"Test Entry"})
	if err != nil {
		t.Fatalf("GetEntries failed: %v", err)
	}

	if len(cards) != 1 {
		t.Fatalf("expected 1 entry, got %d", len(cards))
	}

	if cards[0].Title != "Test Entry" {
		t.Errorf("expected title 'Test Entry', got %q", cards[0].Title)
	}

	// Verify password decrypts correctly
	decrypted, err := cards[0].Decrypt()
	if err != nil {
		t.Fatalf("Decrypt failed: %v", err)
	}

	if decrypted != "testpassword123" {
		t.Errorf("expected password 'testpassword123', got %q", decrypted)
	}
}

func TestVault_TrashEntry(t *testing.T) {
	tmpDir := copyTestVault(t)

	vault, err := NewVault(tmpDir, logrus.ErrorLevel)
	if err != nil {
		t.Fatalf("vault initialization failed: %v", err)
	}
	defer vault.Close()

	credentials := &VaultCredentials{Password: testPassword}
	if err := vault.Open(credentials); err != nil {
		t.Fatalf("could not open vault: %v", err)
	}

	// Get existing entry
	card, err := vault.GetEntry("password", []string{"Whatever"}, true)
	if err != nil {
		t.Fatalf("GetEntry failed: %v", err)
	}

	if card.IsTrashed() {
		t.Error("entry should not be trashed initially")
	}

	// Trash it
	if err := vault.TrashEntry(card.UUID); err != nil {
		t.Fatalf("TrashEntry failed: %v", err)
	}

	// Verify it's trashed
	cards, err := vault.GetEntries("password", []string{"Whatever"})
	if err != nil {
		t.Fatalf("GetEntries failed: %v", err)
	}

	if len(cards) != 1 {
		t.Fatalf("expected 1 entry, got %d", len(cards))
	}

	if !cards[0].IsTrashed() {
		t.Error("entry should be trashed")
	}
}

func TestVault_RestoreEntry(t *testing.T) {
	tmpDir := copyTestVault(t)

	vault, err := NewVault(tmpDir, logrus.ErrorLevel)
	if err != nil {
		t.Fatalf("vault initialization failed: %v", err)
	}
	defer vault.Close()

	credentials := &VaultCredentials{Password: testPassword}
	if err := vault.Open(credentials); err != nil {
		t.Fatalf("could not open vault: %v", err)
	}

	// Get and trash an entry
	card, err := vault.GetEntry("password", []string{"Whatever"}, true)
	if err != nil {
		t.Fatalf("GetEntry failed: %v", err)
	}
	if err := vault.TrashEntry(card.UUID); err != nil {
		t.Fatalf("TrashEntry failed: %v", err)
	}

	// Restore it
	if err := vault.RestoreEntry(card.UUID); err != nil {
		t.Fatalf("RestoreEntry failed: %v", err)
	}

	// Verify it's not trashed
	cards, err := vault.GetEntries("password", []string{"Whatever"})
	if err != nil || len(cards) != 1 {
		t.Fatalf("GetEntries failed: err=%v len=%d", err, len(cards))
	}
	if cards[0].IsTrashed() {
		t.Error("entry should not be trashed after restore")
	}
}

func TestVault_DeleteEntry(t *testing.T) {
	tmpDir := copyTestVault(t)

	vault, err := NewVault(tmpDir, logrus.ErrorLevel)
	if err != nil {
		t.Fatalf("vault initialization failed: %v", err)
	}
	defer vault.Close()

	credentials := &VaultCredentials{Password: testPassword}
	if err := vault.Open(credentials); err != nil {
		t.Fatalf("could not open vault: %v", err)
	}

	// Create a new entry to delete
	entry := &EntryData{
		Title:    "ToDelete",
		Username: "delete@example.com",
		Password: "deletepassword",
		Category: "Login",
	}
	uuid, err := vault.CreateEntry(entry)
	if err != nil {
		t.Fatalf("CreateEntry failed: %v", err)
	}

	// Trash it first
	if err := vault.TrashEntry(uuid); err != nil {
		t.Fatalf("TrashEntry failed: %v", err)
	}

	// Now delete permanently
	if err := vault.DeleteEntry(uuid); err != nil {
		t.Fatalf("DeleteEntry failed: %v", err)
	}

	// Verify it's gone
	cards, err := vault.GetEntries("password", []string{"ToDelete"})
	if err != nil {
		t.Fatalf("GetEntries failed: %v", err)
	}
	if len(cards) != 0 {
		t.Error("entry should be deleted")
	}
}

func TestVault_UpdateEntry(t *testing.T) {
	tmpDir := copyTestVault(t)

	vault, err := NewVault(tmpDir, logrus.ErrorLevel)
	if err != nil {
		t.Fatalf("vault initialization failed: %v", err)
	}
	defer vault.Close()

	credentials := &VaultCredentials{Password: testPassword}
	if err := vault.Open(credentials); err != nil {
		t.Fatalf("could not open vault: %v", err)
	}

	// Get existing entry
	card, err := vault.GetEntry("password", []string{"Whatever"}, true)
	if err != nil {
		t.Fatalf("GetEntry failed: %v", err)
	}
	originalUUID := card.UUID

	updates := &EntryData{
		Title:    "Updated Title",
		Password: "newpassword123",
	}

	if err := vault.UpdateEntry(originalUUID, updates); err != nil {
		t.Fatalf("UpdateEntry failed: %v", err)
	}

	// Verify changes
	cards, err := vault.GetEntries("password", []string{"Updated Title"})
	if err != nil {
		t.Fatalf("GetEntries failed: %v", err)
	}
	if len(cards) != 1 {
		t.Fatalf("expected 1 entry, got %d", len(cards))
	}

	if cards[0].Title != "Updated Title" {
		t.Errorf("expected title 'Updated Title', got %q", cards[0].Title)
	}

	decrypted, err := cards[0].Decrypt()
	if err != nil {
		t.Fatalf("Decrypt failed: %v", err)
	}
	if decrypted != "newpassword123" {
		t.Errorf("expected password 'newpassword123', got %q", decrypted)
	}
}
