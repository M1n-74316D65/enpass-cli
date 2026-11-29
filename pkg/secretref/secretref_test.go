package secretref

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hazcod/enpass-cli/pkg/enpass"
	"github.com/sirupsen/logrus"
)

func TestParse(t *testing.T) {
	ref, err := Parse("enpass://Work/AWS%20Prod/Secret%20Key")
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if ref.Vault != "Work" || ref.Item != "AWS Prod" || ref.Field != "Secret Key" || ref.TOTP {
		t.Fatalf("unexpected ref: %+v", ref)
	}

	totpRef, err := Parse("enpass:///GitHub/totp")
	if err != nil {
		t.Fatalf("Parse totp: %v", err)
	}
	if totpRef.Vault != "" || totpRef.Item != "GitHub" || !totpRef.TOTP {
		t.Fatalf("unexpected totpRef: %+v", totpRef)
	}

	if _, err := Parse("https://example.com"); err == nil {
		t.Fatal("expected error for non-enpass URI")
	}
	if _, err := Parse("enpass://only-two/parts"); err == nil {
		t.Fatal("expected error for missing field segment")
	}
}

func TestResolver_RenderTemplate_And_MaskingWriter(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"vault.enpassdb", "vault.json"} {
		data, err := os.ReadFile(filepath.Join("../../test", name))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	// Add a known entry for deterministic resolution.
	wVault, err := enpass.NewVault(dir, logrus.ErrorLevel)
	if err != nil {
		t.Fatal(err)
	}
	if err := wVault.Open(&enpass.VaultCredentials{Password: "absolutely-No-clue"}); err != nil {
		t.Fatal(err)
	}
	if _, err := wVault.CreateEntry(&enpass.EntryData{
		Title:    "Staging DB",
		Username: "pgadmin",
		Password: "super-secret-db-password",
		Notes:    "cluster-eu-1",
	}); err != nil {
		t.Fatal(err)
	}
	wVault.Close()

	res := NewResolver(func(_ string) (*enpass.Vault, error) {
		v, err := enpass.NewVault(dir, logrus.ErrorLevel)
		if err != nil {
			return nil, err
		}
		if err := v.OpenReadOnly(&enpass.VaultCredentials{Password: "absolutely-No-clue"}); err != nil {
			return nil, err
		}
		return v, nil
	})
	res.now = func() time.Time { return time.Unix(1700000000, 0) }

	rendered, secrets, err := res.RenderTemplate("user={{ enpass:///Staging DB/username }} pass={{ enpass:///Staging DB/password }} note={{ enpass:///Staging DB/notes }}")
	if err != nil {
		t.Fatalf("RenderTemplate: %v", err)
	}
	want := "user=pgadmin pass=super-secret-db-password note=cluster-eu-1"
	if rendered != want {
		t.Fatalf("rendered = %q, want %q", rendered, want)
	}

	var masked bytes.Buffer
	mw := NewMaskingWriter(&masked, secrets)
	_, _ = mw.Write([]byte("Connecting with super-secret-db-password now\n"))
	if strings.Contains(masked.String(), "super-secret-db-password") {
		t.Fatalf("MaskingWriter leaked secret: %q", masked.String())
	}
	if !strings.Contains(masked.String(), maskedPlaceholder) {
		t.Fatalf("MaskingWriter missing placeholder: %q", masked.String())
	}
}
