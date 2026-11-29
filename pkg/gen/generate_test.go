package gen

import (
	"strings"
	"testing"
)

func TestPasswordGenerator(t *testing.T) {
	opts := DefaultPasswordOptions()
	opts.NoAmbiguous = true
	opts.Length = 32

	pw, err := Password(opts)
	if err != nil {
		t.Fatalf("Password: %v", err)
	}
	if len(pw) != 32 {
		t.Fatalf("len = %d, want 32", len(pw))
	}
	if strings.ContainsAny(pw, ambiguousChars) {
		t.Errorf("password contains ambiguous chars: %q", pw)
	}
	if !strings.ContainsAny(pw, lowerChars) || !strings.ContainsAny(pw, upperChars) ||
		!strings.ContainsAny(pw, digitChars) || !strings.ContainsAny(pw, symbolChars) {
		t.Errorf("password missing required character class: %q", pw)
	}
}

func TestPassphraseGenerator(t *testing.T) {
	opts := DefaultPassphraseOptions()
	opts.Words = 6
	opts.Separator = "."
	opts.Capitalize = true
	opts.AddNumber = true

	phrase, err := Passphrase(opts)
	if err != nil {
		t.Fatalf("Passphrase: %v", err)
	}
	parts := strings.Split(phrase, ".")
	if len(parts) != 6 {
		t.Fatalf("expected 6 words, got %d: %q", len(parts), phrase)
	}
	for _, w := range parts {
		if len(w) == 0 || w[0] < 'A' || w[0] > 'Z' {
			t.Errorf("expected capitalized word, got %q", w)
		}
	}
	if !strings.ContainsAny(phrase, digitChars) {
		t.Errorf("expected number in passphrase: %q", phrase)
	}
}
