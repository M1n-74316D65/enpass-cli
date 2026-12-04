package gen

import (
	"crypto/rand"
	"errors"
	"math/big"
	"strings"
)

const (
	lowerChars     = "abcdefghijklmnopqrstuvwxyz"
	upperChars     = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
	digitChars     = "0123456789"
	symbolChars    = "!@#$%^&*()-_=+[]{}|;:,.<>?"
	ambiguousChars = "0O1lI|"
)

// PasswordOptions configures cryptographic random password generation.
type PasswordOptions struct {
	Length      int
	Upper       bool
	Lower       bool
	Digits      bool
	Symbols     bool
	NoAmbiguous bool
}

// DefaultPasswordOptions returns strong defaults (24 chars, all classes).
func DefaultPasswordOptions() PasswordOptions {
	return PasswordOptions{
		Length:  24,
		Upper:   true,
		Lower:   true,
		Digits:  true,
		Symbols: true,
	}
}

// PassphraseOptions configures Diceware-style passphrase generation.
type PassphraseOptions struct {
	Words      int
	Separator  string
	Capitalize bool
	AddNumber  bool
}

// DefaultPassphraseOptions returns 5-word hyphenated passphrase defaults.
func DefaultPassphraseOptions() PassphraseOptions {
	return PassphraseOptions{
		Words:     5,
		Separator: "-",
	}
}

// Password generates a cryptographically random password guaranteeing at least
// one character from each enabled character class.
func Password(opts PasswordOptions) (string, error) {
	if opts.Length < 0 {
		return "", errors.New("password length must be non-negative")
	}
	if opts.Length == 0 {
		opts.Length = 24
	}
	if !opts.Upper && !opts.Lower && !opts.Digits && !opts.Symbols {
		return "", errors.New("at least one character class must be enabled")
	}

	filter := func(s string) string {
		if !opts.NoAmbiguous {
			return s
		}
		var b strings.Builder
		for _, r := range s {
			if !strings.ContainsRune(ambiguousChars, r) {
				b.WriteRune(r)
			}
		}
		return b.String()
	}

	var sets []string
	var pool strings.Builder
	if opts.Lower {
		s := filter(lowerChars)
		sets = append(sets, s)
		pool.WriteString(s)
	}
	if opts.Upper {
		s := filter(upperChars)
		sets = append(sets, s)
		pool.WriteString(s)
	}
	if opts.Digits {
		s := filter(digitChars)
		sets = append(sets, s)
		pool.WriteString(s)
	}
	if opts.Symbols {
		s := filter(symbolChars)
		sets = append(sets, s)
		pool.WriteString(s)
	}

	if opts.Length < len(sets) {
		return "", errors.New("password length is smaller than the number of enabled character classes")
	}

	out := make([]byte, 0, opts.Length)
	// Guarantee one char from every enabled class.
	for _, s := range sets {
		ch, err := randomByte(s)
		if err != nil {
			return "", err
		}
		out = append(out, ch)
	}

	all := pool.String()
	for len(out) < opts.Length {
		ch, err := randomByte(all)
		if err != nil {
			return "", err
		}
		out = append(out, ch)
	}

	// Fisher-Yates shuffle using crypto/rand.
	for i := len(out) - 1; i > 0; i-- {
		j, err := randomInt(i + 1)
		if err != nil {
			return "", err
		}
		out[i], out[j] = out[j], out[i]
	}

	return string(out), nil
}

// Passphrase generates a cryptographically random Diceware-style passphrase.
func Passphrase(opts PassphraseOptions) (string, error) {
	if opts.Words < 0 {
		return "", errors.New("passphrase word count must be non-negative")
	}
	if opts.Words == 0 {
		opts.Words = 5
	}
	if opts.Separator == "" {
		opts.Separator = "-"
	}

	words := make([]string, opts.Words)
	for i := 0; i < opts.Words; i++ {
		idx, err := randomInt(len(wordlist))
		if err != nil {
			return "", err
		}
		w := wordlist[idx]
		if opts.Capitalize && len(w) > 0 {
			w = strings.ToUpper(w[:1]) + w[1:]
		}
		words[i] = w
	}

	if opts.AddNumber {
		n, err := randomInt(100)
		if err != nil {
			return "", err
		}
		idx, err := randomInt(len(words))
		if err != nil {
			return "", err
		}
		words[idx] = words[idx] + string([]byte{'0' + byte(n/10), '0' + byte(n%10)})
	}

	return strings.Join(words, opts.Separator), nil
}

func randomByte(alphabet string) (byte, error) {
	n, err := randomInt(len(alphabet))
	if err != nil {
		return 0, err
	}
	return alphabet[n], nil
}

func randomInt(max int) (int, error) {
	v, err := rand.Int(rand.Reader, big.NewInt(int64(max)))
	if err != nil {
		return 0, err
	}
	return int(v.Int64()), nil
}
