package clipboard

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"os/exec"
	"strings"
	"time"
)

var (
	// Primary selects X11/Wayland primary selection when supported.
	Primary bool
)

// WriteAll writes text to the system clipboard (falling back to OSC 52 on headless SSH terminals).
func WriteAll(text string) error {
	return writeAll(text, false)
}

// WriteSensitive writes a secret to the clipboard, hinting clipboard managers
// to exclude it from persistent history when the OS backend supports it.
func WriteSensitive(text string) error {
	return writeAll(text, true)
}

// ReadAll reads the current text from the system clipboard.
func ReadAll() (string, error) {
	return readAll()
}

// HashText returns the lowercase hex SHA-256 digest of text.
func HashText(text string) string {
	sum := sha256.Sum256([]byte(text))
	return hex.EncodeToString(sum[:])
}

// ClearIfMatches overwrites the clipboard with an empty string only if its
// current content hashes to expectedSHA256.
func ClearIfMatches(expectedSHA256 string) (bool, error) {
	if expectedSHA256 == "" {
		return false, nil
	}
	current, err := ReadAll()
	if err != nil {
		return false, err
	}
	if HashText(current) != expectedSHA256 {
		return false, nil
	}
	if err := WriteAll(""); err != nil {
		return false, err
	}
	return true, nil
}

// ClearIfMatchesSalted overwrites the clipboard with an empty string only if
// HMAC-SHA256(salt, current) matches expectedMAC.
func ClearIfMatchesSalted(saltHex, macHex string) (bool, error) {
	salt, err := hex.DecodeString(strings.TrimSpace(saltHex))
	if err != nil || len(salt) == 0 {
		return false, nil
	}
	expectedMAC, err := hex.DecodeString(strings.TrimSpace(macHex))
	if err != nil || len(expectedMAC) == 0 {
		return false, nil
	}
	current, err := ReadAll()
	if err != nil {
		return false, err
	}
	mac := hmac.New(sha256.New, salt)
	mac.Write([]byte(current))
	if !hmac.Equal(mac.Sum(nil), expectedMAC) {
		return false, nil
	}
	if err := WriteAll(""); err != nil {
		return false, err
	}
	return true, nil
}

// ScheduleClear launches a detached helper process (`enpass-cli _clear-clipboard`)
// that waits for `after` and clears the clipboard only if its salted HMAC still
// matches the copied secret. Neither the secret nor its hash is placed in argv/env.
func ScheduleClear(secret string, after time.Duration) error {
	if after <= 0 || secret == "" {
		return nil
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return err
	}
	mac := hmac.New(sha256.New, salt)
	mac.Write([]byte(secret))
	payload := hex.EncodeToString(salt) + ":" + hex.EncodeToString(mac.Sum(nil)) + "\n"

	args := []string{
		"_clear-clipboard",
		"-delay=" + after.String(),
	}
	if Primary {
		args = append(args, "-primary")
	}
	cmd := exec.Command(exe, args...)
	cmd.Stdin = strings.NewReader(payload)
	cmd.Stdout = nil
	cmd.Stderr = nil
	detachProcess(cmd)
	if err := cmd.Start(); err != nil {
		return err
	}
	go func() { _ = cmd.Wait() }()
	return nil
}
