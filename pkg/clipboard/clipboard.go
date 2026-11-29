package clipboard

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"os/exec"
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

// ScheduleClear launches a detached helper process (`enpass-cli _clear-clipboard`)
// that waits for `after` and clears the clipboard only if its SHA-256 still matches
// the copied secret. The secret itself is never placed on process arguments or env.
func ScheduleClear(secret string, after time.Duration) error {
	if after <= 0 || secret == "" {
		return nil
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	args := []string{
		"_clear-clipboard",
		"-delay=" + after.String(),
		"-hash=" + HashText(secret),
	}
	if Primary {
		args = append(args, "-primary")
	}
	cmd := exec.Command(exe, args...)
	cmd.Stdin = nil
	cmd.Stdout = nil
	cmd.Stderr = nil
	detachProcess(cmd)
	return cmd.Start()
}
