package sshagent

import (
	"errors"
	"strings"
)

func escapeAssuan(s string) string {
	s = strings.ToValidUTF8(s, "")
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		switch r {
		case '%':
			b.WriteString("%25")
		case '\r':
			b.WriteString("%0D")
		case '\n':
			b.WriteString("%0A")
		default:
			if r < 0x20 || r == 0x7f {
				continue
			}
			b.WriteRune(r)
		}
	}
	return b.String()
}

// parsePinentryConfirmResponse validates Assuan status lines from pinentry.
// Expected command sequence: greeting, SETTITLE, SETDESC, SETOK, SETCANCEL, CONFIRM[, BYE].
func parsePinentryConfirmResponse(stdout string) error {
	normalized := strings.ReplaceAll(stdout, "\r\n", "\n")
	lines := strings.Split(normalized, "\n")
	var statuses []string
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		// Ignore Assuan comments and informational/data lines.
		if strings.HasPrefix(line, "#") || strings.HasPrefix(line, "S ") || strings.HasPrefix(line, "D ") || strings.HasPrefix(line, "INQUIRE") {
			continue
		}
		if strings.HasPrefix(line, "ERR") {
			return errors.New("request denied via pinentry")
		}
		if line == "OK" || strings.HasPrefix(line, "OK ") {
			statuses = append(statuses, line)
			continue
		}
		return errors.New("unexpected pinentry response")
	}
	// Must include greeting + 4 SET* + CONFIRM = at least 6 OK statuses.
	if len(statuses) < 6 {
		return errors.New("pinentry did not confirm request")
	}
	return nil
}
