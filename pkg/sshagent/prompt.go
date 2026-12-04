package sshagent

import (
	"fmt"
	"strings"
)

func sanitizePromptField(s string) string {
	s = strings.ToValidUTF8(s, "")
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if r <= 0x1f || r == 0x7f {
			if r == '\t' || r == '\n' || r == '\r' {
				b.WriteByte(' ')
			}
			continue
		}
		// Strip Unicode BiDi directional formatting/override characters.
		if (r >= 0x202a && r <= 0x202e) || (r >= 0x2066 && r <= 0x2069) || r == 0x200e || r == 0x200f || r == 0x061c {
			continue
		}
		b.WriteRune(r)
	}
	return strings.TrimSpace(b.String())
}

func formatApprovalMessage(req ApprovalRequest) string {
	keyLabel := sanitizePromptField(req.Key.Comment)
	if keyLabel == "" {
		keyLabel = sanitizePromptField(req.Key.ItemTitle)
	}
	fp := sanitizePromptField(req.Key.Fingerprint)
	if keyLabel == "" {
		keyLabel = fp
	}

	if req.Forwarded {
		hostDesc := "remote host"
		if len(req.ForwardHops) > 0 {
			hops := make([]string, 0, len(req.ForwardHops))
			for _, h := range req.ForwardHops {
				if hfp := sanitizePromptField(h.Fingerprint); hfp != "" {
					hops = append(hops, hfp)
				}
			}
			if len(hops) > 0 {
				hostDesc = strings.Join(hops, " -> ")
			}
		}
		return fmt.Sprintf("Allow forwarded SSH request via %s to use key %q (%s)?", hostDesc, keyLabel, fp)
	}

	return fmt.Sprintf("Allow %s to use SSH key %q (%s)?", sanitizePromptField(req.Peer.Summary()), keyLabel, fp)
}
