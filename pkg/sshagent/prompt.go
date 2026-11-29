package sshagent

import "fmt"

func formatApprovalMessage(req ApprovalRequest) string {
	keyLabel := req.Key.Comment
	if keyLabel == "" {
		keyLabel = req.Key.ItemTitle
	}
	if keyLabel == "" {
		keyLabel = req.Key.Fingerprint
	}

	if req.Forwarded {
		hostDesc := "remote host"
		if len(req.ForwardHops) > 0 {
			last := req.ForwardHops[len(req.ForwardHops)-1]
			hostDesc = last.Fingerprint
		}
		return fmt.Sprintf("Allow forwarded SSH request via %s to use key %q (%s)?", hostDesc, keyLabel, req.Key.Fingerprint)
	}

	return fmt.Sprintf("Allow %s to use SSH key %q (%s)?", req.Peer.Summary(), keyLabel, req.Key.Fingerprint)
}
