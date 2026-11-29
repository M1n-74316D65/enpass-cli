package sshagent

import (
	"fmt"

	"golang.org/x/crypto/ssh"
)

const (
	// OpenSSH agent extension names (PROTOCOL.agent section 4.7).
	extQuery       = "query"
	extSessionBind = "session-bind@openssh.com"

	// SSH_AGENT_SUCCESS message type byte.
	agentSuccessByte = 6
)

type sessionBindWire struct {
	HostKey      []byte
	SessionID    []byte
	Signature    []byte
	IsForwarding bool
}

// ParseAndVerifySessionBind parses an OpenSSH session-bind@openssh.com payload
// and cryptographically verifies that HostKey signed SessionID.
func ParseAndVerifySessionBind(contents []byte) (SessionBindHop, error) {
	var msg sessionBindWire
	if err := ssh.Unmarshal(contents, &msg); err != nil {
		return SessionBindHop{}, fmt.Errorf("invalid session-bind payload: %w", err)
	}
	if len(msg.HostKey) == 0 || len(msg.SessionID) == 0 || len(msg.Signature) == 0 {
		return SessionBindHop{}, fmt.Errorf("incomplete session-bind payload")
	}

	hostKey, err := ssh.ParsePublicKey(msg.HostKey)
	if err != nil {
		return SessionBindHop{}, fmt.Errorf("invalid session-bind host key: %w", err)
	}

	var sig ssh.Signature
	if err := ssh.Unmarshal(msg.Signature, &sig); err != nil {
		return SessionBindHop{}, fmt.Errorf("invalid session-bind signature: %w", err)
	}

	if err := hostKey.Verify(msg.SessionID, &sig); err != nil {
		return SessionBindHop{}, fmt.Errorf("session-bind signature verification failed: %w", err)
	}

	sessionID := make([]byte, len(msg.SessionID))
	copy(sessionID, msg.SessionID)

	return SessionBindHop{
		HostKey:      hostKey,
		Fingerprint:  ssh.FingerprintSHA256(hostKey),
		SessionID:    sessionID,
		IsForwarding: msg.IsForwarding,
	}, nil
}

// BuildQueryExtensionReply encodes the OpenSSH PROTOCOL.agent "query" response:
//
//	byte   SSH_AGENT_SUCCESS (6)
//	string "query"
//	string <supported-extension-1> ...
func BuildQueryExtensionReply(supported []string) []byte {
	type queryHeader struct {
		Type byte
		Name string
	}
	out := ssh.Marshal(queryHeader{
		Type: agentSuccessByte,
		Name: extQuery,
	})
	for _, ext := range supported {
		out = append(out, ssh.Marshal(struct{ S string }{S: ext})...)
	}
	return out
}
