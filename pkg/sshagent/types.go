package sshagent

import (
	"fmt"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

// ApprovalMode controls when the agent prompts the user to authorize a signing request.
type ApprovalMode string

const (
	ApprovalPerApp     ApprovalMode = "per-app"
	ApprovalPerRequest ApprovalMode = "per-request"
	ApprovalOnce       ApprovalMode = "once"
	ApprovalNever      ApprovalMode = "never"
)

// ParseApprovalMode parses a string into a valid ApprovalMode.
func ParseApprovalMode(s string) (ApprovalMode, error) {
	switch ApprovalMode(strings.ToLower(strings.TrimSpace(s))) {
	case "", ApprovalPerApp:
		return ApprovalPerApp, nil
	case ApprovalPerRequest:
		return ApprovalPerRequest, nil
	case ApprovalOnce:
		return ApprovalOnce, nil
	case ApprovalNever:
		return ApprovalNever, nil
	default:
		return "", fmt.Errorf("invalid approval mode %q (expected per-app, per-request, once, or never)", s)
	}
}

// PublicKeyInfo describes an SSH public key managed by the agent without
// exposing any private key material. It can safely remain cached when locked.
type PublicKeyInfo struct {
	VaultName   string
	ItemUUID    string
	ItemTitle   string
	KeyType     string
	Fingerprint string
	Comment     string
	CreatedAt   int64
	Category    string
	Tags        []string
	PublicKey   ssh.PublicKey
	Bookmarks   []SSHBookmark
}

// LoadedKey pairs public key metadata with its in-memory ssh.Signer.
type LoadedKey struct {
	PublicKeyInfo
	Signer   ssh.Signer
	zeroFunc func()
}

// PeerInfo describes the local OS process connected to the agent socket/pipe,
// resolved strictly from kernel peer credentials (never client-supplied).
type PeerInfo struct {
	PID          int
	UID          uint32
	GID          uint32
	ExePath      string
	AppName      string
	AppPath      string
	AppStartTime int64
	ProcessChain []string
	StartTime    int64
	Verified     bool
}

// Summary returns a concise human-readable caller description for approval prompts.
func (p PeerInfo) Summary() string {
	if len(p.ProcessChain) > 0 {
		return strings.Join(p.ProcessChain, " -> ")
	}
	if p.AppName != "" {
		return p.AppName
	}
	if p.ExePath != "" {
		return p.ExePath
	}
	if p.PID > 0 {
		return fmt.Sprintf("pid %d", p.PID)
	}
	return "unknown process"
}

// SessionBindHop records one verified hop from OpenSSH's session-bind@openssh.com extension.
type SessionBindHop struct {
	HostKey      ssh.PublicKey
	Fingerprint  string
	SessionID    []byte
	IsForwarding bool
}

// ApprovalRequest carries context shown to the user when authorizing a Sign request.
type ApprovalRequest struct {
	Key         PublicKeyInfo
	Peer        PeerInfo
	Forwarded   bool
	ForwardHops []SessionBindHop
}

// Prompter asks the user to approve an SSH signing request.
type Prompter interface {
	Approve(req ApprovalRequest) error
}

// UnlockFunc is invoked on demand when a Sign request arrives while the agent is locked.
// It should unlock and reload keys into the agent, returning an error if unlock fails or is denied.
type UnlockFunc func() ([]LoadedKey, error)

// LoadOptions controls which Enpass items are loaded as SSH keys.
type LoadOptions struct {
	VaultName  string
	Tags       []string
	Items      []string
	Categories []string
}

// AgentOptions configures an EnpassAgent instance.
type AgentOptions struct {
	ApprovalMode    ApprovalMode
	ApprovalTTL     time.Duration // 0 means "until-lock"
	AutoLock        time.Duration // 0 disables idle auto-lock
	CachePublicKeys bool
	Prompter        Prompter
	ReloadFunc      func() ([]LoadedKey, bool, error) // returns (keys, changed, err)
	UnlockFunc      UnlockFunc
	OnListening     func()
}
