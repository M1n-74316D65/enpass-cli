package sshagent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

// AuditEntry records one SSH signing decision for `ssh-status`.
type AuditEntry struct {
	Timestamp time.Time `json:"timestamp"`
	KeyTitle  string    `json:"key_title"`
	KeyFP     string    `json:"fingerprint"`
	Caller    string    `json:"caller"`
	Forwarded bool      `json:"forwarded,omitempty"`
	Allowed   bool      `json:"allowed"`
	Reason    string    `json:"reason,omitempty"`
}

// StatusBookmarkSummary describes one host bookmark in control status output.
type StatusBookmarkSummary struct {
	Aliases  []string `json:"aliases"`
	HostName string   `json:"hostname,omitempty"`
	User     string   `json:"user,omitempty"`
	Port     int      `json:"port,omitempty"`
}

// StatusKeySummary is a public-only key summary returned by `ssh-status` and `ssh-ui`.
type StatusKeySummary struct {
	Vault       string                  `json:"vault,omitempty"`
	ItemUUID    string                  `json:"item_uuid,omitempty"`
	Title       string                  `json:"title"`
	Category    string                  `json:"category,omitempty"`
	KeyType     string                  `json:"key_type"`
	Fingerprint string                  `json:"fingerprint"`
	Comment     string                  `json:"comment,omitempty"`
	PublicKey   string                  `json:"public_key,omitempty"`
	Tags        []string                `json:"tags,omitempty"`
	Bookmarks   []StatusBookmarkSummary `json:"bookmarks,omitempty"`
}

// ControlRequest is sent to the agent admin control socket.
type ControlRequest struct {
	Action      string `json:"action"` // "status" | "lock" | "reload" | "clear-approvals" | "revoke-approval"
	Fingerprint string `json:"fingerprint,omitempty"`
	Scope       string `json:"scope,omitempty"`
}

// ControlResponse is returned by the agent admin control socket.
type ControlResponse struct {
	OK           bool               `json:"ok"`
	Error        string             `json:"error,omitempty"`
	Locked       bool               `json:"locked"`
	ApprovalMode ApprovalMode       `json:"approval_mode,omitempty"`
	AutoLock     string             `json:"auto_lock,omitempty"`
	AutoLockIn   int64              `json:"auto_lock_in,omitempty"`
	Uptime       string             `json:"uptime,omitempty"`
	EventSeq     uint64             `json:"event_seq,omitempty"`
	KeyCount     int                `json:"key_count"`
	Keys         []StatusKeySummary `json:"keys,omitempty"`
	Approvals    []ApprovalSummary  `json:"approvals,omitempty"`
	RecentEvents []AuditEntry       `json:"recent_events,omitempty"`
}

// ControlSocketPath derives the sibling admin control socket path from the SSH agent socket path.
func ControlSocketPath(agentSocketPath string) string {
	if runtime.GOOS == "windows" {
		if agentSocketPath != "" && !strings.EqualFold(agentSocketPath, `\\.\pipe\openssh-ssh-agent`) {
			return agentSocketPath + "-ctl"
		}
		return `\\.\pipe\enpass-cli-agent-ctl`
	}
	if agentSocketPath == "" {
		agentSocketPath = DefaultSocketPath()
	}
	dir := filepath.Dir(agentSocketPath)
	base := strings.TrimSuffix(filepath.Base(agentSocketPath), filepath.Ext(agentSocketPath))
	return filepath.Join(dir, base+"-ctl.sock")
}

func toStatusKeySummary(info PublicKeyInfo) StatusKeySummary {
	var pubStr string
	if info.PublicKey != nil {
		pubStr = strings.TrimSpace(string(ssh.MarshalAuthorizedKey(info.PublicKey)))
	}
	var bms []StatusBookmarkSummary
	for _, bm := range info.Bookmarks {
		bms = append(bms, StatusBookmarkSummary{
			Aliases:  append([]string(nil), bm.Aliases...),
			HostName: bm.HostName,
			User:     bm.User,
			Port:     bm.Port,
		})
	}
	return StatusKeySummary{
		Vault:       info.VaultName,
		ItemUUID:    info.ItemUUID,
		Title:       info.ItemTitle,
		Category:    info.Category,
		KeyType:     info.KeyType,
		Fingerprint: info.Fingerprint,
		Comment:     info.Comment,
		PublicKey:   pubStr,
		Tags:        append([]string(nil), info.Tags...),
		Bookmarks:   bms,
	}
}

// Status returns a point-in-time snapshot of the agent's status, cached approvals, and audit log.
func (a *EnpassAgent) Status() ControlResponse {
	a.mu.RLock()
	var summaries []StatusKeySummary
	titleByFP := make(map[string]string)
	if a.locked {
		if a.cachePublicKeys {
			for _, k := range a.pubCache {
				summaries = append(summaries, toStatusKeySummary(k))
				titleByFP[k.Fingerprint] = k.ItemTitle
			}
		}
	} else {
		for _, k := range a.keys {
			summaries = append(summaries, toStatusKeySummary(k.PublicKeyInfo))
			titleByFP[k.Fingerprint] = k.ItemTitle
		}
	}

	events := make([]AuditEntry, len(a.audit))
	copy(events, a.audit)

	locked := a.locked
	mode := a.policy.mode
	autoLockStr := a.autoLock.String()
	var autoLockIn int64
	if !a.locked && a.autoLock > 0 {
		if rem := a.autoLock - time.Since(a.lastActivity); rem > 0 {
			autoLockIn = int64(rem.Round(time.Second).Seconds())
		}
	}
	uptime := time.Since(a.startedAt).Round(time.Second).String()
	seq := a.eventSeq
	// Release a.mu before acquiring policy.cacheMu to maintain strict lock ordering.
	a.mu.RUnlock()

	approvals := a.policy.Snapshot()
	for i := range approvals {
		if t, ok := titleByFP[approvals[i].Fingerprint]; ok {
			approvals[i].KeyTitle = t
		}
	}

	return ControlResponse{
		OK:           true,
		Locked:       locked,
		ApprovalMode: mode,
		AutoLock:     autoLockStr,
		AutoLockIn:   autoLockIn,
		Uptime:       uptime,
		EventSeq:     seq,
		KeyCount:     len(summaries),
		Keys:         summaries,
		Approvals:    approvals,
		RecentEvents: events,
	}
}

func (a *EnpassAgent) recordAudit(entry AuditEntry) {
	a.mu.Lock()
	defer a.mu.Unlock()
	const maxAudit = 100
	a.eventSeq++
	a.audit = append(a.audit, entry)
	if len(a.audit) > maxAudit {
		a.audit = a.audit[len(a.audit)-maxAudit:]
	}
}

// ClearApprovals removes all cached policy approvals without locking the agent.
func (a *EnpassAgent) ClearApprovals() {
	a.policy.Clear()
	a.mu.Lock()
	a.eventSeq++
	a.mu.Unlock()
}

// RevokeApproval removes a single cached approval identified by key fingerprint and raw scope.
func (a *EnpassAgent) RevokeApproval(fingerprint, scope string) bool {
	if !a.policy.Revoke(fingerprint, scope) {
		return false
	}
	a.mu.Lock()
	a.eventSeq++
	a.mu.Unlock()
	return true
}

// ForceReload triggers an immediate reload from the configured reload/unlock callbacks.
func (a *EnpassAgent) ForceReload() error {
	a.mu.RLock()
	unlock := a.unlockFunc
	a.mu.RUnlock()
	if unlock == nil {
		return errors.New("reload is not configured")
	}
	a.unlockMu.Lock()
	defer a.unlockMu.Unlock()
	keys, err := unlock()
	if err != nil {
		return err
	}
	a.SetKeys(keys)
	return nil
}

// ServeControl serves JSON admin commands (status, lock, reload) on ln until ctx is canceled.
func ServeControl(ctx context.Context, backend *EnpassAgent, ln net.Listener) error {
	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()

	sem := make(chan struct{}, 16)
	backoff := 5 * time.Millisecond

	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return nil
			}
			select {
			case <-ctx.Done():
				return nil
			case <-time.After(backoff):
			}
			if backoff < 100*time.Millisecond {
				backoff *= 2
			}
			continue
		}
		backoff = 5 * time.Millisecond

		select {
		case sem <- struct{}{}:
		case <-ctx.Done():
			_ = conn.Close()
			return nil
		}

		go func(c net.Conn) {
			defer func() {
				<-sem
				_ = c.Close()
			}()
			if !verifyControlPeer(c) {
				return
			}
			_ = c.SetDeadline(time.Now().Add(5 * time.Second))
			var req ControlRequest
			if err := json.NewDecoder(io.LimitReader(c, 4096)).Decode(&req); err != nil {
				_ = json.NewEncoder(c).Encode(ControlResponse{OK: false, Error: "invalid request"})
				return
			}
			action := strings.ToLower(strings.TrimSpace(req.Action))
			var resp ControlResponse
			switch action {
			case "status":
				resp = backend.Status()
			case "lock":
				backend.LockAgent()
				resp = backend.Status()
			case "reload":
				// Interactive unlock (e.g. Touch ID or password prompt) may take > 5s.
				_ = c.SetDeadline(time.Now().Add(2 * time.Minute))
				if err := backend.ForceReload(); err != nil {
					resp = ControlResponse{OK: false, Error: err.Error()}
				} else {
					resp = backend.Status()
				}
			case "clear-approvals":
				backend.ClearApprovals()
				resp = backend.Status()
			case "revoke-approval":
				if strings.TrimSpace(req.Fingerprint) == "" || strings.TrimSpace(req.Scope) == "" {
					resp = ControlResponse{OK: false, Error: "fingerprint and scope are required"}
				} else if !backend.RevokeApproval(req.Fingerprint, req.Scope) {
					resp = ControlResponse{OK: false, Error: "approval not found"}
				} else {
					resp = backend.Status()
				}
			default:
				resp = ControlResponse{OK: false, Error: fmt.Sprintf("unknown action %q", req.Action)}
			}
			_ = json.NewEncoder(c).Encode(resp)
		}(conn)
	}
}

// SendControlCommand sends a single admin action to a running ssh-agent control endpoint.
func SendControlCommand(ctlPath, action string) (ControlResponse, error) {
	return SendControlRequest(ctlPath, ControlRequest{Action: action})
}

// SendControlRequest sends a structured admin request to a running ssh-agent control endpoint.
func SendControlRequest(ctlPath string, req ControlRequest) (ControlResponse, error) {
	conn, err := dialControl(ctlPath)
	if err != nil {
		return ControlResponse{}, fmt.Errorf("could not connect to ssh-agent control socket %q: %w", ctlPath, err)
	}
	defer conn.Close()

	timeout := 5 * time.Second
	if strings.EqualFold(strings.TrimSpace(req.Action), "reload") {
		timeout = 2 * time.Minute
	}
	_ = conn.SetDeadline(time.Now().Add(timeout))

	if err := json.NewEncoder(conn).Encode(req); err != nil {
		return ControlResponse{}, err
	}
	var resp ControlResponse
	if err := json.NewDecoder(io.LimitReader(conn, 1<<20)).Decode(&resp); err != nil {
		return ControlResponse{}, err
	}
	return resp, nil
}
