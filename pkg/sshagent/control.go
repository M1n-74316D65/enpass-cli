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

// StatusKeySummary is a public-only key summary returned by `ssh-status`.
type StatusKeySummary struct {
	Vault       string   `json:"vault,omitempty"`
	Title       string   `json:"title"`
	KeyType     string   `json:"key_type"`
	Fingerprint string   `json:"fingerprint"`
	Tags        []string `json:"tags,omitempty"`
}

// ControlRequest is sent to the agent admin control socket.
type ControlRequest struct {
	Action string `json:"action"` // "status" | "lock" | "reload"
}

// ControlResponse is returned by the agent admin control socket.
type ControlResponse struct {
	OK           bool               `json:"ok"`
	Error        string             `json:"error,omitempty"`
	Locked       bool               `json:"locked"`
	ApprovalMode ApprovalMode       `json:"approval_mode,omitempty"`
	AutoLock     string             `json:"auto_lock,omitempty"`
	Uptime       string             `json:"uptime,omitempty"`
	KeyCount     int                `json:"key_count"`
	Keys         []StatusKeySummary `json:"keys,omitempty"`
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

// Status returns a point-in-time snapshot of the agent's status and audit log.
func (a *EnpassAgent) Status() ControlResponse {
	a.mu.RLock()
	defer a.mu.RUnlock()

	var summaries []StatusKeySummary
	if a.locked {
		if a.cachePublicKeys {
			for _, k := range a.pubCache {
				summaries = append(summaries, StatusKeySummary{
					Vault:       k.VaultName,
					Title:       k.ItemTitle,
					KeyType:     k.KeyType,
					Fingerprint: k.Fingerprint,
					Tags:        k.Tags,
				})
			}
		}
	} else {
		for _, k := range a.keys {
			summaries = append(summaries, StatusKeySummary{
				Vault:       k.VaultName,
				Title:       k.ItemTitle,
				KeyType:     k.KeyType,
				Fingerprint: k.Fingerprint,
				Tags:        k.Tags,
			})
		}
	}

	events := make([]AuditEntry, len(a.audit))
	copy(events, a.audit)

	return ControlResponse{
		OK:           true,
		Locked:       a.locked,
		ApprovalMode: a.policy.mode,
		AutoLock:     a.autoLock.String(),
		Uptime:       time.Since(a.startedAt).Round(time.Second).String(),
		KeyCount:     len(summaries),
		Keys:         summaries,
		RecentEvents: events,
	}
}

func (a *EnpassAgent) recordAudit(entry AuditEntry) {
	a.mu.Lock()
	defer a.mu.Unlock()
	const maxAudit = 20
	a.audit = append(a.audit, entry)
	if len(a.audit) > maxAudit {
		a.audit = a.audit[len(a.audit)-maxAudit:]
	}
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
			default:
				resp = ControlResponse{OK: false, Error: fmt.Sprintf("unknown action %q", req.Action)}
			}
			_ = json.NewEncoder(c).Encode(resp)
		}(conn)
	}
}

// SendControlCommand sends a single admin command to a running ssh-agent control endpoint.
func SendControlCommand(ctlPath, action string) (ControlResponse, error) {
	conn, err := dialControl(ctlPath)
	if err != nil {
		return ControlResponse{}, fmt.Errorf("could not connect to ssh-agent control socket %q: %w", ctlPath, err)
	}
	defer conn.Close()

	timeout := 5 * time.Second
	if strings.EqualFold(strings.TrimSpace(action), "reload") {
		timeout = 2 * time.Minute
	}
	_ = conn.SetDeadline(time.Now().Add(timeout))

	if err := json.NewEncoder(conn).Encode(ControlRequest{Action: action}); err != nil {
		return ControlResponse{}, err
	}
	var resp ControlResponse
	if err := json.NewDecoder(io.LimitReader(conn, 1<<20)).Decode(&resp); err != nil {
		return ControlResponse{}, err
	}
	return resp, nil
}
