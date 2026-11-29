package daemon

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

type storedKey struct {
	dbKey      []byte
	unlockedAt time.Time
	expiresAt  time.Time // zero means no expiry
}

// Server holds unlocked Enpass DB keys in memory with per-vault TTL expiry,
// eliminating repeated PBKDF2 derivation across CLI invocations.
type Server struct {
	mu      sync.Mutex
	entries map[string]*storedKey
	cancel  context.CancelFunc
}

// NewServer creates a new session Server.
func NewServer() *Server {
	return &Server{
		entries: make(map[string]*storedKey),
	}
}

func normalizeVaultKey(p string) string {
	if p == "" {
		return ""
	}
	if resolved, err := filepath.EvalSymlinks(p); err == nil {
		p = resolved
	}
	if abs, err := filepath.Abs(p); err == nil {
		p = abs
	}
	return filepath.Clean(p)
}

func (s *Server) wipeEntryLocked(key string) {
	if e, ok := s.entries[key]; ok {
		clear(e.dbKey)
		delete(s.entries, key)
	}
}

// LockAll wipes all cached DB keys from memory.
func (s *Server) LockAll() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for k := range s.entries {
		s.wipeEntryLocked(k)
	}
}

func (s *Server) pruneExpiredLocked(now time.Time) {
	for k, e := range s.entries {
		if !e.expiresAt.IsZero() && now.After(e.expiresAt) {
			s.wipeEntryLocked(k)
		}
	}
}

// Serve runs the session daemon on socketPath until ctx is canceled or "stop" is requested.
func (s *Server) Serve(ctx context.Context, socketPath string) error {
	if socketPath == "" {
		socketPath = DefaultSocketPath()
	}
	ctx, cancel := context.WithCancel(ctx)
	s.mu.Lock()
	s.cancel = cancel
	s.mu.Unlock()
	defer cancel()

	ln, cleanup, err := listenSession(socketPath)
	if err != nil {
		return err
	}
	defer func() {
		cleanup()
		s.LockAll()
	}()

	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()

	// Periodic expiry sweeper so keys don't linger in RAM after TTL.
	go func() {
		t := time.NewTicker(15 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case now := <-t.C:
				s.mu.Lock()
				s.pruneExpiredLocked(now)
				s.mu.Unlock()
			}
		}
	}()

	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return nil
			}
			continue
		}
		go s.handleConn(conn)
	}
}

func (s *Server) handleConn(conn net.Conn) {
	defer conn.Close()
	if !verifySessionPeer(conn) {
		return
	}
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

	var req Request
	if err := json.NewDecoder(conn).Decode(&req); err != nil {
		_ = json.NewEncoder(conn).Encode(Response{OK: false, Error: "invalid request"})
		return
	}

	resp := s.dispatch(req)
	_ = json.NewEncoder(conn).Encode(resp)
}

func (s *Server) dispatch(req Request) Response {
	now := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()

	s.pruneExpiredLocked(now)

	switch strings.ToLower(strings.TrimSpace(req.Action)) {
	case "put":
		vk := normalizeVaultKey(req.VaultPath)
		if vk == "" || req.DBKeyHex == "" {
			return Response{OK: false, Error: "vault_path and db_key_hex are required"}
		}
		raw, err := hex.DecodeString(req.DBKeyHex)
		if err != nil || len(raw) == 0 {
			return Response{OK: false, Error: "invalid db_key_hex"}
		}
		s.wipeEntryLocked(vk)
		var exp time.Time
		if req.TTLSec > 0 {
			exp = now.Add(time.Duration(req.TTLSec) * time.Second)
		}
		s.entries[vk] = &storedKey{
			dbKey:      raw,
			unlockedAt: now,
			expiresAt:  exp,
		}
		return Response{OK: true}

	case "get":
		vk := normalizeVaultKey(req.VaultPath)
		e, ok := s.entries[vk]
		if !ok {
			return Response{OK: false, Error: "vault is locked"}
		}
		return Response{OK: true, DBKeyHex: hex.EncodeToString(e.dbKey)}

	case "lock":
		if req.VaultPath != "" {
			s.wipeEntryLocked(normalizeVaultKey(req.VaultPath))
		} else {
			for k := range s.entries {
				s.wipeEntryLocked(k)
			}
		}
		return Response{OK: true}

	case "status":
		out := make([]VaultSessionStatus, 0, len(s.entries))
		for k, e := range s.entries {
			st := VaultSessionStatus{
				VaultPath:  k,
				UnlockedAt: e.unlockedAt,
				ExpiresAt:  e.expiresAt,
			}
			if !e.expiresAt.IsZero() {
				rem := time.Until(e.expiresAt)
				if rem < 0 {
					rem = 0
				}
				st.RemainingMS = rem.Milliseconds()
			}
			out = append(out, st)
		}
		return Response{OK: true, Vaults: out}

	case "stop":
		for k := range s.entries {
			s.wipeEntryLocked(k)
		}
		if s.cancel != nil {
			s.cancel()
		}
		return Response{OK: true}

	default:
		return Response{OK: false, Error: fmt.Sprintf("unknown action %q", req.Action)}
	}
}
