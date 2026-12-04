package daemon

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const (
	maxServerRequestBytes = 64 * 1024
	maxDBKeyRawBytes      = 256
	maxSessionEntries     = 128
	maxTTLSeconds         = 365 * 24 * 3600
	maxConcurrentConns    = 32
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
	now     func() time.Time
}

// NewServer creates a new session Server.
func NewServer() *Server {
	return &Server{
		entries: make(map[string]*storedKey),
		now:     time.Now,
	}
}

func (s *Server) currentTime() time.Time {
	if s.now != nil {
		return s.now()
	}
	return time.Now()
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
		if !e.expiresAt.IsZero() && !now.Before(e.expiresAt) {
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

	var wg sync.WaitGroup
	defer func() {
		wg.Wait()
		cleanup()
		s.LockAll()
	}()

	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()

	// Periodic expiry sweeper so keys don't linger in RAM after TTL.
	wg.Add(1)
	go func() {
		defer wg.Done()
		t := time.NewTicker(15 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				s.mu.Lock()
				s.pruneExpiredLocked(s.currentTime())
				s.mu.Unlock()
			}
		}
	}()

	sem := make(chan struct{}, maxConcurrentConns)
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

		wg.Add(1)
		go func(c net.Conn) {
			defer wg.Done()
			defer func() { <-sem }()
			s.handleConn(c)
		}(conn)
	}
}

func (s *Server) handleConn(conn net.Conn) {
	defer conn.Close()
	if !verifySessionPeer(conn) {
		return
	}
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

	var req Request
	if err := json.NewDecoder(io.LimitReader(conn, maxServerRequestBytes)).Decode(&req); err != nil {
		_ = json.NewEncoder(conn).Encode(Response{OK: false, Error: "invalid request"})
		return
	}

	resp, shouldStop := s.dispatch(req)
	_ = json.NewEncoder(conn).Encode(resp)
	if shouldStop {
		s.mu.Lock()
		cancel := s.cancel
		s.mu.Unlock()
		if cancel != nil {
			cancel()
		}
	}
}

func (s *Server) dispatch(req Request) (Response, bool) {
	now := s.currentTime()
	s.mu.Lock()
	defer s.mu.Unlock()

	s.pruneExpiredLocked(now)

	switch strings.ToLower(strings.TrimSpace(req.Action)) {
	case "put":
		vk := normalizeVaultKey(req.VaultPath)
		if vk == "" || req.DBKeyHex == "" {
			return Response{OK: false, Error: "vault_path and db_key_hex are required"}, false
		}
		if req.TTLSec < 0 || req.TTLSec > maxTTLSeconds {
			return Response{OK: false, Error: "ttl_sec out of allowed range"}, false
		}
		raw, err := hex.DecodeString(req.DBKeyHex)
		if err != nil || len(raw) == 0 || len(raw) > maxDBKeyRawBytes {
			clear(raw)
			return Response{OK: false, Error: "invalid db_key_hex"}, false
		}
		if _, exists := s.entries[vk]; !exists && len(s.entries) >= maxSessionEntries {
			clear(raw)
			return Response{OK: false, Error: "maximum cached vaults exceeded"}, false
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
		return Response{OK: true}, false

	case "get":
		vk := normalizeVaultKey(req.VaultPath)
		e, ok := s.entries[vk]
		if !ok {
			return Response{OK: false, Error: "vault is locked"}, false
		}
		return Response{OK: true, DBKeyHex: hex.EncodeToString(e.dbKey)}, false

	case "lock":
		if req.VaultPath != "" {
			s.wipeEntryLocked(normalizeVaultKey(req.VaultPath))
		} else {
			for k := range s.entries {
				s.wipeEntryLocked(k)
			}
		}
		return Response{OK: true}, false

	case "status":
		out := make([]VaultSessionStatus, 0, len(s.entries))
		for k, e := range s.entries {
			st := VaultSessionStatus{
				VaultPath:  k,
				UnlockedAt: e.unlockedAt,
				ExpiresAt:  e.expiresAt,
			}
			if !e.expiresAt.IsZero() {
				rem := e.expiresAt.Sub(now)
				if rem < 0 {
					rem = 0
				}
				st.RemainingMS = rem.Milliseconds()
			}
			out = append(out, st)
		}
		return Response{OK: true, Vaults: out}, false

	case "stop":
		for k := range s.entries {
			s.wipeEntryLocked(k)
		}
		return Response{OK: true}, true

	default:
		return Response{OK: false, Error: fmt.Sprintf("unknown action %q", req.Action)}, false
	}
}
