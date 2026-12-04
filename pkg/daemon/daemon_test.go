package daemon

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestSessionDaemon_Put_Get_Status_Lock_TTL(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix socket test")
	}

	sockDir, err := os.MkdirTemp("/tmp", "ep-daemon-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	sock := filepath.Join(sockDir, "session.sock")

	var fakeNow atomic.Int64
	fakeNow.Store(time.Now().UnixNano())

	srv := NewServer()
	srv.now = func() time.Time { return time.Unix(0, fakeNow.Load()) }
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	errCh := make(chan error, 1)
	go func() {
		errCh <- srv.Serve(ctx, sock)
	}()

	client := NewClient(sock)
	for i := 0; i < 40; i++ {
		if client.Ping() {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if !client.Ping() {
		t.Fatal("daemon did not become reachable")
	}

	vaultDir := t.TempDir()
	dbKey := []byte("0123456789abcdef0123456789abcdef")

	if err := client.PutDBKey(vaultDir, dbKey, 10*time.Minute); err != nil {
		t.Fatalf("PutDBKey: %v", err)
	}

	got, ok := client.GetDBKey(vaultDir)
	if !ok || !bytes.Equal(got, dbKey) {
		t.Fatalf("GetDBKey mismatch: ok=%v got=%x", ok, got)
	}

	vaults, err := client.Status()
	if err != nil || len(vaults) != 1 {
		t.Fatalf("Status: %+v, err=%v", vaults, err)
	}

	if err := client.Lock(""); err != nil {
		t.Fatalf("Lock: %v", err)
	}
	if _, ok := client.GetDBKey(vaultDir); ok {
		t.Fatal("expected key to be wiped after Lock")
	}

	// Sub-second positive TTL must round up to 1s (never infinite) and expire deterministically.
	if err := client.PutDBKey(vaultDir, dbKey, 500*time.Millisecond); err != nil {
		t.Fatalf("PutDBKey sub-second TTL: %v", err)
	}
	fakeNow.Add(int64(2 * time.Second))
	if _, ok := client.GetDBKey(vaultDir); ok {
		t.Fatal("expected key with sub-second TTL to expire")
	}

	// Negative TTL must be rejected by client and server.
	if err := client.PutDBKey(vaultDir, dbKey, -5*time.Second); err == nil {
		t.Fatal("expected client PutDBKey with negative TTL to fail")
	}
	if resp, err := client.call(Request{Action: "put", VaultPath: vaultDir, DBKeyHex: "abcd", TTLSec: -1}); err != nil || resp.OK {
		t.Fatalf("expected server to reject negative TTL, got resp=%+v err=%v", resp, err)
	}

	// Oversized DBKeyHex must be rejected.
	if resp, err := client.call(Request{Action: "put", VaultPath: vaultDir, DBKeyHex: strings.Repeat("aa", 300)}); err != nil || resp.OK {
		t.Fatalf("expected server to reject oversized db_key_hex, got resp=%+v err=%v", resp, err)
	}

	if err := client.Stop(); err != nil {
		t.Fatalf("Stop: %v", err)
	}
	select {
	case err := <-errCh:
		if err != nil {
			t.Fatalf("Serve returned error: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for daemon shutdown")
	}
}

func TestListenSession_RefusesNonSocketFile(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix socket test")
	}
	sockDir, err := os.MkdirTemp("/tmp", "ep-nonsock-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	target := filepath.Join(sockDir, "regular.file")
	if err := os.WriteFile(target, []byte("keep-me"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := listenSession(target); err == nil {
		t.Fatal("expected listenSession to refuse removing regular file")
	}
	if data, err := os.ReadFile(target); err != nil || string(data) != "keep-me" {
		t.Fatalf("regular file was modified or deleted: err=%v data=%q", err, string(data))
	}
}
