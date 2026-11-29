package daemon

import (
	"bytes"
	"context"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

func TestSessionDaemon_Put_Get_Status_Lock_TTL(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix socket test")
	}

	sock := filepath.Join(t.TempDir(), "session.sock")
	srv := NewServer()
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

	// Short TTL auto-expiry check
	if err := client.PutDBKey(vaultDir, dbKey, 1*time.Second); err != nil {
		t.Fatalf("PutDBKey short TTL: %v", err)
	}
	time.Sleep(1150 * time.Millisecond)
	if _, ok := client.GetDBKey(vaultDir); ok {
		t.Fatal("expected key to expire after TTL")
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
