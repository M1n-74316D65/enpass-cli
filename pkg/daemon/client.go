package daemon

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"time"
)

const maxClientResponseBytes = 64 * 1024

// Client talks to a running enpass-cli session daemon.
type Client struct {
	SocketPath string
}

// NewClient creates a session daemon client using socketPath (or DefaultSocketPath()).
func NewClient(socketPath string) *Client {
	if socketPath == "" {
		socketPath = DefaultSocketPath()
	}
	return &Client{SocketPath: socketPath}
}

func normalizeClientVaultPath(vaultPath string) string {
	if vaultPath == "" {
		return ""
	}
	if abs, err := filepath.Abs(vaultPath); err == nil {
		return filepath.Clean(abs)
	}
	return vaultPath
}

func (c *Client) call(req Request) (Response, error) {
	conn, err := dialSession(c.SocketPath)
	if err != nil {
		return Response{}, err
	}
	defer conn.Close()
	if !verifySessionServer(conn) {
		return Response{}, errors.New("session daemon peer verification failed")
	}
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))

	if err := json.NewEncoder(conn).Encode(req); err != nil {
		return Response{}, err
	}
	var resp Response
	if err := json.NewDecoder(io.LimitReader(conn, maxClientResponseBytes)).Decode(&resp); err != nil {
		return Response{}, err
	}
	return resp, nil
}

// Ping returns true if a session daemon is listening on SocketPath.
func (c *Client) Ping() bool {
	resp, err := c.call(Request{Action: "status"})
	return err == nil && resp.OK
}

// GetDBKey retrieves a cached DBKey for vaultPath if the daemon is running and unlocked.
func (c *Client) GetDBKey(vaultPath string) ([]byte, bool) {
	resp, err := c.call(Request{Action: "get", VaultPath: normalizeClientVaultPath(vaultPath)})
	if err != nil || !resp.OK || resp.DBKeyHex == "" {
		return nil, false
	}
	raw, err := hex.DecodeString(resp.DBKeyHex)
	if err != nil || len(raw) == 0 {
		return nil, false
	}
	return raw, true
}

// PutDBKey stores dbKey for vaultPath with the given TTL (0 = until locked).
func (c *Client) PutDBKey(vaultPath string, dbKey []byte, ttl time.Duration) error {
	if ttl < 0 {
		return errors.New("ttl must be non-negative")
	}
	ttlSec := int64(ttl.Seconds())
	if ttl > 0 && ttlSec == 0 {
		ttlSec = 1
	}
	resp, err := c.call(Request{
		Action:    "put",
		VaultPath: normalizeClientVaultPath(vaultPath),
		DBKeyHex:  hex.EncodeToString(dbKey),
		TTLSec:    ttlSec,
	})
	if err != nil {
		return err
	}
	if !resp.OK {
		return errors.New(resp.Error)
	}
	return nil
}

// Lock wipes one vault (or all vaults if vaultPath == "") from the session daemon.
func (c *Client) Lock(vaultPath string) error {
	resp, err := c.call(Request{Action: "lock", VaultPath: normalizeClientVaultPath(vaultPath)})
	if err != nil {
		return err
	}
	if !resp.OK {
		return errors.New(resp.Error)
	}
	return nil
}

// Status returns all currently unlocked vaults in the session daemon.
func (c *Client) Status() ([]VaultSessionStatus, error) {
	resp, err := c.call(Request{Action: "status"})
	if err != nil {
		return nil, err
	}
	if !resp.OK {
		return nil, errors.New(resp.Error)
	}
	return resp.Vaults, nil
}

// Stop stops the running session daemon.
func (c *Client) Stop() error {
	_, err := c.call(Request{Action: "stop"})
	return err
}

// EnsureRunning starts a detached `_session-daemon` process if one is not already listening.
func (c *Client) EnsureRunning() error {
	if c.Ping() {
		return nil
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	cmd := exec.Command(exe, "_session-daemon", "-socket="+c.SocketPath)
	cmd.Stdin = nil
	cmd.Stdout = nil
	cmd.Stderr = nil
	detachDaemonProcess(cmd)
	if err := cmd.Start(); err != nil {
		return err
	}
	_ = cmd.Process.Release()
	for i := 0; i < 40; i++ {
		if c.Ping() {
			return nil
		}
		time.Sleep(25 * time.Millisecond)
	}
	return errors.New("session daemon did not start in time")
}
