package daemon

import (
	"os"
	"time"
)

// Request is sent to the session daemon over a 0600 Unix socket or SID-restricted Windows pipe.
type Request struct {
	Action    string `json:"action"` // "put" | "get" | "lock" | "status" | "stop"
	VaultPath string `json:"vault_path,omitempty"`
	DBKeyHex  string `json:"db_key_hex,omitempty"`
	TTLSec    int64  `json:"ttl_sec,omitempty"`
}

// VaultSessionStatus describes one unlocked vault held in the session daemon.
type VaultSessionStatus struct {
	VaultPath   string    `json:"vault_path"`
	UnlockedAt  time.Time `json:"unlocked_at"`
	ExpiresAt   time.Time `json:"expires_at,omitempty"`
	RemainingMS int64     `json:"remaining_ms,omitempty"`
}

// Response is returned by the session daemon.
type Response struct {
	OK       bool                 `json:"ok"`
	Error    string               `json:"error,omitempty"`
	DBKeyHex string               `json:"db_key_hex,omitempty"`
	Vaults   []VaultSessionStatus `json:"vaults,omitempty"`
}

// DefaultSocketPath returns the platform-standard path for the session daemon socket/pipe.
func DefaultSocketPath() string {
	if env := os.Getenv("ENPASS_SESSION_SOCK"); env != "" {
		return env
	}
	return platformDefaultSocketPath()
}
