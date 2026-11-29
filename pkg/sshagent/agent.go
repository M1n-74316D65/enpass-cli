package sshagent

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

var (
	errReadOnlyAgent = errors.New("operation not supported: keys are managed by Enpass")
	errAgentLocked   = errors.New("agent is locked")
)

// EnpassAgent is the shared vault-backed SSH agent state.
// Each client connection wraps it in a per-connection connAgent carrying
// kernel peer credentials and OpenSSH session-bind state.
type EnpassAgent struct {
	mu              sync.RWMutex
	keys            []LoadedKey
	pubCache        []PublicKeyInfo
	locked          bool
	cachePublicKeys bool
	autoLock        time.Duration
	lastActivity    time.Time
	startedAt       time.Time
	audit           []AuditEntry

	policy     *PolicyEngine
	reloadFunc func() ([]LoadedKey, bool, error)
	unlockFunc UnlockFunc
	onLock     func() // optional hook to wipe DBKey in caller
}

// NewEnpassAgent constructs an EnpassAgent pre-loaded with initialKeys.
func NewEnpassAgent(initialKeys []LoadedKey, opts AgentOptions) *EnpassAgent {
	now := time.Now()
	a := &EnpassAgent{
		cachePublicKeys: opts.CachePublicKeys,
		autoLock:        opts.AutoLock,
		lastActivity:    now,
		startedAt:       now,
		policy:          NewPolicyEngine(opts.ApprovalMode, opts.ApprovalTTL, opts.Prompter),
		reloadFunc:      opts.ReloadFunc,
		unlockFunc:      opts.UnlockFunc,
	}
	a.setKeysLocked(initialKeys)
	return a
}

// SetOnLock registers an optional callback invoked when the agent locks
// (e.g. to zero cached vault DB keys).
func (a *EnpassAgent) SetOnLock(fn func()) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.onLock = fn
}

// NewConnAgent creates a per-connection ExtendedAgent bound to peer.
func (a *EnpassAgent) NewConnAgent(peer PeerInfo) agent.ExtendedAgent {
	return &connAgent{
		backend: a,
		peer:    peer,
	}
}

// KeyCount returns the number of currently known keys (or cached public keys when locked).
func (a *EnpassAgent) KeyCount() int {
	a.mu.RLock()
	defer a.mu.RUnlock()
	if a.locked {
		return len(a.pubCache)
	}
	return len(a.keys)
}

// IsLocked reports whether private keys are currently cleared from memory.
func (a *EnpassAgent) IsLocked() bool {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.locked
}

// StartAutoLock runs a background idle-lock loop until ctx is canceled.
func (a *EnpassAgent) StartAutoLock(ctx context.Context) {
	if a.autoLock <= 0 {
		return
	}
	interval := a.autoLock / 4
	if interval > time.Minute {
		interval = time.Minute
	}
	if interval < 50*time.Millisecond {
		interval = 50 * time.Millisecond
	}

	ticker := time.NewTicker(interval)
	go func() {
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				a.checkAutoLock()
			}
		}
	}()
}

func (a *EnpassAgent) checkAutoLock() {
	a.mu.RLock()
	shouldLock := !a.locked && a.autoLock > 0 && time.Since(a.lastActivity) >= a.autoLock
	a.mu.RUnlock()
	if shouldLock {
		a.LockAgent()
	}
}

// LockAgent clears all private key signers and cached approvals from memory.
func (a *EnpassAgent) LockAgent() {
	a.mu.Lock()
	a.keys = nil
	a.locked = true
	onLock := a.onLock
	a.mu.Unlock()

	a.policy.Clear()
	if onLock != nil {
		onLock()
	}
}

// SetKeys replaces the active in-memory keys and marks the agent unlocked.
func (a *EnpassAgent) SetKeys(keys []LoadedKey) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.setKeysLocked(keys)
}

func (a *EnpassAgent) setKeysLocked(keys []LoadedKey) {
	copied := make([]LoadedKey, len(keys))
	copy(copied, keys)
	a.keys = copied
	a.locked = false
	a.lastActivity = time.Now()

	pub := make([]PublicKeyInfo, len(copied))
	for i, k := range copied {
		pub[i] = k.PublicKeyInfo
	}
	a.pubCache = pub
}

func (a *EnpassAgent) maybeReload() {
	a.mu.RLock()
	locked := a.locked
	reload := a.reloadFunc
	a.mu.RUnlock()
	if locked || reload == nil {
		return
	}
	keys, changed, err := reload()
	if err != nil || !changed {
		return
	}
	a.SetKeys(keys)
}

func (a *EnpassAgent) listKeys() []*agent.Key {
	a.maybeReload()

	a.mu.RLock()
	defer a.mu.RUnlock()

	if a.locked {
		if !a.cachePublicKeys {
			return nil
		}
		out := make([]*agent.Key, 0, len(a.pubCache))
		for _, k := range a.pubCache {
			out = append(out, &agent.Key{
				Format:  k.PublicKey.Type(),
				Blob:    k.PublicKey.Marshal(),
				Comment: k.Comment,
			})
		}
		return out
	}

	out := make([]*agent.Key, 0, len(a.keys))
	for _, k := range a.keys {
		out = append(out, &agent.Key{
			Format:  k.PublicKey.Type(),
			Blob:    k.PublicKey.Marshal(),
			Comment: k.Comment,
		})
	}
	return out
}

func (a *EnpassAgent) findKey(pubBlob []byte) (LoadedKey, PublicKeyInfo, bool, bool) {
	a.mu.RLock()
	defer a.mu.RUnlock()

	if !a.locked {
		for _, k := range a.keys {
			if bytes.Equal(k.PublicKey.Marshal(), pubBlob) {
				return k, k.PublicKeyInfo, true, false
			}
		}
		return LoadedKey{}, PublicKeyInfo{}, false, false
	}

	for _, p := range a.pubCache {
		if bytes.Equal(p.PublicKey.Marshal(), pubBlob) {
			return LoadedKey{}, p, true, true
		}
	}
	return LoadedKey{}, PublicKeyInfo{}, false, true
}

func (a *EnpassAgent) signWithFlags(key ssh.PublicKey, data []byte, flags agent.SignatureFlags, peer PeerInfo, forwarded bool, hops []SessionBindHop) (*ssh.Signature, error) {
	if key == nil {
		return nil, errors.New("nil public key")
	}

	a.maybeReload()
	pubBlob := key.Marshal()
	loaded, pubInfo, found, locked := a.findKey(pubBlob)
	if !found {
		return nil, errors.New("key not found in agent")
	}

	// If locked, reject forwarded silent unlocks and require explicit unlock.
	if locked {
		if forwarded {
			return nil, errAgentLocked
		}
		if a.unlockFunc == nil {
			return nil, errAgentLocked
		}
		keys, err := a.unlockFunc()
		if err != nil {
			return nil, fmt.Errorf("agent unlock failed: %w", err)
		}
		a.SetKeys(keys)
		loaded, pubInfo, found, locked = a.findKey(pubBlob)
		if !found || locked {
			return nil, errors.New("key unavailable after unlock")
		}
	}

	// Authorize with PolicyEngine.
	if err := a.policy.Authorize(ApprovalRequest{
		Key:         pubInfo,
		Peer:        peer,
		Forwarded:   forwarded,
		ForwardHops: hops,
	}); err != nil {
		a.recordAudit(AuditEntry{
			Timestamp: time.Now(),
			KeyTitle:  pubInfo.ItemTitle,
			KeyFP:     pubInfo.Fingerprint,
			Caller:    peer.Summary(),
			Forwarded: forwarded,
			Allowed:   false,
			Reason:    err.Error(),
		})
		return nil, fmt.Errorf("signing denied: %w", err)
	}

	sig, err := signPayload(loaded.Signer, data, flags)
	if err != nil {
		return nil, err
	}

	a.recordAudit(AuditEntry{
		Timestamp: time.Now(),
		KeyTitle:  pubInfo.ItemTitle,
		KeyFP:     pubInfo.Fingerprint,
		Caller:    peer.Summary(),
		Forwarded: forwarded,
		Allowed:   true,
	})

	a.mu.Lock()
	a.lastActivity = time.Now()
	a.mu.Unlock()

	return sig, nil
}

func signPayload(signer ssh.Signer, data []byte, flags agent.SignatureFlags) (*ssh.Signature, error) {
	if flags != 0 && signer.PublicKey().Type() == ssh.KeyAlgoRSA {
		algoSigner, ok := signer.(ssh.AlgorithmSigner)
		if !ok {
			return nil, errors.New("RSA signer does not support signature flags")
		}
		var algo string
		switch {
		case flags&agent.SignatureFlagRsaSha512 != 0:
			algo = ssh.KeyAlgoRSASHA512
		case flags&agent.SignatureFlagRsaSha256 != 0:
			algo = ssh.KeyAlgoRSASHA256
		default:
			algo = ssh.KeyAlgoRSA
		}
		return algoSigner.SignWithAlgorithm(rand.Reader, data, algo)
	}
	return signer.Sign(rand.Reader, data)
}

// connAgent wraps EnpassAgent for a single client connection, tracking
// kernel-verified PeerInfo and any session-bind@openssh.com hops.
type connAgent struct {
	backend   *EnpassAgent
	peer      PeerInfo
	mu        sync.Mutex
	boundHops []SessionBindHop
}

func (c *connAgent) isForwarded() (bool, []SessionBindHop) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.boundHops) == 0 {
		return false, nil
	}
	forwarded := false
	for _, h := range c.boundHops {
		if h.IsForwarding {
			forwarded = true
			break
		}
	}
	hops := make([]SessionBindHop, len(c.boundHops))
	copy(hops, c.boundHops)
	return forwarded, hops
}

func (c *connAgent) List() ([]*agent.Key, error) {
	return c.backend.listKeys(), nil
}

func (c *connAgent) Sign(key ssh.PublicKey, data []byte) (*ssh.Signature, error) {
	return c.SignWithFlags(key, data, 0)
}

func (c *connAgent) SignWithFlags(key ssh.PublicKey, data []byte, flags agent.SignatureFlags) (*ssh.Signature, error) {
	forwarded, hops := c.isForwarded()
	return c.backend.signWithFlags(key, data, flags, c.peer, forwarded, hops)
}

func (c *connAgent) Add(_ agent.AddedKey) error {
	return errReadOnlyAgent
}

func (c *connAgent) Remove(_ ssh.PublicKey) error {
	return errReadOnlyAgent
}

func (c *connAgent) RemoveAll() error {
	return errReadOnlyAgent
}

func (c *connAgent) Lock(_ []byte) error {
	// Security invariant (CVE-2026-73281 class): never allow remote forwarded
	// connections to change local agent lock state.
	if forwarded, _ := c.isForwarded(); forwarded {
		return errors.New("lock is not permitted over a forwarded agent connection")
	}
	c.backend.LockAgent()
	return nil
}

func (c *connAgent) Unlock(_ []byte) error {
	if forwarded, _ := c.isForwarded(); forwarded {
		return errors.New("unlock is not permitted over a forwarded agent connection")
	}
	if c.backend.unlockFunc == nil {
		return errors.New("interactive unlock is not configured")
	}
	keys, err := c.backend.unlockFunc()
	if err != nil {
		return err
	}
	c.backend.SetKeys(keys)
	return nil
}

func (c *connAgent) Signers() ([]ssh.Signer, error) {
	c.backend.mu.RLock()
	defer c.backend.mu.RUnlock()
	if c.backend.locked {
		return nil, nil
	}
	signers := make([]ssh.Signer, 0, len(c.backend.keys))
	for _, k := range c.backend.keys {
		signers = append(signers, k.Signer)
	}
	return signers, nil
}

func (c *connAgent) Extension(extensionType string, contents []byte) ([]byte, error) {
	switch extensionType {
	case extQuery:
		return BuildQueryExtensionReply([]string{extSessionBind}), nil
	case extSessionBind:
		hop, err := ParseAndVerifySessionBind(contents)
		if err != nil {
			return nil, err
		}
		c.mu.Lock()
		c.boundHops = append(c.boundHops, hop)
		c.mu.Unlock()
		// Returning nil, nil causes agent.ServeAgent to reply with SSH_AGENT_SUCCESS.
		return nil, nil
	default:
		return nil, agent.ErrExtensionUnsupported
	}
}
