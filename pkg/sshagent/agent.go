package sshagent

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

const maxSessionHops = 16

var (
	errReadOnlyAgent = errors.New("operation not supported: keys are managed by Enpass")
	errAgentLocked   = errors.New("agent is locked")
)

// EnpassAgent is the shared vault-backed SSH agent state.
// Each client connection wraps it in a per-connection connAgent carrying
// kernel peer credentials and OpenSSH session-bind state.
type EnpassAgent struct {
	mu              sync.RWMutex
	unlockMu        sync.Mutex
	keys            []LoadedKey
	pubCache        []PublicKeyInfo
	locked          bool
	lockGen         uint64
	cachePublicKeys bool
	autoLock        time.Duration
	lastActivity    time.Time
	startedAt       time.Time
	audit           []AuditEntry
	eventSeq        uint64

	policy      *PolicyEngine
	reloadFunc  func() ([]LoadedKey, bool, error)
	unlockFunc  UnlockFunc
	onLock      func() // optional hook to wipe DBKey in caller
	onListening func()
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
		onListening:     opts.OnListening,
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

func (a *EnpassAgent) notifyListening() {
	a.mu.RLock()
	fn := a.onListening
	a.mu.RUnlock()
	if fn != nil {
		fn()
	}
}

func zeroLoadedKeys(keys []LoadedKey) {
	for i := range keys {
		if keys[i].zeroFunc != nil {
			keys[i].zeroFunc()
			keys[i].zeroFunc = nil
		}
		keys[i].Signer = nil
	}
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
		if !a.cachePublicKeys {
			return 0
		}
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
	a.mu.Lock()
	shouldLock := !a.locked && a.autoLock > 0 && time.Since(a.lastActivity) >= a.autoLock
	if !shouldLock {
		a.mu.Unlock()
		return
	}
	onLock := a.lockAgentLocked()
	a.mu.Unlock()

	a.policy.Clear()
	if onLock != nil {
		onLock()
	}
}

func (a *EnpassAgent) lockAgentLocked() func() {
	a.lockGen++
	a.eventSeq++
	zeroLoadedKeys(a.keys)
	a.keys = nil
	a.locked = true
	return a.onLock
}

// LockAgent clears all private key signers and cached approvals from memory.
func (a *EnpassAgent) LockAgent() {
	a.mu.Lock()
	onLock := a.lockAgentLocked()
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
	zeroLoadedKeys(a.keys)
	copied := make([]LoadedKey, len(keys))
	copy(copied, keys)
	a.keys = copied
	a.locked = false
	a.eventSeq++
	a.lastActivity = time.Now()

	if a.cachePublicKeys {
		pub := make([]PublicKeyInfo, len(copied))
		for i, k := range copied {
			pub[i] = k.PublicKeyInfo
		}
		a.pubCache = pub
	} else {
		a.pubCache = nil
	}
}

func (a *EnpassAgent) maybeReload() {
	a.mu.RLock()
	locked := a.locked
	gen := a.lockGen
	reload := a.reloadFunc
	a.mu.RUnlock()
	if locked || reload == nil {
		return
	}
	keys, changed, err := reload()
	if err != nil || !changed {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.locked || a.lockGen != gen {
		zeroLoadedKeys(keys)
		return
	}
	a.setKeysLocked(keys)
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

func (a *EnpassAgent) findKey(pubBlob []byte) (LoadedKey, PublicKeyInfo, bool, bool, uint64) {
	a.mu.RLock()
	defer a.mu.RUnlock()

	if !a.locked {
		for _, k := range a.keys {
			if bytes.Equal(k.PublicKey.Marshal(), pubBlob) {
				return k, k.PublicKeyInfo, true, false, a.lockGen
			}
		}
		return LoadedKey{}, PublicKeyInfo{}, false, false, a.lockGen
	}

	if !a.cachePublicKeys {
		return LoadedKey{}, PublicKeyInfo{}, false, true, a.lockGen
	}

	for _, p := range a.pubCache {
		if bytes.Equal(p.PublicKey.Marshal(), pubBlob) {
			return LoadedKey{}, p, true, true, a.lockGen
		}
	}
	return LoadedKey{}, PublicKeyInfo{}, false, true, a.lockGen
}

func (a *EnpassAgent) signWithFlags(key ssh.PublicKey, data []byte, flags agent.SignatureFlags, peer PeerInfo, forwarded bool, hops []SessionBindHop) (*ssh.Signature, error) {
	if key == nil {
		return nil, errors.New("nil public key")
	}

	if !forwarded && len(hops) == 1 && !hops[0].IsForwarding {
		if err := verifyBoundUserauthSession(data, hops[0].SessionID); err != nil {
			return nil, err
		}
	}

	a.maybeReload()
	pubBlob := key.Marshal()
	loaded, pubInfo, found, locked, gen := a.findKey(pubBlob)
	if !found {
		if locked && !a.cachePublicKeys {
			return nil, errAgentLocked
		}
		return nil, errors.New("key not found in agent")
	}

	// If locked, reject forwarded silent unlocks and require explicit serialized unlock.
	if locked {
		if forwarded {
			return nil, errAgentLocked
		}
		if a.unlockFunc == nil {
			return nil, errAgentLocked
		}
		a.unlockMu.Lock()
		loaded, pubInfo, found, locked, gen = a.findKey(pubBlob)
		if locked {
			keys, err := a.unlockFunc()
			if err != nil {
				a.unlockMu.Unlock()
				return nil, fmt.Errorf("agent unlock failed: %w", err)
			}
			a.SetKeys(keys)
			loaded, pubInfo, found, locked, gen = a.findKey(pubBlob)
		}
		a.unlockMu.Unlock()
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

	// Verify agent was not locked while waiting for interactive approval.
	a.mu.RLock()
	stillValid := !a.locked && a.lockGen == gen && loaded.Signer != nil
	var sig *ssh.Signature
	var err error
	if stillValid {
		sig, err = signPayload(loaded.Signer, data, flags)
	}
	a.mu.RUnlock()
	if !stillValid {
		a.policy.Clear()
		return nil, errAgentLocked
	}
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

// verifyBoundUserauthSession checks that if data is an OpenSSH SSH_MSG_USERAUTH_REQUEST
// signed payload, its embedded session_id matches the session bound via session-bind@openssh.com.
func verifyBoundUserauthSession(data []byte, boundSessionID []byte) error {
	if len(data) < 4 {
		return nil
	}
	sessLen := binary.BigEndian.Uint32(data[:4])
	if int(sessLen) > len(data)-4-1 {
		return nil
	}
	pos := 4 + int(sessLen)
	if data[pos] != 50 { // SSH_MSG_USERAUTH_REQUEST
		return nil
	}
	sessionID := data[4:pos]
	pos++

	readSSHString := func() (string, bool) {
		if pos+4 > len(data) {
			return "", false
		}
		l := int(binary.BigEndian.Uint32(data[pos : pos+4]))
		pos += 4
		if l < 0 || pos+l > len(data) {
			return "", false
		}
		s := string(data[pos : pos+l])
		pos += l
		return s, true
	}

	if _, ok := readSSHString(); !ok {
		return nil
	}
	service, ok := readSSHString()
	if !ok {
		return nil
	}
	method, ok := readSSHString()
	if !ok {
		return nil
	}
	if service == "ssh-connection" || method == "publickey" {
		if !bytes.Equal(sessionID, boundSessionID) {
			return errors.New("signing denied: userauth session ID does not match bound session")
		}
	}
	return nil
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
	c.backend.unlockMu.Lock()
	defer c.backend.unlockMu.Unlock()
	keys, err := c.backend.unlockFunc()
	if err != nil {
		return err
	}
	c.backend.SetKeys(keys)
	return nil
}

type policySigner struct {
	conn *connAgent
	pub  ssh.PublicKey
}

func (s *policySigner) PublicKey() ssh.PublicKey {
	return s.pub
}

func (s *policySigner) Sign(_ io.Reader, data []byte) (*ssh.Signature, error) {
	return s.conn.SignWithFlags(s.pub, data, 0)
}

func (s *policySigner) SignWithAlgorithm(_ io.Reader, data []byte, algorithm string) (*ssh.Signature, error) {
	var flags agent.SignatureFlags
	switch algorithm {
	case ssh.KeyAlgoRSASHA256:
		flags = agent.SignatureFlagRsaSha256
	case ssh.KeyAlgoRSASHA512:
		flags = agent.SignatureFlagRsaSha512
	}
	return s.conn.SignWithFlags(s.pub, data, flags)
}

func (c *connAgent) Signers() ([]ssh.Signer, error) {
	c.backend.mu.RLock()
	defer c.backend.mu.RUnlock()
	if c.backend.locked {
		return nil, nil
	}
	signers := make([]ssh.Signer, 0, len(c.backend.keys))
	for _, k := range c.backend.keys {
		signers = append(signers, &policySigner{conn: c, pub: k.PublicKey})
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
		defer c.mu.Unlock()
		if len(c.boundHops) >= maxSessionHops {
			return nil, errors.New("session-bind hop limit exceeded")
		}
		if len(c.boundHops) > 0 {
			last := c.boundHops[len(c.boundHops)-1]
			if !last.IsForwarding {
				return nil, errors.New("cannot extend non-forwarding bound session")
			}
			if !hop.IsForwarding {
				return nil, errors.New("cannot transition forwarding session to non-forwarding bind")
			}
		}
		c.boundHops = append(c.boundHops, hop)
		// Returning nil, nil causes agent.ServeAgent to reply with SSH_AGENT_SUCCESS.
		return nil, nil
	default:
		return nil, agent.ErrExtensionUnsupported
	}
}
