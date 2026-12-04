package sshagent

import (
	"fmt"
	"sync"
	"time"
)

type approvalCacheKey struct {
	fingerprint string
	scope       string
}

// PolicyEngine enforces 1Password-style per-app / per-request / once / never
// authorization policies with TTL expiry, lock clearing, prompt deduplication,
// and strict re-approval for forwarded sessions.
type PolicyEngine struct {
	mode     ApprovalMode
	ttl      time.Duration // 0 means until Clear() (lock)
	prompter Prompter
	now      func() time.Time

	cacheMu  sync.Mutex
	cache    map[approvalCacheKey]time.Time // zero time.Time means no TTL expiry
	clearGen uint64
	promptMu sync.Mutex // serializes interactive prompts
}

// NewPolicyEngine creates a PolicyEngine with the given mode, TTL, and prompter.
func NewPolicyEngine(mode ApprovalMode, ttl time.Duration, prompter Prompter) *PolicyEngine {
	if mode == "" {
		mode = ApprovalPerApp
	}
	if prompter == nil {
		prompter = DefaultPrompter()
	}
	return &PolicyEngine{
		mode:     mode,
		ttl:      ttl,
		prompter: prompter,
		now:      time.Now,
		cache:    make(map[approvalCacheKey]time.Time),
	}
}

// Authorize checks whether req is allowed, prompting the user if necessary.
func (p *PolicyEngine) Authorize(req ApprovalRequest) error {
	// Security invariant: forwarded sessions never reuse cached local approvals
	// and never silently pass ApprovalNever without explicit opt-in.
	if req.Forwarded {
		p.promptMu.Lock()
		defer p.promptMu.Unlock()
		return p.prompter.Approve(req)
	}

	if p.mode == ApprovalNever {
		return nil
	}

	cacheKey, cacheable := p.cacheKeyFor(req)
	if cacheable && p.isApproved(cacheKey) {
		return nil
	}

	// Serialize prompts so concurrent SSH/Git requests for the same (key, app)
	// don't spawn overlapping OS dialogs.
	p.promptMu.Lock()
	defer p.promptMu.Unlock()

	if cacheable && p.isApproved(cacheKey) {
		return nil
	}

	p.cacheMu.Lock()
	gen := p.clearGen
	p.cacheMu.Unlock()

	if err := p.prompter.Approve(req); err != nil {
		return err
	}

	if cacheable {
		p.recordApproval(cacheKey, gen)
	}
	return nil
}

// Clear wipes all cached approvals (invoked when the agent locks).
func (p *PolicyEngine) Clear() {
	p.cacheMu.Lock()
	defer p.cacheMu.Unlock()
	p.clearGen++
	clear(p.cache)
}

func (p *PolicyEngine) cacheKeyFor(req ApprovalRequest) (approvalCacheKey, bool) {
	switch p.mode {
	case ApprovalPerRequest:
		return approvalCacheKey{}, false
	case ApprovalOnce:
		return approvalCacheKey{fingerprint: req.Key.Fingerprint, scope: "*"}, true
	case ApprovalPerApp:
		if req.Peer.AppName != "" && req.Peer.AppStartTime != 0 {
			appID := req.Peer.AppPath
			if appID == "" {
				appID = req.Peer.AppName
			}
			return approvalCacheKey{
				fingerprint: req.Key.Fingerprint,
				scope:       fmt.Sprintf("app:%s:%d", appID, req.Peer.AppStartTime),
			}, true
		}
		if req.Peer.PID > 0 && req.Peer.StartTime != 0 {
			return approvalCacheKey{
				fingerprint: req.Key.Fingerprint,
				scope:       fmt.Sprintf("pid:%d:%d", req.Peer.PID, req.Peer.StartTime),
			}, true
		}
		// Cannot reliably identify caller with non-zero start time; do not cache.
		return approvalCacheKey{}, false
	default:
		return approvalCacheKey{}, false
	}
}

func (p *PolicyEngine) isApproved(key approvalCacheKey) bool {
	p.cacheMu.Lock()
	defer p.cacheMu.Unlock()

	expiry, ok := p.cache[key]
	if !ok {
		return false
	}
	if !expiry.IsZero() && p.now().After(expiry) {
		delete(p.cache, key)
		return false
	}
	return true
}

func (p *PolicyEngine) recordApproval(key approvalCacheKey, gen uint64) {
	p.cacheMu.Lock()
	defer p.cacheMu.Unlock()

	if p.clearGen != gen {
		return
	}

	now := p.now()
	if p.ttl > 0 {
		for k, exp := range p.cache {
			if !exp.IsZero() && now.After(exp) {
				delete(p.cache, k)
			}
		}
	}

	var expiry time.Time
	if p.ttl > 0 {
		expiry = now.Add(p.ttl)
	}
	p.cache[key] = expiry
}
