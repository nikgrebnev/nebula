package controlplane

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"go.yaml.in/yaml/v3"
)

const (
	SyncStateFileName       = "sync_state.json"
	LastKnownGoodFileName   = "last_known_good.yml"
	PendingRollbackFileName = "pending_rollback.json"

	DefaultSyncPollInterval = 30 * time.Second
	DefaultRollbackTimeout  = 45 * time.Second
	DefaultProbeInterval    = 3 * time.Second

	maxSyncBundleResponseBytes = 4 << 20  // 4 MiB
	maxSyncAckResponseBytes    = 64 << 10 // 64 KiB
	maxSyncErrorSnippetBytes   = 4 << 10  // 4 KiB
)

// Sentinel errors returned by SyncAgent.
var (
	ErrNodeRevoked            = errors.New("node is revoked or offline on control plane")
	ErrNoPendingBundle        = errors.New("no pending config bundle awaiting approval")
	ErrConfigValidationFailed = errors.New("config validation failed")
	ErrRestartNotConfigured   = errors.New("structural config change requires RestartApply or OnRestartRequired callback")
	ErrRestartInitiated       = errors.New("process restart initiated")
)

// HotApplyFunc applies hot-reloadable configuration fields without restarting the tunnel.
type HotApplyFunc func(ctx context.Context, bundle *SignedConfigBundle) error

// RestartApplyFunc applies a structural configuration change (or rollback config) that
// requires reloading or restarting the Nebula engine.
type RestartApplyFunc func(ctx context.Context, bundle *SignedConfigBundle, newConfigPath string) error

// ConnectivityProbeFunc verifies mesh/Control Plane reachability during the Dead Man's Switch window.
type ConnectivityProbeFunc func(ctx context.Context) error

// SyncState is persisted atomically (0600) to sync_state.json inside StateDir.
type SyncState struct {
	CurrentRev         uint64    `json:"current_rev"`
	LastGoodRev        uint64    `json:"last_good_rev"`
	LastRollbackReason string    `json:"last_rollback_reason,omitempty"`
	LastAppliedAt      time.Time `json:"last_applied_at,omitzero"`
	FailedRev          uint64    `json:"failed_rev,omitempty"`
}

// PendingRollbackState is written atomically (0600) to pending_rollback.json BEFORE
// applying any structural config change so Docker/systemd/launchd crash-restarts can
// automatically recover to last_known_good.yml if connectivity fails.
type PendingRollbackState struct {
	TargetRev   uint64    `json:"target_rev"`
	PreviousRev uint64    `json:"previous_rev"`
	StartedAt   time.Time `json:"started_at"`
	DeadlineAt  time.Time `json:"deadline_at"`
	ConfigPath  string    `json:"config_path"`
	BackupPath  string    `json:"backup_path"`
}

// SyncAction identifies the outcome of a SyncAgent poll or approval step.
type SyncAction string

const (
	SyncActionNoChange         SyncAction = "no_change"
	SyncActionHotReloaded      SyncAction = "hot_reloaded"
	SyncActionRestarted        SyncAction = "restarted"
	SyncActionRolledBack       SyncAction = "rolled_back"
	SyncActionPendingApproval  SyncAction = "pending_approval"
	SyncActionRejected         SyncAction = "rejected"
	SyncActionSkippedFailedRev SyncAction = "skipped_failed_rev"
)

// SyncPollResult describes the outcome of PollOnce or ApprovePending.
type SyncPollResult struct {
	Action         SyncAction          `json:"action"`
	Rev            uint64              `json:"rev"`
	TargetRev      uint64              `json:"target_rev,omitempty"`
	ForceRotate    bool                `json:"force_rotate,omitempty"`
	RollbackReason string              `json:"rollback_reason,omitempty"`
	Bundle         *SignedConfigBundle `json:"bundle,omitempty"`
}

// StartupRollbackResult describes the outcome of CheckPendingRollbackOnStartup.
type StartupRollbackResult struct {
	Pending    bool   `json:"pending"`
	Committed  bool   `json:"committed"`
	RolledBack bool   `json:"rolled_back"`
	TargetRev  uint64 `json:"target_rev,omitempty"`
	ActiveRev  uint64 `json:"active_rev,omitempty"`
	Reason     string `json:"reason,omitempty"`
}

// SyncAgentStatus exposes JSON-serializable runtime status (usable by Android
// GetSyncStatusJSON and desktop/server status commands).
type SyncAgentStatus struct {
	NodeID             string    `json:"node_id"`
	NetworkID          string    `json:"network_id"`
	CurrentRev         uint64    `json:"current_rev"`
	LastGoodRev        uint64    `json:"last_good_rev"`
	FailedRev          uint64    `json:"failed_rev,omitempty"`
	AutoApply          bool      `json:"auto_apply"`
	Running            bool      `json:"running"`
	Revoked            bool      `json:"revoked"`
	PendingApproval    bool      `json:"pending_approval"`
	PendingRev         uint64    `json:"pending_rev,omitempty"`
	PendingRollback    bool      `json:"pending_rollback"`
	RollbackTargetRev  uint64    `json:"rollback_target_rev,omitempty"`
	LastAppliedAt      time.Time `json:"last_applied_at,omitzero"`
	LastSyncAt         time.Time `json:"last_sync_at,omitzero"`
	LastRollbackReason string    `json:"last_rollback_reason,omitempty"`
	LastError          string    `json:"last_error,omitempty"`
}

// SyncAgentConfig configures a live mesh config SyncAgent with a unified Dead Man's Switch.
type SyncAgentConfig struct {
	ControlPlaneURL    string
	NetworkID          string
	NodeID             string
	ControlPlanePubKey ed25519.PublicKey
	ConfigPath         string
	StateDir           string
	BinaryVersion      string

	PollInterval    time.Duration // default 30s
	RollbackTimeout time.Duration // default 45s
	ProbeInterval   time.Duration // default 3s

	// AutoApply controls whether verified incoming bundles apply automatically.
	// Use DefaultSyncAgentConfig() or set AutoApply: true for automatic application;
	// set AutoApply: false to buffer bundles for explicit ApprovePending approval.
	AutoApply bool

	HTTPClient        *http.Client
	Validator         ConfigValidator
	HotApply          HotApplyFunc
	RestartApply      RestartApplyFunc
	OnRestartRequired func(ctx context.Context, configPath string, reason string) error
	ConnectivityProbe ConnectivityProbeFunc
	CertNotAfter      func() time.Time
	OnPendingBundle   func(bundle *SignedConfigBundle)
	OnForceRotate     func(ctx context.Context)
	OnRollback        func(rev uint64, reason string)
	OnError           func(err error)
	Now               func() time.Time
}

// DefaultSyncAgentConfig returns a SyncAgentConfig pre-populated with recommended defaults
// (30s poll interval, 45s Dead Man's Switch timeout, 3s probe interval, AutoApply: true).
func DefaultSyncAgentConfig() SyncAgentConfig {
	return SyncAgentConfig{
		PollInterval:    DefaultSyncPollInterval,
		RollbackTimeout: DefaultRollbackTimeout,
		ProbeInterval:   DefaultProbeInterval,
		AutoApply:       true,
	}
}

type syncAckResponse struct {
	OK          bool   `json:"ok"`
	CurrentRev  uint64 `json:"current_rev"`
	ForceRotate bool   `json:"force_rotate"`
}

// SyncAgent polls the Control Plane for Ed25519-signed config bundles, applies hot
// patches without tunnel restarts, and protects structural restarts with a crash-safe
// Dead Man's Switch rollback timer.
type SyncAgent struct {
	cfg        SyncAgentConfig
	baseURL    string
	pubKey     ed25519.PublicKey
	httpClient *http.Client
	nowFn      func() time.Time

	opMu      sync.Mutex
	triggerCh chan struct{}

	mu              sync.RWMutex
	state           SyncState
	autoApply       bool
	pendingBundle   *SignedConfigBundle
	pendingRollback *PendingRollbackState
	lastSyncAt      time.Time
	lastError       string
	revoked         bool

	runMu   sync.Mutex
	started bool
	running bool
	closed  bool
	cancel  context.CancelFunc
	wg      sync.WaitGroup
}

// NewSyncAgent validates cfg, restores persisted sync state from StateDir if present,
// and returns a ready SyncAgent.
func NewSyncAgent(cfg SyncAgentConfig) (*SyncAgent, error) {
	baseURL, err := normalizeControlPlaneURL(cfg.ControlPlaneURL)
	if err != nil {
		return nil, fmt.Errorf("invalid ControlPlaneURL: %w", err)
	}
	cfg.NetworkID = strings.TrimSpace(cfg.NetworkID)
	if cfg.NetworkID == "" {
		return nil, errors.New("NetworkID is required")
	}
	cfg.NodeID = strings.TrimSpace(cfg.NodeID)
	if cfg.NodeID == "" {
		return nil, errors.New("NodeID is required")
	}
	if len(cfg.ControlPlanePubKey) != ed25519.PublicKeySize {
		return nil, ErrInvalidPublicKey
	}
	cfg.StateDir = strings.TrimSpace(cfg.StateDir)
	if cfg.StateDir == "" {
		return nil, errors.New("StateDir is required")
	}
	cfg.ConfigPath = strings.TrimSpace(cfg.ConfigPath)
	cfg.BinaryVersion = strings.TrimSpace(cfg.BinaryVersion)

	if cfg.PollInterval <= 0 {
		cfg.PollInterval = DefaultSyncPollInterval
	}
	if cfg.RollbackTimeout <= 0 {
		cfg.RollbackTimeout = DefaultRollbackTimeout
	}
	if cfg.ProbeInterval <= 0 {
		cfg.ProbeInterval = DefaultProbeInterval
		if cfg.RollbackTimeout < cfg.ProbeInterval {
			probe := cfg.RollbackTimeout / 5
			if probe < 10*time.Millisecond {
				probe = 10 * time.Millisecond
			}
			cfg.ProbeInterval = probe
		}
	}

	httpClient := cfg.HTTPClient
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 15 * time.Second}
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	agent := &SyncAgent{
		cfg:        cfg,
		baseURL:    baseURL,
		pubKey:     slices.Clone(cfg.ControlPlanePubKey),
		httpClient: httpClient,
		nowFn:      nowFn,
		triggerCh:  make(chan struct{}, 1),
		autoApply:  cfg.AutoApply,
	}

	if st, err := agent.loadSyncState(); err == nil {
		agent.state = st
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("load sync state: %w", err)
	}

	if pending, err := agent.loadPendingRollback(); err == nil {
		agent.pendingRollback = pending
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("load pending rollback state: %w", err)
	}

	return agent, nil
}

// SetAutoApply updates whether incoming verified bundles apply automatically or await ApprovePending.
func (a *SyncAgent) SetAutoApply(enabled bool) {
	a.mu.Lock()
	a.autoApply = enabled
	a.mu.Unlock()
}

// PendingBundle returns a copy of the currently buffered bundle awaiting manual approval, or nil.
func (a *SyncAgent) PendingBundle() *SignedConfigBundle {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return cloneSignedBundle(a.pendingBundle)
}

// RejectPending discards any buffered bundle awaiting manual approval.
func (a *SyncAgent) RejectPending() {
	a.mu.Lock()
	a.pendingBundle = nil
	a.mu.Unlock()
}

// TriggerSync sends a non-blocking wakeup signal to the background poll loop
// (for example, after a CRDT revision notification or manual UI refresh).
func (a *SyncAgent) TriggerSync() {
	select {
	case a.triggerCh <- struct{}{}:
	default:
	}
}

// Status returns a JSON-serializable snapshot of the agent's current state.
func (a *SyncAgent) Status() SyncAgentStatus {
	a.runMu.Lock()
	running := a.running
	a.runMu.Unlock()

	a.mu.RLock()
	defer a.mu.RUnlock()
	st := SyncAgentStatus{
		NodeID:             a.cfg.NodeID,
		NetworkID:          a.cfg.NetworkID,
		CurrentRev:         a.state.CurrentRev,
		LastGoodRev:        a.state.LastGoodRev,
		FailedRev:          a.state.FailedRev,
		AutoApply:          a.autoApply,
		Running:            running,
		Revoked:            a.revoked,
		LastAppliedAt:      a.state.LastAppliedAt,
		LastSyncAt:         a.lastSyncAt,
		LastRollbackReason: a.state.LastRollbackReason,
		LastError:          a.lastError,
	}
	if a.pendingBundle != nil {
		st.PendingApproval = true
		st.PendingRev = a.pendingBundle.Rev
	}
	if a.pendingRollback != nil {
		st.PendingRollback = true
		st.RollbackTargetRev = a.pendingRollback.TargetRev
	}
	return st
}

// CheckPendingRollbackOnStartup inspects pending_rollback.json after a process or
// container restart. If a structural rollout is pending, it validates the on-disk config
// (if Validator is set) and runs a connectivity watchdog up to RollbackTimeout:
//   - On probe success: commits the new revision, removes pending_rollback.json, and ACKs.
//   - On validation error or timeout: atomically restores last_known_good.yml -> ConfigPath,
//     removes pending_rollback.json, records last_rollback_reason, invokes OnRestartRequired
//     (or RestartApply fallback) + OnRollback, and sends ACK(previous_rev, rollback_reason).
func (a *SyncAgent) CheckPendingRollbackOnStartup(ctx context.Context) (*StartupRollbackResult, error) {
	a.opMu.Lock()
	defer a.opMu.Unlock()

	return a.checkPendingRollbackLocked(ctx)
}

func (a *SyncAgent) checkPendingRollbackLocked(ctx context.Context) (*StartupRollbackResult, error) {
	pending, err := a.loadPendingRollback()
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			a.mu.Lock()
			a.pendingRollback = nil
			a.mu.Unlock()
			return &StartupRollbackResult{Pending: false}, nil
		}
		return nil, fmt.Errorf("read pending rollback state: %w", err)
	}

	a.mu.Lock()
	a.pendingRollback = pending
	failedRev := a.state.FailedRev
	recordedReason := a.state.LastRollbackReason
	a.mu.Unlock()

	configPath := strings.TrimSpace(pending.ConfigPath)
	if configPath == "" {
		configPath = a.cfg.ConfigPath
	}

	// If a prior crash occurred after recording FailedRev == pending.TargetRev during
	// rollback, complete rollback cleanup instead of probing or committing TargetRev.
	if failedRev != 0 && failedRev == pending.TargetRev {
		reason := recordedReason
		if reason == "" {
			reason = fmt.Sprintf("interrupted rollback cleanup for failed rev %d", pending.TargetRev)
		}
		if err := a.completeInterruptedRollbackLocked(ctx, pending, reason); err != nil {
			return nil, err
		}
		return &StartupRollbackResult{
			Pending:    true,
			RolledBack: true,
			TargetRev:  pending.TargetRev,
			ActiveRev:  pending.PreviousRev,
			Reason:     reason,
		}, nil
	}

	// If startup config fails validation, roll back immediately without waiting for timeout.
	if a.cfg.Validator != nil && configPath != "" {
		rawCfg, readErr := os.ReadFile(configPath)
		if readErr != nil {
			reason := fmt.Sprintf("startup config unreadable: %v", readErr)
			if rbErr := a.executeRollbackLocked(ctx, pending, reason, true); rbErr != nil {
				return nil, rbErr
			}
			return &StartupRollbackResult{
				Pending:    true,
				RolledBack: true,
				TargetRev:  pending.TargetRev,
				ActiveRev:  pending.PreviousRev,
				Reason:     reason,
			}, nil
		}
		if valErr := a.cfg.Validator(string(rawCfg)); valErr != nil {
			reason := fmt.Sprintf("startup config validation failed: %v", valErr)
			if rbErr := a.executeRollbackLocked(ctx, pending, reason, true); rbErr != nil {
				return nil, rbErr
			}
			return &StartupRollbackResult{
				Pending:    true,
				RolledBack: true,
				TargetRev:  pending.TargetRev,
				ActiveRev:  pending.PreviousRev,
				Reason:     reason,
			}, nil
		}
	}

	// Compute remaining watchdog budget (bounded by RollbackTimeout so clock jumps
	// or stale deadlines never stall startup recovery).
	waitBudget := a.cfg.RollbackTimeout
	if !pending.DeadlineAt.IsZero() {
		remaining := pending.DeadlineAt.Sub(a.nowFn().UTC())
		if remaining <= 0 {
			waitBudget = 0
		} else if remaining < waitBudget {
			waitBudget = remaining
		}
	}

	committed, _, reason, waitErr := a.runWatchdogLocked(ctx, pending, waitBudget, true)
	if waitErr != nil {
		return nil, waitErr
	}
	if committed {
		return &StartupRollbackResult{
			Pending:   true,
			Committed: true,
			TargetRev: pending.TargetRev,
			ActiveRev: pending.TargetRev,
		}, nil
	}
	return &StartupRollbackResult{
		Pending:    true,
		RolledBack: true,
		TargetRev:  pending.TargetRev,
		ActiveRev:  pending.PreviousRev,
		Reason:     reason,
	}, nil
}

// PollOnce performs one Control Plane sync cycle: GET /api/cp/sync/bundle, cryptographic
// verification, change classification (hot vs structural), application / buffering, and ACK.
func (a *SyncAgent) PollOnce(ctx context.Context) (*SyncPollResult, error) {
	a.opMu.Lock()
	defer a.opMu.Unlock()

	if res, handled, err := a.resolveUnresolvedPendingRollbackLocked(ctx); handled || err != nil {
		return res, err
	}

	a.mu.RLock()
	currentRev := a.state.CurrentRev
	lastRollbackReason := a.state.LastRollbackReason
	failedRev := a.state.FailedRev
	autoApply := a.autoApply
	a.mu.RUnlock()

	bundleURL := fmt.Sprintf("%s/api/cp/sync/bundle?node_id=%s&current_rev=%s",
		a.baseURL,
		url.QueryEscape(a.cfg.NodeID),
		strconv.FormatUint(currentRev, 10),
	)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, bundleURL, nil)
	if err != nil {
		return nil, a.recordError(fmt.Errorf("build sync bundle request: %w", err))
	}

	resp, err := a.httpClient.Do(req)
	if err != nil {
		return nil, a.recordError(fmt.Errorf("fetch sync bundle: %w", err))
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxSyncErrorSnippetBytes))
		_ = resp.Body.Close()
	}()

	switch resp.StatusCode {
	case http.StatusNotModified:
		ackResp, ackErr := a.sendAckAndHandleRotate(ctx, currentRev, lastRollbackReason)
		if ackErr != nil {
			return nil, a.recordError(ackErr)
		}
		a.mu.Lock()
		a.lastSyncAt = a.nowFn().UTC()
		a.lastError = ""
		a.revoked = false
		a.mu.Unlock()
		return &SyncPollResult{
			Action:      SyncActionNoChange,
			Rev:         currentRev,
			ForceRotate: ackResp.ForceRotate,
		}, nil

	case http.StatusForbidden:
		a.mu.Lock()
		a.revoked = true
		a.lastError = ErrNodeRevoked.Error()
		a.mu.Unlock()
		return nil, ErrNodeRevoked

	case http.StatusOK:
		// Handled below.

	default:
		snippet, _ := io.ReadAll(io.LimitReader(resp.Body, maxSyncErrorSnippetBytes))
		return nil, a.recordError(fmt.Errorf("sync bundle failed with status %d: %s", resp.StatusCode, strings.TrimSpace(string(snippet))))
	}

	rawBody, err := readBoundedBody(resp.Body, maxSyncBundleResponseBytes)
	if err != nil {
		return nil, a.recordError(fmt.Errorf("read sync bundle: %w", err))
	}

	var bundle SignedConfigBundle
	if err := json.Unmarshal(rawBody, &bundle); err != nil {
		return nil, a.recordError(fmt.Errorf("decode sync bundle: %w", err))
	}

	if err := bundle.VerifyForNodeAt(a.pubKey, a.cfg.NetworkID, a.cfg.NodeID, currentRev, a.nowFn().UTC()); err != nil {
		return &SyncPollResult{
			Action: SyncActionRejected,
			Rev:    currentRev,
		}, a.recordError(fmt.Errorf("verify sync bundle: %w", err))
	}

	a.mu.Lock()
	a.revoked = false
	a.lastSyncAt = a.nowFn().UTC()
	a.mu.Unlock()

	// Avoid crash-looping on a revision that already failed validation or triggered rollback.
	if failedRev != 0 && bundle.Rev == failedRev {
		ackResp, ackErr := a.sendAckAndHandleRotate(ctx, currentRev, lastRollbackReason)
		if ackErr != nil {
			return nil, a.recordError(ackErr)
		}
		return &SyncPollResult{
			Action:         SyncActionSkippedFailedRev,
			Rev:            currentRev,
			TargetRev:      bundle.Rev,
			RollbackReason: lastRollbackReason,
			ForceRotate:    ackResp.ForceRotate,
		}, nil
	}

	if !autoApply {
		var notify bool
		a.mu.Lock()
		if a.pendingBundle == nil || a.pendingBundle.Rev != bundle.Rev {
			a.pendingBundle = cloneSignedBundle(&bundle)
			notify = true
		}
		a.lastError = ""
		a.mu.Unlock()

		if notify && a.cfg.OnPendingBundle != nil {
			a.cfg.OnPendingBundle(cloneSignedBundle(&bundle))
		}

		ackResp, ackErr := a.sendAckAndHandleRotate(ctx, currentRev, lastRollbackReason)
		if ackErr != nil {
			return nil, a.recordError(ackErr)
		}
		return &SyncPollResult{
			Action:      SyncActionPendingApproval,
			Rev:         currentRev,
			TargetRev:   bundle.Rev,
			ForceRotate: ackResp.ForceRotate,
			Bundle:      cloneSignedBundle(&bundle),
		}, nil
	}

	return a.applyBundleLocked(ctx, &bundle)
}

// ApprovePending applies the buffered SignedConfigBundle captured while AutoApply was false.
func (a *SyncAgent) ApprovePending(ctx context.Context) (*SyncPollResult, error) {
	a.opMu.Lock()
	defer a.opMu.Unlock()

	if res, handled, err := a.resolveUnresolvedPendingRollbackLocked(ctx); handled || err != nil {
		return res, err
	}

	a.mu.Lock()
	pending := cloneSignedBundle(a.pendingBundle)
	currentRev := a.state.CurrentRev
	a.mu.Unlock()

	if pending == nil {
		return nil, ErrNoPendingBundle
	}

	if err := pending.VerifyForNodeAt(a.pubKey, a.cfg.NetworkID, a.cfg.NodeID, currentRev, a.nowFn().UTC()); err != nil {
		a.mu.Lock()
		a.pendingBundle = nil
		a.mu.Unlock()
		return &SyncPollResult{
			Action: SyncActionRejected,
			Rev:    currentRev,
		}, a.recordError(fmt.Errorf("verify pending bundle: %w", err))
	}

	a.mu.Lock()
	a.pendingBundle = nil
	a.mu.Unlock()

	return a.applyBundleLocked(ctx, pending)
}

func (a *SyncAgent) applyBundleLocked(ctx context.Context, bundle *SignedConfigBundle) (*SyncPollResult, error) {
	a.mu.RLock()
	previousRev := a.state.CurrentRev
	lastGoodRev := a.state.LastGoodRev
	a.mu.RUnlock()

	currentYAML := a.readCurrentConfigYAML()
	hasRestartCallback := a.cfg.RestartApply != nil || a.cfg.OnRestartRequired != nil
	needsRestart := bundleRequiresRestart(currentYAML, bundle, a.cfg.ConfigPath, hasRestartCallback)

	// Hot-reload only path: zero tunnel restart.
	if !needsRestart {
		if a.cfg.Validator != nil && bundle.Restart != nil && strings.TrimSpace(bundle.Restart.FullConfigYAML) != "" {
			if err := a.cfg.Validator(bundle.Restart.FullConfigYAML); err != nil {
				return a.rejectInvalidConfigLocked(ctx, previousRev, bundle.Rev, err)
			}
		}

		if a.cfg.HotApply != nil {
			if err := a.cfg.HotApply(ctx, cloneSignedBundle(bundle)); err != nil {
				return nil, a.recordError(fmt.Errorf("hot apply rev %d: %w", bundle.Rev, err))
			}
		}

		if bundle.Restart != nil && strings.TrimSpace(bundle.Restart.FullConfigYAML) != "" {
			if a.cfg.ConfigPath != "" {
				if err := atomicWriteFile(a.cfg.ConfigPath, []byte(bundle.Restart.FullConfigYAML), 0600); err != nil {
					return nil, a.recordError(fmt.Errorf("persist hot config %s: %w", a.cfg.ConfigPath, err))
				}
			}
			if err := atomicWriteFile(a.lastKnownGoodPath(), []byte(bundle.Restart.FullConfigYAML), 0600); err != nil {
				return nil, a.recordError(fmt.Errorf("persist last_known_good: %w", err))
			}
		}

		newState := SyncState{
			CurrentRev:         bundle.Rev,
			LastGoodRev:        bundle.Rev,
			LastRollbackReason: "",
			LastAppliedAt:      a.nowFn().UTC(),
			FailedRev:          0,
		}
		if err := a.saveSyncState(newState); err != nil {
			return nil, a.recordError(fmt.Errorf("save sync state: %w", err))
		}
		a.mu.Lock()
		a.state = newState
		if a.pendingBundle != nil && bundle.Rev >= a.pendingBundle.Rev {
			a.pendingBundle = nil
		}
		a.lastError = ""
		a.mu.Unlock()

		ackResp, ackErr := a.sendAckAndHandleRotate(ctx, bundle.Rev, "")
		if ackErr != nil {
			// Config is already applied locally; return result with error recorded.
			return &SyncPollResult{
				Action:    SyncActionHotReloaded,
				Rev:       bundle.Rev,
				TargetRev: bundle.Rev,
				Bundle:    cloneSignedBundle(bundle),
			}, a.recordError(ackErr)
		}

		return &SyncPollResult{
			Action:      SyncActionHotReloaded,
			Rev:         bundle.Rev,
			TargetRev:   bundle.Rev,
			ForceRotate: ackResp.ForceRotate,
			Bundle:      cloneSignedBundle(bundle),
		}, nil
	}

	// Restart-required path:
	// (a) Validate FullConfigYAML in memory BEFORE touching disk or restarting!
	fullYAML := bundle.Restart.FullConfigYAML
	if a.cfg.Validator != nil {
		if err := a.cfg.Validator(fullYAML); err != nil {
			return a.rejectInvalidConfigLocked(ctx, previousRev, bundle.Rev, err)
		}
	}

	// Fail closed BEFORE writing ConfigPath or pending_rollback.json if neither
	// RestartApply nor OnRestartRequired is configured so untested configs are never fake-committed.
	if !hasRestartCallback {
		return nil, a.recordError(ErrRestartNotConfigured)
	}

	// (b) Save current working config to last_known_good.yml if not already backed up for this rev.
	backupPath := a.lastKnownGoodPath()
	if currentYAML != "" {
		needBackup := lastGoodRev != previousRev
		if !needBackup {
			if existing, err := os.ReadFile(backupPath); err != nil || string(existing) != currentYAML {
				needBackup = true
			}
		}
		if needBackup {
			if err := atomicWriteFile(backupPath, []byte(currentYAML), 0600); err != nil {
				return nil, a.recordError(fmt.Errorf("backup last_known_good.yml: %w", err))
			}
		}
	}

	// (c) Write pending_rollback.json atomically (0600) BEFORE mutating ConfigPath.
	startedAt := a.nowFn().UTC()
	pending := &PendingRollbackState{
		TargetRev:   bundle.Rev,
		PreviousRev: previousRev,
		StartedAt:   startedAt,
		DeadlineAt:  startedAt.Add(a.cfg.RollbackTimeout),
		ConfigPath:  a.cfg.ConfigPath,
		BackupPath:  backupPath,
	}
	if err := a.savePendingRollback(pending); err != nil {
		return nil, a.recordError(fmt.Errorf("write pending_rollback.json: %w", err))
	}
	a.mu.Lock()
	a.pendingRollback = pending
	a.mu.Unlock()

	// (d) Write FullConfigYAML atomically (0600) to ConfigPath.
	if a.cfg.ConfigPath != "" {
		if err := atomicWriteFile(a.cfg.ConfigPath, []byte(fullYAML), 0600); err != nil {
			_ = a.removePendingRollback()
			a.mu.Lock()
			a.pendingRollback = nil
			a.mu.Unlock()
			return nil, a.recordError(fmt.Errorf("write config %s: %w", a.cfg.ConfigPath, err))
		}
	}

	// (e) Apply restart and run the Dead Man's Switch verification loop.
	var applyErr error
	if a.cfg.RestartApply != nil {
		applyErr = a.cfg.RestartApply(ctx, cloneSignedBundle(bundle), a.cfg.ConfigPath)
	} else if a.cfg.OnRestartRequired != nil {
		applyErr = a.cfg.OnRestartRequired(ctx, a.cfg.ConfigPath, fmt.Sprintf("structural config update to rev %d", bundle.Rev))
	}
	if applyErr != nil {
		if errors.Is(applyErr, ErrRestartInitiated) {
			return &SyncPollResult{
				Action:    SyncActionRestarted,
				Rev:       previousRev,
				TargetRev: bundle.Rev,
				Bundle:    cloneSignedBundle(bundle),
			}, nil
		}
		reason := fmt.Sprintf("restart apply failed: %v", applyErr)
		if rbErr := a.executeRollbackLocked(ctx, pending, reason, false); rbErr != nil {
			return nil, a.recordError(rbErr)
		}
		return &SyncPollResult{
			Action:         SyncActionRolledBack,
			Rev:            previousRev,
			TargetRev:      bundle.Rev,
			RollbackReason: reason,
		}, nil
	}

	committed, forceRotate, reason, err := a.runWatchdogLocked(ctx, pending, a.cfg.RollbackTimeout, false)
	if err != nil {
		return nil, a.recordError(err)
	}
	if !committed {
		return &SyncPollResult{
			Action:         SyncActionRolledBack,
			Rev:            previousRev,
			TargetRev:      bundle.Rev,
			RollbackReason: reason,
		}, nil
	}

	a.mu.RLock()
	finalRev := a.state.CurrentRev
	a.mu.RUnlock()

	return &SyncPollResult{
		Action:      SyncActionRestarted,
		Rev:         finalRev,
		TargetRev:   bundle.Rev,
		ForceRotate: forceRotate,
		Bundle:      cloneSignedBundle(bundle),
	}, nil
}

func (a *SyncAgent) rejectInvalidConfigLocked(ctx context.Context, currentRev, targetRev uint64, valErr error) (*SyncPollResult, error) {
	reason := fmt.Sprintf("config validation failed: %v", valErr)
	a.mu.Lock()
	nextState := a.state
	nextState.LastRollbackReason = reason
	nextState.FailedRev = targetRev
	a.mu.Unlock()

	_ = a.saveSyncState(nextState)
	a.mu.Lock()
	a.state = nextState
	a.lastError = reason
	a.mu.Unlock()

	_, _ = a.sendAckAndHandleRotate(ctx, currentRev, reason)

	return &SyncPollResult{
		Action:         SyncActionRejected,
		Rev:            currentRev,
		TargetRev:      targetRev,
		RollbackReason: reason,
	}, fmt.Errorf("%w: %v", ErrConfigValidationFailed, valErr)
}

func (a *SyncAgent) runWatchdogLocked(ctx context.Context, pending *PendingRollbackState, budget time.Duration, isStartup bool) (committed bool, forceRotate bool, rollbackReason string, err error) {
	wallDeadline := time.Now().Add(budget)

	probeOnce := func() error {
		probeCtx := ctx
		var cancel context.CancelFunc
		if budget > 0 {
			probeCtx, cancel = context.WithDeadline(ctx, wallDeadline)
		} else {
			probeCtx, cancel = context.WithTimeout(ctx, a.cfg.ProbeInterval)
		}
		defer cancel()
		return a.probeConnectivity(probeCtx, pending.TargetRev)
	}

	// Probe immediately once so healthy fast reloads commit without waiting a full ProbeInterval.
	lastProbeErr := probeOnce()
	if lastProbeErr == nil {
		fr, err := a.commitPendingLocked(ctx, pending)
		if err != nil {
			return false, false, "", err
		}
		return true, fr, "", nil
	}
	if ctx.Err() != nil {
		return false, false, "", ctx.Err()
	}

	if budget <= 0 {
		reason := fmt.Sprintf("dead man's switch rollback: connectivity probe failed after deadline: %v", lastProbeErr)
		if rbErr := a.executeRollbackLocked(ctx, pending, reason, isStartup); rbErr != nil {
			return false, false, "", rbErr
		}
		return false, false, reason, nil
	}

	deadlineTimer := time.NewTimer(time.Until(wallDeadline))
	defer func() {
		if !deadlineTimer.Stop() {
			select {
			case <-deadlineTimer.C:
			default:
			}
		}
	}()

	probeTicker := time.NewTicker(a.cfg.ProbeInterval)
	defer probeTicker.Stop()

	for {
		select {
		case <-ctx.Done():
			// Preserve pending_rollback.json so next restart continues watchdog recovery.
			return false, false, "", ctx.Err()

		case <-deadlineTimer.C:
			reason := fmt.Sprintf("dead man's switch rollback after %s: connectivity probe failed: %v", a.cfg.RollbackTimeout, lastProbeErr)
			if rbErr := a.executeRollbackLocked(ctx, pending, reason, isStartup); rbErr != nil {
				return false, false, "", rbErr
			}
			return false, false, reason, nil

		case <-probeTicker.C:
			lastProbeErr = probeOnce()
			if lastProbeErr == nil {
				fr, err := a.commitPendingLocked(ctx, pending)
				if err != nil {
					return false, false, "", err
				}
				return true, fr, "", nil
			}
			if ctx.Err() != nil {
				return false, false, "", ctx.Err()
			}
		}
	}
}

func (a *SyncAgent) commitPendingLocked(ctx context.Context, pending *PendingRollbackState) (bool, error) {
	configPath := strings.TrimSpace(pending.ConfigPath)
	if configPath == "" {
		configPath = a.cfg.ConfigPath
	}
	backupPath := strings.TrimSpace(pending.BackupPath)
	if backupPath == "" {
		backupPath = a.lastKnownGoodPath()
	}

	if configPath != "" {
		if goodBytes, err := os.ReadFile(configPath); err == nil && len(goodBytes) > 0 {
			if wErr := atomicWriteFile(backupPath, goodBytes, 0600); wErr != nil {
				return false, fmt.Errorf("update last_known_good.yml: %w", wErr)
			}
		}
	}

	newState := SyncState{
		CurrentRev:         pending.TargetRev,
		LastGoodRev:        pending.TargetRev,
		LastRollbackReason: "",
		LastAppliedAt:      a.nowFn().UTC(),
		FailedRev:          0,
	}
	if err := a.saveSyncState(newState); err != nil {
		return false, fmt.Errorf("save committed sync state: %w", err)
	}
	if err := a.removePendingRollback(); err != nil {
		return false, fmt.Errorf("remove pending_rollback.json: %w", err)
	}

	a.mu.Lock()
	a.state = newState
	a.pendingRollback = nil
	if a.pendingBundle != nil && pending.TargetRev >= a.pendingBundle.Rev {
		a.pendingBundle = nil
	}
	a.lastError = ""
	a.mu.Unlock()

	ackResp, _ := a.sendAckAndHandleRotate(ctx, pending.TargetRev, "")
	return ackResp.ForceRotate, nil
}

func (a *SyncAgent) resolveUnresolvedPendingRollbackLocked(ctx context.Context) (*SyncPollResult, bool, error) {
	if _, err := os.Stat(a.pendingRollbackPath()); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, false, nil
		}
		return nil, true, a.recordError(fmt.Errorf("stat pending_rollback.json: %w", err))
	}

	startupRes, err := a.checkPendingRollbackLocked(ctx)
	if err != nil {
		return nil, true, a.recordError(err)
	}
	if startupRes != nil && startupRes.Pending && startupRes.RolledBack {
		return &SyncPollResult{
			Action:         SyncActionRolledBack,
			Rev:            startupRes.ActiveRev,
			TargetRev:      startupRes.TargetRev,
			RollbackReason: startupRes.Reason,
		}, true, nil
	}
	return nil, false, nil
}

func (a *SyncAgent) completeInterruptedRollbackLocked(ctx context.Context, pending *PendingRollbackState, reason string) error {
	configPath := strings.TrimSpace(pending.ConfigPath)
	if configPath == "" {
		configPath = a.cfg.ConfigPath
	}
	backupPath := strings.TrimSpace(pending.BackupPath)
	if backupPath == "" {
		backupPath = a.lastKnownGoodPath()
	}

	if configPath != "" && backupPath != "" {
		goodBytes, err := os.ReadFile(backupPath)
		if err == nil && len(goodBytes) > 0 {
			curBytes, curErr := os.ReadFile(configPath)
			if curErr != nil || !bytes.Equal(curBytes, goodBytes) {
				if err := atomicWriteFile(configPath, goodBytes, 0600); err != nil {
					return fmt.Errorf("restore last_known_good.yml -> %s: %w", configPath, err)
				}
			}
		} else if err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("read backup config %s: %w", backupPath, err)
		}
	}

	if err := a.removePendingRollback(); err != nil {
		return fmt.Errorf("remove pending_rollback.json during interrupted rollback cleanup: %w", err)
	}

	a.mu.RLock()
	nextState := a.state
	a.mu.RUnlock()
	nextState.CurrentRev = pending.PreviousRev
	nextState.LastGoodRev = pending.PreviousRev
	nextState.FailedRev = pending.TargetRev
	nextState.LastRollbackReason = reason
	if err := a.saveSyncState(nextState); err != nil {
		return fmt.Errorf("save rollback sync state: %w", err)
	}

	a.mu.Lock()
	a.state = nextState
	a.pendingRollback = nil
	a.lastError = reason
	a.mu.Unlock()

	_, _ = a.sendAckAndHandleRotate(ctx, pending.PreviousRev, reason)
	return nil
}

func (a *SyncAgent) executeRollbackLocked(ctx context.Context, pending *PendingRollbackState, reason string, isStartup bool) error {
	configPath := strings.TrimSpace(pending.ConfigPath)
	if configPath == "" {
		configPath = a.cfg.ConfigPath
	}
	backupPath := strings.TrimSpace(pending.BackupPath)
	if backupPath == "" {
		backupPath = a.lastKnownGoodPath()
	}

	var goodBytes []byte
	if backupPath != "" {
		data, err := os.ReadFile(backupPath)
		if err == nil {
			goodBytes = data
		} else if !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("read backup config %s: %w", backupPath, err)
		}
	}

	// 1. FIRST persist sync_state.json with FailedRev=TargetRev so a crash before
	// pending_rollback.json removal will complete rollback cleanup on next boot.
	a.mu.RLock()
	lastAppliedAt := a.state.LastAppliedAt
	a.mu.RUnlock()

	nextState := SyncState{
		CurrentRev:         pending.PreviousRev,
		LastGoodRev:        pending.PreviousRev,
		LastRollbackReason: reason,
		LastAppliedAt:      lastAppliedAt,
		FailedRev:          pending.TargetRev,
	}
	if err := a.saveSyncState(nextState); err != nil {
		return fmt.Errorf("save rollback sync state: %w", err)
	}
	a.mu.Lock()
	a.state = nextState
	a.lastError = reason
	a.mu.Unlock()

	// 2. SECOND atomically restore last_known_good.yml -> ConfigPath (with dir fsync).
	if configPath != "" && len(goodBytes) > 0 {
		if err := atomicWriteFile(configPath, goodBytes, 0600); err != nil {
			return fmt.Errorf("restore last_known_good.yml -> %s: %w", configPath, err)
		}
	}

	// 3. THIRD invoke OnRollback(targetRev, reason) BEFORE any restart/exit callback.
	if a.cfg.OnRollback != nil {
		a.cfg.OnRollback(pending.TargetRev, reason)
	}

	// 4. FOURTH remove pending_rollback.json and fsync StateDir.
	if err := a.removePendingRollback(); err != nil {
		return fmt.Errorf("remove pending_rollback.json during rollback: %w", err)
	}
	a.mu.Lock()
	a.pendingRollback = nil
	a.mu.Unlock()

	var rollbackBundle *SignedConfigBundle
	if len(goodBytes) > 0 {
		rollbackBundle = &SignedConfigBundle{
			Rev:       pending.PreviousRev,
			NetworkID: a.cfg.NetworkID,
			NodeID:    a.cfg.NodeID,
			Restart: &RestartConfigPatch{
				FullConfigYAML: string(goodBytes),
			},
		}
	}

	if isStartup {
		if a.cfg.OnRestartRequired != nil {
			_ = a.cfg.OnRestartRequired(ctx, configPath, reason)
		} else if a.cfg.RestartApply != nil {
			_ = a.cfg.RestartApply(ctx, rollbackBundle, configPath)
		}
	} else {
		if a.cfg.RestartApply != nil {
			_ = a.cfg.RestartApply(ctx, rollbackBundle, configPath)
		} else if a.cfg.OnRestartRequired != nil {
			_ = a.cfg.OnRestartRequired(ctx, configPath, reason)
		}
	}

	// Best-effort immediate rollback ACK; persisted LastRollbackReason guarantees
	// delivery on the next poll if the process restarts or mesh is still recovering.
	_, _ = a.sendAckAndHandleRotate(ctx, pending.PreviousRev, reason)
	return nil
}

func (a *SyncAgent) probeConnectivity(ctx context.Context, probeRev uint64) error {
	if a.cfg.ConnectivityProbe != nil {
		return a.cfg.ConnectivityProbe(ctx)
	}
	_, err := a.sendAck(ctx, probeRev, "")
	return err
}

func (a *SyncAgent) sendAckAndHandleRotate(ctx context.Context, rev uint64, rollbackReason string) (syncAckResponse, error) {
	ackResp, err := a.sendAck(ctx, rev, rollbackReason)
	if err != nil {
		return syncAckResponse{}, err
	}
	if ackResp.ForceRotate && a.cfg.OnForceRotate != nil {
		a.cfg.OnForceRotate(ctx)
	}
	return ackResp, nil
}

func (a *SyncAgent) sendAck(ctx context.Context, rev uint64, rollbackReason string) (syncAckResponse, error) {
	ackReq := SyncAckRequest{
		NodeID:         a.cfg.NodeID,
		Rev:            rev,
		BinaryVersion:  a.cfg.BinaryVersion,
		RollbackReason: strings.TrimSpace(rollbackReason),
	}
	if a.cfg.CertNotAfter != nil {
		if na := a.cfg.CertNotAfter(); !na.IsZero() {
			ackReq.CertNotAfter = na.UTC()
		}
	}

	raw, err := json.Marshal(ackReq)
	if err != nil {
		return syncAckResponse{}, fmt.Errorf("marshal sync ack: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, a.baseURL+"/api/cp/sync/ack", bytes.NewReader(raw))
	if err != nil {
		return syncAckResponse{}, fmt.Errorf("build sync ack request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := a.httpClient.Do(req)
	if err != nil {
		return syncAckResponse{}, fmt.Errorf("post /api/cp/sync/ack: %w", err)
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxSyncErrorSnippetBytes))
		_ = resp.Body.Close()
	}()

	if resp.StatusCode == http.StatusForbidden {
		return syncAckResponse{}, ErrNodeRevoked
	}
	if resp.StatusCode != http.StatusOK {
		snippet, _ := io.ReadAll(io.LimitReader(resp.Body, maxSyncErrorSnippetBytes))
		return syncAckResponse{}, fmt.Errorf("sync ack failed with status %d: %s", resp.StatusCode, strings.TrimSpace(string(snippet)))
	}

	body, err := readBoundedBody(resp.Body, maxSyncAckResponseBytes)
	if err != nil {
		return syncAckResponse{}, fmt.Errorf("read sync ack response: %w", err)
	}
	var out syncAckResponse
	if err := json.Unmarshal(body, &out); err != nil {
		return syncAckResponse{}, fmt.Errorf("decode sync ack response: %w", err)
	}
	return out, nil
}

// Start launches the background sync loop (startup rollback recovery check, initial
// poll, periodic PollInterval ticks, and immediate TriggerSync wakeups).
func (a *SyncAgent) Start(ctx context.Context) error {
	a.runMu.Lock()
	if a.started {
		a.runMu.Unlock()
		return errors.New("sync agent already started")
	}
	if a.closed {
		a.runMu.Unlock()
		return errors.New("sync agent is closed")
	}
	runCtx, cancel := context.WithCancel(ctx)
	a.started = true
	a.running = true
	a.cancel = cancel
	a.wg.Add(1)
	a.runMu.Unlock()

	go a.runLoop(runCtx)
	return nil
}

// Close cancels the background loop and waits cleanly for all goroutines to exit.
func (a *SyncAgent) Close() error {
	a.runMu.Lock()
	if a.closed {
		a.runMu.Unlock()
		a.wg.Wait()
		return nil
	}
	a.closed = true
	cancel := a.cancel
	a.runMu.Unlock()

	if cancel != nil {
		cancel()
	}
	a.wg.Wait()
	return nil
}

func (a *SyncAgent) runLoop(ctx context.Context) {
	defer a.wg.Done()
	defer func() {
		a.runMu.Lock()
		a.running = false
		a.runMu.Unlock()
	}()

	if _, err := a.CheckPendingRollbackOnStartup(ctx); err != nil && ctx.Err() == nil {
		_ = a.recordError(err)
	}
	if ctx.Err() != nil {
		return
	}

	// Run one immediate poll at startup.
	if _, err := a.PollOnce(ctx); err != nil && ctx.Err() == nil && a.cfg.OnError != nil {
		a.cfg.OnError(err)
	}

	ticker := time.NewTicker(a.cfg.PollInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if _, err := a.PollOnce(ctx); err != nil && ctx.Err() == nil && a.cfg.OnError != nil {
				a.cfg.OnError(err)
			}
		case <-a.triggerCh:
			if _, err := a.PollOnce(ctx); err != nil && ctx.Err() == nil && a.cfg.OnError != nil {
				a.cfg.OnError(err)
			}
		}
	}
}

func (a *SyncAgent) recordError(err error) error {
	a.mu.Lock()
	a.lastError = err.Error()
	a.mu.Unlock()
	return err
}

func (a *SyncAgent) syncStatePath() string {
	return filepath.Join(a.cfg.StateDir, SyncStateFileName)
}

func (a *SyncAgent) lastKnownGoodPath() string {
	return filepath.Join(a.cfg.StateDir, LastKnownGoodFileName)
}

func (a *SyncAgent) pendingRollbackPath() string {
	return filepath.Join(a.cfg.StateDir, PendingRollbackFileName)
}

func (a *SyncAgent) loadSyncState() (SyncState, error) {
	raw, err := os.ReadFile(a.syncStatePath())
	if err != nil {
		return SyncState{}, err
	}
	var st SyncState
	if err := json.Unmarshal(raw, &st); err != nil {
		return SyncState{}, fmt.Errorf("parse %s: %w", a.syncStatePath(), err)
	}
	return st, nil
}

func (a *SyncAgent) saveSyncState(st SyncState) error {
	raw, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	return atomicWriteFile(a.syncStatePath(), raw, 0600)
}

func (a *SyncAgent) loadPendingRollback() (*PendingRollbackState, error) {
	raw, err := os.ReadFile(a.pendingRollbackPath())
	if err != nil {
		return nil, err
	}
	var st PendingRollbackState
	if err := json.Unmarshal(raw, &st); err != nil {
		return nil, fmt.Errorf("parse %s: %w", a.pendingRollbackPath(), err)
	}
	return &st, nil
}

func (a *SyncAgent) savePendingRollback(st *PendingRollbackState) error {
	raw, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	return atomicWriteFile(a.pendingRollbackPath(), raw, 0600)
}

func (a *SyncAgent) removePendingRollback() error {
	err := os.Remove(a.pendingRollbackPath())
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	if err := syncDir(a.cfg.StateDir); err != nil {
		return fmt.Errorf("sync state dir after removing pending_rollback.json: %w", err)
	}
	return nil
}

func (a *SyncAgent) readCurrentConfigYAML() string {
	if a.cfg.ConfigPath != "" {
		if data, err := os.ReadFile(a.cfg.ConfigPath); err == nil && len(bytes.TrimSpace(data)) > 0 {
			return string(data)
		}
	}
	if data, err := os.ReadFile(a.lastKnownGoodPath()); err == nil && len(bytes.TrimSpace(data)) > 0 {
		return string(data)
	}
	return ""
}

// bundleRequiresRestart classifies whether applying bundle requires a structural
// restart/reload versus hot-reload only.
func bundleRequiresRestart(currentYAML string, bundle *SignedConfigBundle, configPath string, hasRestartCallback bool) bool {
	if bundle == nil || bundle.Restart == nil || strings.TrimSpace(bundle.Restart.FullConfigYAML) == "" {
		return false
	}
	if strings.TrimSpace(currentYAML) == "" {
		// No baseline config exists yet: require restart path if writing to ConfigPath or RestartApply is configured.
		return configPath != "" || hasRestartCallback
	}

	oldStruct, errOld := extractStructuralYAML(currentYAML)
	newStruct, errNew := extractStructuralYAML(bundle.Restart.FullConfigYAML)
	if errOld != nil || errNew != nil {
		// Unparseable YAML must go through the restart path so Validator rejects it cleanly.
		return true
	}
	return !yamlEqual(oldStruct, newStruct)
}

// extractStructuralYAML parses a compiled Nebula YAML document and strips fields that
// are fully covered by HotConfigPatch, leaving only structural/restart-required settings.
func extractStructuralYAML(rawYAML string) (map[string]any, error) {
	var doc map[string]any
	if err := yaml.Unmarshal([]byte(rawYAML), &doc); err != nil {
		return nil, err
	}
	if doc == nil {
		doc = make(map[string]any)
	}

	delete(doc, "static_host_map")
	stripSubkeys(doc, "lighthouse", "hosts")
	stripSubkeys(doc, "relay", "relays")
	stripSubkeys(doc, "exit_client", "exits", "exit_groups", "default_exit_group", "domain_routes")
	stripSubkeys(doc, "firewall", "inbound", "outbound")
	stripSubkeys(doc, "mesh_dns", "hosts", "exit_groups", "domain_routes")
	stripSubkeys(doc, "pki", "blocklist")

	return doc, nil
}

func stripSubkeys(doc map[string]any, section string, keys ...string) {
	raw, ok := doc[section]
	if !ok {
		return
	}
	sub, ok := raw.(map[string]any)
	if !ok {
		return
	}
	for _, k := range keys {
		delete(sub, k)
	}
	if len(sub) == 0 {
		delete(doc, section)
	}
}

func cloneSignedBundle(b *SignedConfigBundle) *SignedConfigBundle {
	if b == nil {
		return nil
	}
	raw, err := json.Marshal(b)
	if err != nil {
		cp := *b
		return &cp
	}
	var out SignedConfigBundle
	if err := json.Unmarshal(raw, &out); err != nil {
		cp := *b
		return &cp
	}
	return &out
}
