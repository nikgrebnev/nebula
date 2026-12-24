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
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func fetchFleetNode(t *testing.T, srv *Server, nodeID string) FleetNodeStatus {
	t.Helper()
	rr := doAdminReq(t, srv.AdminHandler(), http.MethodGet, "/api/cp/fleet", srv.AdminToken(), nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("GET /api/cp/fleet: status=%d body=%s", rr.Code, rr.Body.String())
	}
	var resp struct {
		Rev   uint64            `json:"rev"`
		Nodes []FleetNodeStatus `json:"nodes"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode fleet response: %v", err)
	}
	for _, n := range resp.Nodes {
		if n.NodeID == nodeID {
			return n
		}
	}
	t.Fatalf("node %q not found in /api/cp/fleet", nodeID)
	return FleetNodeStatus{}
}

func seedNodeConfigOnDisk(t *testing.T, store *Store, nodeID, configPath string) string {
	t.Helper()
	topo, err := store.Load()
	if err != nil {
		t.Fatalf("store.Load: %v", err)
	}
	compiled, err := CompileNode(topo, nodeID, CompileOptions{})
	if err != nil {
		t.Fatalf("CompileNode(%s): %v", nodeID, err)
	}
	if err := atomicWriteFile(configPath, []byte(compiled.NebulaYAML), 0600); err != nil {
		t.Fatalf("write initial config: %v", err)
	}
	return compiled.NebulaYAML
}

func TestSyncAgentHotReloadAndStructuralRestart(t *testing.T) {
	srv, store, _ := newTestServerWithTopo(t)
	ts := httptest.NewServer(srv.AdminHandler())
	defer ts.Close()

	nodeID := "srv-dc1-1"
	topo, err := store.Load()
	if err != nil {
		t.Fatalf("load topo: %v", err)
	}

	workDir := t.TempDir()
	stateDir := filepath.Join(workDir, "state")
	configPath := filepath.Join(workDir, "nebula.yml")
	seedNodeConfigOnDisk(t, store, nodeID, configPath)

	var hotCount, restartCount atomic.Int32
	var lastHotRev atomic.Uint64
	var lastRestartPath string
	var cbMu sync.Mutex

	cfg := DefaultSyncAgentConfig()
	cfg.ControlPlaneURL = ts.URL
	cfg.NetworkID = topo.Network.Name
	cfg.NodeID = nodeID
	cfg.ControlPlanePubKey = srv.PublicKey()
	cfg.ConfigPath = configPath
	cfg.StateDir = stateDir
	cfg.BinaryVersion = "dabula-test-1.0"
	cfg.RollbackTimeout = 200 * time.Millisecond
	cfg.ProbeInterval = 20 * time.Millisecond
	cfg.HotApply = func(ctx context.Context, bundle *SignedConfigBundle) error {
		hotCount.Add(1)
		lastHotRev.Store(bundle.Rev)
		return nil
	}
	cfg.RestartApply = func(ctx context.Context, bundle *SignedConfigBundle, newConfigPath string) error {
		restartCount.Add(1)
		cbMu.Lock()
		lastRestartPath = newConfigPath
		cbMu.Unlock()
		return nil
	}
	cfg.ConnectivityProbe = func(ctx context.Context) error {
		return nil
	}

	agent, err := NewSyncAgent(cfg)
	if err != nil {
		t.Fatalf("NewSyncAgent: %v", err)
	}

	ctx := context.Background()

	// Initial poll at rev 1: on-disk YAML already structurally matches rev 1 -> hot reload, zero restart.
	res1, err := agent.PollOnce(ctx)
	if err != nil {
		t.Fatalf("PollOnce rev 1: %v", err)
	}
	if res1.Action != SyncActionHotReloaded || res1.Rev != 1 {
		t.Fatalf("rev 1 poll: got %+v, want hot_reloaded rev=1", res1)
	}
	if restartCount.Load() != 0 || hotCount.Load() != 1 {
		t.Fatalf("after rev 1: hot=%d restart=%d, want 1/0", hotCount.Load(), restartCount.Load())
	}

	// Rev 1 -> Rev 2: hot-reloadable change ONLY (add firewall rule & PKI blocklist).
	topo2, err := store.Load()
	if err != nil {
		t.Fatalf("load topo for rev 2: %v", err)
	}
	topo2.Network.RevokedFingerprints = append(topo2.Network.RevokedFingerprints, strings.Repeat("a", 64))
	if fp, ok := topo2.FirewallPolicies["server-base"]; ok {
		fp.Inbound = append(fp.Inbound, FirewallRule{Port: "9090", Proto: "tcp", Group: "ops"})
		topo2.FirewallPolicies["server-base"] = fp
	}
	if _, err := store.Save(topo2); err != nil {
		t.Fatalf("save rev 2: %v", err)
	}

	res2, err := agent.PollOnce(ctx)
	if err != nil {
		t.Fatalf("PollOnce rev 2: %v", err)
	}
	if res2.Action != SyncActionHotReloaded || res2.Rev != 2 {
		t.Fatalf("rev 2 poll: got %+v, want hot_reloaded rev=2", res2)
	}
	if restartCount.Load() != 0 {
		t.Fatalf("hot-reload rev 2 must not trigger RestartApply, got %d", restartCount.Load())
	}
	if lastHotRev.Load() != 2 {
		t.Fatalf("expected HotApply rev 2, got %d", lastHotRev.Load())
	}

	fleet2 := fetchFleetNode(t, srv, nodeID)
	if fleet2.Rev != 2 || !fleet2.Online || fleet2.RollbackReason != "" || fleet2.BinaryVersion != "dabula-test-1.0" {
		t.Fatalf("unexpected fleet status after rev 2: %+v", fleet2)
	}

	// Polling again at rev 2 receives 304 Not Modified and sends heartbeat ACK.
	resNoChange, err := agent.PollOnce(ctx)
	if err != nil {
		t.Fatalf("PollOnce 304: %v", err)
	}
	if resNoChange.Action != SyncActionNoChange || resNoChange.Rev != 2 {
		t.Fatalf("304 poll: got %+v, want no_change rev=2", resNoChange)
	}

	// Rev 2 -> Rev 3: structural change (override node MTU -> 1280).
	topo3, err := store.Load()
	if err != nil {
		t.Fatalf("load topo for rev 3: %v", err)
	}
	n3, ok := topo3.NodeByID(nodeID)
	if !ok {
		t.Fatalf("node %s missing", nodeID)
	}
	n3.MTU = 1280
	if _, err := store.Save(topo3); err != nil {
		t.Fatalf("save rev 3: %v", err)
	}

	res3, err := agent.PollOnce(ctx)
	if err != nil {
		t.Fatalf("PollOnce rev 3: %v", err)
	}
	if res3.Action != SyncActionRestarted || res3.Rev != 3 {
		t.Fatalf("rev 3 poll: got %+v, want restarted rev=3", res3)
	}
	if restartCount.Load() != 1 {
		t.Fatalf("expected RestartApply once for rev 3, got %d", restartCount.Load())
	}
	cbMu.Lock()
	gotPath := lastRestartPath
	cbMu.Unlock()
	if gotPath != configPath {
		t.Fatalf("RestartApply path=%q, want %q", gotPath, configPath)
	}

	// pending_rollback.json must be cleared, last_known_good.yml updated, fleet ACKed at rev 3.
	if _, err := os.Stat(filepath.Join(stateDir, PendingRollbackFileName)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected pending_rollback.json removed after commit, stat err=%v", err)
	}
	goodRaw, err := os.ReadFile(filepath.Join(stateDir, LastKnownGoodFileName))
	if err != nil {
		t.Fatalf("read last_known_good.yml: %v", err)
	}
	if !strings.Contains(string(goodRaw), "mtu: 1280") {
		t.Fatalf("expected last_known_good.yml updated with rev 3 MTU 1280")
	}
	if info, err := os.Stat(configPath); err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("expected configPath perm 0600, err=%v mode=%v", err, info.Mode())
	}
	fleet3 := fetchFleetNode(t, srv, nodeID)
	if fleet3.Rev != 3 || fleet3.RollbackReason != "" {
		t.Fatalf("unexpected fleet status after rev 3: %+v", fleet3)
	}
}

func TestSyncAgentDeadMansSwitchChaosRollback(t *testing.T) {
	srv, store, _ := newTestServerWithTopo(t)
	ts := httptest.NewServer(srv.AdminHandler())
	defer ts.Close()

	nodeID := "srv-dc1-1"
	topo, err := store.Load()
	if err != nil {
		t.Fatalf("load topo: %v", err)
	}

	workDir := t.TempDir()
	stateDir := filepath.Join(workDir, "state")
	configPath := filepath.Join(workDir, "nebula.yml")
	rev1YAML := seedNodeConfigOnDisk(t, store, nodeID, configPath)

	var probeFailing atomic.Bool
	var restartCalls []uint64
	var rollbackRev uint64
	var rollbackReason string
	var mu sync.Mutex

	cfg := DefaultSyncAgentConfig()
	cfg.ControlPlaneURL = ts.URL
	cfg.NetworkID = topo.Network.Name
	cfg.NodeID = nodeID
	cfg.ControlPlanePubKey = srv.PublicKey()
	cfg.ConfigPath = configPath
	cfg.StateDir = stateDir
	cfg.RollbackTimeout = 150 * time.Millisecond
	cfg.ProbeInterval = 25 * time.Millisecond
	cfg.RestartApply = func(ctx context.Context, bundle *SignedConfigBundle, newConfigPath string) error {
		mu.Lock()
		if bundle != nil {
			restartCalls = append(restartCalls, bundle.Rev)
		}
		mu.Unlock()
		return nil
	}
	cfg.ConnectivityProbe = func(ctx context.Context) error {
		if probeFailing.Load() {
			return errors.New("mesh tunnel unreachable")
		}
		return nil
	}
	cfg.OnRollback = func(rev uint64, reason string) {
		mu.Lock()
		rollbackRev = rev
		rollbackReason = reason
		mu.Unlock()
	}

	agent, err := NewSyncAgent(cfg)
	if err != nil {
		t.Fatalf("NewSyncAgent: %v", err)
	}

	ctx := context.Background()
	if _, err := agent.PollOnce(ctx); err != nil {
		t.Fatalf("initial rev 1 sync: %v", err)
	}

	// Push broken structural rev 2 (MTU change) and simulate total connectivity loss.
	topo2, _ := store.Load()
	n2, _ := topo2.NodeByID(nodeID)
	n2.MTU = 1220
	if _, err := store.Save(topo2); err != nil {
		t.Fatalf("save rev 2: %v", err)
	}
	probeFailing.Store(true)

	start := time.Now()
	res, err := agent.PollOnce(ctx)
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("PollOnce during chaos rollback returned unexpected error: %v", err)
	}
	if res.Action != SyncActionRolledBack || res.Rev != 1 || res.TargetRev != 2 {
		t.Fatalf("chaos rollback result=%+v, want rolled_back rev=1 target=2", res)
	}
	if elapsed < 120*time.Millisecond {
		t.Fatalf("rollback fired too early (%s), expected >= ~150ms watchdog window", elapsed)
	}

	// ConfigPath must be atomically restored to rev 1 last_known_good.yml.
	gotCfg, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatalf("read restored config: %v", err)
	}
	if string(gotCfg) != rev1YAML {
		t.Fatalf("ConfigPath was not restored to last_known_good.yml")
	}
	if _, err := os.Stat(filepath.Join(stateDir, PendingRollbackFileName)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("pending_rollback.json must be removed after rollback, err=%v", err)
	}

	mu.Lock()
	gotCalls := append([]uint64(nil), restartCalls...)
	gotRBRev := rollbackRev
	gotRBReason := rollbackReason
	mu.Unlock()

	if len(gotCalls) != 2 || gotCalls[0] != 2 || gotCalls[1] != 1 {
		t.Fatalf("expected RestartApply calls [2, 1] (apply then rollback), got %v", gotCalls)
	}
	if gotRBRev != 2 || !strings.Contains(gotRBReason, "dead man's switch rollback") {
		t.Fatalf("unexpected OnRollback callback: rev=%d reason=%q", gotRBRev, gotRBReason)
	}

	// Control Plane fleet view must show node on rev 1 with rollback_reason populated.
	fleet := fetchFleetNode(t, srv, nodeID)
	if fleet.Rev != 1 || !strings.Contains(fleet.RollbackReason, "dead man's switch rollback") {
		t.Fatalf("fleet did not receive rollback report: %+v", fleet)
	}

	// Polling again while Control Plane is still on broken rev 2 must skip without crash-looping.
	resSkip, err := agent.PollOnce(ctx)
	if err != nil {
		t.Fatalf("second PollOnce on failed rev: %v", err)
	}
	if resSkip.Action != SyncActionSkippedFailedRev || resSkip.Rev != 1 {
		t.Fatalf("expected skipped_failed_rev on broken rev 2, got %+v", resSkip)
	}
}

func TestSyncAgentStartupCrashRecoveryRollback(t *testing.T) {
	srv, store, _ := newTestServerWithTopo(t)
	ts := httptest.NewServer(srv.AdminHandler())
	defer ts.Close()

	nodeID := "srv-dc1-1"
	topo, err := store.Load()
	if err != nil {
		t.Fatalf("load topo: %v", err)
	}

	t.Run("probe_timeout_auto_rolls_back", func(t *testing.T) {
		workDir := t.TempDir()
		stateDir := filepath.Join(workDir, "state")
		configPath := filepath.Join(workDir, "nebula.yml")
		backupPath := filepath.Join(stateDir, LastKnownGoodFileName)

		goodYAML := "tun:\n  mtu: 1300\n"
		brokenYAML := "tun:\n  mtu: 1200\n"
		if err := atomicWriteFile(backupPath, []byte(goodYAML), 0600); err != nil {
			t.Fatalf("write backup: %v", err)
		}
		if err := atomicWriteFile(configPath, []byte(brokenYAML), 0600); err != nil {
			t.Fatalf("write broken config: %v", err)
		}

		now := time.Now().UTC()
		pendingRaw, _ := json.Marshal(PendingRollbackState{
			TargetRev:   3,
			PreviousRev: 2,
			StartedAt:   now,
			DeadlineAt:  now.Add(140 * time.Millisecond),
			ConfigPath:  configPath,
			BackupPath:  backupPath,
		})
		if err := atomicWriteFile(filepath.Join(stateDir, PendingRollbackFileName), pendingRaw, 0600); err != nil {
			t.Fatalf("write pending_rollback.json: %v", err)
		}

		var restartTriggered atomic.Bool
		var onRollbackCalled atomic.Bool

		cfg := DefaultSyncAgentConfig()
		cfg.ControlPlaneURL = ts.URL
		cfg.NetworkID = topo.Network.Name
		cfg.NodeID = nodeID
		cfg.ControlPlanePubKey = srv.PublicKey()
		cfg.ConfigPath = configPath
		cfg.StateDir = stateDir
		cfg.RollbackTimeout = 140 * time.Millisecond
		cfg.ProbeInterval = 25 * time.Millisecond
		cfg.ConnectivityProbe = func(ctx context.Context) error {
			return errors.New("lighthouse handshake failed")
		}
		cfg.OnRestartRequired = func(ctx context.Context, path string, reason string) error {
			restartTriggered.Store(true)
			return nil
		}
		cfg.OnRollback = func(rev uint64, reason string) {
			if rev == 3 && reason != "" {
				onRollbackCalled.Store(true)
			}
		}

		agent, err := NewSyncAgent(cfg)
		if err != nil {
			t.Fatalf("NewSyncAgent: %v", err)
		}
		if st := agent.Status(); !st.PendingRollback || st.RollbackTargetRev != 3 {
			t.Fatalf("expected Status().PendingRollback=true before startup check, got %+v", st)
		}

		res, err := agent.CheckPendingRollbackOnStartup(context.Background())
		if err != nil {
			t.Fatalf("CheckPendingRollbackOnStartup: %v", err)
		}
		if !res.Pending || !res.RolledBack || res.ActiveRev != 2 {
			t.Fatalf("unexpected startup rollback result: %+v", res)
		}
		if !restartTriggered.Load() || !onRollbackCalled.Load() {
			t.Fatalf("expected OnRestartRequired (%v) and OnRollback (%v) to fire", restartTriggered.Load(), onRollbackCalled.Load())
		}

		restored, err := os.ReadFile(configPath)
		if err != nil {
			t.Fatalf("read restored config: %v", err)
		}
		if string(restored) != goodYAML {
			t.Fatalf("config not restored: got %q, want %q", string(restored), goodYAML)
		}
		if _, err := os.Stat(filepath.Join(stateDir, PendingRollbackFileName)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("pending_rollback.json still present after startup rollback")
		}

		fleet := fetchFleetNode(t, srv, nodeID)
		if fleet.Rev != 2 || fleet.RollbackReason == "" {
			t.Fatalf("expected fleet rollback report at rev 2, got %+v", fleet)
		}
	})

	t.Run("startup_validator_failure_rolls_back_immediately", func(t *testing.T) {
		workDir := t.TempDir()
		stateDir := filepath.Join(workDir, "state")
		configPath := filepath.Join(workDir, "nebula.yml")
		backupPath := filepath.Join(stateDir, LastKnownGoodFileName)

		goodYAML := "tun:\n  mtu: 1300\n"
		if err := atomicWriteFile(backupPath, []byte(goodYAML), 0600); err != nil {
			t.Fatalf("write backup: %v", err)
		}
		if err := atomicWriteFile(configPath, []byte("invalid: [yaml"), 0600); err != nil {
			t.Fatalf("write invalid config: %v", err)
		}
		now := time.Now().UTC()
		pendingRaw, _ := json.Marshal(PendingRollbackState{
			TargetRev:   4,
			PreviousRev: 3,
			StartedAt:   now,
			DeadlineAt:  now.Add(45 * time.Second),
			ConfigPath:  configPath,
			BackupPath:  backupPath,
		})
		if err := atomicWriteFile(filepath.Join(stateDir, PendingRollbackFileName), pendingRaw, 0600); err != nil {
			t.Fatalf("write pending_rollback.json: %v", err)
		}

		cfg := DefaultSyncAgentConfig()
		cfg.ControlPlaneURL = ts.URL
		cfg.NetworkID = topo.Network.Name
		cfg.NodeID = nodeID
		cfg.ControlPlanePubKey = srv.PublicKey()
		cfg.ConfigPath = configPath
		cfg.StateDir = stateDir
		cfg.RollbackTimeout = 45 * time.Second
		cfg.Validator = func(rawYAML string) error {
			return errors.New("syntax error in startup YAML")
		}

		agent, err := NewSyncAgent(cfg)
		if err != nil {
			t.Fatalf("NewSyncAgent: %v", err)
		}
		start := time.Now()
		res, err := agent.CheckPendingRollbackOnStartup(context.Background())
		if err != nil {
			t.Fatalf("CheckPendingRollbackOnStartup: %v", err)
		}
		if !res.RolledBack || res.ActiveRev != 3 || !strings.Contains(res.Reason, "startup config validation failed") {
			t.Fatalf("unexpected startup validator rollback result: %+v", res)
		}
		if time.Since(start) > 2*time.Second {
			t.Fatalf("startup validator failure should roll back immediately, took %s", time.Since(start))
		}
		restored, _ := os.ReadFile(configPath)
		if string(restored) != goodYAML {
			t.Fatalf("config not restored on startup validator failure")
		}
	})

	t.Run("startup_probe_succeeds_commits_target_rev", func(t *testing.T) {
		workDir := t.TempDir()
		stateDir := filepath.Join(workDir, "state")
		configPath := filepath.Join(workDir, "nebula.yml")
		backupPath := filepath.Join(stateDir, LastKnownGoodFileName)

		newGoodYAML := "tun:\n  mtu: 1350\n"
		if err := atomicWriteFile(backupPath, []byte("tun:\n  mtu: 1300\n"), 0600); err != nil {
			t.Fatalf("write backup: %v", err)
		}
		if err := atomicWriteFile(configPath, []byte(newGoodYAML), 0600); err != nil {
			t.Fatalf("write new config: %v", err)
		}
		now := time.Now().UTC()
		pendingRaw, _ := json.Marshal(PendingRollbackState{
			TargetRev:   5,
			PreviousRev: 4,
			StartedAt:   now,
			DeadlineAt:  now.Add(5 * time.Second),
			ConfigPath:  configPath,
			BackupPath:  backupPath,
		})
		if err := atomicWriteFile(filepath.Join(stateDir, PendingRollbackFileName), pendingRaw, 0600); err != nil {
			t.Fatalf("write pending_rollback.json: %v", err)
		}

		cfg := DefaultSyncAgentConfig()
		cfg.ControlPlaneURL = ts.URL
		cfg.NetworkID = topo.Network.Name
		cfg.NodeID = nodeID
		cfg.ControlPlanePubKey = srv.PublicKey()
		cfg.ConfigPath = configPath
		cfg.StateDir = stateDir
		cfg.ConnectivityProbe = func(ctx context.Context) error { return nil }

		agent, err := NewSyncAgent(cfg)
		if err != nil {
			t.Fatalf("NewSyncAgent: %v", err)
		}
		res, err := agent.CheckPendingRollbackOnStartup(context.Background())
		if err != nil {
			t.Fatalf("CheckPendingRollbackOnStartup commit: %v", err)
		}
		if !res.Pending || !res.Committed || res.ActiveRev != 5 {
			t.Fatalf("expected committed rev 5, got %+v", res)
		}
		updatedBackup, _ := os.ReadFile(backupPath)
		if string(updatedBackup) != newGoodYAML {
			t.Fatalf("expected last_known_good.yml updated on startup commit")
		}
		if st := agent.Status(); st.CurrentRev != 5 || st.LastGoodRev != 5 || st.PendingRollback {
			t.Fatalf("unexpected agent status after startup commit: %+v", st)
		}
	})
}

func TestSyncAgentValidatorRejectsInvalidYAMLBeforeDisk(t *testing.T) {
	srv, store, _ := newTestServerWithTopo(t)
	ts := httptest.NewServer(srv.AdminHandler())
	defer ts.Close()

	nodeID := "srv-dc1-1"
	topo, _ := store.Load()
	workDir := t.TempDir()
	stateDir := filepath.Join(workDir, "state")
	configPath := filepath.Join(workDir, "nebula.yml")
	rev1YAML := seedNodeConfigOnDisk(t, store, nodeID, configPath)

	var rejectNext atomic.Bool
	var restartCalled atomic.Bool

	cfg := DefaultSyncAgentConfig()
	cfg.ControlPlaneURL = ts.URL
	cfg.NetworkID = topo.Network.Name
	cfg.NodeID = nodeID
	cfg.ControlPlanePubKey = srv.PublicKey()
	cfg.ConfigPath = configPath
	cfg.StateDir = stateDir
	cfg.Validator = func(rawYAML string) error {
		if rejectNext.Load() {
			return errors.New("invalid mtu setting")
		}
		return nil
	}
	cfg.RestartApply = func(ctx context.Context, bundle *SignedConfigBundle, newConfigPath string) error {
		restartCalled.Store(true)
		return nil
	}

	agent, err := NewSyncAgent(cfg)
	if err != nil {
		t.Fatalf("NewSyncAgent: %v", err)
	}
	ctx := context.Background()
	if _, err := agent.PollOnce(ctx); err != nil {
		t.Fatalf("initial sync rev 1: %v", err)
	}

	// Push structural rev 2 and make Validator reject it in memory.
	topo2, _ := store.Load()
	n2, _ := topo2.NodeByID(nodeID)
	n2.MTU = 1260
	if _, err := store.Save(topo2); err != nil {
		t.Fatalf("save rev 2: %v", err)
	}
	rejectNext.Store(true)

	res, err := agent.PollOnce(ctx)
	if !errors.Is(err, ErrConfigValidationFailed) {
		t.Fatalf("expected ErrConfigValidationFailed, got err=%v res=%+v", err, res)
	}
	if res == nil || res.Action != SyncActionRejected || res.Rev != 1 {
		t.Fatalf("unexpected reject result: %+v", res)
	}
	if restartCalled.Load() {
		t.Fatalf("RestartApply must NOT be called when Validator fails")
	}
	if _, err := os.Stat(filepath.Join(stateDir, PendingRollbackFileName)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("pending_rollback.json must NOT be created when Validator fails")
	}
	diskCfg, _ := os.ReadFile(configPath)
	if string(diskCfg) != rev1YAML {
		t.Fatalf("ConfigPath must NOT be modified when Validator fails")
	}
	fleet := fetchFleetNode(t, srv, nodeID)
	if fleet.Rev != 1 || !strings.Contains(fleet.RollbackReason, "config validation failed") {
		t.Fatalf("fleet should report config validation failure on rev 1, got %+v", fleet)
	}
}

func TestSyncAgentManualApprovalMode(t *testing.T) {
	srv, store, _ := newTestServerWithTopo(t)
	ts := httptest.NewServer(srv.AdminHandler())
	defer ts.Close()

	nodeID := "srv-dc1-1"
	topo, _ := store.Load()
	workDir := t.TempDir()
	stateDir := filepath.Join(workDir, "state")
	configPath := filepath.Join(workDir, "nebula.yml")
	seedNodeConfigOnDisk(t, store, nodeID, configPath)

	var pendingCallbacks atomic.Int32
	var hotApplied atomic.Int32
	var restartApplied atomic.Int32

	cfg := DefaultSyncAgentConfig()
	cfg.ControlPlaneURL = ts.URL
	cfg.NetworkID = topo.Network.Name
	cfg.NodeID = nodeID
	cfg.ControlPlanePubKey = srv.PublicKey()
	cfg.ConfigPath = configPath
	cfg.StateDir = stateDir
	cfg.AutoApply = false
	cfg.OnPendingBundle = func(bundle *SignedConfigBundle) {
		pendingCallbacks.Add(1)
	}
	cfg.HotApply = func(ctx context.Context, bundle *SignedConfigBundle) error {
		hotApplied.Add(1)
		return nil
	}
	cfg.RestartApply = func(ctx context.Context, bundle *SignedConfigBundle, newConfigPath string) error {
		restartApplied.Add(1)
		return nil
	}

	agent, err := NewSyncAgent(cfg)
	if err != nil {
		t.Fatalf("NewSyncAgent: %v", err)
	}
	ctx := context.Background()

	// Poll 1: buffers rev 1 without applying.
	res, err := agent.PollOnce(ctx)
	if err != nil {
		t.Fatalf("PollOnce manual mode: %v", err)
	}
	if res.Action != SyncActionPendingApproval || res.Rev != 0 || res.TargetRev != 1 {
		t.Fatalf("expected pending_approval target=1, got %+v", res)
	}
	if hotApplied.Load() != 0 || restartApplied.Load() != 0 || pendingCallbacks.Load() != 1 {
		t.Fatalf("unexpected callback counts: hot=%d restart=%d pending=%d", hotApplied.Load(), restartApplied.Load(), pendingCallbacks.Load())
	}
	if st := agent.Status(); !st.PendingApproval || st.PendingRev != 1 || st.AutoApply {
		t.Fatalf("unexpected manual-mode status: %+v", st)
	}

	// Poll 2 for same rev 1 does not spam OnPendingBundle.
	if _, err := agent.PollOnce(ctx); err != nil {
		t.Fatalf("second PollOnce manual mode: %v", err)
	}
	if pendingCallbacks.Load() != 1 {
		t.Fatalf("expected OnPendingBundle fired once for rev 1, got %d", pendingCallbacks.Load())
	}

	// ApprovePending applies rev 1 and clears buffer.
	appRes, err := agent.ApprovePending(ctx)
	if err != nil {
		t.Fatalf("ApprovePending: %v", err)
	}
	if appRes.Action != SyncActionHotReloaded || appRes.Rev != 1 || hotApplied.Load() != 1 {
		t.Fatalf("unexpected ApprovePending result: %+v hot=%d", appRes, hotApplied.Load())
	}
	if st := agent.Status(); st.PendingApproval || st.CurrentRev != 1 {
		t.Fatalf("expected pending cleared and rev=1, got %+v", st)
	}
	if _, err := agent.ApprovePending(ctx); !errors.Is(err, ErrNoPendingBundle) {
		t.Fatalf("second ApprovePending: got %v, want ErrNoPendingBundle", err)
	}
}

func TestSyncAgentSecurityRejectionsAndLifecycle(t *testing.T) {
	cpPub, cpPriv, err := GenerateSigningKeyPair()
	if err != nil {
		t.Fatalf("GenerateSigningKeyPair: %v", err)
	}
	_, wrongPriv, err := GenerateSigningKeyPair()
	if err != nil {
		t.Fatalf("GenerateSigningKeyPair wrong: %v", err)
	}

	now := time.Date(2026, 12, 24, 15, 0, 0, 0, time.UTC)
	var mu sync.Mutex
	var nextStatus int
	var nextBundle *SignedConfigBundle

	fakeCP := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/cp/sync/bundle":
			mu.Lock()
			st := nextStatus
			b := nextBundle
			mu.Unlock()
			if st == http.StatusForbidden {
				writeJSONError(w, http.StatusForbidden, "node revoked")
				return
			}
			if st == http.StatusNotModified {
				w.WriteHeader(http.StatusNotModified)
				return
			}
			writeJSON(w, http.StatusOK, b)
		case "/api/cp/sync/ack":
			writeJSON(w, http.StatusOK, map[string]any{"ok": true, "current_rev": 2, "force_rotate": false})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer fakeCP.Close()

	workDir := t.TempDir()
	stateDir := filepath.Join(workDir, "state")
	configPath := filepath.Join(workDir, "nebula.yml")
	origYAML := "tun:\n  mtu: 1300\n"
	if err := atomicWriteFile(configPath, []byte(origYAML), 0600); err != nil {
		t.Fatalf("seed config: %v", err)
	}

	cfg := DefaultSyncAgentConfig()
	cfg.ControlPlaneURL = fakeCP.URL
	cfg.NetworkID = "test-mesh"
	cfg.NodeID = "node-a"
	cfg.ControlPlanePubKey = cpPub
	cfg.ConfigPath = configPath
	cfg.StateDir = stateDir
	cfg.PollInterval = 50 * time.Millisecond
	cfg.Now = func() time.Time { return now }

	agent, err := NewSyncAgent(cfg)
	if err != nil {
		t.Fatalf("NewSyncAgent: %v", err)
	}
	ctx := context.Background()

	// Apply valid rev 2 first so we can test stale rev <= 2.
	validRev2 := &SignedConfigBundle{
		Rev:       2,
		NetworkID: "test-mesh",
		NodeID:    "node-a",
		IssuedAt:  now,
		ExpiresAt: now.Add(time.Hour),
	}
	if err := validRev2.Sign(cpPriv); err != nil {
		t.Fatalf("sign validRev2: %v", err)
	}
	mu.Lock()
	nextStatus = http.StatusOK
	nextBundle = validRev2
	mu.Unlock()
	if res, err := agent.PollOnce(ctx); err != nil || res.Rev != 2 {
		t.Fatalf("apply validRev2: res=%+v err=%v", res, err)
	}

	cases := []struct {
		name    string
		build   func() *SignedConfigBundle
		wantErr error
	}{
		{
			name: "tampered_signature",
			build: func() *SignedConfigBundle {
				b := &SignedConfigBundle{Rev: 3, NetworkID: "test-mesh", NodeID: "node-a", IssuedAt: now}
				_ = b.Sign(cpPriv)
				b.Rev = 4 // tamper after signing
				return b
			},
			wantErr: ErrInvalidSignature,
		},
		{
			name: "wrong_signing_key",
			build: func() *SignedConfigBundle {
				b := &SignedConfigBundle{Rev: 3, NetworkID: "test-mesh", NodeID: "node-a", IssuedAt: now}
				_ = b.Sign(wrongPriv)
				return b
			},
			wantErr: ErrInvalidSignature,
		},
		{
			name: "wrong_node_id",
			build: func() *SignedConfigBundle {
				b := &SignedConfigBundle{Rev: 3, NetworkID: "test-mesh", NodeID: "node-b", IssuedAt: now}
				_ = b.Sign(cpPriv)
				return b
			},
			wantErr: ErrBundleWrongNode,
		},
		{
			name: "wrong_network_id",
			build: func() *SignedConfigBundle {
				b := &SignedConfigBundle{Rev: 3, NetworkID: "other-mesh", NodeID: "node-a", IssuedAt: now}
				_ = b.Sign(cpPriv)
				return b
			},
			wantErr: ErrBundleWrongNetwork,
		},
		{
			name: "stale_revision",
			build: func() *SignedConfigBundle {
				b := &SignedConfigBundle{Rev: 2, NetworkID: "test-mesh", NodeID: "node-a", IssuedAt: now}
				_ = b.Sign(cpPriv)
				return b
			},
			wantErr: ErrBundleStaleRev,
		},
		{
			name: "expired_bundle",
			build: func() *SignedConfigBundle {
				b := &SignedConfigBundle{
					Rev:       3,
					NetworkID: "test-mesh",
					NodeID:    "node-a",
					IssuedAt:  now.Add(-2 * time.Hour),
					ExpiresAt: now.Add(-time.Minute),
				}
				_ = b.Sign(cpPriv)
				return b
			},
			wantErr: ErrBundleExpired,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			mu.Lock()
			nextStatus = http.StatusOK
			nextBundle = tc.build()
			mu.Unlock()

			_, err := agent.PollOnce(ctx)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("%s: got err=%v, want %v", tc.name, err, tc.wantErr)
			}
			if st := agent.Status(); st.CurrentRev != 2 {
				t.Fatalf("%s mutated CurrentRev to %d", tc.name, st.CurrentRev)
			}
		})
	}

	// 403 Forbidden -> ErrNodeRevoked, config on disk untouched.
	mu.Lock()
	nextStatus = http.StatusForbidden
	mu.Unlock()
	if _, err := agent.PollOnce(ctx); !errors.Is(err, ErrNodeRevoked) {
		t.Fatalf("403 revoked: got err=%v, want ErrNodeRevoked", err)
	}
	if st := agent.Status(); !st.Revoked || st.CurrentRev != 2 {
		t.Fatalf("unexpected status after 403: %+v", st)
	}
	if gotYAML, _ := os.ReadFile(configPath); string(gotYAML) != origYAML {
		t.Fatalf("config was modified on 403 revoked response")
	}

	// Verify Start/TriggerSync/Status JSON/Close lifecycle cleanly under -race.
	mu.Lock()
	nextStatus = http.StatusNotModified
	mu.Unlock()

	runCtx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := agent.Start(runCtx); err != nil {
		t.Fatalf("Start: %v", err)
	}
	agent.TriggerSync()
	time.Sleep(40 * time.Millisecond)

	rawStatus, err := json.Marshal(agent.Status())
	if err != nil {
		t.Fatalf("marshal Status(): %v", err)
	}
	if !strings.Contains(string(rawStatus), `"current_rev":2`) {
		t.Fatalf("unexpected Status JSON: %s", string(rawStatus))
	}
	if err := agent.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	// Idempotent second Close.
	if err := agent.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
}

func TestRenewalAgentNearExpiryAndPrivateKeyStaysLocal(t *testing.T) {
	nodeID := "srv-dc1-1"
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)

	initPubPEM, initPrivPEM, err := GenerateEd25519KeyPairPEM()
	if err != nil {
		t.Fatalf("GenerateEd25519KeyPairPEM: %v", err)
	}
	initPub, err := ParseEd25519PublicKeyPEM(initPubPEM)
	if err != nil {
		t.Fatalf("ParseEd25519PublicKeyPEM: %v", err)
	}
	initPriv, err := ParseEd25519PrivateKeyPEM(initPrivPEM)
	if err != nil {
		t.Fatalf("ParseEd25519PrivateKeyPEM: %v", err)
	}

	var keyMu sync.RWMutex
	activePub := initPub
	activePriv := initPriv
	activeNotAfter := now.Add(30 * 24 * time.Hour) // 30 days left -> should NOT renew yet

	var generatedPrivKeys []string
	var lastRenewReqBody []byte
	var renewCalls atomic.Int32

	srv, _, _ := newTestServerWithTopo(t, func(cfg *ServerConfig) {
		cfg.Now = func() time.Time { return now }
		cfg.RenewalProofVerifier = Ed25519ProofVerifier(func(ctx context.Context, node *NodeSpec) (ed25519.PublicKey, error) {
			keyMu.RLock()
			defer keyMu.RUnlock()
			return activePub, nil
		})
		cfg.CertRenewer = func(ctx context.Context, topo *Topology, node *NodeSpec, newPubKeyPEM string) (string, string, string, time.Time, error) {
			renewCalls.Add(1)
			newNotAfter := now.Add(90 * 24 * time.Hour)
			certPEM := fmt.Sprintf("-----BEGIN NEBULA CERTIFICATE-----\nRENEWED-%s-%d\n-----END NEBULA CERTIFICATE-----\n", node.ID, newNotAfter.Unix())
			return certPEM, "-----BEGIN NEBULA CERTIFICATE-----\nCA\n-----END NEBULA CERTIFICATE-----\n", "", newNotAfter, nil
		}
	})

	var gotCacheControl string
	inspector := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/cp/renew" {
			body, _ := io.ReadAll(r.Body)
			keyMu.Lock()
			lastRenewReqBody = append([]byte(nil), body...)
			keyMu.Unlock()
			r.Body = io.NopCloser(bytes.NewReader(body))
		}
		rec := httptest.NewRecorder()
		srv.AdminHandler().ServeHTTP(rec, r)
		if r.URL.Path == "/api/cp/renew" {
			keyMu.Lock()
			gotCacheControl = rec.Header().Get("Cache-Control")
			keyMu.Unlock()
		}
		for k, vv := range rec.Header() {
			for _, v := range vv {
				w.Header().Add(k, v)
			}
		}
		w.WriteHeader(rec.Code)
		_, _ = w.Write(rec.Body.Bytes())
	})
	ts := httptest.NewServer(inspector)
	defer ts.Close()

	var appliedPrivPEM string
	var appliedResp *RenewResponse

	agent, err := NewRenewalAgent(RenewalAgentConfig{
		ControlPlaneURL: ts.URL,
		NodeID:          nodeID,
		Curve:           "CURVE25519",
		RenewBefore:     14 * 24 * time.Hour,
		Now:             func() time.Time { return now },
		CertNotAfter: func() time.Time {
			keyMu.RLock()
			defer keyMu.RUnlock()
			return activeNotAfter
		},
		GenerateKeyPair: func() (string, string, error) {
			pub, priv, genErr := GenerateEd25519KeyPairPEM()
			if genErr == nil {
				keyMu.Lock()
				generatedPrivKeys = append(generatedPrivKeys, priv)
				keyMu.Unlock()
			}
			return pub, priv, genErr
		},
		SignWithCurrentKey: func(payload []byte) ([]byte, error) {
			keyMu.RLock()
			priv := activePriv
			keyMu.RUnlock()
			return ed25519.Sign(priv, payload), nil
		},
		ApplyRenewedCert: func(ctx context.Context, newPrivKeyPEM string, resp *RenewResponse) error {
			newPriv, pErr := ParseEd25519PrivateKeyPEM(newPrivKeyPEM)
			if pErr != nil {
				return pErr
			}
			keyMu.Lock()
			appliedPrivPEM = newPrivKeyPEM
			appliedResp = resp
			activePriv = newPriv
			activePub = newPriv.Public().(ed25519.PublicKey)
			activeNotAfter = resp.NotAfter
			keyMu.Unlock()
			return nil
		},
	})
	if err != nil {
		t.Fatalf("NewRenewalAgent: %v", err)
	}

	ctx := context.Background()

	// 30 days remaining -> CheckOnce does NOT renew.
	resNoop, err := agent.CheckOnce(ctx)
	if err != nil {
		t.Fatalf("CheckOnce 30d: %v", err)
	}
	if resNoop.Renewed || renewCalls.Load() != 0 {
		t.Fatalf("expected no renewal at 30d TTL, got res=%+v calls=%d", resNoop, renewCalls.Load())
	}

	// Simulate < 14 days remaining (10 days) -> auto-renews!
	keyMu.Lock()
	activeNotAfter = now.Add(10 * 24 * time.Hour)
	keyMu.Unlock()

	res, err := agent.CheckOnce(ctx)
	if err != nil {
		t.Fatalf("CheckOnce 10d: %v", err)
	}
	if !res.Renewed || renewCalls.Load() != 1 {
		t.Fatalf("expected renewal at 10d TTL, got res=%+v calls=%d", res, renewCalls.Load())
	}
	if !res.NewNotAfter.Equal(now.Add(90 * 24 * time.Hour)) {
		t.Fatalf("unexpected renewed NotAfter: %s", res.NewNotAfter)
	}

	keyMu.RLock()
	reqWire := string(lastRenewReqBody)
	privs := append([]string(nil), generatedPrivKeys...)
	cc := gotCacheControl
	gotAppliedPriv := appliedPrivPEM
	gotAppliedResp := appliedResp
	keyMu.RUnlock()

	if cc != "no-store" {
		t.Fatalf("expected Cache-Control: no-store on /api/cp/renew, got %q", cc)
	}
	if gotAppliedPriv == "" || gotAppliedResp == nil || !strings.Contains(gotAppliedResp.CertPEM, "RENEWED-"+nodeID) {
		t.Fatalf("ApplyRenewedCert did not receive expected key/cert")
	}
	// Private key MUST NEVER appear in the HTTP request body!
	for _, privPEM := range privs {
		if strings.Contains(reqWire, privPEM) || strings.Contains(reqWire, "PRIVATE KEY") {
			t.Fatalf("CRITICAL: private key material leaked into /api/cp/renew HTTP request body!")
		}
	}
	if !strings.Contains(reqWire, "PUBLIC KEY") {
		t.Fatalf("expected new_public_key_pem in /api/cp/renew request body")
	}
}

func TestRenewalForceRotateEndToEndWithSyncAgent(t *testing.T) {
	nodeID := "srv-dc1-1"
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)

	initPubPEM, initPrivPEM, err := GenerateEd25519KeyPairPEM()
	if err != nil {
		t.Fatalf("GenerateEd25519KeyPairPEM: %v", err)
	}
	initPub, _ := ParseEd25519PublicKeyPEM(initPubPEM)
	initPriv, _ := ParseEd25519PrivateKeyPEM(initPrivPEM)

	var keyMu sync.RWMutex
	activePub := initPub
	activePriv := initPriv
	initialNotAfter := now.Add(60 * 24 * time.Hour) // Plenty of TTL left; only force_rotate triggers renewal!
	activeNotAfter := initialNotAfter
	renewedNotAfter := now.Add(180 * 24 * time.Hour)

	srv, store, _ := newTestServerWithTopo(t, func(cfg *ServerConfig) {
		cfg.Now = func() time.Time { return now }
		cfg.RenewalProofVerifier = Ed25519ProofVerifier(func(ctx context.Context, node *NodeSpec) (ed25519.PublicKey, error) {
			keyMu.RLock()
			defer keyMu.RUnlock()
			return activePub, nil
		})
		cfg.CertRenewer = func(ctx context.Context, topo *Topology, node *NodeSpec, newPubKeyPEM string) (string, string, string, time.Time, error) {
			certPEM := fmt.Sprintf("-----BEGIN NEBULA CERTIFICATE-----\nROTATED-%s\n-----END NEBULA CERTIFICATE-----\n", node.ID)
			return certPEM, "", "", renewedNotAfter, nil
		}
	})
	ts := httptest.NewServer(srv.AdminHandler())
	defer ts.Close()

	topo, _ := store.Load()
	workDir := t.TempDir()
	stateDir := filepath.Join(workDir, "state")
	configPath := filepath.Join(workDir, "nebula.yml")
	seedNodeConfigOnDisk(t, store, nodeID, configPath)

	var syncAgent *SyncAgent
	var renewAgent *RenewalAgent
	renewDoneCh := make(chan struct{}, 1)

	renewAgent, err = NewRenewalAgent(RenewalAgentConfig{
		ControlPlaneURL: ts.URL,
		NodeID:          nodeID,
		CheckInterval:   time.Hour,
		RenewBefore:     14 * 24 * time.Hour,
		BackoffMin:      20 * time.Millisecond,
		BackoffMax:      100 * time.Millisecond,
		Now:             func() time.Time { return now },
		CertNotAfter: func() time.Time {
			keyMu.RLock()
			defer keyMu.RUnlock()
			return activeNotAfter
		},
		GenerateKeyPair: GenerateEd25519KeyPairPEM,
		SignWithCurrentKey: func(payload []byte) ([]byte, error) {
			keyMu.RLock()
			priv := activePriv
			keyMu.RUnlock()
			return ed25519.Sign(priv, payload), nil
		},
		ApplyRenewedCert: func(ctx context.Context, newPrivKeyPEM string, resp *RenewResponse) error {
			newPriv, pErr := ParseEd25519PrivateKeyPEM(newPrivKeyPEM)
			if pErr != nil {
				return pErr
			}
			keyMu.Lock()
			activePriv = newPriv
			activePub = newPriv.Public().(ed25519.PublicKey)
			activeNotAfter = resp.NotAfter
			keyMu.Unlock()
			return nil
		},
		OnRenewed: func(resp *RenewResponse) {
			if syncAgent != nil {
				syncAgent.TriggerSync()
			}
			select {
			case renewDoneCh <- struct{}{}:
			default:
			}
		},
	})
	if err != nil {
		t.Fatalf("NewRenewalAgent: %v", err)
	}

	syncCfg := DefaultSyncAgentConfig()
	syncCfg.ControlPlaneURL = ts.URL
	syncCfg.NetworkID = topo.Network.Name
	syncCfg.NodeID = nodeID
	syncCfg.ControlPlanePubKey = srv.PublicKey()
	syncCfg.ConfigPath = configPath
	syncCfg.StateDir = stateDir
	syncCfg.PollInterval = 50 * time.Millisecond
	syncCfg.Now = func() time.Time { return now }
	syncCfg.CertNotAfter = func() time.Time {
		keyMu.RLock()
		defer keyMu.RUnlock()
		return activeNotAfter
	}
	syncCfg.OnForceRotate = func(ctx context.Context) {
		renewAgent.TriggerForceRotate()
	}

	syncAgent, err = NewSyncAgent(syncCfg)
	if err != nil {
		t.Fatalf("NewSyncAgent: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Step 1: initial sync establishes baseline cert_not_after on Control Plane.
	if _, err := syncAgent.PollOnce(ctx); err != nil {
		t.Fatalf("initial sync PollOnce: %v", err)
	}
	fleetInit := fetchFleetNode(t, srv, nodeID)
	if !fleetInit.CertNotAfter.Equal(initialNotAfter) || fleetInit.ForceRotate {
		t.Fatalf("unexpected initial fleet state: %+v", fleetInit)
	}

	// Step 2: admin invokes POST /api/cp/nodes/{id}/force-rotate.
	rrRot := doAdminReq(t, srv.AdminHandler(), http.MethodPost, "/api/cp/nodes/"+nodeID+"/force-rotate", srv.AdminToken(), nil)
	if rrRot.Code != http.StatusOK {
		t.Fatalf("force-rotate: status=%d body=%s", rrRot.Code, rrRot.Body.String())
	}

	// Step 3: start both agents; sync ACK receives force_rotate=true -> triggers renewal -> next ACK clears force_rotate!
	if err := renewAgent.Start(ctx); err != nil {
		t.Fatalf("renewAgent.Start: %v", err)
	}
	defer func() { _ = renewAgent.Close() }()

	if err := syncAgent.Start(ctx); err != nil {
		t.Fatalf("syncAgent.Start: %v", err)
	}
	defer func() { _ = syncAgent.Close() }()

	select {
	case <-renewDoneCh:
	case <-time.After(3 * time.Second):
		t.Fatalf("timed out waiting for force-rotate renewal")
	}

	// Wait for follow-up sync ACK to clear force_rotate on Control Plane.
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		fl := fetchFleetNode(t, srv, nodeID)
		if !fl.ForceRotate && fl.CertNotAfter.Equal(renewedNotAfter) {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("force_rotate did not clear on Control Plane; final fleet=%+v", fetchFleetNode(t, srv, nodeID))
}

func TestRenewalSecurityRevokedReplaySkewPeerIPAndCSRF(t *testing.T) {
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)

	pubPEM, privPEM, err := GenerateEd25519KeyPairPEM()
	if err != nil {
		t.Fatalf("GenerateEd25519KeyPairPEM: %v", err)
	}
	pub, _ := ParseEd25519PublicKeyPEM(pubPEM)
	priv, _ := ParseEd25519PrivateKeyPEM(privPEM)
	newPubPEM, _, err := GenerateEd25519KeyPairPEM()
	if err != nil {
		t.Fatalf("GenerateEd25519KeyPairPEM new: %v", err)
	}

	srv, store, _ := newTestServerWithTopo(t, func(cfg *ServerConfig) {
		cfg.Now = func() time.Time { return now }
		cfg.RenewalProofVerifier = Ed25519ProofVerifier(func(ctx context.Context, node *NodeSpec) (ed25519.PublicKey, error) {
			return pub, nil
		})
		cfg.CertRenewer = func(ctx context.Context, topo *Topology, node *NodeSpec, pk string) (string, string, string, time.Time, error) {
			return "-----BEGIN NEBULA CERTIFICATE-----\nOK\n-----END NEBULA CERTIFICATE-----\n", "", "", now.Add(90 * 24 * time.Hour), nil
		}
	})

	// Add a revoked node and an offline node to topology.
	topo, err := store.Load()
	if err != nil {
		t.Fatalf("load topo: %v", err)
	}
	activeNodeID := "srv-dc1-1"
	activeNode, ok := topo.NodeByID(activeNodeID)
	if !ok {
		t.Fatalf("missing %s", activeNodeID)
	}
	activeVPNIP := activeNode.VPNIP
	topo.Nodes = append(topo.Nodes,
		NodeSpec{ID: "revoked-node", Name: "revoked-node", VPNIP: "10.100.0.201", Profile: "desktop", Revoked: true},
		NodeSpec{ID: "offline-node", Name: "offline-node", VPNIP: "10.100.0.202", Profile: "desktop", Offline: true},
	)
	if _, err := store.Save(topo); err != nil {
		t.Fatalf("save topo: %v", err)
	}

	makeSignedReq := func(nodeID string, ts time.Time, nonce string, signKey ed25519.PrivateKey) []byte {
		payload := CanonicalRenewPayload(nodeID, newPubPEM, ts, nonce)
		req := RenewRequest{
			NodeID:          nodeID,
			NewPublicKeyPEM: newPubPEM,
			Timestamp:       ts,
			Nonce:           nonce,
			Signature:       ed25519.Sign(signKey, payload),
		}
		raw, _ := json.Marshal(req)
		return raw
	}

	postRenew := func(body []byte, remoteAddr string, contentType string, origin string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/api/cp/renew", bytes.NewReader(body))
		req.RemoteAddr = remoteAddr
		if contentType != "" {
			req.Header.Set("Content-Type", contentType)
		}
		if origin != "" {
			req.Header.Set("Origin", origin)
		}
		rr := httptest.NewRecorder()
		srv.AdminHandler().ServeHTTP(rr, req)
		return rr
	}

	// 1. Mesh peer-IP spoofing rejected with 403.
	spoofBody := makeSignedReq(activeNodeID, now, "nonce-spoof-1", priv)
	if rr := postRenew(spoofBody, "10.100.0.99:4444", "application/json", ""); rr.Code != http.StatusForbidden {
		t.Fatalf("peer-IP spoofing on /api/cp/renew: got %d, want 403 (%s)", rr.Code, rr.Body.String())
	}

	// 2. Revoked and offline nodes rejected with 403.
	if rr := postRenew(makeSignedReq("revoked-node", now, "nonce-revoked-1", priv), "127.0.0.1:4444", "application/json", ""); rr.Code != http.StatusForbidden {
		t.Fatalf("revoked node /api/cp/renew: got %d, want 403", rr.Code)
	}
	if rr := postRenew(makeSignedReq("offline-node", now, "nonce-offline-1", priv), "127.0.0.1:4444", "application/json", ""); rr.Code != http.StatusForbidden {
		t.Fatalf("offline node /api/cp/renew: got %d, want 403", rr.Code)
	}

	// 3. Stale (>5m past) and far-future (>5m ahead) timestamps rejected with 401.
	if rr := postRenew(makeSignedReq(activeNodeID, now.Add(-6*time.Minute), "nonce-stale-past", priv), activeVPNIP+":4444", "application/json", ""); rr.Code != http.StatusUnauthorized {
		t.Fatalf("stale past timestamp: got %d, want 401", rr.Code)
	}
	if rr := postRenew(makeSignedReq(activeNodeID, now.Add(6*time.Minute), "nonce-stale-future", priv), activeVPNIP+":4444", "application/json", ""); rr.Code != http.StatusUnauthorized {
		t.Fatalf("stale future timestamp: got %d, want 401", rr.Code)
	}

	// 4. Invalid proof-of-possession signature rejected with 401.
	_, otherPriv, _ := GenerateSigningKeyPair()
	if rr := postRenew(makeSignedReq(activeNodeID, now, "nonce-bad-sig", otherPriv), activeVPNIP+":4444", "application/json", ""); rr.Code != http.StatusUnauthorized {
		t.Fatalf("bad PoP signature: got %d, want 401", rr.Code)
	}

	// 5. Anti-CSRF Origin without admin token -> 403; non-JSON Content-Type -> 415.
	validBody := makeSignedReq(activeNodeID, now, "nonce-valid-1", priv)
	if rr := postRenew(validBody, activeVPNIP+":4444", "application/json", "https://evil.example.net"); rr.Code != http.StatusForbidden {
		t.Fatalf("cross-origin /api/cp/renew: got %d, want 403", rr.Code)
	}
	if rr := postRenew(validBody, activeVPNIP+":4444", "text/plain", ""); rr.Code != http.StatusUnsupportedMediaType {
		t.Fatalf("text/plain /api/cp/renew: got %d, want 415", rr.Code)
	}

	// 6. Valid request from exact node VPNIP succeeds with 200 and Cache-Control: no-store.
	rrOK := postRenew(validBody, activeVPNIP+":4444", "application/json", "")
	if rrOK.Code != http.StatusOK {
		t.Fatalf("valid /api/cp/renew from node VPNIP: got %d (%s)", rrOK.Code, rrOK.Body.String())
	}
	if cc := rrOK.Header().Get("Cache-Control"); cc != "no-store" {
		t.Fatalf("expected Cache-Control: no-store, got %q", cc)
	}

	// 7. Replaying exact captured RenewRequest (same nonce) MUST fail with 401.
	rrReplay := postRenew(validBody, activeVPNIP+":4444", "application/json", "")
	if rrReplay.Code != http.StatusUnauthorized {
		t.Fatalf("replayed RenewRequest: got %d, want 401 (%s)", rrReplay.Code, rrReplay.Body.String())
	}

	// 8. Concurrent replay race check under -race: only 1 out of 8 identical requests succeeds.
	raceBody := makeSignedReq(activeNodeID, now, "nonce-concurrent-race", priv)
	var okCount, rejectCount atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			rr := postRenew(raceBody, activeVPNIP+":4444", "application/json", "")
			switch rr.Code {
			case http.StatusOK:
				okCount.Add(1)
			case http.StatusUnauthorized:
				rejectCount.Add(1)
			default:
				t.Errorf("unexpected status in concurrent replay test: %d", rr.Code)
			}
		}()
	}
	wg.Wait()
	if okCount.Load() != 1 || rejectCount.Load() != 7 {
		t.Fatalf("concurrent replay results: ok=%d rejected=%d, want 1/7", okCount.Load(), rejectCount.Load())
	}
}

func TestSyncAgentForwardOnRestartRequiredAndFailClosed(t *testing.T) {
	srv, store, _ := newTestServerWithTopo(t)
	ts := httptest.NewServer(srv.AdminHandler())
	defer ts.Close()

	nodeID := "srv-dc1-1"
	topo, _ := store.Load()

	// 1. Fail-closed when NEITHER RestartApply nor OnRestartRequired is configured.
	t.Run("fail_closed_without_restart_callbacks", func(t *testing.T) {
		workDir := t.TempDir()
		stateDir := filepath.Join(workDir, "state")
		configPath := filepath.Join(workDir, "nebula.yml")
		origYAML := seedNodeConfigOnDisk(t, store, nodeID, configPath)

		cfg := DefaultSyncAgentConfig()
		cfg.ControlPlaneURL = ts.URL
		cfg.NetworkID = topo.Network.Name
		cfg.NodeID = nodeID
		cfg.ControlPlanePubKey = srv.PublicKey()
		cfg.ConfigPath = configPath
		cfg.StateDir = stateDir
		agent, err := NewSyncAgent(cfg)
		if err != nil {
			t.Fatalf("NewSyncAgent: %v", err)
		}
		if _, err := agent.PollOnce(context.Background()); err != nil {
			t.Fatalf("initial hot rev 1: %v", err)
		}

		// Push structural change (MTU).
		topo2, _ := store.Load()
		n2, _ := topo2.NodeByID(nodeID)
		n2.MTU = 1270
		if _, err := store.Save(topo2); err != nil {
			t.Fatalf("save rev 2: %v", err)
		}

		if _, err := agent.PollOnce(context.Background()); !errors.Is(err, ErrRestartNotConfigured) {
			t.Fatalf("expected ErrRestartNotConfigured, got %v", err)
		}
		if got, _ := os.ReadFile(configPath); string(got) != origYAML {
			t.Fatalf("ConfigPath must NOT be modified when no restart callback is configured")
		}
		if _, err := os.Stat(filepath.Join(stateDir, PendingRollbackFileName)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("pending_rollback.json must NOT be created when no restart callback is configured")
		}
		if st := agent.Status(); st.CurrentRev != 1 {
			t.Fatalf("CurrentRev must remain 1, got %d", st.CurrentRev)
		}
	})

	// 2. Forward structural apply using ONLY OnRestartRequired (RestartApply == nil).
	t.Run("on_restart_required_only_forward_apply", func(t *testing.T) {
		workDir := t.TempDir()
		stateDir := filepath.Join(workDir, "state")
		configPath := filepath.Join(workDir, "nebula.yml")
		seedNodeConfigOnDisk(t, store, nodeID, configPath)

		// Bump MTU again so rev 3 differs from on-disk rev 2.
		topoCur, _ := store.Load()
		nCur, _ := topoCur.NodeByID(nodeID)
		nCur.MTU = 1290
		targetRev, err := store.Save(topoCur)
		if err != nil {
			t.Fatalf("save targetRev: %v", err)
		}

		var restartReqCalled atomic.Int32
		var restartReqPath string
		cfg := DefaultSyncAgentConfig()
		cfg.ControlPlaneURL = ts.URL
		cfg.NetworkID = topo.Network.Name
		cfg.NodeID = nodeID
		cfg.ControlPlanePubKey = srv.PublicKey()
		cfg.ConfigPath = configPath
		cfg.StateDir = stateDir
		cfg.RollbackTimeout = 200 * time.Millisecond
		cfg.ProbeInterval = 20 * time.Millisecond
		cfg.OnRestartRequired = func(ctx context.Context, path string, reason string) error {
			restartReqCalled.Add(1)
			restartReqPath = path
			return nil
		}
		cfg.ConnectivityProbe = func(ctx context.Context) error { return nil }

		agent, err := NewSyncAgent(cfg)
		if err != nil {
			t.Fatalf("NewSyncAgent: %v", err)
		}
		res, err := agent.PollOnce(context.Background())
		if err != nil {
			t.Fatalf("PollOnce OnRestartRequired-only: %v", err)
		}
		if res.Action != SyncActionRestarted || res.Rev != targetRev {
			t.Fatalf("got %+v, want restarted rev=%d", res, targetRev)
		}
		if restartReqCalled.Load() != 1 || restartReqPath != configPath {
			t.Fatalf("OnRestartRequired calls=%d path=%q", restartReqCalled.Load(), restartReqPath)
		}
	})
}

func TestSyncAgentCrashRecoveryFailedRevAndPendingGuard(t *testing.T) {
	srv, store, _ := newTestServerWithTopo(t)
	ts := httptest.NewServer(srv.AdminHandler())
	defer ts.Close()

	nodeID := "srv-dc1-1"
	topo, _ := store.Load()

	// 1. Startup crash-recovery when FailedRev == pending.TargetRev MUST clean up without probing/committing TargetRev.
	t.Run("failed_rev_matches_pending_target_skips_probe", func(t *testing.T) {
		workDir := t.TempDir()
		stateDir := filepath.Join(workDir, "state")
		configPath := filepath.Join(workDir, "nebula.yml")
		backupPath := filepath.Join(stateDir, LastKnownGoodFileName)

		goodYAML := "tun:\n  mtu: 1300\n"
		brokenYAML := "tun:\n  mtu: 1200\n"
		_ = atomicWriteFile(backupPath, []byte(goodYAML), 0600)
		_ = atomicWriteFile(configPath, []byte(brokenYAML), 0600)

		stRaw, _ := json.Marshal(SyncState{
			CurrentRev:         2,
			LastGoodRev:        2,
			FailedRev:          3,
			LastRollbackReason: "dead man's switch rollback before crash",
		})
		_ = atomicWriteFile(filepath.Join(stateDir, SyncStateFileName), stRaw, 0600)

		now := time.Now().UTC()
		pendRaw, _ := json.Marshal(PendingRollbackState{
			TargetRev:   3,
			PreviousRev: 2,
			StartedAt:   now,
			DeadlineAt:  now.Add(45 * time.Second),
			ConfigPath:  configPath,
			BackupPath:  backupPath,
		})
		_ = atomicWriteFile(filepath.Join(stateDir, PendingRollbackFileName), pendRaw, 0600)

		var probeCalled atomic.Bool
		cfg := DefaultSyncAgentConfig()
		cfg.ControlPlaneURL = ts.URL
		cfg.NetworkID = topo.Network.Name
		cfg.NodeID = nodeID
		cfg.ControlPlanePubKey = srv.PublicKey()
		cfg.ConfigPath = configPath
		cfg.StateDir = stateDir
		cfg.ConnectivityProbe = func(ctx context.Context) error {
			probeCalled.Store(true)
			return nil // Would falsely commit TargetRev if probed!
		}

		agent, err := NewSyncAgent(cfg)
		if err != nil {
			t.Fatalf("NewSyncAgent: %v", err)
		}
		res, err := agent.CheckPendingRollbackOnStartup(context.Background())
		if err != nil {
			t.Fatalf("CheckPendingRollbackOnStartup: %v", err)
		}
		if probeCalled.Load() {
			t.Fatalf("ConnectivityProbe must NOT be called when FailedRev == pending.TargetRev")
		}
		if !res.Pending || !res.RolledBack || res.ActiveRev != 2 {
			t.Fatalf("expected interrupted rollback cleanup to rev 2, got %+v", res)
		}
		if got, _ := os.ReadFile(configPath); string(got) != goodYAML {
			t.Fatalf("ConfigPath not restored during interrupted rollback cleanup")
		}
		if _, err := os.Stat(filepath.Join(stateDir, PendingRollbackFileName)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("pending_rollback.json still exists after cleanup")
		}
	})

	// 2. PollOnce with unresolved pending_rollback.json resolves rollback first and NEVER overwrites last_known_good.yml.
	t.Run("poll_once_guards_unresolved_pending_rollback", func(t *testing.T) {
		workDir := t.TempDir()
		stateDir := filepath.Join(workDir, "state")
		configPath := filepath.Join(workDir, "nebula.yml")
		backupPath := filepath.Join(stateDir, LastKnownGoodFileName)

		goodYAML := "tun:\n  mtu: 1300\n"
		unverifiedYAML := "tun:\n  mtu: 1180\n"
		_ = atomicWriteFile(backupPath, []byte(goodYAML), 0600)
		_ = atomicWriteFile(configPath, []byte(unverifiedYAML), 0600)

		now := time.Now().UTC()
		pendRaw, _ := json.Marshal(PendingRollbackState{
			TargetRev:   2,
			PreviousRev: 1,
			StartedAt:   now,
			DeadlineAt:  now.Add(100 * time.Millisecond),
			ConfigPath:  configPath,
			BackupPath:  backupPath,
		})
		_ = atomicWriteFile(filepath.Join(stateDir, PendingRollbackFileName), pendRaw, 0600)

		var order []string
		var orderMu sync.Mutex

		cfg := DefaultSyncAgentConfig()
		cfg.ControlPlaneURL = ts.URL
		cfg.NetworkID = topo.Network.Name
		cfg.NodeID = nodeID
		cfg.ControlPlanePubKey = srv.PublicKey()
		cfg.ConfigPath = configPath
		cfg.StateDir = stateDir
		cfg.RollbackTimeout = 100 * time.Millisecond
		cfg.ProbeInterval = 20 * time.Millisecond
		cfg.ConnectivityProbe = func(ctx context.Context) error {
			return errors.New("still unreachable")
		}
		cfg.OnRollback = func(rev uint64, reason string) {
			orderMu.Lock()
			order = append(order, fmt.Sprintf("on_rollback:%d", rev))
			orderMu.Unlock()
		}
		cfg.OnRestartRequired = func(ctx context.Context, path string, reason string) error {
			orderMu.Lock()
			order = append(order, "on_restart_required")
			orderMu.Unlock()
			return nil
		}

		agent, err := NewSyncAgent(cfg)
		if err != nil {
			t.Fatalf("NewSyncAgent: %v", err)
		}

		res, err := agent.PollOnce(context.Background())
		if err != nil {
			t.Fatalf("PollOnce with unresolved pending_rollback: %v", err)
		}
		if res.Action != SyncActionRolledBack || res.Rev != 1 || res.TargetRev != 2 {
			t.Fatalf("expected rollback result, got %+v", res)
		}
		// last_known_good.yml must NEVER have been overwritten by unverifiedYAML.
		if gotBackup, _ := os.ReadFile(backupPath); string(gotBackup) != goodYAML {
			t.Fatalf("last_known_good.yml was corrupted: got %q", string(gotBackup))
		}
		if gotCfg, _ := os.ReadFile(configPath); string(gotCfg) != goodYAML {
			t.Fatalf("ConfigPath not restored to goodYAML: got %q", string(gotCfg))
		}
		// Verify OnRollback fired BEFORE OnRestartRequired!
		orderMu.Lock()
		gotOrder := append([]string(nil), order...)
		orderMu.Unlock()
		if len(gotOrder) != 2 || gotOrder[0] != "on_rollback:2" || gotOrder[1] != "on_restart_required" {
			t.Fatalf("expected callback order [on_rollback:2, on_restart_required], got %v", gotOrder)
		}
	})
}

func TestSyncAgentSetAutoApplyClearsPendingAndRunningLifecycle(t *testing.T) {
	srv, store, _ := newTestServerWithTopo(t)
	ts := httptest.NewServer(srv.AdminHandler())
	defer ts.Close()

	nodeID := "srv-dc1-1"
	topo, _ := store.Load()
	workDir := t.TempDir()
	stateDir := filepath.Join(workDir, "state")
	configPath := filepath.Join(workDir, "nebula.yml")
	seedNodeConfigOnDisk(t, store, nodeID, configPath)

	cfg := DefaultSyncAgentConfig()
	cfg.ControlPlaneURL = ts.URL
	cfg.NetworkID = topo.Network.Name
	cfg.NodeID = nodeID
	cfg.ControlPlanePubKey = srv.PublicKey()
	cfg.ConfigPath = configPath
	cfg.StateDir = stateDir
	cfg.PollInterval = 40 * time.Millisecond
	cfg.AutoApply = false

	agent, err := NewSyncAgent(cfg)
	if err != nil {
		t.Fatalf("NewSyncAgent: %v", err)
	}
	ctx := context.Background()

	// Buffer rev 1 in manual mode.
	if res, err := agent.PollOnce(ctx); err != nil || res.Action != SyncActionPendingApproval {
		t.Fatalf("expected pending_approval, got res=%+v err=%v", res, err)
	}
	if st := agent.Status(); !st.PendingApproval || st.PendingRev != 1 {
		t.Fatalf("expected PendingApproval=true rev=1, got %+v", st)
	}

	// Switch to AutoApply=true; next PollOnce applies rev 1 AND clears PendingApproval.
	agent.SetAutoApply(true)
	if res, err := agent.PollOnce(ctx); err != nil || res.Action != SyncActionHotReloaded || res.Rev != 1 {
		t.Fatalf("expected hot_reloaded rev=1 after SetAutoApply(true), got res=%+v err=%v", res, err)
	}
	if st := agent.Status(); st.PendingApproval || st.PendingRev != 0 || st.CurrentRev != 1 {
		t.Fatalf("expected PendingApproval cleared after SetAutoApply(true), got %+v", st)
	}

	// Canceling parent ctx without calling Close() must flip Status().Running -> false.
	runCtx, cancel := context.WithCancel(context.Background())
	if err := agent.Start(runCtx); err != nil {
		t.Fatalf("Start: %v", err)
	}
	if !agent.Status().Running {
		t.Fatalf("expected Running=true after Start")
	}
	cancel()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if !agent.Status().Running {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if agent.Status().Running {
		t.Fatalf("expected Running=false after parent ctx cancel without Close()")
	}
	_ = agent.Close()
}

func TestExtractStructuralYAMLClassificationMatrix(t *testing.T) {
	baseYAML := `pki:
  ca: /etc/nebula/ca.crt
  cert: /etc/nebula/node.crt
  key: /etc/nebula/node.key
  blocklist:
    - aaaa
static_host_map:
  "10.100.0.1":
    - "198.51.100.1:4242"
lighthouse:
  am_lighthouse: false
  interval: 60
  hosts:
    - "10.100.0.1"
listen:
  host: 0.0.0.0
  port: 4242
cipher: aes
timers:
  connection_alive_interval: 5
relay:
  am_relay: false
  use_relays: true
  relays:
    - "10.100.0.2"
tun:
  dev: nebula1
  mtu: 1300
  routes:
    - mtu: 1280
      route: 10.100.0.99/32
firewall:
  outbound_action: drop
  inbound_action: drop
  conntrack:
    tcp_timeout: 12m
  inbound:
    - port: 22
      proto: tcp
      group: ops
  outbound:
    - port: any
      proto: any
      host: any
exit_client:
  default_enabled: false
  exits:
    - "10.100.0.10"
mesh_dns:
  enabled: true
  listen: 127.0.0.1:5353
  hosts:
    srv1: 10.100.0.20
  exit_groups:
    eu:
      - "10.100.0.10"
  domain_routes:
    - pattern: example.test
      action: direct
`
	cases := []struct {
		name        string
		mutate      func(string) string
		wantRestart bool
	}{
		{
			name:        "hot_pki_blocklist",
			mutate:      func(s string) string { return strings.Replace(s, "- aaaa", "- aaaa\n    - bbbb", 1) },
			wantRestart: false,
		},
		{
			name:        "hot_static_host_map_and_lh_hosts",
			mutate:      func(s string) string { return strings.Replace(s, "198.51.100.1:4242", "198.51.100.2:4242", 1) },
			wantRestart: false,
		},
		{
			name:        "hot_relays_list",
			mutate:      func(s string) string { return strings.Replace(s, "- \"10.100.0.2\"", "- \"10.100.0.3\"", 1) },
			wantRestart: false,
		},
		{
			name:        "hot_firewall_inbound_rules",
			mutate:      func(s string) string { return strings.Replace(s, "port: 22", "port: 443", 1) },
			wantRestart: false,
		},
		{
			name:        "hot_exit_client_exits",
			mutate:      func(s string) string { return strings.Replace(s, "- \"10.100.0.10\"", "- \"10.100.0.11\"", 1) },
			wantRestart: false,
		},
		{
			name:        "hot_mesh_dns_hosts_and_domain_routes",
			mutate:      func(s string) string { return strings.Replace(s, "srv1: 10.100.0.20", "srv1: 10.100.0.21", 1) },
			wantRestart: false,
		},
		{
			name:        "structural_tun_mtu",
			mutate:      func(s string) string { return strings.Replace(s, "mtu: 1300", "mtu: 1400", 1) },
			wantRestart: true,
		},
		{
			name:        "structural_tun_routes",
			mutate:      func(s string) string { return strings.Replace(s, "mtu: 1280", "mtu: 1240", 1) },
			wantRestart: true,
		},
		{
			name:        "structural_timers",
			mutate:      func(s string) string { return strings.Replace(s, "connection_alive_interval: 5", "connection_alive_interval: 10", 1) },
			wantRestart: true,
		},
		{
			name:        "structural_listen_port",
			mutate:      func(s string) string { return strings.Replace(s, "port: 4242", "port: 4243", 1) },
			wantRestart: true,
		},
		{
			name:        "structural_cipher",
			mutate:      func(s string) string { return strings.Replace(s, "cipher: aes", "cipher: chachapoly", 1) },
			wantRestart: true,
		},
		{
			name:        "structural_lighthouse_role",
			mutate:      func(s string) string { return strings.Replace(s, "am_lighthouse: false", "am_lighthouse: true", 1) },
			wantRestart: true,
		},
		{
			name:        "structural_firewall_conntrack",
			mutate:      func(s string) string { return strings.Replace(s, "tcp_timeout: 12m", "tcp_timeout: 24m", 1) },
			wantRestart: true,
		},
		{
			name:        "structural_mesh_dns_listen",
			mutate:      func(s string) string { return strings.Replace(s, "listen: 127.0.0.1:5353", "listen: 127.0.0.1:5354", 1) },
			wantRestart: true,
		},
		{
			name:        "structural_pki_cert_path",
			mutate:      func(s string) string { return strings.Replace(s, "/etc/nebula/node.crt", "/etc/nebula/node2.crt", 1) },
			wantRestart: true,
		},
		{
			name:        "structural_invalid_yaml",
			mutate:      func(string) string { return "tun: [unterminated" },
			wantRestart: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			b := &SignedConfigBundle{
				Rev:     2,
				Restart: &RestartConfigPatch{FullConfigYAML: tc.mutate(baseYAML)},
			}
			got := bundleRequiresRestart(baseYAML, b, "/tmp/cfg.yml", true)
			if got != tc.wantRestart {
				t.Fatalf("%s: bundleRequiresRestart=%v, want %v", tc.name, got, tc.wantRestart)
			}
		})
	}
}

func TestRenewalRateLimitSanitizationPEMDefenseAndForcedShortenedNotAfter(t *testing.T) {
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)

	pubPEM, privPEM, _ := GenerateEd25519KeyPairPEM()
	pub, _ := ParseEd25519PublicKeyPEM(pubPEM)
	priv, _ := ParseEd25519PrivateKeyPEM(privPEM)
	newPubPEM, newPrivPEM, _ := GenerateEd25519KeyPairPEM()

	var renewMu sync.Mutex
	var renewErr error
	nextNotAfter := now.Add(90 * 24 * time.Hour)

	dir := t.TempDir()
	store := NewStore(dir)
	topo := makeRealisticTopology()
	if _, err := store.Save(topo); err != nil {
		t.Fatalf("store.Save: %v", err)
	}

	// Build RenewalService with small MaxNoncesPerNode=2 and deliberately tiny NonceTTL (1m)
	// to verify NonceTTL auto-raises to >= 2*MaxClockSkew + 1m (11m).
	renewSvc := NewRenewalService(RenewalServiceConfig{
		Store:            store,
		MaxClockSkew:     5 * time.Minute,
		NonceTTL:         1 * time.Minute,
		MaxNoncesPerNode: 2,
		Now:              func() time.Time { return now },
		ProofVerifier: Ed25519ProofVerifier(func(ctx context.Context, node *NodeSpec) (ed25519.PublicKey, error) {
			return pub, nil
		}),
		Renewer: func(ctx context.Context, topo *Topology, node *NodeSpec, pk string) (string, string, string, time.Time, error) {
			renewMu.Lock()
			errToReturn := renewErr
			expToReturn := nextNotAfter
			renewMu.Unlock()
			if errToReturn != nil {
				return "", "", "", time.Time{}, errToReturn
			}
			return "-----BEGIN NEBULA CERTIFICATE-----\nCERT\n-----END NEBULA CERTIFICATE-----\n", "", "", expToReturn, nil
		},
	})
	if renewSvc.nonceTTL < 11*time.Minute {
		t.Fatalf("expected nonceTTL auto-raised to >= 11m, got %s", renewSvc.nonceTTL)
	}

	srv, err := NewServer(ServerConfig{
		Store:          store,
		RenewalService: renewSvc,
		Now:            func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	postReq := func(nodeID, pkPEM, nonce string, remoteAddr string, headers map[string]string) *httptest.ResponseRecorder {
		payload := CanonicalRenewPayload(nodeID, pkPEM, now, nonce)
		raw, _ := json.Marshal(RenewRequest{
			NodeID:          nodeID,
			NewPublicKeyPEM: pkPEM,
			Timestamp:       now,
			Nonce:           nonce,
			Signature:       ed25519.Sign(priv, payload),
		})
		req := httptest.NewRequest(http.MethodPost, "/api/cp/renew", bytes.NewReader(raw))
		req.RemoteAddr = remoteAddr
		req.Header.Set("Content-Type", "application/json")
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		rr := httptest.NewRecorder()
		srv.AdminHandler().ServeHTTP(rr, req)
		return rr
	}

	// 1. PEM private-key rejection and trailing-bytes rejection.
	if rr := postReq("srv-dc1-1", newPrivPEM, "n-priv", "127.0.0.1:4444", nil); rr.Code != http.StatusBadRequest {
		t.Fatalf("private key PEM in new_public_key_pem: got %d, want 400", rr.Code)
	}
	if rr := postReq("srv-dc1-1", newPubPEM+"\nextra-trailing-garbage", "n-trail", "127.0.0.1:4444", nil); rr.Code != http.StatusBadRequest {
		t.Fatalf("trailing garbage after PEM: got %d, want 400", rr.Code)
	}

	// 2. Loopback RemoteAddr with proxy headers rejected in verifyMeshPeerIP.
	for _, hdr := range []string{"X-Forwarded-For", "X-Real-IP", "Forwarded"} {
		rr := postReq("srv-dc1-1", newPubPEM, "n-proxy-"+hdr, "127.0.0.1:4444", map[string]string{hdr: "198.51.100.9"})
		if rr.Code != http.StatusForbidden {
			t.Fatalf("loopback with %s header: got %d, want 403", hdr, rr.Code)
		}
	}

	// 3. Per-node rate limit (429) without evicting another node's unexpired nonce.
	if rr := postReq("gw-eu-1", newPubPEM, "gw-nonce-1", "127.0.0.1:4444", nil); rr.Code != http.StatusOK {
		t.Fatalf("gw-eu-1 first renew: got %d (%s)", rr.Code, rr.Body.String())
	}
	if rr := postReq("srv-dc1-1", newPubPEM, "srv-nonce-1", "127.0.0.1:4444", nil); rr.Code != http.StatusOK {
		t.Fatalf("srv-dc1-1 renew #1: got %d", rr.Code)
	}
	if rr := postReq("srv-dc1-1", newPubPEM, "srv-nonce-2", "127.0.0.1:4444", nil); rr.Code != http.StatusOK {
		t.Fatalf("srv-dc1-1 renew #2: got %d", rr.Code)
	}
	// 3rd unexpired nonce for srv-dc1-1 hits MaxNoncesPerNode=2 -> 429 Too Many Requests!
	if rr := postReq("srv-dc1-1", newPubPEM, "srv-nonce-3", "127.0.0.1:4444", nil); rr.Code != http.StatusTooManyRequests {
		t.Fatalf("srv-dc1-1 renew #3 over cap: got %d, want 429 (%s)", rr.Code, rr.Body.String())
	}
	// gw-eu-1's earlier unexpired nonce MUST NOT have been evicted -> replaying it still returns 401!
	if rr := postReq("gw-eu-1", newPubPEM, "gw-nonce-1", "127.0.0.1:4444", nil); rr.Code != http.StatusUnauthorized {
		t.Fatalf("gw-eu-1 replayed nonce after srv-dc1-1 rate limit: got %d, want 401", rr.Code)
	}

	// 4. Sanitized HTTP error: internal CA filesystem path must NOT leak in 500 body.
	renewMu.Lock()
	renewErr = errors.New("open /var/lib/secret-ca/ca.key: permission denied")
	renewMu.Unlock()
	rrErr := postReq("gw-eu-1", newPubPEM, "gw-nonce-2", "127.0.0.1:4444", nil)
	if rrErr.Code != http.StatusInternalServerError {
		t.Fatalf("internal renewer failure: got %d, want 500", rrErr.Code)
	}
	if strings.Contains(rrErr.Body.String(), "secret-ca") || strings.Contains(rrErr.Body.String(), "permission denied") {
		t.Fatalf("internal error details leaked in /api/cp/renew HTTP response: %s", rrErr.Body.String())
	}
	renewMu.Lock()
	renewErr = nil
	renewMu.Unlock()

	// 5. RenewalAgent: force_rotate accepts shortened/equal NotAfter (> now), normal renewal rejects it,
	//    and context.Canceled during shutdown does NOT increment ConsecutiveErrors or call OnError.
	ts := httptest.NewServer(srv.AdminHandler())
	defer ts.Close()

	// Use a third active node from topo with a fresh per-node nonce bucket.
	thirdNodeID := ""
	for _, n := range topo.ActiveNodes() {
		if n.ID != "srv-dc1-1" && n.ID != "gw-eu-1" {
			thirdNodeID = n.ID
			break
		}
	}
	if thirdNodeID == "" {
		t.Fatalf("expected a third active node in makeRealisticTopology()")
	}
	currentExp := now.Add(30 * 24 * time.Hour)
	shortenedExp := now.Add(15 * 24 * time.Hour) // Earlier than currentExp, but still > now!
	renewMu.Lock()
	nextNotAfter = shortenedExp
	renewMu.Unlock()

	var onErrCount atomic.Int32
	agent, err := NewRenewalAgent(RenewalAgentConfig{
		ControlPlaneURL: ts.URL,
		NodeID:          thirdNodeID,
		CheckInterval:   time.Hour,
		RenewBefore:     40 * 24 * time.Hour, // forces normal renewal too
		Now:             func() time.Time { return now },
		CertNotAfter:    func() time.Time { return currentExp },
		GenerateKeyPair: GenerateEd25519KeyPairPEM,
		SignWithCurrentKey: func(payload []byte) ([]byte, error) {
			return ed25519.Sign(priv, payload), nil
		},
		ApplyRenewedCert: func(ctx context.Context, newPrivKeyPEM string, resp *RenewResponse) error {
			return nil
		},
		OnError: func(err error) {
			onErrCount.Add(1)
		},
	})
	if err != nil {
		t.Fatalf("NewRenewalAgent: %v", err)
	}

	// Normal (non-forced) CheckOnce rejects shortened NotAfter.
	if _, err := agent.CheckOnce(context.Background()); err == nil || !strings.Contains(err.Error(), "does not advance") {
		t.Fatalf("normal CheckOnce with shortened NotAfter: got %v, want non-advancing error", err)
	}

	// Forced renewal (ForceRenew / TriggerForceRotate) accepts shortened NotAfter as long as > now.
	resForced, err := agent.ForceRenew(context.Background())
	if err != nil || !resForced.Renewed || !resForced.NewNotAfter.Equal(shortenedExp) {
		t.Fatalf("ForceRenew with shortened NotAfter (> now): got res=%+v err=%v", resForced, err)
	}

	// context.Canceled must NOT increment ConsecutiveErrors or fire OnError.
	beforeErrs := agent.Status().ConsecutiveErrors
	beforeOnErr := onErrCount.Load()
	canceledCtx, cancelNow := context.WithCancel(context.Background())
	cancelNow()
	if _, err := agent.ForceRenew(canceledCtx); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}
	if agent.Status().ConsecutiveErrors != beforeErrs || onErrCount.Load() != beforeOnErr {
		t.Fatalf("context.Canceled should not increment ConsecutiveErrors (%d->%d) or fire OnError (%d->%d)",
			beforeErrs, agent.Status().ConsecutiveErrors, beforeOnErr, onErrCount.Load())
	}

	// Canceling parent ctx without Close() flips RenewalAgent.Status().Running -> false.
	runCtx, stopLoop := context.WithCancel(context.Background())
	if err := agent.Start(runCtx); err != nil {
		t.Fatalf("RenewalAgent.Start: %v", err)
	}
	if !agent.Status().Running {
		t.Fatalf("expected RenewalAgent Running=true after Start")
	}
	stopLoop()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if !agent.Status().Running {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if agent.Status().Running {
		t.Fatalf("expected RenewalAgent Running=false after parent ctx cancel")
	}
	_ = agent.Close()
}
