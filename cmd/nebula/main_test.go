package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/slackhq/nebula/cert"
	"github.com/slackhq/nebula/controlplane"
	"github.com/slackhq/nebula/test"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRunVpnRestoreWith(t *testing.T) {
	t.Run("explicit valid config extracts vpn_panel.state_dir", func(t *testing.T) {
		dir := t.TempDir()
		cfgPath := filepath.Join(dir, "config.yml")
		wantStateDir := filepath.Join(dir, "state")
		require.NoError(t, os.WriteFile(cfgPath, []byte("vpn_panel:\n  state_dir: "+wantStateDir+"\n"), 0o600))

		var gotStateDir string
		code := runVpnRestoreWith(test.NewLogger(), cfgPath, nil, func(_ *slog.Logger, stateDir string) error {
			gotStateDir = stateDir
			return nil
		})
		assert.Equal(t, 0, code)
		assert.Equal(t, wantStateDir, gotStateDir)
	})

	t.Run("empty configPath tries DefaultPath and falls back to empty stateDir when missing", func(t *testing.T) {
		dir := t.TempDir()
		defPath := filepath.Join(dir, "config.yml")
		wantStateDir := filepath.Join(dir, "defstate")
		require.NoError(t, os.WriteFile(defPath, []byte("vpn_panel:\n  state_dir: "+wantStateDir+"\n"), 0o600))

		var gotStateDir string
		code := runVpnRestoreWith(test.NewLogger(), "", func() (string, error) {
			return defPath, nil
		}, func(_ *slog.Logger, stateDir string) error {
			gotStateDir = stateDir
			return nil
		})
		assert.Equal(t, 0, code)
		assert.Equal(t, wantStateDir, gotStateDir)

		gotStateDir = "sentinel"
		code = runVpnRestoreWith(test.NewLogger(), "", func() (string, error) {
			return "", errors.New("no default config")
		}, func(_ *slog.Logger, stateDir string) error {
			gotStateDir = stateDir
			return nil
		})
		assert.Equal(t, 0, code)
		assert.Equal(t, "", gotStateDir)
	})

	t.Run("corrupt or unreadable config falls back to default stateDir instead of exiting 1", func(t *testing.T) {
		dir := t.TempDir()
		badCfg := filepath.Join(dir, "bad.yml")
		require.NoError(t, os.WriteFile(badCfg, []byte(":::not: [valid yaml"), 0o600))

		called := false
		gotStateDir := "sentinel"
		code := runVpnRestoreWith(test.NewLogger(), badCfg, nil, func(_ *slog.Logger, stateDir string) error {
			called = true
			gotStateDir = stateDir
			return nil
		})
		assert.Equal(t, 0, code)
		assert.True(t, called)
		assert.Equal(t, "", gotStateDir)
	})
}

func makeCLIEnrollTestMaterial(t *testing.T, keyPath string) (caPEM, leafPEM string) {
	t.Helper()
	now := time.Now().UTC().Round(time.Second)
	caPub, caPriv, err := cert.GenerateSigningKeypair(cert.Curve_CURVE25519)
	require.NoError(t, err)
	caCert, err := (&cert.TBSCertificate{
		Version:   cert.Version2,
		Name:      "cli-test-ca",
		NotBefore: now.Add(-time.Hour),
		NotAfter:  now.Add(24 * time.Hour),
		PublicKey: caPub,
		IsCA:      true,
		Curve:     cert.Curve_CURVE25519,
	}).Sign(nil, cert.Curve_CURVE25519, caPriv)
	require.NoError(t, err)
	caBytes, err := caCert.MarshalPEM()
	require.NoError(t, err)

	rawPub, err := os.ReadFile(strings.TrimSuffix(keyPath, ".key") + ".pub")
	require.NoError(t, err)
	pub, _, _, err := cert.UnmarshalPublicKeyFromPEM(rawPub)
	require.NoError(t, err)

	leafCert, err := (&cert.TBSCertificate{
		Version:   cert.Version2,
		Name:      "cli-node-1",
		Networks:  []netip.Prefix{netip.MustParsePrefix("10.100.0.10/24")},
		NotBefore: now.Add(-time.Minute),
		NotAfter:  now.Add(12 * time.Hour),
		PublicKey: pub,
		IsCA:      false,
		Curve:     cert.Curve_CURVE25519,
	}).Sign(caCert, cert.Curve_CURVE25519, caPriv)
	require.NoError(t, err)
	leafBytes, err := leafCert.MarshalPEM()
	require.NoError(t, err)
	return string(caBytes), string(leafBytes)
}

func TestRunKeygenAndEnrollApply(t *testing.T) {
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "node.key")
	pubPath := filepath.Join(dir, "node.pub")

	require.NoError(t, runKeygenWith(keyPath, pubPath, "25519"))

	keyInfo, err := os.Stat(keyPath)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o600), keyInfo.Mode().Perm())

	pubInfo, err := os.Stat(pubPath)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o644), pubInfo.Mode().Perm())

	caPEM, leafPEM := makeCLIEnrollTestMaterial(t, keyPath)
	validYAML := `
pki:
  ca: ` + filepath.Join(dir, "ca.crt") + `
  cert: ` + filepath.Join(dir, "node.crt") + `
  key: ` + keyPath + `
tun:
  disabled: true
listen:
  host: 127.0.0.1
  port: 0
`

	t.Run("valid enroll-apply writes files with expected modes", func(t *testing.T) {
		resp := controlplane.EnrollResponse{
			NodeID:            "cli-node-1",
			VPNIP:             "10.100.0.10",
			CACertPEM:         caPEM,
			CertPEM:           leafPEM,
			InitialConfigYAML: validYAML,
		}
		raw, err := json.Marshal(resp)
		require.NoError(t, err)

		require.NoError(t, applyEnrollResponse(bytes.NewReader(raw), dir))

		cfgInfo, err := os.Stat(filepath.Join(dir, "config.yaml"))
		require.NoError(t, err)
		assert.Equal(t, os.FileMode(0o600), cfgInfo.Mode().Perm())

		caInfo, err := os.Stat(filepath.Join(dir, "ca.crt"))
		require.NoError(t, err)
		assert.Equal(t, os.FileMode(0o644), caInfo.Mode().Perm())

		crtInfo, err := os.Stat(filepath.Join(dir, "node.crt"))
		require.NoError(t, err)
		assert.Equal(t, os.FileMode(0o644), crtInfo.Mode().Perm())
	})

	t.Run("invalid cert or YAML writes zero files to configDir", func(t *testing.T) {
		badDir := filepath.Join(dir, "bad-enroll")
		resp := controlplane.EnrollResponse{
			NodeID:            "cli-node-1",
			CACertPEM:         "-----BEGIN NEBULA X25519 PRIVATE KEY-----\nZm9v\n-----END NEBULA X25519 PRIVATE KEY-----\n",
			CertPEM:           leafPEM,
			InitialConfigYAML: validYAML,
		}
		raw, err := json.Marshal(resp)
		require.NoError(t, err)
		err = applyEnrollResponse(bytes.NewReader(raw), badDir)
		require.Error(t, err)
		_, statErr := os.Stat(badDir)
		assert.True(t, os.IsNotExist(statErr))

		// Invalid config YAML also writes zero files.
		badCfgResp := controlplane.EnrollResponse{
			NodeID:            "cli-node-1",
			CACertPEM:         caPEM,
			CertPEM:           leafPEM,
			InitialConfigYAML: "pki:\n  ca: /nonexistent/ca.crt\n",
		}
		raw2, err := json.Marshal(badCfgResp)
		require.NoError(t, err)
		err = applyEnrollResponse(bytes.NewReader(raw2), badDir)
		require.Error(t, err)
		_, statErr2 := os.Stat(filepath.Join(badDir, "config.yaml"))
		assert.True(t, os.IsNotExist(statErr2))
	})

	t.Run("rejects >8MiB enroll payload", func(t *testing.T) {
		oversized := bytes.Repeat([]byte("a"), maxEnrollResponseBytes+2)
		err := applyEnrollResponse(bytes.NewReader(oversized), filepath.Join(dir, "too-big"))
		require.Error(t, err)
		assert.Contains(t, err.Error(), "exceeds")
	})
}

func TestRecoverPendingRollbackIfBootFails(t *testing.T) {
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "node.key")
	pubPath := filepath.Join(dir, "node.pub")
	require.NoError(t, runKeygenWith(keyPath, pubPath, "25519"))
	caPEM, leafPEM := makeCLIEnrollTestMaterial(t, keyPath)
	require.NoError(t, os.WriteFile(filepath.Join(dir, "ca.crt"), []byte(caPEM), 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "node.crt"), []byte(leafPEM), 0o644))

	cfgPath := filepath.Join(dir, "config.yaml")
	backupPath := filepath.Join(dir, controlplane.LastKnownGoodFileName)
	pendingPath := filepath.Join(dir, controlplane.PendingRollbackFileName)

	goodYAML := `
pki:
  ca: ` + filepath.Join(dir, "ca.crt") + `
  cert: ` + filepath.Join(dir, "node.crt") + `
  key: ` + keyPath + `
tun:
  disabled: true
listen:
  host: 127.0.0.1
  port: 0
sync_agent:
  enabled: true
  control_plane_url: http://127.0.0.1:4299
  network_id: net1
  node_id: cli-node-1
  control_plane_public_key: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
  state_dir: ` + dir + `
`
	require.NoError(t, os.WriteFile(backupPath, []byte(goodYAML), 0o600))
	require.NoError(t, os.WriteFile(cfgPath, []byte(":::broken: [yaml"), 0o600))

	pending := controlplane.PendingRollbackState{
		TargetRev:   5,
		PreviousRev: 4,
		StartedAt:   time.Now().UTC(),
		DeadlineAt:  time.Now().UTC().Add(45 * time.Second),
		ConfigPath:  cfgPath,
		BackupPath:  backupPath,
	}
	pendingBytes, err := json.Marshal(pending)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(pendingPath, pendingBytes, 0o600))

	recovered, err := recoverPendingRollbackIfBootFails(test.NewLogger(), cfgPath, "test")
	require.NoError(t, err)
	assert.True(t, recovered)

	restored, err := os.ReadFile(cfgPath)
	require.NoError(t, err)
	assert.Equal(t, goodYAML, string(restored))

	_, statErr := os.Stat(pendingPath)
	assert.True(t, os.IsNotExist(statErr))

	rawState, err := os.ReadFile(filepath.Join(dir, controlplane.SyncStateFileName))
	require.NoError(t, err)
	var st controlplane.SyncState
	require.NoError(t, json.Unmarshal(rawState, &st))
	assert.Equal(t, uint64(4), st.CurrentRev)
	assert.Equal(t, uint64(5), st.FailedRev)
	assert.NotEmpty(t, st.LastRollbackReason)
}
