package main

import (
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"testing"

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
