package nebula

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/netip"
	"testing"
	"time"

	"github.com/slackhq/nebula/commands"
	"github.com/slackhq/nebula/config"
	"github.com/slackhq/nebula/test"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/goleak"
)

func newTestVpnCtlRegistry(t *testing.T, drv *mockVpnOSDriver) (*commands.Registry, *Interface, *vpnPanel, *exitClient) {
	t.Helper()
	p, ec := newTestVpnPanel(t, drv)
	p.cfg.StateDir = t.TempDir()
	ifce := p.ctrl.f
	ifce.vpnPanel = p
	l := test.NewLogger()
	reg := commands.New()
	attachCommands(l, config.NewC(l), reg, ifce)
	return reg, ifce, p, ec
}

func invokeCtl(t *testing.T, reg *commands.Registry, name commands.Name, params map[string]string, args ...string) (*commands.Command, commands.Result) {
	t.Helper()
	cmd, err := reg.Resolve(name)
	require.NoError(t, err)
	res, err := commands.Invoke(commands.Request{
		Command: cmd,
		Params:  params,
		Args:    args,
	})
	require.NoError(t, err)
	return cmd, res
}

func renderResult(t *testing.T, cmd *commands.Command, res commands.Result, format commands.Format) string {
	t.Helper()
	var buf bytes.Buffer
	require.NoError(t, commands.Render(cmd, res, format, &buf))
	return buf.String()
}

func TestVpnCtl_StatusOnOffExitSplitAndExternalIP(t *testing.T) {
	ignore := goleak.IgnoreCurrent()
	defer goleak.VerifyNone(t, ignore)

	drv := newMockVpnOSDriver()
	reg, _, p, ec := newTestVpnCtlRegistry(t, drv)
	defer func() { _ = p.Close() }()

	t.Run("vpn-status text and json", func(t *testing.T) {
		cmd, res := invokeCtl(t, reg, commands.VpnStatus, nil)
		require.True(t, res.OK)

		text := renderResult(t, cmd, res, commands.FormatText)
		assert.Contains(t, text, "VPN: OFF")
		assert.Contains(t, text, "Active Exit: 10.42.0.10")
		assert.Contains(t, text, "Exits: 10.42.0.10, 10.42.0.11")
		assert.Contains(t, text, "Physical GW: 192.168.0.1")
		assert.Contains(t, text, "Available Exits:")
		assert.Contains(t, text, "10.42.0.10 (fi4)")

		rawJSON := renderResult(t, cmd, res, commands.FormatJSON)
		var st vpnPanelState
		require.NoError(t, json.Unmarshal([]byte(rawJSON), &st))
		assert.False(t, st.ExitClient.DefaultEnabled)
		assert.Equal(t, "10.42.0.10", st.ExitClient.ActiveExit)
		assert.Equal(t, []string{"10.42.0.10", "10.42.0.11"}, st.ExitClient.Exits)
	})

	t.Run("vpn-on sets flags, preserves unset flags via fs.Visit, writes desired.json", func(t *testing.T) {
		cmd, res := invokeCtl(t, reg, commands.VpnOn, map[string]string{
			"exits":         "10.42.0.10, 10.42.0.11",
			"exit":          "10.42.0.10",
			"killswitch":    "true",
			"always-on":     "true",
			"ipv6-block":    "true",
			"dns":           "true",
			"dns-servers":   "1.1.1.1, 8.8.8.8",
			"bypass":        "192.168.0.0/24, 172.20.0.0/16",
			"auto-failover": "true",
			"auto-failback": "true",
		})
		require.True(t, res.OK, res.Reason)
		assert.Contains(t, renderResult(t, cmd, res, commands.FormatText), "VPN enabled")

		var outcome commands.Outcome
		require.NoError(t, json.Unmarshal([]byte(renderResult(t, cmd, res, commands.FormatJSON)), &outcome))
		assert.True(t, outcome.OK)

		st := p.State()
		assert.True(t, st.ExitClient.DefaultEnabled)
		assert.Equal(t, "10.42.0.10", st.ExitClient.ActiveExit)
		assert.True(t, st.Killswitch)
		assert.True(t, st.AlwaysOn)
		assert.True(t, st.BlockIPv6)
		assert.True(t, st.ManageDNS)
		assert.Equal(t, []string{"1.1.1.1", "8.8.8.8"}, st.DNSServers)
		assert.Equal(t, []string{"192.168.0.0/24", "172.20.0.0/16"}, st.BypassCIDRs)
		assert.True(t, st.ExitClient.AutoFailover)
		assert.True(t, st.ExitClient.AutoFailback)

		// Partial update: only -exit is passed; all other panel flags must be preserved.
		_, res = invokeCtl(t, reg, commands.VpnOn, map[string]string{"exit": "10.42.0.11"})
		require.True(t, res.OK, res.Reason)

		st = p.State()
		assert.True(t, st.ExitClient.DefaultEnabled)
		assert.Equal(t, "10.42.0.11", st.ExitClient.ActiveExit)
		assert.True(t, st.Killswitch, "unset -killswitch must preserve existing true")
		assert.True(t, st.AlwaysOn, "unset -always-on must preserve existing true")
		assert.True(t, st.BlockIPv6, "unset -ipv6-block must preserve existing true")
		assert.True(t, st.ManageDNS, "unset -dns must preserve existing true")
		assert.Equal(t, []string{"1.1.1.1", "8.8.8.8"}, st.DNSServers)
		assert.Equal(t, []string{"192.168.0.0/24", "172.20.0.0/16"}, st.BypassCIDRs)
		assert.True(t, st.ExitClient.AutoFailover)
		assert.True(t, st.ExitClient.AutoFailback)

		// Explicit -killswitch=false turns off only killswitch.
		_, res = invokeCtl(t, reg, commands.VpnOn, map[string]string{"killswitch": "false"})
		require.True(t, res.OK, res.Reason)
		st = p.State()
		assert.False(t, st.Killswitch)
		assert.True(t, st.AlwaysOn)
		assert.True(t, st.ManageDNS)

		ds, ok, err := loadVpnPanelDesiredState(p.cfg.StateDir)
		require.NoError(t, err)
		require.True(t, ok)
		assert.True(t, ds.DefaultEnabled)
		assert.Equal(t, "10.42.0.11", ds.ActiveExit)
		assert.False(t, ds.Killswitch)
		assert.True(t, ds.AlwaysOn)
	})

	t.Run("vpn-exit switches active exit without OS apply", func(t *testing.T) {
		drv.mu.Lock()
		beforeApply := len(drv.applyCalls)
		beforeRestore := drv.restoreCalls
		drv.mu.Unlock()

		cmd, res := invokeCtl(t, reg, commands.VpnExit, nil, "10.42.0.10")
		require.True(t, res.OK, res.Reason)
		assert.Contains(t, renderResult(t, cmd, res, commands.FormatText), "10.42.0.10")
		assert.Equal(t, netip.MustParseAddr("10.42.0.10"), ec.Snapshot(time.Now()).ActiveExit)

		drv.mu.Lock()
		assert.Equal(t, beforeApply, len(drv.applyCalls), "vpn-exit must not touch OS routes/PF")
		assert.Equal(t, beforeRestore, drv.restoreCalls)
		drv.mu.Unlock()

		ds, ok, err := loadVpnPanelDesiredState(p.cfg.StateDir)
		require.NoError(t, err)
		require.True(t, ok)
		assert.Equal(t, "10.42.0.10", ds.ActiveExit)
	})

	t.Run("vpn-split-add upsert and direct, vpn-split-del", func(t *testing.T) {
		// Add LAN split route via d1.
		cmd, res := invokeCtl(t, reg, commands.VpnSplitAdd, map[string]string{
			"cidr":    "192.168.15.5/24",
			"via":     "10.42.0.10",
			"comment": "d1 LAN",
		})
		require.True(t, res.OK, res.Reason)
		assert.Contains(t, renderResult(t, cmd, res, commands.FormatText), "192.168.15.0/24 added")

		// Upsert same normalized CIDR updates in place rather than duplicating.
		cmd, res = invokeCtl(t, reg, commands.VpnSplitAdd, map[string]string{
			"cidr":    "192.168.15.0/24",
			"via":     "10.42.0.11",
			"comment": "d1 LAN v2",
		})
		require.True(t, res.OK, res.Reason)
		assert.Contains(t, renderResult(t, cmd, res, commands.FormatText), "192.168.15.0/24 updated")

		// Add a direct split route.
		_, res = invokeCtl(t, reg, commands.VpnSplitAdd, map[string]string{
			"cidr":    "203.0.113.0/24",
			"direct":  "true",
			"comment": "corp direct",
		})
		require.True(t, res.OK, res.Reason)

		routes := ec.Snapshot(time.Now()).SplitRoutes
		require.Len(t, routes, 2)
		assert.Equal(t, netip.MustParsePrefix("192.168.15.0/24"), routes[0].CIDR)
		assert.Equal(t, netip.MustParseAddr("10.42.0.11"), routes[0].Via)
		assert.Equal(t, "d1 LAN v2", routes[0].Comment)
		assert.Equal(t, netip.MustParsePrefix("203.0.113.0/24"), routes[1].CIDR)
		assert.True(t, routes[1].Direct)

		// Delete direct split route cleanly.
		cmd, res = invokeCtl(t, reg, commands.VpnSplitDel, nil, "203.0.113.99/24")
		require.True(t, res.OK, res.Reason)
		assert.Contains(t, renderResult(t, cmd, res, commands.FormatText), "203.0.113.0/24 deleted")
		require.Len(t, ec.Snapshot(time.Now()).SplitRoutes, 1)

		// Deleting a missing CIDR fails cleanly.
		_, res = invokeCtl(t, reg, commands.VpnSplitDel, nil, "198.51.100.0/24")
		assert.False(t, res.OK)
		assert.Contains(t, res.Reason, "not found")
	})

	t.Run("vpn-off preserves split routes by default and clears with -clear-split", func(t *testing.T) {
		cmd, res := invokeCtl(t, reg, commands.VpnOff, nil)
		require.True(t, res.OK, res.Reason)
		assert.Contains(t, renderResult(t, cmd, res, commands.FormatText), "split routes preserved: 1")

		st := p.State()
		assert.False(t, st.ExitClient.DefaultEnabled)
		assert.False(t, st.Killswitch)
		assert.False(t, st.AlwaysOn)
		assert.False(t, st.ManageDNS)
		assert.False(t, st.BlockIPv6)
		require.Len(t, st.SplitRoutes, 1, "default vpn-off must preserve explicit split routes")

		drv.mu.Lock()
		beforeRestore := drv.restoreCalls
		drv.mu.Unlock()

		cmd, res = invokeCtl(t, reg, commands.VpnOff, map[string]string{"clear-split": "true"})
		require.True(t, res.OK, res.Reason)
		assert.Contains(t, renderResult(t, cmd, res, commands.FormatText), "split routes cleared")
		assert.Empty(t, p.State().SplitRoutes)

		drv.mu.Lock()
		assert.Equal(t, beforeRestore+1, drv.restoreCalls, "empty OS apply request after -clear-split should call Restore")
		drv.mu.Unlock()
	})

	t.Run("vpn-external-ip success and failure", func(t *testing.T) {
		cmd, res := invokeCtl(t, reg, commands.VpnExternalIP, nil)
		require.True(t, res.OK, res.Reason)
		assert.Contains(t, renderResult(t, cmd, res, commands.FormatText), "198.51.100.7 (42ms)")

		var ext vpnExternalIPResult
		require.NoError(t, json.Unmarshal([]byte(renderResult(t, cmd, res, commands.FormatJSON)), &ext))
		assert.Equal(t, "198.51.100.7", ext.IP)
		assert.Equal(t, int64(42), ext.ElapsedMs)

		drv.mu.Lock()
		drv.extIP = vpnExternalIPResult{ElapsedMs: 120, Error: "timeout"}
		drv.mu.Unlock()

		_, res = invokeCtl(t, reg, commands.VpnExternalIP, nil)
		assert.False(t, res.OK)
		assert.Contains(t, res.Reason, "timeout")
	})

	t.Run("error handling and rollback", func(t *testing.T) {
		cases := []struct {
			name    string
			cmd     commands.Name
			params  map[string]string
			args    []string
			wantErr string
		}{
			{"vpn-exit missing arg", commands.VpnExit, nil, nil, "No exit VPN IP"},
			{"vpn-exit invalid ip", commands.VpnExit, nil, []string{"not-an-ip"}, "invalid exit IP"},
			{"vpn-split-add missing cidr", commands.VpnSplitAdd, nil, nil, "-cidr is required"},
			{"vpn-split-add invalid cidr", commands.VpnSplitAdd, map[string]string{"cidr": "bad"}, nil, "ParsePrefix"},
			{"vpn-split-add direct and via conflict", commands.VpnSplitAdd, map[string]string{"cidr": "198.51.100.0/24", "direct": "true", "via": "10.42.0.10"}, nil, "direct"},
			{"vpn-split-del missing arg", commands.VpnSplitDel, nil, nil, "No CIDR"},
			{"vpn-split-del invalid cidr", commands.VpnSplitDel, nil, []string{"bogus"}, "invalid CIDR"},
			{"vpn-status unexpected arg", commands.VpnStatus, nil, []string{"extra"}, "takes no arguments"},
			{"vpn-on unexpected arg", commands.VpnOn, nil, []string{"extra"}, "takes flags only"},
			{"vpn-off unexpected arg", commands.VpnOff, nil, []string{"extra"}, "takes no positional arguments"},
			{"vpn-external-ip unexpected arg", commands.VpnExternalIP, nil, []string{"extra"}, "takes no arguments"},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				_, res := invokeCtl(t, reg, tc.cmd, tc.params, tc.args...)
				assert.False(t, res.OK)
				assert.Contains(t, res.Reason, tc.wantErr)
			})
		}

		// OS apply error rolls back exit_client state cleanly.
		drv.mu.Lock()
		drv.applyErr = errors.New("pfctl failed")
		drv.mu.Unlock()
		defer func() {
			drv.mu.Lock()
			drv.applyErr = nil
			drv.mu.Unlock()
		}()

		_, res := invokeCtl(t, reg, commands.VpnOn, map[string]string{"killswitch": "true"})
		assert.False(t, res.OK)
		assert.Contains(t, res.Reason, "pfctl failed")
		assert.False(t, ec.Snapshot(time.Now()).DefaultEnabled, "failed OS apply must roll back exit_client")
	})
}

func TestVpnCtl_WithoutVpnPanelFallback(t *testing.T) {
	ignore := goleak.IgnoreCurrent()
	defer goleak.VerifyNone(t, ignore)

	l := test.NewLogger()
	exit1 := netip.MustParseAddr("10.42.0.10")
	exit2 := netip.MustParseAddr("10.42.0.11")
	ec, err := newExitClient(exitClientOptions{
		Config: ExitClientConfig{Exits: []netip.Addr{exit1, exit2}},
		Logger: l,
	})
	require.NoError(t, err)

	ifce := &Interface{
		myVpnAddrs: []netip.Addr{netip.MustParseAddr("10.42.0.2")},
		exitClient: ec,
	}
	reg := commands.New()
	attachCommands(l, config.NewC(l), reg, ifce)

	// vpn-status works with minimal view when vpnPanel is nil.
	cmd, res := invokeCtl(t, reg, commands.VpnStatus, nil)
	require.True(t, res.OK)
	assert.Contains(t, renderResult(t, cmd, res, commands.FormatText), "os-driver=unsupported")

	// vpn-on with OS flags fails cleanly without vpnPanel.
	_, res = invokeCtl(t, reg, commands.VpnOn, map[string]string{"killswitch": "true"})
	assert.False(t, res.OK)
	assert.Contains(t, res.Reason, "require vpn_panel")

	// vpn-on without OS flags falls back to exitClient.Configure.
	_, res = invokeCtl(t, reg, commands.VpnOn, map[string]string{"exit": "10.42.0.11"})
	require.True(t, res.OK, res.Reason)
	assert.True(t, ec.Snapshot(time.Now()).DefaultEnabled)
	assert.Equal(t, exit2, ec.Snapshot(time.Now()).ActiveExit)

	// vpn-exit, vpn-split-add, vpn-split-del, vpn-off all work against exitClient directly.
	_, res = invokeCtl(t, reg, commands.VpnExit, nil, "10.42.0.10")
	require.True(t, res.OK, res.Reason)
	assert.Equal(t, exit1, ec.Snapshot(time.Now()).ActiveExit)

	_, res = invokeCtl(t, reg, commands.VpnSplitAdd, map[string]string{"cidr": "192.168.15.0/24", "via": "10.42.0.10"})
	require.True(t, res.OK, res.Reason)
	require.Len(t, ec.Snapshot(time.Now()).SplitRoutes, 1)

	_, res = invokeCtl(t, reg, commands.VpnOff, nil)
	require.True(t, res.OK, res.Reason)
	assert.False(t, ec.Snapshot(time.Now()).DefaultEnabled)
	require.Len(t, ec.Snapshot(time.Now()).SplitRoutes, 1)

	_, res = invokeCtl(t, reg, commands.VpnSplitDel, nil, "192.168.15.0/24")
	require.True(t, res.OK, res.Reason)
	assert.Empty(t, ec.Snapshot(time.Now()).SplitRoutes)
}
