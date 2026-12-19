//go:build darwin

package nebula

import (
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/slackhq/nebula/test"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func newTestDarwinDriver(t *testing.T, runCmd func(name string, args ...string) (string, error)) *darwinVpnOSDriver {
	t.Helper()
	return &darwinVpnOSDriver{
		l:        test.NewLogger(),
		stateDir: t.TempDir(),
		runCmd:   runCmd,
		isRoot:   func() bool { return true },
	}
}

func TestDarwinVpnOSDriver_AuditFixes(t *testing.T) {
	t.Run("unsafe TunDev rejected before any route or pfctl call", func(t *testing.T) {
		var cmds []string
		d := newTestDarwinDriver(t, func(name string, args ...string) (string, error) {
			cmds = append(cmds, name+" "+strings.Join(args, " "))
			return "", nil
		})
		err := d.Apply(vpnOSApplyRequest{
			TunDev:           "utun0;rm -rf /",
			DefaultViaTunnel: true,
		})
		require.Error(t, err)
		assert.Empty(t, cmds, "must not invoke any OS command with unsafe TunDev")
	})

	t.Run("partial underlay route failure cleans up route #1 on initial Apply", func(t *testing.T) {
		var cmds []string
		d := newTestDarwinDriver(t, func(name string, args ...string) (string, error) {
			cmd := name + " " + strings.Join(args, " ")
			cmds = append(cmds, cmd)
			switch {
			case name == "route" && len(args) >= 3 && args[1] == "get":
				return "gateway: 192.168.0.1\ninterface: en0\n", nil
			case name == "networksetup" && len(args) >= 1 && args[0] == "-listnetworkserviceorder":
				return "(1) Wi-Fi\n(Hardware Port: Wi-Fi, Device: en0)\n", nil
			case name == "netstat":
				return "192.168.0/24       link#14            UCS            en0\n", nil
			case name == "route" && len(args) >= 4 && args[1] == "add" && args[3] == "203.0.113.0/24":
				return "route failed", errors.New("exit status 1")
			}
			return "", nil
		})

		err := d.Apply(vpnOSApplyRequest{
			TunDev: "utun5",
			SplitDirectCIDRs: []netip.Prefix{
				netip.MustParsePrefix("198.51.100.0/24"),
				netip.MustParsePrefix("203.0.113.0/24"),
				netip.MustParsePrefix("192.168.0.50/32"), // covered by connected /24 LAN -> skipped
			},
		})
		require.Error(t, err)
		// Route #1 was added and then deleted during restoreLocked cleanup.
		assert.Contains(t, cmds, "route -n add -net 198.51.100.0/24 192.168.0.1")
		assert.Contains(t, cmds, "route -n delete -net 198.51.100.0/24")
		assert.NotContains(t, cmds, "route -n add -net 192.168.0.50/32 192.168.0.1")
	})

	t.Run("mid-sequence failure while active rolls back to lastAppliedReq", func(t *testing.T) {
		failDNS := false
		var appliedDNS []string
		d := newTestDarwinDriver(t, func(name string, args ...string) (string, error) {
			switch {
			case name == "route" && len(args) >= 3 && args[1] == "get":
				return "gateway: 192.168.0.1\ninterface: en0\n", nil
			case name == "networksetup" && len(args) >= 1 && args[0] == "-listnetworkserviceorder":
				return "(1) Wi-Fi\n(Hardware Port: Wi-Fi, Device: en0)\n", nil
			case name == "networksetup" && len(args) >= 1 && args[0] == "-getdnsservers":
				return "192.168.0.1\n", nil
			case name == "networksetup" && len(args) >= 2 && args[0] == "-setdnsservers":
				if failDNS && args[2] == "9.9.9.9" {
					return "failed", errors.New("exit status 1")
				}
				appliedDNS = append([]string(nil), args[2:]...)
				return "", nil
			case name == "netstat":
				return "192.168.0/24       link#14            UCS            en0\n", nil
			}
			return "", nil
		})

		req1 := vpnOSApplyRequest{
			TunDev:           "utun5",
			DefaultViaTunnel: true,
			ManageDNS:        true,
			DNSServers:       []netip.Addr{netip.MustParseAddr("1.1.1.1")},
		}
		require.NoError(t, d.Apply(req1))
		assert.Equal(t, []string{"1.1.1.1"}, appliedDNS)

		failDNS = true
		req2 := vpnOSApplyRequest{
			TunDev:           "utun5",
			DefaultViaTunnel: true,
			ManageDNS:        true,
			DNSServers:       []netip.Addr{netip.MustParseAddr("9.9.9.9")},
		}
		require.Error(t, d.Apply(req2))
		assert.True(t, d.active, "rollback to lastAppliedReq should keep previous active state")
		assert.Equal(t, []string{"1.1.1.1"}, appliedDNS)
		assert.Equal(t, []string{"1.1.1.1"}, d.state.AppliedDNS)
	})

	t.Run("getdnsservers error aborts without modifying DNS", func(t *testing.T) {
		var cmds []string
		d := newTestDarwinDriver(t, func(name string, args ...string) (string, error) {
			cmds = append(cmds, name+" "+strings.Join(args, " "))
			switch {
			case name == "route" && len(args) >= 3 && args[1] == "get":
				return "gateway: 192.168.0.1\ninterface: en0\n", nil
			case name == "networksetup" && len(args) >= 1 && args[0] == "-listnetworkserviceorder":
				return "(1) Wi-Fi\n(Hardware Port: Wi-Fi, Device: en0)\n", nil
			case name == "networksetup" && len(args) >= 1 && args[0] == "-getdnsservers":
				return "service error", errors.New("exit status 1")
			case name == "netstat":
				return "", nil
			}
			return "", nil
		})
		err := d.Apply(vpnOSApplyRequest{
			TunDev:     "utun5",
			ManageDNS:  true,
			DNSServers: []netip.Addr{netip.MustParseAddr("1.1.1.1")},
		})
		require.Error(t, err)
		for _, c := range cmds {
			assert.NotContains(t, c, "-setdnsservers")
		}
	})

	t.Run("empty PF token reloads /etc/pf.conf and fails", func(t *testing.T) {
		var cmds []string
		d := newTestDarwinDriver(t, func(name string, args ...string) (string, error) {
			cmds = append(cmds, name+" "+strings.Join(args, " "))
			switch {
			case name == "route" && len(args) >= 3 && args[1] == "get":
				return "gateway: 192.168.0.1\ninterface: en0\n", nil
			case name == "networksetup" && len(args) >= 1 && args[0] == "-listnetworkserviceorder":
				return "(1) Wi-Fi\n(Hardware Port: Wi-Fi, Device: en0)\n", nil
			case name == "pfctl" && len(args) >= 2 && args[0] == "-E":
				return "pf enabled without token line\n", nil
			}
			return "", nil
		})
		err := d.Apply(vpnOSApplyRequest{
			TunDev:     "utun5",
			Killswitch: true,
		})
		require.Error(t, err)
		assert.Contains(t, cmds, "pfctl -f /etc/pf.conf")
	})
}

func TestDarwinVpnOSDriver_AtomicPFAdoptionAndNoFlush(t *testing.T) {
	t.Run("initial activation uses pfctl -E and flushes states; refresh and GW switch use atomic pfctl -f without flush", func(t *testing.T) {
		gw := "192.168.0.1"
		pfEnabled := false
		var cmds []string
		d := newTestDarwinDriver(t, func(name string, args ...string) (string, error) {
			cmds = append(cmds, name+" "+strings.Join(args, " "))
			switch {
			case name == "route" && len(args) >= 3 && args[1] == "get":
				return "gateway: " + gw + "\ninterface: en0\n", nil
			case name == "networksetup" && len(args) >= 1 && args[0] == "-listnetworkserviceorder":
				return "(1) Wi-Fi\n(Hardware Port: Wi-Fi, Device: en0)\n", nil
			case name == "netstat":
				return "", nil
			case name == "pfctl" && len(args) == 2 && args[0] == "-s" && args[1] == "info":
				if pfEnabled {
					return "Status: Enabled for 0 days 00:01:00\n", nil
				}
				return "Status: Disabled\n", nil
			case name == "pfctl" && len(args) >= 2 && args[0] == "-E":
				pfEnabled = true
				return "pf enabled\nToken : 9988776655\n", nil
			}
			return "", nil
		})

		req := vpnOSApplyRequest{
			TunDev:           "utun5",
			DefaultViaTunnel: true,
			Killswitch:       true,
			UnderlayPeers:    []netip.Prefix{netip.MustParsePrefix("135.181.91.94/32")},
		}
		require.NoError(t, d.Apply(req))
		assert.Contains(t, cmds, "pfctl -E -f "+d.pfConfPath())
		assert.Contains(t, cmds, "pfctl -F states")

		// Simulate Wi-Fi switch to new GW while killswitch is already active.
		cmds = nil
		gw = "172.20.10.1"
		require.NoError(t, d.Apply(req))
		assert.Contains(t, cmds, "pfctl -f "+d.pfConfPath())
		assert.Contains(t, cmds, "route -n add -net 135.181.91.94/32 172.20.10.1")
		for _, c := range cmds {
			assert.NotContains(t, c, "pfctl -E", "must not re-run pfctl -E while token exists")
			assert.NotContains(t, c, "pfctl -f /etc/pf.conf", "must never reset PF during atomic reload")
			assert.NotContains(t, c, "pfctl -X", "must never release token during atomic reload")
			assert.NotContains(t, c, "pfctl -F states", "must not flush active VPN states on underlay refresh")
		}
	})

	t.Run("fresh driver adopts pf.token and os_state.json on Always-On restart without -E or -F states", func(t *testing.T) {
		stateDir := t.TempDir()
		require.NoError(t, os.WriteFile(filepath.Join(stateDir, darwinPFTokenName), []byte("1122334455\n"), 0o600))
		persisted, err := json.Marshal(darwinPersistedState{
			OrigGW:       "192.168.0.1",
			OrigIface:    "en0",
			OrigService:  "Wi-Fi",
			SavedDNS:     []string{"192.168.0.1"},
			DNSModified:  true,
			AppliedDNS:   []string{"1.1.1.1"},
			PFActive:     true,
			KillswitchOn: true,
		})
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(filepath.Join(stateDir, darwinStateName), persisted, 0o600))

		var cmds []string
		d := &darwinVpnOSDriver{
			l:        test.NewLogger(),
			stateDir: stateDir,
			isRoot:   func() bool { return true },
			runCmd: func(name string, args ...string) (string, error) {
				cmds = append(cmds, name+" "+strings.Join(args, " "))
				switch {
				case name == "route" && len(args) >= 3 && args[1] == "get":
					return "gateway: 192.168.0.1\ninterface: en0\n", nil
				case name == "networksetup" && len(args) >= 1 && args[0] == "-listnetworkserviceorder":
					return "(1) Wi-Fi\n(Hardware Port: Wi-Fi, Device: en0)\n", nil
				case name == "networksetup" && len(args) >= 1 && args[0] == "-getdnsservers":
					t.Error("must preserve saved DNS from os_state.json instead of overwriting with current VPN DNS")
					return "1.1.1.1\n", nil
				case name == "pfctl" && len(args) == 2 && args[0] == "-s" && args[1] == "info":
					return "Status: Enabled for 0 days 00:05:00\n", nil
				case name == "netstat":
					return "", nil
				}
				return "", nil
			},
		}

		require.NoError(t, d.Apply(vpnOSApplyRequest{
			TunDev:           "utun5",
			DefaultViaTunnel: true,
			Killswitch:       true,
			ManageDNS:        true,
			DNSServers:       []netip.Addr{netip.MustParseAddr("1.1.1.1")},
		}))
		assert.Contains(t, cmds, "pfctl -f "+d.pfConfPath())
		assert.Equal(t, []string{"192.168.0.1"}, d.state.SavedDNS)
		for _, c := range cmds {
			assert.NotContains(t, c, "pfctl -E")
			assert.NotContains(t, c, "pfctl -f /etc/pf.conf")
			assert.NotContains(t, c, "pfctl -X")
			assert.NotContains(t, c, "pfctl -F states")
		}
	})

	t.Run("Recover requires root when state exists and releases token when root", func(t *testing.T) {
		stateDir := t.TempDir()
		require.NoError(t, os.WriteFile(filepath.Join(stateDir, darwinPFTokenName), []byte("776655\n"), 0o600))
		root := false
		var cmds []string
		d := &darwinVpnOSDriver{
			l:        test.NewLogger(),
			stateDir: stateDir,
			isRoot:   func() bool { return root },
			runCmd: func(name string, args ...string) (string, error) {
				cmds = append(cmds, name+" "+strings.Join(args, " "))
				return "", nil
			},
		}
		require.Error(t, d.Recover())
		assert.True(t, fileExists(d.pfTokenPath()), "non-root Recover must not delete pf.token")

		root = true
		require.NoError(t, d.Recover())
		assert.Contains(t, cmds, "pfctl -f /etc/pf.conf")
		assert.Contains(t, cmds, "pfctl -X 776655")
		assert.False(t, fileExists(d.pfTokenPath()))
	})

	t.Run("stale pf.token with disabled PF re-enables PF via -E and flushes states", func(t *testing.T) {
		stateDir := t.TempDir()
		require.NoError(t, os.WriteFile(filepath.Join(stateDir, darwinPFTokenName), []byte("1122334455\n"), 0o600))
		persisted, err := json.Marshal(darwinPersistedState{
			OrigGW:       "192.168.0.1",
			OrigIface:    "en0",
			OrigService:  "Wi-Fi",
			PFActive:     true,
			KillswitchOn: true,
		})
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(filepath.Join(stateDir, darwinStateName), persisted, 0o600))

		var cmds []string
		d := &darwinVpnOSDriver{
			l:        test.NewLogger(),
			stateDir: stateDir,
			isRoot:   func() bool { return true },
			runCmd: func(name string, args ...string) (string, error) {
				cmds = append(cmds, name+" "+strings.Join(args, " "))
				switch {
				case name == "route" && len(args) >= 3 && args[1] == "get":
					return "gateway: 192.168.0.1\ninterface: en0\n", nil
				case name == "networksetup" && len(args) >= 1 && args[0] == "-listnetworkserviceorder":
					return "(1) Wi-Fi\n(Hardware Port: Wi-Fi, Device: en0)\n", nil
				case name == "pfctl" && len(args) == 2 && args[0] == "-s" && args[1] == "info":
					return "Status: Disabled\n", nil
				case name == "pfctl" && len(args) >= 2 && args[0] == "-E":
					return "pf enabled\nToken : 5566778899\n", nil
				}
				return "", nil
			},
		}

		require.NoError(t, d.Apply(vpnOSApplyRequest{
			TunDev:           "utun5",
			DefaultViaTunnel: true,
			Killswitch:       true,
		}))
		assert.Contains(t, cmds, "pfctl -E -f "+d.pfConfPath())
		assert.Contains(t, cmds, "pfctl -F states")
		assert.Equal(t, "5566778899", readDarwinPFToken(d.pfTokenPath()))
	})

	t.Run("failed initial Apply with KillswitchOn stays fail-closed without calling restoreLocked", func(t *testing.T) {
		stateDir := t.TempDir()
		persisted, err := json.Marshal(darwinPersistedState{
			OrigGW:       "192.168.0.1",
			OrigIface:    "en0",
			OrigService:  "Wi-Fi",
			PFActive:     true,
			KillswitchOn: true,
		})
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(filepath.Join(stateDir, darwinStateName), persisted, 0o600))

		var cmds []string
		d := &darwinVpnOSDriver{
			l:        test.NewLogger(),
			stateDir: stateDir,
			isRoot:   func() bool { return true },
			runCmd: func(name string, args ...string) (string, error) {
				cmds = append(cmds, name+" "+strings.Join(args, " "))
				switch {
				case name == "route" && len(args) >= 3 && args[1] == "get":
					return "gateway: 192.168.0.1\ninterface: en0\n", nil
				case name == "pfctl" && len(args) >= 2 && args[0] == "-E":
					return "pf enabled\nToken : 445566\n", nil
				case name == "ifconfig" && len(args) == 1 && args[0] == "utun5":
					return "ifconfig: interface utun5 does not exist", errors.New("exit status 1")
				}
				return "", nil
			},
		}

		err = d.Apply(vpnOSApplyRequest{
			TunDev:           "utun5",
			DefaultViaTunnel: true,
			Killswitch:       true,
		})
		require.Error(t, err)
		for _, c := range cmds {
			assert.NotContains(t, c, "pfctl -f /etc/pf.conf")
			assert.NotContains(t, c, "pfctl -X")
		}
	})

	t.Run("interface switch with failed networksetup restores old service DNS", func(t *testing.T) {
		iface := "en0"
		svcOrderOK := true
		var cmds []string
		d := newTestDarwinDriver(t, func(name string, args ...string) (string, error) {
			cmds = append(cmds, name+" "+strings.Join(args, " "))
			switch {
			case name == "route" && len(args) >= 3 && args[1] == "get":
				return "gateway: 192.168.0.1\ninterface: " + iface + "\n", nil
			case name == "networksetup" && len(args) >= 1 && args[0] == "-listnetworkserviceorder":
				if !svcOrderOK {
					return "error", errors.New("exit status 1")
				}
				return "(1) Wi-Fi\n(Hardware Port: Wi-Fi, Device: en0)\n", nil
			case name == "networksetup" && len(args) >= 1 && args[0] == "-getdnsservers":
				return "192.168.0.1\n", nil
			}
			return "", nil
		})

		req := vpnOSApplyRequest{
			TunDev:     "utun5",
			ManageDNS:  true,
			DNSServers: []netip.Addr{netip.MustParseAddr("1.1.1.1")},
		}
		require.NoError(t, d.Apply(req))
		assert.True(t, d.state.DNSModified)
		assert.Equal(t, "Wi-Fi", d.state.OrigService)

		// Interface switches to en5 and networksetup fails to resolve service name.
		cmds = nil
		iface = "en5"
		svcOrderOK = false
		err := d.Apply(req)
		require.Error(t, err)
		assert.Contains(t, cmds, "networksetup -setdnsservers Wi-Fi 192.168.0.1")
		assert.False(t, d.state.DNSModified)
	})
}
