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
	"go.uber.org/goleak"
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
		kernelRoutes := []string{"192.168.0/24       link#14            UCS            en0"}
		d := newTestDarwinDriver(t, func(name string, args ...string) (string, error) {
			cmd := name + " " + strings.Join(args, " ")
			cmds = append(cmds, cmd)
			switch {
			case name == "route" && len(args) >= 3 && args[1] == "get":
				return "gateway: 192.168.0.1\ninterface: en0\n", nil
			case name == "networksetup" && len(args) >= 1 && args[0] == "-listnetworkserviceorder":
				return "(1) Wi-Fi\n(Hardware Port: Wi-Fi, Device: en0)\n", nil
			case name == "netstat":
				return strings.Join(kernelRoutes, "\n") + "\n", nil
			case name == "route" && len(args) >= 5 && args[1] == "add" && args[3] == "203.0.113.0/24":
				return "route failed", errors.New("exit status 1")
			case name == "route" && len(args) >= 5 && args[1] == "add" && args[3] == "198.51.100.0/24":
				kernelRoutes = append(kernelRoutes, "198.51.100.0/24    192.168.0.1        UGSc           en0")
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
		// Route #1 was added and then deleted with its recorded gateway during restoreLocked cleanup.
		assert.Contains(t, cmds, "route -n add -net 198.51.100.0/24 192.168.0.1")
		assert.Contains(t, cmds, "route -n delete -net 198.51.100.0/24 192.168.0.1")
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

func TestDarwinVpnOSDriver_InterfaceSwitchingFailClosed(t *testing.T) {
	t.Run("missing physical gateway returns errNoPhysicalGateway and keeps PF and tunnel routes intact", func(t *testing.T) {
		hasGW := true
		pfEnabled := false
		var cmds []string
		d := newTestDarwinDriver(t, func(name string, args ...string) (string, error) {
			cmds = append(cmds, name+" "+strings.Join(args, " "))
			switch {
			case name == "route" && len(args) >= 3 && args[1] == "get":
				if !hasGW {
					return "route: writing to routing socket: not in table\n", errors.New("exit status 1")
				}
				return "gateway: 192.168.8.1\ninterface: en8\n", nil
			case name == "networksetup" && len(args) >= 1 && args[0] == "-listnetworkserviceorder":
				return "(1) USB LAN\n(Hardware Port: USB LAN, Device: en8)\n", nil
			case name == "pfctl" && len(args) == 2 && args[0] == "-s" && args[1] == "info":
				if pfEnabled {
					return "Status: Enabled for 0 days 00:01:00\n", nil
				}
				return "Status: Disabled\n", nil
			case name == "pfctl" && len(args) >= 2 && args[0] == "-E":
				pfEnabled = true
				return "pf enabled\nToken : 11223344\n", nil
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
		gw, iface, ok := d.ProbePhysicalGateway()
		assert.True(t, ok)
		assert.Equal(t, "192.168.8.1", gw)
		assert.Equal(t, "en8", iface)

		// Unplug en8 while Wi-Fi DHCP has not acquired a default route yet.
		cmds = nil
		hasGW = false
		_, _, ok = d.ProbePhysicalGateway()
		assert.False(t, ok)

		err := d.Apply(req)
		require.Error(t, err)
		assert.True(t, errors.Is(err, errNoPhysicalGateway), "expected errNoPhysicalGateway, got %v", err)
		assert.True(t, d.active)
		assert.True(t, d.state.KillswitchOn)
		assert.True(t, d.state.DefaultRoutes)
		assert.Equal(t, "192.168.8.1", d.state.OrigGW)
		assert.Equal(t, "en8", d.state.OrigIface)
		for _, c := range cmds {
			assert.NotContains(t, c, "pfctl -f /etc/pf.conf")
			assert.NotContains(t, c, "pfctl -X")
			assert.NotContains(t, c, "route -n delete -net 0.0.0.0/1")
			assert.NotContains(t, c, "route -n delete -net 128.0.0.0/1")
			assert.NotContains(t, c, "route -n add")
		}
	})

	t.Run("rollback failure while KillswitchOn is active stays strictly fail-closed", func(t *testing.T) {
		gw := "192.168.8.1"
		iface := "en8"
		pfEnabled := false
		failUnderlayAdd := false
		var cmds []string
		d := newTestDarwinDriver(t, func(name string, args ...string) (string, error) {
			cmds = append(cmds, name+" "+strings.Join(args, " "))
			switch {
			case name == "route" && len(args) >= 3 && args[1] == "get":
				return "gateway: " + gw + "\ninterface: " + iface + "\n", nil
			case name == "networksetup" && len(args) >= 1 && args[0] == "-listnetworkserviceorder":
				return "(1) USB LAN\n(Hardware Port: USB LAN, Device: en8)\n\n(2) Wi-Fi\n(Hardware Port: Wi-Fi, Device: en0)\n", nil
			case name == "pfctl" && len(args) == 2 && args[0] == "-s" && args[1] == "info":
				if pfEnabled {
					return "Status: Enabled for 0 days 00:01:00\n", nil
				}
				return "Status: Disabled\n", nil
			case name == "pfctl" && len(args) >= 2 && args[0] == "-E":
				pfEnabled = true
				return "pf enabled\nToken : 99001122\n", nil
			case name == "route" && len(args) >= 4 && args[1] == "add" && args[3] == "135.181.91.94/32":
				if failUnderlayAdd {
					return "route: writing to routing socket: Network is unreachable", errors.New("exit status 1")
				}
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

		// Simulate interface switch where route -n add fails for both new req and rollback.
		cmds = nil
		gw = "192.168.0.1"
		iface = "en0"
		failUnderlayAdd = true
		err := d.Apply(req)
		require.Error(t, err)
		assert.True(t, d.active)
		assert.True(t, d.state.PFActive)
		assert.True(t, d.state.KillswitchOn)
		assert.True(t, d.state.DefaultRoutes)
		assert.Equal(t, "192.168.8.1", d.state.OrigGW, "failed switch must restore prevState OrigGW")
		assert.Equal(t, "en8", d.state.OrigIface, "failed switch must restore prevState OrigIface")
		for _, c := range cmds {
			assert.NotContains(t, c, "pfctl -f /etc/pf.conf", "fail-closed rollback must never disable PF")
			assert.NotContains(t, c, "pfctl -X", "fail-closed rollback must never release PF token")
			assert.NotContains(t, c, "route -n delete -net 0.0.0.0/1", "fail-closed rollback must never drop tunnel default route")
			assert.NotContains(t, c, "route -n delete -net 128.0.0.0/1", "fail-closed rollback must never drop tunnel default route")
		}
	})

	t.Run("interface switch en8 to en0 keeps tunnel routes without flap, rotates DNS cleanly, and reroutes underlay", func(t *testing.T) {
		gw := "192.168.8.1"
		iface := "en8"
		pfEnabled := false
		var cmds []string
		d := newTestDarwinDriver(t, func(name string, args ...string) (string, error) {
			cmds = append(cmds, name+" "+strings.Join(args, " "))
			switch {
			case name == "route" && len(args) >= 3 && args[1] == "get":
				return "gateway: " + gw + "\ninterface: " + iface + "\n", nil
			case name == "networksetup" && len(args) >= 1 && args[0] == "-listnetworkserviceorder":
				return "(1) USB LAN\n(Hardware Port: USB LAN, Device: en8)\n\n(2) Wi-Fi\n(Hardware Port: Wi-Fi, Device: en0)\n", nil
			case name == "networksetup" && len(args) >= 2 && args[0] == "-getdnsservers":
				if args[1] == "USB LAN" {
					return "192.168.8.1\n", nil
				}
				return "192.168.0.53\n", nil
			case name == "pfctl" && len(args) == 2 && args[0] == "-s" && args[1] == "info":
				if pfEnabled {
					return "Status: Enabled for 0 days 00:01:00\n", nil
				}
				return "Status: Disabled\n", nil
			case name == "pfctl" && len(args) >= 2 && args[0] == "-E":
				pfEnabled = true
				return "pf enabled\nToken : 55443322\n", nil
			}
			return "", nil
		})

		req := vpnOSApplyRequest{
			TunDev:           "utun5",
			DefaultViaTunnel: true,
			Killswitch:       true,
			ManageDNS:        true,
			DNSServers:       []netip.Addr{netip.MustParseAddr("1.1.1.1")},
			UnderlayPeers:    []netip.Prefix{netip.MustParsePrefix("135.181.91.94/32")},
			SplitTunnelCIDRs: []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")},
		}
		require.NoError(t, d.Apply(req))
		assert.Equal(t, []string{"192.168.8.1"}, d.state.SavedDNS)
		assert.Contains(t, cmds, "route -n add -net 0.0.0.0/1 -interface utun5")
		assert.Contains(t, cmds, "route -n add -net 128.0.0.0/1 -interface utun5")
		assert.Contains(t, cmds, "route -n add -net 203.0.113.0/24 -interface utun5")

		// Switch physical interface from en8 -> en0 with same TunDev (utun5).
		cmds = nil
		gw = "192.168.0.1"
		iface = "en0"
		require.NoError(t, d.Apply(req))

		// Underlay route moved to en0's gateway; DNS restored on en8 and applied on en0.
		assert.Contains(t, cmds, "route -n add -net 135.181.91.94/32 192.168.0.1")
		assert.Contains(t, cmds, "networksetup -setdnsservers USB LAN 192.168.8.1")
		assert.Contains(t, cmds, "networksetup -getdnsservers Wi-Fi")
		assert.Contains(t, cmds, "networksetup -setdnsservers Wi-Fi 1.1.1.1")
		assert.Equal(t, []string{"192.168.0.53"}, d.state.SavedDNS, "SavedDNS must reflect en0, never stale en8 DNS")
		assert.Equal(t, "Wi-Fi", d.state.OrigService)
		assert.Equal(t, "en0", d.state.OrigIface)
		assert.Equal(t, "192.168.0.1", d.state.OrigGW)

		// Zero route flap on unchanged tunnel routes (0.0.0.0/1, 128.0.0.0/1, 203.0.113.0/24).
		for _, c := range cmds {
			assert.NotContains(t, c, "0.0.0.0/1", "must not delete/re-add 0.0.0.0/1 on same TunDev")
			assert.NotContains(t, c, "128.0.0.0/1", "must not delete/re-add 128.0.0.0/1 on same TunDev")
			assert.NotContains(t, c, "203.0.113.0/24", "must not delete/re-add unchanged split-tunnel route on same TunDev")
		}
	})
}

func TestDarwinVpnOSDriver_NarrowSplitTunnelInsideBypass(t *testing.T) {
	splitCIDRs := []netip.Prefix{
		netip.MustParsePrefix("192.168.15.0/24"),
		netip.MustParsePrefix("192.168.0.60/30"),
		netip.MustParsePrefix("192.168.0.64/30"),
	}
	bypassCIDRs := []netip.Prefix{
		netip.MustParsePrefix("192.168.0.0/24"),
	}

	t.Run("connected 192.168.0.0/24 link and bypass still installs narrow /30 and /24 split routes on utun100", func(t *testing.T) {
		var cmds []string
		d := newTestDarwinDriver(t, func(name string, args ...string) (string, error) {
			cmds = append(cmds, name+" "+strings.Join(args, " "))
			switch {
			case name == "route" && len(args) >= 3 && args[1] == "get":
				return "gateway: 192.168.0.1\ninterface: en0\n", nil
			case name == "networksetup" && len(args) >= 1 && args[0] == "-listnetworkserviceorder":
				return "(1) Wi-Fi\n(Hardware Port: Wi-Fi, Device: en0)\n", nil
			case name == "netstat":
				return "192.168.0/24       link#14            UCS            en0\n", nil
			}
			return "", nil
		})

		req := vpnOSApplyRequest{
			TunDev:           "utun100",
			DefaultViaTunnel: false,
			BypassCIDRs:      bypassCIDRs,
			SplitTunnelCIDRs: splitCIDRs,
		}
		require.NoError(t, d.Apply(req))
		assert.Contains(t, cmds, "route -n add -net 192.168.15.0/24 -interface utun100")
		assert.Contains(t, cmds, "route -n add -net 192.168.0.60/30 -interface utun100")
		assert.Contains(t, cmds, "route -n add -net 192.168.0.64/30 -interface utun100")
		assert.NotContains(t, cmds, "route -n add -net 192.168.0.0/24 192.168.0.1", "connected link bypass must not overwrite link route")

		// Re-apply must not delete or clobber any of the narrow /30 or /24 tunnel routes.
		cmds = nil
		require.NoError(t, d.Apply(req))
		for _, c := range cmds {
			assert.NotContains(t, c, "192.168.0.60/30")
			assert.NotContains(t, c, "192.168.0.64/30")
			assert.NotContains(t, c, "192.168.15.0/24")
		}
	})

	t.Run("non-connected 192.168.0.0/24 bypass via other GW does not delete /30 split-tunnel routes", func(t *testing.T) {
		gw := "172.20.10.1"
		var cmds []string
		d := newTestDarwinDriver(t, func(name string, args ...string) (string, error) {
			cmds = append(cmds, name+" "+strings.Join(args, " "))
			switch {
			case name == "route" && len(args) >= 3 && args[1] == "get":
				return "gateway: " + gw + "\ninterface: en0\n", nil
			case name == "networksetup" && len(args) >= 1 && args[0] == "-listnetworkserviceorder":
				return "(1) Wi-Fi\n(Hardware Port: Wi-Fi, Device: en0)\n", nil
			case name == "netstat":
				return "172.20.10/24       link#14            UCS            en0\n", nil
			}
			return "", nil
		})

		req := vpnOSApplyRequest{
			TunDev:           "utun100",
			DefaultViaTunnel: true,
			BypassCIDRs:      bypassCIDRs,
			SplitTunnelCIDRs: splitCIDRs,
		}
		require.NoError(t, d.Apply(req))
		assert.Contains(t, cmds, "route -n add -net 192.168.0.0/24 172.20.10.1")
		assert.Contains(t, cmds, "route -n add -net 192.168.15.0/24 -interface utun100")
		assert.Contains(t, cmds, "route -n add -net 192.168.0.60/30 -interface utun100")
		assert.Contains(t, cmds, "route -n add -net 192.168.0.64/30 -interface utun100")

		// Underlay GW refresh updates 192.168.0.0/24 without deleting /30 or /24 tunnel routes.
		cmds = nil
		gw = "172.20.10.254"
		require.NoError(t, d.Apply(req))
		assert.Contains(t, cmds, "route -n add -net 192.168.0.0/24 172.20.10.254")
		for _, c := range cmds {
			assert.NotContains(t, c, "192.168.0.60/30", "reconcileUnderlayRoutesLocked must never delete /30 tunnel route")
			assert.NotContains(t, c, "192.168.0.64/30", "reconcileUnderlayRoutesLocked must never delete /30 tunnel route")
			assert.NotContains(t, c, "192.168.15.0/24", "reconcileUnderlayRoutesLocked must never delete /24 tunnel route")
		}
	})
}

func TestDarwinVpnOSDriver_NeverDeletesConnectedLinkRoutes(t *testing.T) {
	ignore := goleak.IgnoreCurrent()
	defer goleak.VerifyNone(t, ignore)

	t.Run("switching from 172.20.1.1 onto 192.168.0.0/24 link#23 never deletes link# routes and uses zero-flap route change", func(t *testing.T) {
		gw := "172.20.1.1"
		iface := "en0"
		netstatOut := "172.20.1/24        link#14            UCS            en0\n" +
			"172.20.1.1/32      link#14            UCS            en0\n"
		var cmds []string
		d := newTestDarwinDriver(t, func(name string, args ...string) (string, error) {
			cmds = append(cmds, name+" "+strings.Join(args, " "))
			switch {
			case name == "route" && len(args) >= 3 && args[1] == "get":
				return "gateway: " + gw + "\ninterface: " + iface + "\n", nil
			case name == "networksetup" && len(args) >= 1 && args[0] == "-listnetworkserviceorder":
				return "(1) Wi-Fi\n(Hardware Port: Wi-Fi, Device: en0)\n\n(2) USB LAN\n(Hardware Port: USB LAN, Device: en8)\n", nil
			case name == "netstat":
				return netstatOut, nil
			}
			return "", nil
		})

		req := vpnOSApplyRequest{
			TunDev:           "utun100",
			DefaultViaTunnel: true,
			BypassCIDRs: []netip.Prefix{
				netip.MustParsePrefix("192.168.0.0/24"),
			},
			UnderlayPeers: []netip.Prefix{
				netip.MustParsePrefix("192.168.0.1/32"),
				netip.MustParsePrefix("135.181.91.94/32"),
			},
		}
		require.NoError(t, d.Apply(req))
		assert.Contains(t, cmds, "route -n add -net 192.168.0.0/24 172.20.1.1")
		assert.Contains(t, cmds, "route -n add -net 192.168.0.1/32 172.20.1.1")
		assert.Contains(t, cmds, "route -n add -net 135.181.91.94/32 172.20.1.1")
		assert.Equal(t, "172.20.1.1", d.state.UnderlayRouteGWs["192.168.0.0/24"])
		assert.Equal(t, "172.20.1.1", d.state.UnderlayRouteGWs["192.168.0.1/32"])

		// Plug en8 into 192.168.0.0/24 (link#23, gw=192.168.0.1).
		// On macOS BSD routing tables even `route delete -net 192.168.0.0/24 172.20.1.1`
		// deletes the active `link#23` entry, so link# routes must NEVER be deleted.
		cmds = nil
		gw = "192.168.0.1"
		iface = "en8"
		netstatOut = "192.168.0/24       link#23            UCS            en8\n" +
			"192.168.0.1/32     link#23            UCS            en8\n" +
			"135.181.91.94/32   172.20.1.1         UGSc           en0\n"
		require.NoError(t, d.Apply(req))

		for _, c := range cmds {
			assert.NotContains(t, c, "192.168.0.0/24", "must never delete or overwrite connected link#23 subnet route")
			assert.NotContains(t, c, "192.168.0.1/32", "must never delete or overwrite connected link#23 gateway route")
		}
		assert.Contains(t, cmds, "route -n change -net 135.181.91.94/32 192.168.0.1", "existing IPv4 GW route should update via zero-flap route change")
		assert.NotContains(t, cmds, "route -n delete -net 135.181.91.94/32 172.20.1.1")
		assert.NotContains(t, cmds, "route -n add -net 135.181.91.94/32 192.168.0.1")

		// Re-apply with 135.181.91.94/32 already pointing at 192.168.0.1 must skip delete/change/add.
		cmds = nil
		netstatOut = "192.168.0/24       link#23            UCS            en8\n" +
			"192.168.0.1/32     link#23            UCS            en8\n" +
			"135.181.91.94/32   192.168.0.1        UGSc           en8\n"
		require.NoError(t, d.Apply(req))
		for _, c := range cmds {
			assert.NotContains(t, c, "135.181.91.94/32", "already-matching underlay route must be a no-op")
		}
	})

	t.Run("route change falls back to route add only on not in table and never deletes non-IPv4 routes", func(t *testing.T) {
		var cmds []string
		netstatOut := "192.168.0/24       link#23            UCS            en8\n" +
			"192.168.15         utun100            USc            utun100\n" +
			"135.181.91.94/32   172.20.1.1         UGSc           en0\n"
		d := newTestDarwinDriver(t, func(name string, args ...string) (string, error) {
			cmds = append(cmds, name+" "+strings.Join(args, " "))
			switch {
			case name == "route" && len(args) >= 3 && args[1] == "get":
				return "gateway: 192.168.0.1\ninterface: en8\n", nil
			case name == "networksetup" && len(args) >= 1 && args[0] == "-listnetworkserviceorder":
				return "(1) USB LAN\n(Hardware Port: USB LAN, Device: en8)\n", nil
			case name == "netstat":
				return netstatOut, nil
			case name == "route" && len(args) >= 4 && args[1] == "change" && args[3] == "135.181.91.94/32":
				return "route: writing to routing socket: not in table\n", errors.New("exit status 1")
			}
			return "", nil
		})
		d.active = true
		d.state = darwinPersistedState{
			OrigGW:           "172.20.1.1",
			OrigIface:        "en0",
			TunDev:           "utun100",
			UnderlayRoutes:   []string{"192.168.15.0/24", "135.181.91.94/32"},
			UnderlayRouteGWs: map[string]string{"192.168.15.0/24": "172.20.1.1", "135.181.91.94/32": "172.20.1.1"},
		}
		require.NoError(t, d.Apply(vpnOSApplyRequest{
			TunDev:           "utun100",
			DefaultViaTunnel: true,
			UnderlayPeers:    []netip.Prefix{netip.MustParsePrefix("135.181.91.94/32")},
		}))
		assert.Contains(t, cmds, "route -n change -net 135.181.91.94/32 192.168.0.1")
		assert.Contains(t, cmds, "route -n add -net 135.181.91.94/32 192.168.0.1")
		for _, c := range cmds {
			assert.NotContains(t, c, "192.168.15.0/24", "must never delete non-IPv4 utun100 route")
		}
	})

	t.Run("legacy os_state.json backfills OrigGW and skips direct link# when no GW recorded", func(t *testing.T) {
		stateDir := t.TempDir()
		legacyJSON := `{"origGW":"172.20.1.1","origIface":"en0","underlayRoutes":["192.168.0.0/24","192.168.0.1/32","135.181.91.94/32"]}`
		require.NoError(t, os.WriteFile(filepath.Join(stateDir, darwinStateName), []byte(legacyJSON), 0o600))

		var cmds []string
		d := &darwinVpnOSDriver{
			l:        test.NewLogger(),
			stateDir: stateDir,
			isRoot:   func() bool { return true },
			runCmd: func(name string, args ...string) (string, error) {
				cmds = append(cmds, name+" "+strings.Join(args, " "))
				switch {
				case name == "route" && len(args) >= 3 && args[1] == "get":
					return "gateway: 192.168.0.1\ninterface: en8\n", nil
				case name == "networksetup" && len(args) >= 1 && args[0] == "-listnetworkserviceorder":
					return "(1) USB LAN\n(Hardware Port: USB LAN, Device: en8)\n", nil
				case name == "netstat":
					return "192.168.0          link#23            UCS            en8\n" +
						"192.168.0.1/32     link#23            UCS            en8\n" +
						"135.181.91.94/32   172.20.1.1         UGSc           en0\n", nil
				}
				return "", nil
			},
		}

		require.NoError(t, d.Apply(vpnOSApplyRequest{
			TunDev:           "utun100",
			DefaultViaTunnel: true,
			BypassCIDRs:      []netip.Prefix{netip.MustParsePrefix("192.168.0.0/24")},
			UnderlayPeers:    []netip.Prefix{netip.MustParsePrefix("135.181.91.94/32")},
		}))
		for _, c := range cmds {
			assert.NotContains(t, c, "192.168.0.0/24", "must never delete connected link#23 subnet route even with backfilled OrigGW")
			assert.NotContains(t, c, "192.168.0.1/32", "must never delete connected link#23 gateway route even with backfilled OrigGW")
		}
		assert.Contains(t, cmds, "route -n change -net 135.181.91.94/32 192.168.0.1")

		// Without any recorded GW (empty OrigGW + empty UnderlayRouteGWs), covered link# routes are skipped completely.
		cmds = nil
		d.state.UnderlayRoutes = []string{"192.168.0.0/24", "192.168.0.1/32"}
		d.state.UnderlayRouteGWs = nil
		require.NoError(t, d.Apply(vpnOSApplyRequest{
			TunDev:           "utun100",
			DefaultViaTunnel: true,
			UnderlayPeers:    []netip.Prefix{netip.MustParsePrefix("135.181.91.94/32")},
		}))
		for _, c := range cmds {
			assert.NotContains(t, c, "192.168.0.0/24")
			assert.NotContains(t, c, "192.168.0.1/32")
		}
	})

	t.Run("Restore skips exact link# routes even with recorded GW and deletes non-link underlay routes via old GW", func(t *testing.T) {
		var cmds []string
		d := newTestDarwinDriver(t, func(name string, args ...string) (string, error) {
			cmds = append(cmds, name+" "+strings.Join(args, " "))
			if name == "netstat" {
				return "192.168.0/24       link#23            UCS            en8\n" +
					"192.168.0.1/32     link#23            UCS            en8\n" +
					"135.181.91.94/32   172.20.1.1         UGSc           en0\n", nil
			}
			return "", nil
		})
		d.active = true
		d.state = darwinPersistedState{
			OrigGW:         "172.20.1.1",
			OrigIface:      "en0",
			UnderlayRoutes: []string{"192.168.0.0/24", "192.168.0.1/32", "135.181.91.94/32"},
			UnderlayRouteGWs: map[string]string{
				"192.168.0.0/24":   "172.20.1.1",
				"192.168.0.1/32":   "172.20.1.1",
				"135.181.91.94/32": "172.20.1.1",
			},
		}

		require.NoError(t, d.Restore())
		for _, c := range cmds {
			assert.NotContains(t, c, "192.168.0.0/24", "Restore must skip exact link# subnet route")
			assert.NotContains(t, c, "192.168.0.1/32", "Restore must skip exact link# gateway route")
		}
		assert.Contains(t, cmds, "route -n delete -net 135.181.91.94/32 172.20.1.1")
	})
}
