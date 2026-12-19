//go:build darwin

package nebula

import (
	"errors"
	"net/netip"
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
