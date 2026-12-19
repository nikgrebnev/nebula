//go:build !android && !e2e_testing

package overlay

import (
	"net/netip"
	"sync"
	"testing"

	"github.com/slackhq/nebula/config"
	"github.com/slackhq/nebula/routing"
	"github.com/slackhq/nebula/test"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var _ MTUProvider = (*tun)(nil)

func TestTunMTUForReload(t *testing.T) {
	initialCfg := `tun:
  mtu: 1300
  routes:
    - route: 10.1.0.0/24
      mtu: 1360
    - route: 10.1.0.42/32
      mtu: 1180
`
	c := config.NewC(test.NewLogger())
	require.NoError(t, c.LoadString(initialCfg))

	tn := &tun{
		l:                test.NewLogger(),
		vpnNetworks:      []netip.Prefix{netip.MustParsePrefix("10.1.0.1/16")},
		ioctlFd:          ^uintptr(0),
		routesFromSystem: map[netip.Prefix]routing.Gateways{},
	}
	require.NoError(t, tn.reload(c, true, nil))

	cases := []struct {
		name string
		ip   netip.Addr
		want int
	}{
		{name: "specific /32 route", ip: netip.MustParseAddr("10.1.0.42"), want: 1180},
		{name: "subnet route", ip: netip.MustParseAddr("10.1.0.9"), want: 1360},
		{name: "unknown ip uses default", ip: netip.MustParseAddr("10.2.0.9"), want: 1300},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, tn.MTUFor(tc.ip))
		})
	}

	reloadedCfg := `tun:
  mtu: 1400
  routes:
    - route: 10.1.0.0/24
      mtu: 1360
`
	require.NoError(t, c.ReloadConfigString(reloadedCfg).Err)
	// No real netdev exists in unit tests, so system ioctl/netlink calls fail after updating in-memory tables.
	_ = tn.reload(c, false, new(config.Reload))

	assert.Equal(t, 1360, tn.MTUFor(netip.MustParseAddr("10.1.0.42")))
	assert.Equal(t, 1400, tn.MTUFor(netip.MustParseAddr("10.2.0.9")))
}

func TestTunMTUForConcurrentReload(t *testing.T) {
	cfgA := "tun:\n  mtu: 1300\n  routes:\n    - route: 10.1.0.42/32\n      mtu: 1180\n"
	cfgB := "tun:\n  mtu: 1400\n  routes:\n    - route: 10.1.0.42/32\n      mtu: 1360\n"

	c := config.NewC(test.NewLogger())
	require.NoError(t, c.LoadString(cfgA))

	tn := &tun{
		l:                test.NewLogger(),
		vpnNetworks:      []netip.Prefix{netip.MustParsePrefix("10.1.0.1/16")},
		ioctlFd:          ^uintptr(0),
		routesFromSystem: map[netip.Prefix]routing.Gateways{},
	}
	require.NoError(t, tn.reload(c, true, nil))

	ip := netip.MustParseAddr("10.1.0.42")
	unknown := netip.MustParseAddr("10.2.0.9")

	var wg sync.WaitGroup
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 100 {
				assert.Contains(t, []int{1180, 1360}, tn.MTUFor(ip))
				assert.Contains(t, []int{1300, 1400}, tn.MTUFor(unknown))
			}
		}()
	}

	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := range 50 {
			cfg := cfgA
			if i%2 == 1 {
				cfg = cfgB
			}
			_ = c.ReloadConfigString(cfg)
			_ = tn.reload(c, false, new(config.Reload))
		}
	}()
	wg.Wait()
}
