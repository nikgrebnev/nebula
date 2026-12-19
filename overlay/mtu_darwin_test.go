//go:build !ios && !e2e_testing

package overlay

import (
	"net/netip"
	"testing"

	"github.com/slackhq/nebula/config"
	"github.com/slackhq/nebula/test"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var _ MTUProvider = (*tun)(nil)

func TestTunDarwinMTUFor(t *testing.T) {
	cfg := `tun:
  mtu: 1300
  routes:
    - route: 10.1.0.0/24
      mtu: 1360
    - route: 10.1.0.42/32
      mtu: 1180
`
	c := config.NewC(test.NewLogger())
	require.NoError(t, c.LoadString(cfg))

	tn := &tun{
		l:           test.NewLogger(),
		vpnNetworks: []netip.Prefix{netip.MustParsePrefix("10.1.0.1/16")},
	}
	require.NoError(t, tn.reload(c, true, nil))

	assert.Equal(t, 1180, tn.MTUFor(netip.MustParseAddr("10.1.0.42")))
	assert.Equal(t, 1360, tn.MTUFor(netip.MustParseAddr("10.1.0.9")))
	assert.Equal(t, 1300, tn.MTUFor(netip.MustParseAddr("10.2.0.9")))
}
