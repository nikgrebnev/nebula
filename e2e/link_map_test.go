//go:build e2e_testing

package e2e

import (
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/slackhq/nebula"
	"github.com/slackhq/nebula/cert"
	"github.com/slackhq/nebula/cert_test"
	"github.com/slackhq/nebula/e2e/router"
	"github.com/slackhq/nebula/udp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A node that knows only lh1 reports to it; lh1 passes the report on, so
// lh2 learns the row although the node has never heard of lh2 (README Р11).
func TestLinkReportReachesBothLighthouses(t *testing.T) {
	t.Parallel()
	ca, _, caKey, _ := cert_test.NewTestCaCert(cert.Version2, cert.Curve_CURVE25519, time.Now(), time.Now().Add(10*time.Minute), nil, nil, []string{})

	// newSimpleServer derives the underlay address from the vpn address
	// (10.128.0.N -> 10.0.0.N:4242), so the lighthouses can name each other
	// before either exists.
	lh1Vpn, lh2Vpn := netip.MustParseAddr("10.128.0.1"), netip.MustParseAddr("10.128.0.2")
	lh1Udp, lh2Udp := "10.0.0.1:4242", "10.0.0.2:4242"
	lhOpts := func(peerVpn netip.Addr, peerUdp string) m {
		return m{
			"static_host_map": m{peerVpn.String(): []string{peerUdp}},
			"lighthouse": m{
				"am_lighthouse": true,
				"sync_with":     []string{peerVpn.String()},
			},
		}
	}
	lh1, _, _, _ := newSimpleServer(cert.Version2, ca, caKey, "lh1 ", "10.128.0.1/24", lhOpts(lh2Vpn, lh2Udp))
	lh2, _, _, _ := newSimpleServer(cert.Version2, ca, caKey, "lh2 ", "10.128.0.2/24", lhOpts(lh1Vpn, lh1Udp))

	node, nodeNet, _, _ := newSimpleServer(cert.Version2, ca, caKey, "node", "10.128.0.3/24", m{
		"static_host_map": m{lh1Vpn.String(): []string{lh1Udp}},
		"lighthouse": m{
			"hosts":                []string{lh1Vpn.String()},
			"link_report_interval": "1s",
			"local_allow_list": m{
				// Keep the node from announcing addresses the test router does not know.
				"10.0.0.0/24": true,
				"::/0":        false,
			},
		},
	})

	r := router.NewR(t, lh1, lh2, node)
	defer r.RenderFlow()
	lh1.Start()
	lh2.Start()
	node.Start()

	nodeAddr := nodeNet[0].Addr()
	has := func(c *nebula.Control) bool { return slices.Contains(c.LinkMapOrigins(), nodeAddr) }
	for i := 0; i < 30 && !(has(lh1) && has(lh2)); i++ {
		r.RouteForAllExitFuncOrTimeout(time.Second, func(*udp.Packet, *nebula.Control) router.ExitType {
			return router.KeepRouting
		})
	}

	assert.True(t, has(lh1), "lh1 has no row for the node")
	assert.True(t, has(lh2), "lh2 has no row for the node: forward did not arrive")
	assert.Empty(t, node.LinkMapOrigins())
	require.NotNil(t, node)

	lh1.Stop()
	lh2.Stop()
	node.Stop()
}
