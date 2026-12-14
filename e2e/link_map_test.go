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
	"github.com/slackhq/nebula/header"
	"github.com/slackhq/nebula/udp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestLinkReportReachesBothLighthouses verifies that a node reporting only to
// lh1 has its link-map row replicated to lh2 via lighthouse.sync_with.
func TestLinkReportReachesBothLighthouses(t *testing.T) {
	t.Parallel()
	ca, _, caKey, _ := cert_test.NewTestCaCert(cert.Version2, cert.Curve_CURVE25519, time.Now(), time.Now().Add(10*time.Minute), nil, nil, []string{})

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

	assert.True(t, has(lh1), "lh1 has no row for node")
	assert.True(t, has(lh2), "lh2 has no row for node: forward did not arrive")
	assert.Empty(t, node.LinkMapOrigins())
	require.NotNil(t, node)

	lh1.Stop()
	lh2.Stop()
	node.Stop()
}

// TestMapPushMultiChunkDropPreservesPriorEntries verifies end-to-end that when
// a lighthouse pushes a 2-chunk row (30 entries) and a later seq's second chunk
// is dropped in flight, chunk 1 does not wipe chunk 2's entries on the node.
func TestMapPushMultiChunkDropPreservesPriorEntries(t *testing.T) {
	t.Parallel()
	ca, _, caKey, _ := cert_test.NewTestCaCert(cert.Version2, cert.Curve_CURVE25519, time.Now(), time.Now().Add(10*time.Minute), nil, nil, []string{})

	lhVpn := netip.MustParseAddr("10.128.0.1")
	lhUdp := "10.0.0.1:4242"
	lh, _, _, _ := newSimpleServer(cert.Version2, ca, caKey, "lh  ", "10.128.0.1/24", m{
		"lighthouse": m{
			"am_lighthouse":     true,
			"map_push_interval": "1s",
		},
	})
	node, _, _, _ := newSimpleServer(cert.Version2, ca, caKey, "node", "10.128.0.2/24", m{
		"static_host_map": m{lhVpn.String(): []string{lhUdp}},
		"lighthouse": m{
			"hosts":                []string{lhVpn.String()},
			"link_report_interval": "1s",
			"local_allow_list":     m{"10.0.0.0/24": true, "::/0": false},
		},
		"relay": m{"use_relays": true, "use_map": true},
	})

	origin := netip.MustParseAddr("10.128.0.50")
	peers := make([]netip.Addr, 30)
	for i := range peers {
		peers[i] = netip.AddrFrom4([4]byte{10, 128, 1, byte(i + 1)})
	}
	lh.InjectLinkMapRow(origin, 1, peers)

	r := router.NewR(t, lh, node)
	defer r.RenderFlow()
	lh.Start()
	node.Start()
	defer lh.Stop()
	defer node.Stop()

	// Wait until seq 1 (both chunks = 30 entries) arrives on node.
	gotSeq1 := false
	for deadline := time.Now().Add(15 * time.Second); time.Now().Before(deadline); {
		r.RouteForAllExitFuncOrTimeout(200*time.Millisecond, func(*udp.Packet, *nebula.Control) router.ExitType {
			return router.KeepRouting
		})
		if n, seq := node.NodeMapRow(origin); seq == 1 && n == 30 {
			gotSeq1 = true
			break
		}
	}
	require.True(t, gotSeq1, "node did not receive full 30-entry seq 1 row")

	// Inject seq 2 (30 entries -> 2 chunks: large chunk 1 + smaller chunk 2)
	// and drop the smaller second MapPush chunk in flight.
	lh.InjectLinkMapRow(origin, 2, peers)
	droppedSmall := 0
	var maxSeen int
	gotSeq2 := false
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); {
		r.RouteForAllExitFuncOrTimeout(200*time.Millisecond, func(p *udp.Packet, c *nebula.Control) router.ExitType {
			h := &header.H{}
			if c == node && h.Parse(p.Data) == nil && h.Type == header.LightHouse {
				if len(p.Data) > 300 {
					if len(p.Data) > maxSeen {
						maxSeen = len(p.Data)
					}
					return router.KeepRouting
				}
				if maxSeen > 300 && len(p.Data) > 80 && len(p.Data) < 280 {
					droppedSmall++
					return router.Drop
				}
			}
			return router.KeepRouting
		})
		if _, seq := node.NodeMapRow(origin); seq == 2 && droppedSmall > 0 {
			gotSeq2 = true
			break
		}
	}
	require.True(t, gotSeq2, "node did not receive chunk 1 of seq 2 with chunk 2 dropped (droppedSmall=%d)", droppedSmall)

	count, seq := node.NodeMapRow(origin)
	assert.Equal(t, uint64(2), seq)
	assert.Equal(t, 30, count, "dropping chunk 2 of seq 2 must not wipe chunk 2's prior entries")
}
