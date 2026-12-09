package nebula

import (
	"net/netip"
	"testing"
	"time"

	"github.com/gaissmai/bart"
	"github.com/slackhq/nebula/udp"
	"github.com/stretchr/testify/assert"
)

func Test_DetoursForAttempt(t *testing.T) {
	tests := []struct {
		attempt int64
		want    int
	}{{0, 0}, {1, 0}, {2, 0}, {3, 1}, {4, 2}, {5, 3}, {20, 3}}
	for _, tc := range tests {
		assert.Equal(t, tc.want, detoursForAttempt(tc.attempt), "attempt %d", tc.attempt)
	}
}

func Test_WithDetours(t *testing.T) {
	r1 := netip.MustParseAddr("10.0.0.1")
	h1 := netip.MustParseAddr("10.0.0.11")
	h2 := netip.MustParseAddr("10.0.0.12")
	tests := []struct {
		name          string
		base, fromMap []netip.Addr
		n             int
		want          []netip.Addr
		sameAsBase    bool
	}{
		{"n zero", []netip.Addr{r1}, []netip.Addr{h1, h2}, 0, []netip.Addr{r1}, true},
		{"one", []netip.Addr{r1}, []netip.Addr{h1, h2}, 1, []netip.Addr{r1, h1}, false},
		{"duplicate skipped", []netip.Addr{r1}, []netip.Addr{r1, h1}, 2, []netip.Addr{r1, h1}, false},
		{"empty base", []netip.Addr{}, []netip.Addr{h1}, 1, []netip.Addr{h1}, false},
		{"empty map", []netip.Addr{r1}, []netip.Addr{}, 3, []netip.Addr{r1}, true},
		{"duplicate not counted", []netip.Addr{r1}, []netip.Addr{r1, h1, h2}, 1, []netip.Addr{r1, h1}, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			// Spare capacity makes an in-place append to base visible.
			base := make([]netip.Addr, len(tc.base), len(tc.base)+4)
			copy(base, tc.base)
			got := withDetours(base, tc.fromMap, tc.n)
			assert.Equal(t, tc.want, got)
			assert.Equal(t, tc.base, base)
			assert.False(t, base[:len(base)+1][len(base)].IsValid(), "base backing array was written")
			if tc.sameAsBase {
				assert.Equal(t, len(base), len(got))
				if len(base) > 0 {
					assert.Same(t, &base[0], &got[0], "base returned without a copy")
				}
			}
		})
	}
}

func Test_StartRelaysMap(t *testing.T) {
	target := netip.MustParseAddr(nmB)
	h1 := netip.MustParseAddr(nmX)

	// attempts reports on which attempts StartRelays began a handshake to h1.
	attempts := func(t *testing.T, useMap bool) []int64 {
		lh, _, _ := syncLighthouse(t, false, nodeHosts)
		triangleMap(lh, lh.selfAddr(), time.Now())
		// The manager gets a lighthouse-mode instance: it never queries a server,
		// and a query worker without an interface would crash the test.
		hmLh, _, _ := syncLighthouse(t, true, "")
		hm := NewHandshakeManager(lh.l, newHostMap(lh.l), hmLh, &udp.NoopConn{}, defaultHandshakeConfig)
		self := lh.selfAddr()
		tbl := new(bart.Lite)
		tbl.Insert(netip.PrefixFrom(self, self.BitLen()))
		f := &Interface{lightHouse: lh, handshakeManager: hm, myVpnAddrsTable: tbl}
		rm := &relayManager{l: lh.l, hostmap: newHostMap(lh.l)}
		rm.useRelays.Store(true)
		rm.useMap.Store(useMap)

		hostinfo := &HostInfo{vpnAddrs: []netip.Addr{target}, remotes: NewRemoteList([]netip.Addr{target}, nil)}
		hh := &HandshakeHostInfo{hostinfo: hostinfo}
		var got []int64
		for hh.counter = 1; hh.counter <= 5; hh.counter++ {
			rm.StartRelays(f, target, hh, nil)
			hm.RLock()
			_, started := hm.vpnIps[h1]
			hm.RUnlock()
			if started {
				got = append(got, hh.counter)
				break
			}
		}
		return got
	}

	t.Run("use_map on: third attempt", func(t *testing.T) {
		assert.Equal(t, []int64{3}, attempts(t, true))
	})
	t.Run("use_map off: never", func(t *testing.T) {
		assert.Empty(t, attempts(t, false))
	})
}
