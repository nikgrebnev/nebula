package overlay

import (
	"net/netip"
	"sync/atomic"

	"github.com/gaissmai/bart"
)

// mtuTable holds the default overlay MTU and a longest-prefix table of per-route
// MTU overrides. Both are updated atomically on reload so concurrent data-plane
// lookups stay lock-free.
type mtuTable struct {
	defaultMTU atomic.Int64
	routes     atomic.Pointer[bart.Table[int]]
}

func (m *mtuTable) update(defaultMTU int, routes []Route) {
	tbl := new(bart.Table[int])
	for _, r := range routes {
		if r.MTU > 0 {
			tbl.Insert(r.Cidr, r.MTU)
		}
	}
	m.defaultMTU.Store(int64(defaultMTU))
	m.routes.Store(tbl)
}

func (m *mtuTable) lookup(ip netip.Addr) (int, bool) {
	if tbl := m.routes.Load(); tbl != nil && ip.IsValid() {
		if mtu, ok := tbl.Lookup(ip.Unmap()); ok && mtu > 0 {
			return mtu, true
		}
	}
	if d := int(m.defaultMTU.Load()); d > 0 {
		return d, true
	}
	return 0, false
}
