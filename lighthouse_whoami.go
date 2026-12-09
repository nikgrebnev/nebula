package nebula

import (
	"context"
	"log/slog"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/slackhq/nebula/header"
)

// observedTTLIntervals is how many lighthouse.interval periods an observed
// address lives without a fresh HostWhoamiReply. A lighthouse that stops
// answering stops shaping our advertised addresses after three missed rounds,
// one round of loss is not enough to drop an address peers may be using.
const observedTTLIntervals = 3

// observedAddrs remembers, per uplink, the underlay address a
// lighthouse last saw our HostWhoami come from. A lighthouse only
// learns the address our tunnel to it runs on; the other uplinks'
// public addresses reach it, and through it every peer, only through
// our own HostUpdateNotification.
type observedAddrs struct {
	mu   sync.Mutex
	byUp map[uint8][]observedAddr
}

type observedAddr struct {
	addr netip.AddrPort
	from netip.Addr // lighthouse vpn addr that saw it
	seen time.Time
}

// note records that lighthouse from saw uplink's whoami come from addr.
// It replaces that lighthouse's previous entry on the uplink and reports
// whether the uplink now has an address it did not have before, which is
// the only case worth an early HostUpdateNotification.
func (o *observedAddrs) note(uplink uint8, from netip.Addr, addr netip.AddrPort, now time.Time) bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.byUp == nil {
		o.byUp = map[uint8][]observedAddr{}
	}
	entries := o.byUp[uplink]
	changed := !slices.ContainsFunc(entries, func(e observedAddr) bool { return e.addr == addr })
	entries = slices.DeleteFunc(entries, func(e observedAddr) bool { return e.from == from })
	o.byUp[uplink] = append(entries, observedAddr{addr: addr, from: from, seen: now})
	return changed
}

// list returns the live addresses of every uplink without repeats, in uplink
// order, and forgets the expired ones.
func (o *observedAddrs) list(now time.Time, ttl time.Duration) []netip.AddrPort {
	o.mu.Lock()
	defer o.mu.Unlock()
	ups := make([]uint8, 0, len(o.byUp))
	for k := range o.byUp {
		ups = append(ups, k)
	}
	slices.Sort(ups)
	var out []netip.AddrPort
	for _, k := range ups {
		for _, a := range o.liveLocked(k, now, ttl) {
			if !slices.Contains(out, a) {
				out = append(out, a)
			}
		}
	}
	return out
}

// ofUplink returns the live addresses of one uplink without repeats, for
// status.json.
func (o *observedAddrs) ofUplink(uplink uint8, now time.Time, ttl time.Duration) []netip.AddrPort {
	o.mu.Lock()
	defer o.mu.Unlock()
	var out []netip.AddrPort
	for _, a := range o.liveLocked(uplink, now, ttl) {
		if !slices.Contains(out, a) {
			out = append(out, a)
		}
	}
	return out
}

// liveLocked drops the expired entries of uplink and returns the addresses
// of the rest, repeats included. o.mu must be held.
func (o *observedAddrs) liveLocked(uplink uint8, now time.Time, ttl time.Duration) []netip.AddrPort {
	entries := slices.DeleteFunc(o.byUp[uplink], func(e observedAddr) bool { return now.Sub(e.seen) >= ttl })
	if len(entries) == 0 {
		delete(o.byUp, uplink)
		return nil
	}
	o.byUp[uplink] = entries
	out := make([]netip.AddrPort, len(entries))
	for i, e := range entries {
		out[i] = e.addr
	}
	return out
}

// SetUplinkCount tells the lighthouse client how many listen.uplinks sockets
// are open. main calls it only with uplinks; with fewer than two the node
// never sends HostWhoami, so nodes without uplinks keep their old traffic.
func (lh *LightHouse) SetUplinkCount(n int) {
	lh.uplinkCount.Store(int32(n))
}

// observedTTL is how long an observed address stays live, see
// observedTTLIntervals.
func (lh *LightHouse) observedTTL() time.Duration {
	return observedTTLIntervals * time.Duration(lh.GetUpdateInterval()) * time.Second
}

// ObservedAddrs returns the live addresses lighthouses saw uplink's whoami
// come from.
func (lh *LightHouse) ObservedAddrs(uplink uint8, now time.Time) []netip.AddrPort {
	return lh.observed.ofUplink(uplink, now, lh.observedTTL())
}

// sendWhoami asks every lighthouse we have a direct tunnel to, from every
// uplink, which address it sees us at. The replies arrive later through
// handleHostWhoamiReply; a new address triggers the next SendUpdate.
func (lh *LightHouse) sendWhoami(nb, out []byte) {
	ups := int(lh.uplinkCount.Load())
	if ups < 2 {
		return
	}
	msg := NebulaMeta{Type: NebulaMeta_HostWhoami, Details: &NebulaMetaDetails{}}
	b, err := msg.Marshal()
	if err != nil {
		lh.l.Error("Error while marshaling HostWhoami", "error", err)
		return
	}
	sent := 0
	for _, lhVpnAddr := range lh.GetLighthouses() {
		// No tunnel yet: SendUpdate right after this brings it up, the next round asks.
		hi := lh.ifce.GetHostInfo(lhVpnAddr)
		if hi == nil {
			continue
		}
		// An invalid remote means the tunnel runs through a relay; there is no
		// underlay address to aim each uplink at.
		addr := hi.GetRemote()
		if !addr.IsValid() {
			continue
		}
		for k := 0; k < ups; k++ {
			lh.ifce.SendMessageToRemote(header.LightHouse, 0, hi, addr, uint8(k), b, nb, out)
			sent++
		}
	}
	lh.metricTx(NebulaMeta_HostWhoami, int64(sent))
}

// handleHostWhoamiReply records the address a lighthouse saw our whoami on
// uplink come from, and pushes a HostUpdateNotification early when it is new.
func (lhh *LightHouseHandler) handleHostWhoamiReply(n *NebulaMeta, fromVpnAddrs []netip.Addr, uplink uint8, now time.Time) {
	lh := lhh.lh
	if !lh.IsAnyLighthouseAddr(fromVpnAddrs) {
		if lhh.l.Enabled(context.Background(), slog.LevelDebug) {
			lhh.l.Debug("HostWhoamiReply from a non-lighthouse", "from", fromVpnAddrs)
		}
		return
	}
	if lh.uplinkCount.Load() < 2 {
		return
	}
	addr := observedOf(n.Details)
	if !addr.IsValid() {
		if lhh.l.Enabled(context.Background(), slog.LevelDebug) {
			lhh.l.Debug("HostWhoamiReply without an observed address", "from", fromVpnAddrs)
		}
		return
	}
	if lh.observed.note(uplink, fromVpnAddrs[0], addr, now) {
		lhh.l.Info("uplink address observed", "uplink", uplink, "addr", addr, "lighthouse", fromVpnAddrs[0])
		lh.TriggerUpdate()
	}
}

// observedOf returns the address in a HostWhoamiReply, v4 first; the zero
// AddrPort when there is none.
func observedOf(d *NebulaMetaDetails) netip.AddrPort {
	if d.ObservedV4 != nil {
		return protoV4AddrPortToNetAddrPort(d.ObservedV4)
	}
	if d.ObservedV6 != nil {
		return protoV6AddrPortToNetAddrPort(d.ObservedV6)
	}
	return netip.AddrPort{}
}

// appendObserved adds the observed addresses to what SendUpdate advertises.
// Private ones are dropped: gw and skynet share a LAN with d1 and c3 and see
// 192.168.0.x, which no peer can reach; c3's second public address comes
// from advertise_addrs instead (plan-mesh Р22, Р25).
func appendObserved(v4 []*V4AddrPort, v6 []*V6AddrPort, list []netip.AddrPort, lal *LocalAllowList) ([]*V4AddrPort, []*V6AddrPort) {
	for _, ap := range list {
		a := ap.Addr()
		if !a.IsGlobalUnicast() || a.IsLoopback() || a.IsPrivate() || !lal.Allow(a) {
			continue
		}
		if a.Is4() {
			if !slices.ContainsFunc(v4, func(e *V4AddrPort) bool { return protoV4AddrPortToNetAddrPort(e) == ap }) {
				v4 = append(v4, netAddrToProtoV4AddrPort(a, ap.Port()))
			}
		} else if !slices.ContainsFunc(v6, func(e *V6AddrPort) bool { return protoV6AddrPortToNetAddrPort(e) == ap }) {
			v6 = append(v6, netAddrToProtoV6AddrPort(a, ap.Port()))
		}
	}
	return v4, v6
}
