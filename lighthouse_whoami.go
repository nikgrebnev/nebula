package nebula

import (
	"context"
	"log/slog"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/gaissmai/bart"
	"github.com/slackhq/nebula/header"
)

// observedTTLIntervals is how many lighthouse.interval periods an observed
// address lives without a fresh HostWhoamiReply. A lighthouse that stops
// answering stops shaping our advertised addresses after three missed rounds,
// while a single dropped packet does not strip an address peers may be using.
const observedTTLIntervals = 3

// observedAddrs remembers, per uplink, the underlay address a lighthouse last
// saw our HostWhoami come from. A lighthouse only learns the source address of
// the tunnel we use with it; secondary uplinks' public NAT-mapped addresses
// reach the lighthouse and peers via HostUpdateNotification.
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
// whether the uplink now has an address it did not have before, warranting an
// immediate HostUpdateNotification.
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

// list returns the live addresses of every uplink without duplicates, in
// uplink order, pruning expired entries.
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

// ofUplink returns the live observed addresses of one uplink without duplicates.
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

// liveLocked drops expired entries of uplink and returns the remaining
// addresses. o.mu must be held.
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
// are open. With fewer than two the node never sends HostWhoami, so single-
// socket nodes keep their existing wire traffic unchanged.
func (lh *LightHouse) SetUplinkCount(n int) {
	lh.uplinkCount.Store(int32(n))
}

// observedTTL returns how long an observed address stays live.
func (lh *LightHouse) observedTTL() time.Duration {
	return observedTTLIntervals * time.Duration(lh.GetUpdateInterval()) * time.Second
}

// ObservedAddrs returns the live addresses lighthouses saw uplink's whoami
// come from.
func (lh *LightHouse) ObservedAddrs(uplink uint8, now time.Time) []netip.AddrPort {
	return lh.observed.ofUplink(uplink, now, lh.observedTTL())
}

// sendWhoami asks every lighthouse we have a direct tunnel to, from every
// uplink, which underlay address it observes us at. Replies arrive via
// handleHostWhoamiReply; any newly observed address triggers a SendUpdate.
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
		// No tunnel yet: SendUpdate right after this brings it up; the next round asks.
		hi := lh.ifce.GetHostInfo(lhVpnAddr)
		if hi == nil {
			continue
		}
		// An invalid remote means the tunnel runs through a relay; there is no
		// direct underlay address to send per-uplink whoami probes to.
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
// uplink come from, and triggers an early HostUpdateNotification when new.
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

// cgnatPrefix is RFC 6598 Shared Address Space (100.64.0.0/10), which Go's
// netip.Addr.IsPrivate does not classify as private but is not globally
// routable between peers.
var cgnatPrefix = netip.MustParsePrefix("100.64.0.0/10")

// observedOf returns the address in a HostWhoamiReply, v4 first, or the zero
// AddrPort when absent, port 0, or unspecified.
func observedOf(d *NebulaMetaDetails) netip.AddrPort {
	var ap netip.AddrPort
	if d.ObservedV4 != nil {
		ap = protoV4AddrPortToNetAddrPort(d.ObservedV4)
	} else if d.ObservedV6 != nil {
		ap = protoV6AddrPortToNetAddrPort(d.ObservedV6)
	}
	if !ap.IsValid() || ap.Port() == 0 || ap.Addr().IsUnspecified() {
		return netip.AddrPort{}
	}
	return ap
}

// appendObserved appends globally routable observed addresses to what
// SendUpdate advertises. Private, loopback, CGNAT, and overlay-VPN addresses
// are filtered out because a lighthouse sharing a LAN with a multi-uplink
// node observes RFC 1918 addresses unreachable by remote peers.
func appendObserved(v4 []*V4AddrPort, v6 []*V6AddrPort, list []netip.AddrPort, lal *LocalAllowList, vpnNets *bart.Lite) ([]*V4AddrPort, []*V6AddrPort) {
	for _, ap := range list {
		a := ap.Addr()
		if !ap.IsValid() || ap.Port() == 0 || !a.IsGlobalUnicast() || a.IsLoopback() || a.IsPrivate() ||
			cgnatPrefix.Contains(a) || (vpnNets != nil && vpnNets.Contains(a)) || !lal.Allow(a) {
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

// isWhoamiMeta reports whether a decrypted lighthouse payload is a
// HostWhoami or HostWhoamiReply without unmarshalling it.
//
// Roaming runs before the lighthouse handler parses the message, and a whoami
// is deliberately sent from every uplink so the tunnel must not follow it.
// Protobuf encodes field 1 (Type, varint) first with tag 0x08 and both enum
// values fit in one byte, so checking the first two bytes is sufficient.
func isWhoamiMeta(p []byte) bool {
	return len(p) >= 2 && p[0] == 0x08 &&
		(p[1] == byte(NebulaMeta_HostWhoami) || p[1] == byte(NebulaMeta_HostWhoamiReply))
}

// handleHostWhoami answers a node's whoami with the source address it arrived
// from, sent back directly to that address through the uplink it arrived on.
// Answering over the tunnel's current remote would fail when the NAT of a
// secondary uplink only admits replies from the exact destination it sent to.
func (lhh *LightHouseHandler) handleHostWhoami(rAddr netip.AddrPort, uplink uint8, fromVpnAddrs []netip.Addr, w EncWriter) {
	debug := lhh.l.Enabled(context.Background(), slog.LevelDebug)
	if !lhh.lh.amLighthouse {
		if debug {
			lhh.l.Debug("I don't answer whoami, but received one", "from", rAddr)
		}
		return
	}
	hi := w.GetHostInfo(fromVpnAddrs[0])
	if hi == nil {
		if debug {
			lhh.l.Debug("HostWhoami without a tunnel", "vpnAddrs", fromVpnAddrs)
		}
		return
	}
	ln, err := lhh.whoamiReply(rAddr).MarshalTo(lhh.pb)
	if err != nil {
		lhh.l.Error("Failed to marshal HostWhoamiReply", "error", err, "vpnAddrs", fromVpnAddrs)
		return
	}
	lhh.lh.metricTx(NebulaMeta_HostWhoamiReply, 1)
	w.SendMessageToRemote(header.LightHouse, 0, hi, rAddr, uplink, lhh.pb[:ln], lhh.nb, lhh.out[:0])
	if debug {
		lhh.l.Debug("Answered HostWhoami", "vpnAddrs", fromVpnAddrs, "observed", rAddr, "uplink", uplink)
	}
}

// whoamiReply populates lhh.meta as a HostWhoamiReply carrying rAddr. A v4
// peer behind a dual-stack socket arrives as ::ffff:a.b.c.d and is unmapped
// into ObservedV4.
func (lhh *LightHouseHandler) whoamiReply(rAddr netip.AddrPort) *NebulaMeta {
	n := lhh.resetMeta()
	n.Type = NebulaMeta_HostWhoamiReply
	a := rAddr.Addr().Unmap()
	if a.Is4() {
		n.Details.ObservedV4 = netAddrToProtoV4AddrPort(a, rAddr.Port())
	} else {
		n.Details.ObservedV6 = netAddrToProtoV6AddrPort(a, rAddr.Port())
	}
	return n
}
