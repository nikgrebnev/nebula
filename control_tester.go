//go:build e2e_testing

package nebula

import (
	"net/netip"
	"slices"
	"time"

	"github.com/slackhq/nebula/header"
	"github.com/slackhq/nebula/overlay"
	"github.com/slackhq/nebula/udp"
)

// WaitForType will pipe all messages from this control device into the pipeTo control device
// returning after a message matching the criteria has been piped
func (c *Control) WaitForType(msgType header.MessageType, subType header.MessageSubType, pipeTo *Control) {
	h := &header.H{}
	for {
		p := c.f.outside.(*udp.TesterConn).Get(true)
		if err := h.Parse(p.Data); err != nil {
			panic(err)
		}
		pipeTo.InjectUDPPacket(p)
		match := h.Type == msgType && h.Subtype == subType
		p.Release()
		if match {
			return
		}
	}
}

// WaitForTypeByIndex is similar to WaitForType except it adds an index check
// Useful if you have many nodes communicating and want to wait to find a specific nodes packet
func (c *Control) WaitForTypeByIndex(toIndex uint32, msgType header.MessageType, subType header.MessageSubType, pipeTo *Control) {
	h := &header.H{}
	for {
		p := c.f.outside.(*udp.TesterConn).Get(true)
		if err := h.Parse(p.Data); err != nil {
			panic(err)
		}
		pipeTo.InjectUDPPacket(p)
		match := h.RemoteIndex == toIndex && h.Type == msgType && h.Subtype == subType
		p.Release()
		if match {
			return
		}
	}
}

// InjectLightHouseAddr will push toAddr into the local lighthouse cache for the vpnIp
// This is necessary if you did not configure static hosts or are not running a lighthouse
func (c *Control) InjectLightHouseAddr(vpnIp netip.Addr, toAddr netip.AddrPort) {
	c.f.lightHouse.Lock()
	remoteList := c.f.lightHouse.unlockedGetRemoteList([]netip.Addr{vpnIp})
	remoteList.Lock()
	defer remoteList.Unlock()
	c.f.lightHouse.Unlock()

	if toAddr.Addr().Is4() {
		remoteList.unlockedPrependV4(vpnIp, netAddrToProtoV4AddrPort(toAddr.Addr(), toAddr.Port()))
	} else {
		remoteList.unlockedPrependV6(vpnIp, netAddrToProtoV6AddrPort(toAddr.Addr(), toAddr.Port()))
	}
}

// InjectRelays will push relayVpnIps into the local lighthouse cache for the vpnIp
// This is necessary to inform an initiator of possible relays for communicating with a responder
func (c *Control) InjectRelays(vpnIp netip.Addr, relayVpnIps []netip.Addr) {
	c.f.lightHouse.Lock()
	remoteList := c.f.lightHouse.unlockedGetRemoteList([]netip.Addr{vpnIp})
	remoteList.Lock()
	defer remoteList.Unlock()
	c.f.lightHouse.Unlock()

	remoteList.unlockedSetRelay(vpnIp, relayVpnIps)
}

// GetFromTun will pull a packet off the tun side of nebula
func (c *Control) GetFromTun(block bool) []byte {
	return c.f.inside.(*overlay.TestTun).Get(block)
}

// GetFromUDP will pull a udp packet off the udp side of nebula
func (c *Control) GetFromUDP(block bool) *udp.Packet {
	return c.f.outside.(*udp.TesterConn).Get(block)
}

func (c *Control) GetUDPTxChan() <-chan *udp.Packet {
	return c.f.outside.(*udp.TesterConn).TxPackets
}

func (c *Control) GetTunTxChan() <-chan []byte {
	return c.f.inside.(*overlay.TestTun).TxPackets
}

// InjectUDPPacket injects a packet into the udp side. We copy internally so the caller keeps ownership of p.
// The copy comes from the freelist so steady-state alloc is zero.
func (c *Control) InjectUDPPacket(p *udp.Packet) {
	c.f.outside.(*udp.TesterConn).Send(p.Copy())
}

// InjectTunPacket pushes an IP packet onto the tun interface.
func (c *Control) InjectTunPacket(packet []byte) {
	c.f.inside.(*overlay.TestTun).Send(packet)
}

func (c *Control) GetVpnAddrs() []netip.Addr {
	return c.f.myVpnAddrs
}

func (c *Control) GetUDPAddr() netip.AddrPort {
	return c.f.outside.(*udp.TesterConn).GetAddr()
}

// SetUDPAddr moves this node to a new underlay address, standing in for a laptop waking up on a different
// network. Register the new address with the router as well or nothing will route back.
func (c *Control) SetUDPAddr(addr netip.AddrPort) {
	c.f.outside.(*udp.TesterConn).SetAddr(addr)
}

// SetLocalAddrsFn replaces underlay address discovery so a test can advertise its simulated address instead of
// whatever this machine's NICs happen to be. Call it before Start, SendUpdate reads it from the update worker.
func (c *Control) SetLocalAddrsFn(fn func(*LocalAllowList) []netip.Addr) {
	c.f.lightHouse.localAddrsFn = fn
}

// GetRebindEpochFor returns the rebind epoch a tunnel last sent under, so a test can tell whether a send
// consumed the epoch edge without having to infer it from lighthouse traffic.
func (c *Control) GetRebindEpochFor(vpnAddr netip.Addr) (uint32, bool) {
	h := c.f.hostMap.QueryVpnAddr(vpnAddr)
	if h == nil {
		return 0, false
	}
	return h.state.Load() >> stateEpochShift, true
}

func (c *Control) KillPendingTunnel(vpnIp netip.Addr) bool {
	hostinfo := c.f.handshakeManager.QueryVpnAddr(vpnIp)
	if hostinfo == nil {
		return false
	}

	c.f.handshakeManager.DeleteHostInfo(hostinfo)
	return true
}

func (c *Control) GetHostmap() *HostMap {
	return c.f.hostMap
}

// GetHostmapIndexCount returns the number of entries in the main hostmap Indexes table, holding
// the hostmap read lock so tests can poll it while connection manager churns tunnels.
func (c *Control) GetHostmapIndexCount() int {
	c.f.hostMap.RLock()
	defer c.f.hostMap.RUnlock()
	return len(c.f.hostMap.Indexes)
}

func (c *Control) GetF() *Interface {
	return c.f
}

func (c *Control) GetCertState() *CertState {
	return c.f.pki.getCertState()
}

func (c *Control) ReHandshake(vpnIp netip.Addr) {
	c.f.handshakeManager.StartHandshake(vpnIp, nil)
}

// LinkMapOrigins lists the origins the lighthouse holds fresh rows for.
func (c *Control) LinkMapOrigins() []netip.Addr {
	var out []netip.Addr
	for _, row := range c.f.lightHouse.linkMap.snapshot(time.Now()) {
		out = append(out, row.Origin)
	}
	return out
}

// LinkMapEntries is the number of fresh entries in origin's row, -1 if
// there is no row.
func (c *Control) LinkMapEntries(origin netip.Addr) int {
	for _, row := range c.f.lightHouse.linkMap.snapshot(time.Now()) {
		if row.Origin == origin {
			return len(row.Entries)
		}
	}
	return -1
}

// InjectChainDetour adds a two-relay detour to target (through relay, then
// next) by hand. The detour cache is left alone: chainDetours reads the
// injected set itself, so the chain is visible at once.
func (c *Control) InjectChainDetour(target, relay, next netip.Addr) {
	lh := c.f.lightHouse
	for {
		old := lh.pinnedChains.Load()
		m := map[netip.Addr][]detour{}
		if old != nil {
			for k, v := range *old {
				m[k] = slices.Clone(v)
			}
		}
		m[target] = append(m[target], detour{Target: target, Relay: relay, Chain: next})
		if lh.pinnedChains.CompareAndSwap(old, &m) {
			return
		}
	}
}

// TestRelay is a copy of one relay record, for e2e tests that have to see the
// chain fields: ControlHostInfo only counts chain links and never shows which
// record carries what.
type TestRelay struct {
	Type      int
	State     int
	PeerAddr  netip.Addr
	ChainFrom netip.Addr
	ChainTo   netip.Addr
	ChainLink bool
	ChainNext netip.Addr
}

// GetRelayRecords returns every relay record kept on the tunnel to peer,
// chain links included, or nil when there is no such tunnel.
func (c *Control) GetRelayRecords(peer netip.Addr) []TestRelay {
	hi := c.f.hostMap.QueryVpnAddr(peer)
	if hi == nil {
		return nil
	}
	rs := &hi.relayState
	rs.RLock()
	defer rs.RUnlock()
	var out []TestRelay
	for _, r := range rs.relayForByIdx {
		out = append(out, TestRelay{
			Type: r.Type, State: r.State, PeerAddr: r.PeerAddr,
			ChainFrom: r.Chain.from, ChainTo: r.Chain.to,
			ChainLink: r.ChainLink, ChainNext: r.ChainNext,
		})
	}
	return out
}
