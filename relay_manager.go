package nebula

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"sync/atomic"
	"time"

	"github.com/slackhq/nebula/cert"
	"github.com/slackhq/nebula/config"
	"github.com/slackhq/nebula/header"
)

type relayManager struct {
	l         *slog.Logger
	hostmap   *HostMap
	amRelay   atomic.Bool
	useRelays atomic.Bool
	// useMap lets the probe try relays found in the link map (relay.use_map).
	useMap atomic.Bool
	// chainPeers are the relays this relay agrees to chain with. A chain hop
	// costs a second relay's bandwidth and widens the blast radius of a bad
	// detour, so it is allowed only between pairs the operator named.
	chainPeers atomic.Pointer[map[netip.Addr]struct{}]
	// useChains lets this node, as an endpoint, ask for a chain when no
	// direct path and no single relay answers (README Р18).
	useChains atomic.Bool
	// chainLog limits the refusals of chain requests in the log: a retrying
	// endpoint would otherwise write one line per attempt.
	chainLog chainLogLimiter
	// sendControl and startHandshake are nil in production and default to the
	// Interface methods. Unit tests set them to see what a handler would send
	// without a live tunnel under it.
	sendControl    func(f *Interface, hi *HostInfo, msg []byte)
	startHandshake func(f *Interface, addr netip.Addr)
}

func NewRelayManager(ctx context.Context, l *slog.Logger, hostmap *HostMap, c *config.C) *relayManager {
	rm := &relayManager{
		l:       l,
		hostmap: hostmap,
	}
	rm.reload(c, true)
	c.RegisterReloadCallback(func(c *config.C) {
		err := rm.reload(c, false)
		if err != nil {
			rm.l.Error("Failed to reload relay_manager", "error", err)
		}
	})
	return rm
}

func (rm *relayManager) reload(c *config.C, initial bool) error {
	if initial || c.HasChanged("relay.am_relay") || c.HasChanged("relay.use_relays") || c.HasChanged("relay.use_map") ||
		c.HasChanged("relay.chain_peers") || c.HasChanged("relay.use_chains") {
		amRelay := c.GetBool("relay.am_relay", false)
		rm.amRelay.Store(amRelay)
		// Forwarding for others and being forwarded are independent: a relay may
		// still need a relay of its own to reach a peer it has no path to. Tying
		// the two together left such a node walking a bad direct route instead
		// of a short relayed one — measured on a host where the direct path to
		// a peer in another datacenter is 155ms, while the same peer reached
		// through a nearby relay is 12ms.
		// A chain is not a side effect of these two flags: it forms only
		// between relays that list each other in relay.chain_peers and never
		// grows past two transits.
		rm.useRelays.Store(c.GetBool("relay.use_relays", true))

		useMap := c.GetBool("relay.use_map", false)
		if initial || rm.useMap.Load() != useMap {
			rm.l.Info("relay.use_map", "enabled", useMap)
		}
		rm.useMap.Store(useMap)

		peers := parseChainPeers(c, rm.l)
		rm.chainPeers.Store(&peers)
		rm.useChains.Store(c.GetBool("relay.use_chains", false))
	}
	return nil
}

// parseChainPeers reads relay.chain_peers. A bad address is skipped with a
// warning rather than failing the reload: the remaining pairs stay valid. The
// result is never nil, so readers need no nil check.
func parseChainPeers(c *config.C, l *slog.Logger) map[netip.Addr]struct{} {
	peers := map[netip.Addr]struct{}{}
	for _, v := range c.GetStringSlice("relay.chain_peers", nil) {
		a, err := netip.ParseAddr(v)
		if err != nil {
			l.Warn("Parse relay.chain_peers entry failed", "peer", v, "error", err)
			continue
		}
		peers[a] = struct{}{}
	}
	return peers
}

// isChainPeer reports whether addr is a relay this node agreed to chain with.
func (rm *relayManager) isChainPeer(addr netip.Addr) bool {
	p := rm.chainPeers.Load()
	if p == nil {
		return false
	}
	_, ok := (*p)[addr]
	return ok
}

func (rm *relayManager) GetUseChains() bool {
	return rm.useChains.Load()
}

// chainReady is what this node advertises to the lighthouse: it relays and
// has at least one named partner to chain with.
func (rm *relayManager) chainReady() bool {
	p := rm.chainPeers.Load()
	return rm.GetAmRelay() && p != nil && len(*p) > 0
}

func (rm *relayManager) GetAmRelay() bool {
	return rm.amRelay.Load()
}

func (rm *relayManager) GetUseRelays() bool {
	return rm.useRelays.Load()
}

func (rm *relayManager) GetUseMap() bool {
	return rm.useMap.Load()
}

// StartRelays drives the relay-establishment side of an outbound handshake attempt.
// For each candidate relay it either kicks off a handshake to the relay, sends a CreateRelayRequest, retransmits
// one that may have been lost, or, once the relay is Established, forwards the in-progress
// stage 0 handshake packet for vpnIp through it.
// requestRelay asks relayHostInfo to start relaying for peerAddr. It is the
// relay-building half of StartRelays with the handshake parts left out, so a
// caller that already has an established tunnel can rebuild a relay that went
// away.
//
// It exists because path probing can otherwise lose a path for good: a relay is
// only a candidate while an established relay for the peer exists, and until
// this was factored out only a handshake ever built one. Cut a relay and it left
// the candidate list; bring it back and nothing noticed until the next
// rehandshake, which on a long interval is a long time to sit on a worse path.
func (rm *relayManager) requestRelay(f *Interface, hl *slog.Logger, level slog.Level, relayHostInfo *HostInfo, peerAddr netip.Addr) {
	rm.sendRelayRequest(f, hl, level, relayHostInfo, peerAddr, netip.Addr{})
}

// requestChainRelay asks hiR1 to build a chain to target through next (the
// second relay). A live single-hop relay for target on hiR1 is left alone: the
// path through R1 works and a chain must not replace it.
func (rm *relayManager) requestChainRelay(f *Interface, hl *slog.Logger, level slog.Level, hiR1 *HostInfo, target, next netip.Addr) {
	if existing, ok := hiR1.relayState.QueryRelayForByIp(target); ok && existing.State == Established {
		return
	}
	rm.sendRelayRequest(f, hl, level, hiR1, target, next)
}

// sendRelayRequest is the body of requestRelay and requestChainRelay. A
// non-zero chainNext makes the request a chain order and is remembered on the
// relay record, so a re-send repeats it.
func (rm *relayManager) sendRelayRequest(f *Interface, hl *slog.Logger, level slog.Level, relayHostInfo *HostInfo, peerAddr, chainNext netip.Addr) {
	vpnIp := peerAddr
	relay := relayHostInfo.vpnAddrs[0]

	var idx uint32
	if existing, ok := relayHostInfo.relayState.QueryRelayForByIp(vpnIp); ok {
		if existing.State == Established {
			return
		}
		if existing.State == Disestablished {
			relayHostInfo.relayState.UpdateRelayForByIpState(vpnIp, Requested)
		}
		chainNext = rm.settleChainNext(f, relayHostInfo, existing, chainNext)
		// Send the same request again, with the index the peer was already
		// handed. A CreateRelayRequest can be lost, and without a re-send the
		// relay stays Requested for good - which, for a caller that is not a
		// handshake, means the path never comes back.
		idx = existing.LocalIndex
		hl.Log(context.Background(), level, "Re-send CreateRelay request", "relay", relay.String())
	} else {
		var err error
		idx, err = AddRelay(rm.l, relayHostInfo, rm.hostmap, vpnIp, nil, TerminalType, Requested)
		if err != nil {
			// No local relay state was installed, so a CreateRelayRequest would hand the
			// peer an index we could never resolve. Skip it.
			hl.Info("Failed to add relay to hostmap", "relay", relay.String(), "error", err)
			return
		}
		if chainNext.IsValid() {
			relayHostInfo.relayState.SetChainNext(vpnIp, chainNext)
		}
	}

	v := cert.Version2
	if c := relayHostInfo.GetCert(); c != nil {
		v = c.Certificate.Version()
	}
	m, err := buildRelayRequest(v, idx, f.myVpnAddrs[0], vpnIp, chainNext)
	if err != nil {
		hl.Error("Failed to build the CreateRelayRequest", "relay", relay.String(), "error", err)
		return
	}

	msg, err := m.Marshal()
	if err != nil {
		hl.Error("Failed to marshal Control message to create relay", "error", err)
	} else {
		rm.sendToHost(f, relayHostInfo, msg)
		rm.l.Log(context.Background(), level, "send CreateRelayRequest",
			"relayFrom", f.myVpnAddrs[0],
			"relayTo", vpnIp,
			"initiatorRelayIndex", idx,
			"relay", relay,
			"chainNext", chainNext,
		)
	}
}

// settleChainNext decides what a repeated request for an existing record
// carries. An order for a chain is stored on the record. A plain re-send keeps
// the stored next relay only while our own detours still list that chain;
// once the detour is gone the record goes back to an ordinary one-hop request.
func (rm *relayManager) settleChainNext(f *Interface, hi *HostInfo, existing *Relay, chainNext netip.Addr) netip.Addr {
	peer := existing.PeerAddr
	if chainNext.IsValid() {
		hi.relayState.SetChainNext(peer, chainNext)
		return chainNext
	}
	if !existing.ChainNext.IsValid() {
		return chainNext
	}
	if f.lightHouse.chainListed(peer, hi.vpnAddrs[0], existing.ChainNext, time.Now()) {
		return existing.ChainNext
	}
	hi.relayState.SetChainNext(peer, netip.Addr{})
	return netip.Addr{}
}

// buildRelayRequest makes a CreateRelayRequest in the address form the peer
// understands: v1 carries IPv4 addresses in the Old* fields, v2 carries Addr
// messages. The one switch lives here so a request built for a chain is the
// same message as one built for a plain relay.
func buildRelayRequest(v cert.Version, idx uint32, from, to netip.Addr, chainNext ...netip.Addr) (NebulaControl, error) {
	m := NebulaControl{
		Type:                NebulaControl_CreateRelayRequest,
		InitiatorRelayIndex: idx,
	}
	if len(chainNext) > 0 && chainNext[0].IsValid() {
		m.ChainNext = netAddrToProtoAddr(chainNext[0])
	}
	switch v {
	case cert.Version1:
		if !from.Is4() || !to.Is4() {
			return m, fmt.Errorf("can not establish a v1 relay between %s and %s: the relay is not running a current nebula version", from, to)
		}
		b := from.As4()
		m.OldRelayFromAddr = binary.BigEndian.Uint32(b[:])
		b = to.As4()
		m.OldRelayToAddr = binary.BigEndian.Uint32(b[:])
	case cert.Version2:
		m.RelayFromAddr = netAddrToProtoAddr(from)
		m.RelayToAddr = netAddrToProtoAddr(to)
	default:
		return m, errors.New("unknown certificate version found while creating relay")
	}
	return m, nil
}

// sendToHost sends a control message through the seam, or the real tunnel.
func (rm *relayManager) sendToHost(f *Interface, hi *HostInfo, msg []byte) {
	if rm.sendControl != nil {
		rm.sendControl(f, hi, msg)
		return
	}
	f.SendMessageToHostInfo(header.Control, 0, hi, msg, make([]byte, 12), make([]byte, mtu))
}

// handshakeWith starts a tunnel to addr through the seam, or for real.
func (rm *relayManager) handshakeWith(f *Interface, addr netip.Addr) {
	if rm.startHandshake != nil {
		rm.startHandshake(f, addr)
		return
	}
	f.Handshake(addr)
}

func (rm *relayManager) StartRelays(f *Interface, vpnIp netip.Addr, hh *HandshakeHostInfo, stage0 []byte) {
	hostinfo := hh.hostinfo
	relays := rm.addMapRelays(f, vpnIp, relaysToTry(f, vpnIp, hostinfo), hh.counter, time.Now())
	rm.startChains(f, vpnIp, hh, relays, stage0)
	if !rm.GetUseRelays() || len(relays) == 0 {
		hh.lastRelays = nil
		return
	}

	listLevel := slog.LevelDebug
	prior := hh.lastRelays
	if !slices.Equal(relays, prior) {
		listLevel = slog.LevelInfo
		hh.lastRelays = slices.Clone(relays)
	}
	hl := hostinfo.logger(rm.l)
	hl.Log(context.Background(), listLevel, "Attempt to relay through hosts", "relays", relays)

	// Send a RelayRequest to all known Relay IP's
	for _, relay := range relays {
		// Don't relay through the host I'm trying to connect to
		if relay == vpnIp {
			continue
		}

		// Don't relay to myself
		if f.myVpnAddrsTable.Contains(relay) {
			continue
		}

		// Each relay's per-attempt log fires at Info on the first time we hit it and Debug after that.
		level := slog.LevelInfo
		if slices.Contains(prior, relay) {
			level = slog.LevelDebug
		}

		relayHostInfo := rm.hostmap.QueryVpnAddr(relay)
		if relayHostInfo == nil || !relayHostInfo.GetRemote().IsValid() {
			hl.Log(context.Background(), level, "Establish tunnel to relay target", "relay", relay.String())
			f.Handshake(relay)
			continue
		}

		// Check the relay HostInfo to see if we already established a relay through
		existingRelay, ok := relayHostInfo.relayState.QueryRelayForByIp(vpnIp)
		if !ok {
			// No relays exist or requested yet.
			if relayHostInfo.GetRemote().IsValid() {
				rm.requestRelay(f, hl, level, relayHostInfo, vpnIp)
			}
			continue
		}

		switch existingRelay.State {
		case Established:
			hl.Log(context.Background(), level, "Send handshake via relay", "relay", relay.String())
			f.SendVia(relayHostInfo, existingRelay, stage0, make([]byte, 12), make([]byte, mtu), false, 0)
		case Disestablished, Requested:
			// Both cases are the same request going out again, and requestRelay
			// does exactly that. A second copy of the certificate-version switch
			// and message assembly is not worth keeping.
			rm.requestRelay(f, hl, level, relayHostInfo, vpnIp)
		case PeerRequested:
			// PeerRequested only occurs in Forwarding relays, not Terminal relays, and this is a Terminal relay case.
			fallthrough
		default:
			hl.Error("Relay unexpected state",
				"vpnIp", vpnIp,
				"state", existingRelay.State,
				"relay", relay,
			)

		}
	}
}

// relaysToTry returns the relays a handshake to vpnIp should go through.
//
// Normally that is what a lighthouse said about the peer. A lighthouse itself is
// never asked about (QueryServer skips lighthouse addresses) and never reports
// on itself (StartUpdateWorker does not run on a lighthouse), so for a
// lighthouse target that list stays empty for good and the lighthouse could
// only ever be reached directly. A node that has no direct path to one
// lighthouse lost it entirely, however relay.relays was set.
//
// For a lighthouse target with nothing learned, use our own configured relays.
// They are the nodes we already go through and, as a relay forwards only to
// peers it holds a direct tunnel with (and builds that tunnel on demand), the
// ones most likely to know the way.
func relaysToTry(f *Interface, vpnIp netip.Addr, hostinfo *HostInfo) []netip.Addr {
	relays := hostinfo.remotes.relays
	if len(relays) > 0 || f.lightHouse == nil || !f.lightHouse.IsLighthouseAddr(vpnIp) {
		return relays
	}
	return f.lightHouse.GetRelaysForMe()
}

// dropTerminalRelay frees the slot a forwarding relay needs.
//
// A hostinfo keeps one relay per peer address, and the same key means two
// different things: a terminal relay on via for addr is "I reach addr through
// via", a forwarding relay on via for addr is "I carry addr to via". Once I
// have reached addr through via, that terminal entry outlives the need for it:
// a direct tunnel to addr takes over and nothing removes the entry. When addr
// later asks me to relay it to via, the forwarding code found the stale entry,
// reused its index, and the answer from via landed on a terminal relay and was
// dropped without a word ("Unexpected Relay Type of Terminal" for the data
// that followed). addr could then never be relayed to via through me.
//
// addrHost is my direct tunnel to addr, so the terminal relay is not needed.
func (rm *relayManager) dropTerminalRelay(via *HostInfo, addr netip.Addr, addrHost *HostInfo, logMsg *slog.Logger) {
	rm.removeRelayFor(via, addr)
	addrHost.relayState.DeleteRelay(via.vpnAddrs[0])
	logMsg.Info("Replacing a stale terminal relay with a forwarding one",
		"terminalVia", via.vpnAddrs[0],
		"terminalFor", addr,
	)
}

// dropForwardingRelay ends my forwarding between addr and via, both halves of it.
func (rm *relayManager) dropForwardingRelay(via *HostInfo, addr netip.Addr, logMsg *slog.Logger) {
	rm.removeRelayFor(via, addr)
	if addrHost := rm.hostmap.QueryVpnAddr(addr); addrHost != nil {
		if r, ok := addrHost.relayState.QueryRelayForByIp(via.vpnAddrs[0]); ok && r.Type == ForwardingType {
			rm.removeRelayFor(addrHost, via.vpnAddrs[0])
		}
	}
	logMsg.Info("Replacing a stale forwarding relay with a terminal one",
		"forwardingVia", via.vpnAddrs[0],
		"forwardingFor", addr,
	)
}

func (rm *relayManager) removeRelayFor(via *HostInfo, addr netip.Addr) {
	r, _ := via.relayState.QueryRelayForByIp(addr)
	if idx, ok := via.relayState.RemoveRelayFor(addr); ok {
		rm.hostmap.RemoveRelayIndex(idx)
		// The other half must not keep pointing at an index that is gone.
		rm.hostmap.clearPairedHalf(r)
	}
}

// AddRelay finds an available relay index on the hostmap, and associates the relay info with it.
// relayHostInfo is the Nebula peer which can be used as a relay to access the target vpnIp.
func AddRelay(l *slog.Logger, relayHostInfo *HostInfo, hm *HostMap, vpnIp netip.Addr, remoteIdx *uint32, relayType int, state int) (uint32, error) {
	hm.Lock()
	defer hm.Unlock()
	index, err := hm.unlockedNewRelayIndex(l, relayHostInfo)
	if err != nil {
		return 0, err
	}
	newRelay := Relay{
		Type:       relayType,
		State:      state,
		LocalIndex: index,
		PeerAddr:   vpnIp,
	}
	if remoteIdx != nil {
		newRelay.RemoteIndex = *remoteIdx
	}
	relayHostInfo.relayState.InsertRelay(vpnIp, index, &newRelay)
	return index, nil
}

// EstablishRelay updates a Requested Relay to become an Established Relay, which can pass traffic.
func (rm *relayManager) EstablishRelay(relayHostInfo *HostInfo, m *NebulaControl) (*Relay, error) {
	relay, ok := relayHostInfo.relayState.CompleteRelayByIdx(m.InitiatorRelayIndex, m.ResponderRelayIndex)
	if !ok {
		var relayFrom, relayTo any
		if m.RelayFromAddr == nil {
			relayFrom = m.OldRelayFromAddr
		} else {
			relayFrom = m.RelayFromAddr
		}
		if m.RelayToAddr == nil {
			relayTo = m.OldRelayToAddr
		} else {
			relayTo = m.RelayToAddr
		}

		rm.l.Info("relayManager failed to update relay",
			"relay", relayHostInfo.vpnAddrs[0],
			"initiatorRelayIndex", m.InitiatorRelayIndex,
			"relayFrom", relayFrom,
			"relayTo", relayTo,
		)
		return nil, fmt.Errorf("unknown relay")
	}

	return relay, nil
}

func (rm *relayManager) HandleControlMsg(h *HostInfo, d []byte, f *Interface) {
	msg := &NebulaControl{}
	err := msg.Unmarshal(d)
	if err != nil {
		h.logger(f.l).Error("Failed to unmarshal control message", "error", err)
		return
	}

	var v cert.Version
	if msg.OldRelayFromAddr > 0 || msg.OldRelayToAddr > 0 {
		v = cert.Version1

		b := [4]byte{}
		binary.BigEndian.PutUint32(b[:], msg.OldRelayFromAddr)
		msg.RelayFromAddr = netAddrToProtoAddr(netip.AddrFrom4(b))

		binary.BigEndian.PutUint32(b[:], msg.OldRelayToAddr)
		msg.RelayToAddr = netAddrToProtoAddr(netip.AddrFrom4(b))
	} else {
		v = cert.Version2
	}

	// validate:
	switch msg.Type {
	case NebulaControl_CreateRelayRequest, NebulaControl_CreateRelayResponse:
		if msg.RelayFromAddr == nil {
			if f.l.Enabled(context.Background(), slog.LevelDebug) {
				h.logger(f.l).Debug("Control message received with nil RelayFromAddr", "type", msg.Type)
			}
			return
		} else if msg.RelayToAddr == nil {
			if f.l.Enabled(context.Background(), slog.LevelDebug) {
				h.logger(f.l).Debug("Control message received with nil RelayToAddr", "type", msg.Type)
			}
			return
		}
	}

	switch msg.Type {
	case NebulaControl_CreateRelayRequest:
		rm.handleCreateRelayRequest(v, h, f, msg)
	case NebulaControl_CreateRelayResponse:
		rm.handleCreateRelayResponse(v, h, f, msg)
	}
}

func (rm *relayManager) handleCreateRelayResponse(v cert.Version, h *HostInfo, f *Interface, m *NebulaControl) {
	//nil-checks for protoAddrToNetAddr handled by caller
	relayFrom := protoAddrToNetAddr(m.RelayFromAddr)
	relayTo := protoAddrToNetAddr(m.RelayToAddr)
	rm.l.Info("handleCreateRelayResponse",
		"relayFrom", relayFrom,
		"relayTo", relayTo,
		"initiatorRelayIndex", m.InitiatorRelayIndex,
		"responderRelayIndex", m.ResponderRelayIndex,
		"vpnAddrs", h.vpnAddrs,
	)

	relay, err := rm.EstablishRelay(h, m)
	if err != nil {
		rm.l.Error("Failed to update relay for relayTo", "error", err)
		return
	}
	// Do I need to complete the relays now?
	if relay.Type == TerminalType {
		return
	}
	// I'm the middle man. Let the initiator know that the I've established the relay they requested.
	peerHostInfo, peerRelay, ok := rm.pairedHalf(relay, relayTo)
	if !ok {
		return
	}
	switch peerRelay.State {
	case Requested:
		// I initiated the request to this peer, but haven't heard back from the peer yet. I must wait for this peer
		// to respond to complete the connection.
	case PeerRequested, Disestablished, Established:
		peerHostInfo.relayState.UpdateRelayForByIdxState(peerRelay.LocalIndex, Established)
		rm.sendRelayResponse(v, f, peerHostInfo, peerRelay, m)
	}
}

// sendRelayResponse tells the other half's peer that the relay it asked for
// is up.
func (rm *relayManager) sendRelayResponse(v cert.Version, f *Interface, peerHostInfo *HostInfo, peerRelay *Relay, m *NebulaControl) {
	resp := NebulaControl{
		Type:                NebulaControl_CreateRelayResponse,
		ResponderRelayIndex: peerRelay.LocalIndex,
		InitiatorRelayIndex: peerRelay.RemoteIndex,
	}
	from, to := responseAddrs(peerHostInfo, peerRelay, m)
	if v == cert.Version1 {
		if !from.Is4() || !to.Is4() {
			rm.l.Error("Refusing to CreateRelayResponse for a v1 relay with an ipv6 address",
				"relayFrom", from,
				"relayTo", to,
				"initiatorRelayIndex", resp.InitiatorRelayIndex,
				"responderRelayIndex", resp.ResponderRelayIndex,
				"vpnAddrs", peerHostInfo.vpnAddrs,
			)
			return
		}
		b := from.As4()
		resp.OldRelayFromAddr = binary.BigEndian.Uint32(b[:])
		b = to.As4()
		resp.OldRelayToAddr = binary.BigEndian.Uint32(b[:])
	} else {
		resp.RelayFromAddr = netAddrToProtoAddr(from)
		resp.RelayToAddr = netAddrToProtoAddr(to)
	}

	msg, err := resp.Marshal()
	if err != nil {
		rm.l.Error("relayManager Failed to marshal Control CreateRelayResponse message to create relay", "error", err)
		return
	}
	rm.sendToHost(f, peerHostInfo, msg)
	rm.l.Info("send CreateRelayResponse",
		"relayFrom", from,
		"relayTo", to,
		"initiatorRelayIndex", resp.InitiatorRelayIndex,
		"responderRelayIndex", resp.ResponderRelayIndex,
		"vpnAddrs", peerHostInfo.vpnAddrs,
	)
}

// responseAddrs picks the addresses the response to the half's peer carries.
// For a plain relay that is the peer itself and the target named by the
// response just received. A chain half's peer is the endpoint that asked for
// (From, To), and the response just received comes from the next relay, which
// does not know the endpoints under those names, so the chain key is the only
// source that is right on both ends.
func responseAddrs(peerHI *HostInfo, half *Relay, m *NebulaControl) (from, to netip.Addr) {
	if half.InChain() {
		return half.Chain.from, half.Chain.to
	}
	return peerHI.vpnAddrs[0], protoAddrToNetAddr(m.RelayToAddr)
}

func (rm *relayManager) handleCreateRelayRequest(v cert.Version, h *HostInfo, f *Interface, m *NebulaControl) {
	//nil-checks for protoAddrToNetAddr handled by caller
	from := protoAddrToNetAddr(m.RelayFromAddr)
	target := protoAddrToNetAddr(m.RelayToAddr)

	logMsg := rm.l.With(
		"relayFrom", from,
		"relayTo", target,
		"initiatorRelayIndex", m.InitiatorRelayIndex,
		"vpnAddrs", h.vpnAddrs,
	)

	logMsg.Info("handleCreateRelayRequest")
	// Is the source of the relay me? This should never happen, but did happen due to
	// an issue migrating relays over to newly re-handshaked host info objects.
	if f.myVpnAddrsTable.Contains(from) {
		logMsg.Error("Discarding relay request from myself", "myIP", from)
		return
	}

	// A request that crossed a relay already is the second hop of a chain.
	if m.Transits > 0 {
		rm.handleChainHop(v, h, f, m, from, target)
		return
	}

	// Is the target of the relay me?
	if f.myVpnAddrsTable.Contains(target) {
		existingRelay, ok := h.relayState.QueryRelayForByIp(from)
		if ok && existingRelay.InChain() && !rm.settleSingleHopSlot(h, existingRelay, time.Now(), logMsg) {
			return
		}
		if ok && existingRelay.Type == ForwardingType {
			// The same one-relay-per-address clash as in dropTerminalRelay, seen
			// from the other end: I once carried from to h, and now h carries from
			// to me. h reaches from on its own, so my forwarding is over.
			rm.dropForwardingRelay(h, from, logMsg)
			ok = false
		}
		if ok {
			switch existingRelay.State {
			case Requested:
				ok = h.relayState.CompleteRelayByIP(from, m.InitiatorRelayIndex)
				if !ok {
					logMsg.Error("Relay State not found")
					return
				}
			case Established:
				if existingRelay.RemoteIndex != m.InitiatorRelayIndex {
					// We got a brand new Relay request, because its index is different than what we saw before.
					// This should never happen. The peer should never change an index, once created.
					logMsg.Error("Existing relay mismatch with CreateRelayRequest",
						"existingRemoteIndex", existingRelay.RemoteIndex)
					return
				}
			case Disestablished:
				if existingRelay.RemoteIndex != m.InitiatorRelayIndex {
					// We got a brand new Relay request, because its index is different than what we saw before.
					// This should never happen. The peer should never change an index, once created.
					logMsg.Error("Existing relay mismatch with CreateRelayRequest",
						"existingRemoteIndex", existingRelay.RemoteIndex)
					return
				}
				// Mark the relay as 'Established' because it's safe to use again
				h.relayState.UpdateRelayForByIpState(from, Established)
			case PeerRequested:
				// I should never be in this state, because I am terminal, not forwarding.
				logMsg.Error("Unexpected Relay State found",
					"existingRemoteIndex", existingRelay.RemoteIndex,
					"state", existingRelay.State)
			}
		} else {
			_, err := AddRelay(rm.l, h, f.hostMap, from, &m.InitiatorRelayIndex, TerminalType, Established)
			if err != nil {
				logMsg.Error("Failed to add relay", "error", err)
				return
			}
		}

		relay, ok := h.relayState.QueryRelayForByIp(from)
		if !ok {
			logMsg.Error("Relay State not found", "from", from)
			return
		}

		resp := NebulaControl{
			Type:                NebulaControl_CreateRelayResponse,
			ResponderRelayIndex: relay.LocalIndex,
			InitiatorRelayIndex: relay.RemoteIndex,
		}

		if v == cert.Version1 {
			b := from.As4()
			resp.OldRelayFromAddr = binary.BigEndian.Uint32(b[:])
			b = target.As4()
			resp.OldRelayToAddr = binary.BigEndian.Uint32(b[:])
		} else {
			resp.RelayFromAddr = netAddrToProtoAddr(from)
			resp.RelayToAddr = netAddrToProtoAddr(target)
		}

		msg, err := resp.Marshal()
		if err != nil {
			logMsg.Error("relayManager Failed to marshal Control CreateRelayResponse message to create relay", "error", err)
		} else {
			f.SendMessageToHostInfo(header.Control, 0, h, msg, make([]byte, 12), make([]byte, mtu))
			rm.l.Info("send CreateRelayResponse",
				"relayFrom", from,
				"relayTo", target,
				"initiatorRelayIndex", resp.InitiatorRelayIndex,
				"responderRelayIndex", resp.ResponderRelayIndex,
				"vpnAddrs", h.vpnAddrs,
			)
		}
		return
	} else {
		// the target is not me. Create a relay to the target, from me.
		if !rm.GetAmRelay() {
			return
		}
		if m.ChainNext != nil {
			rm.handleChainRequest(v, h, f, m, from, target)
			return
		}
		peer := rm.hostmap.QueryVpnAddr(target)
		if peer == nil {
			// Try to establish a connection to this host. If we get a future relay request,
			// we'll be ready!
			f.Handshake(target)
			return
		}
		if !peer.GetRemote().IsValid() {
			// Only create relays to peers for whom I have a direct connection
			return
		}
		if !rm.settleSingleHopSlots(h, peer, from, target, time.Now(), logMsg) {
			return
		}
		var index uint32
		var err error
		targetRelay, ok := peer.relayState.QueryRelayForByIp(from)
		if ok && targetRelay.Type == TerminalType {
			if !h.GetRemote().IsValid() {
				// I reach the requester only through relays myself; carrying it on would loop.
				return
			}
			rm.dropTerminalRelay(peer, from, h, logMsg)
			ok = false
		}
		if ok {
			index = targetRelay.LocalIndex
		} else {
			// Allocate an index in the hostMap for this relay peer
			index, err = AddRelay(rm.l, peer, f.hostMap, from, nil, ForwardingType, Requested)
			if err != nil {
				return
			}
		}
		peer.relayState.UpdateRelayForByIpState(from, Requested)
		// Send a CreateRelayRequest to the peer.
		req := NebulaControl{
			Type:                NebulaControl_CreateRelayRequest,
			InitiatorRelayIndex: index,
		}

		if v == cert.Version1 {
			if !h.vpnAddrs[0].Is4() {
				rm.l.Error("Refusing to CreateRelayRequest for a v1 relay with an ipv6 address",
					"relayFrom", h.vpnAddrs[0],
					"relayTo", target,
					"initiatorRelayIndex", req.InitiatorRelayIndex,
					"responderRelayIndex", req.ResponderRelayIndex,
					"vpnAddr", target,
				)
				return
			}

			b := h.vpnAddrs[0].As4()
			req.OldRelayFromAddr = binary.BigEndian.Uint32(b[:])
			b = target.As4()
			req.OldRelayToAddr = binary.BigEndian.Uint32(b[:])
		} else {
			req.RelayFromAddr = netAddrToProtoAddr(h.vpnAddrs[0])
			req.RelayToAddr = netAddrToProtoAddr(target)
		}

		msg, err := req.Marshal()
		if err != nil {
			logMsg.Error("relayManager Failed to marshal Control message to create relay", "error", err)
		} else {
			f.SendMessageToHostInfo(header.Control, 0, peer, msg, make([]byte, 12), make([]byte, mtu))
			rm.l.Info("send CreateRelayRequest",
				"relayFrom", h.vpnAddrs[0],
				"relayTo", target,
				"initiatorRelayIndex", req.InitiatorRelayIndex,
				"responderRelayIndex", req.ResponderRelayIndex,
				"vpnAddr", target,
			)
		}

		// Also track the half-created Relay state just received
		idxFrom, ok := rm.ensureSenderHalf(h, peer, target, m.InitiatorRelayIndex, f.hostMap, logMsg)
		if ok {
			rm.pairForwardingHalves(peer, index, h, idxFrom)
		}
	}
}

// ensureSenderHalf makes sure I keep a forwarding half on the tunnel to the
// sender, and returns its local index. A half that already exists keeps its
// OLD RemoteIndex: the sender must not see its index change under it.
func (rm *relayManager) ensureSenderHalf(h, peer *HostInfo, target netip.Addr, initiatorIdx uint32, hm *HostMap, logMsg *slog.Logger) (uint32, bool) {
	fromRelay, ok := h.relayState.QueryRelayForByIp(target)
	if ok && fromRelay.Type == TerminalType {
		// peer was checked above to be a direct tunnel.
		rm.dropTerminalRelay(h, target, peer, logMsg)
		ok = false
	}
	if ok {
		return fromRelay.LocalIndex, true
	}
	idx, err := AddRelay(rm.l, h, hm, target, &initiatorIdx, ForwardingType, PeerRequested)
	if err != nil {
		logMsg.Error("relayManager Failed to allocate a local index for relay", "error", err)
		return 0, false
	}
	return idx, true
}
