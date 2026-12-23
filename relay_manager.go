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
	// useMap allows handshakes and path probes to try relays discovered in the
	// local link map (relay.use_map).
	useMap atomic.Bool
	// chainPeers is the allowlist of peer relays this relay permits 2-hop chains with.
	chainPeers atomic.Pointer[map[netip.Addr]struct{}]
	// useChains allows this node, as an endpoint, to request 2-hop chains when no
	// direct path or single-hop relay succeeds (relay.use_chains).
	useChains atomic.Bool
	// lowMTU marks this relay as having a narrow underlay MTU so automatic
	// map-based detours can skip it.
	lowMTU atomic.Bool
	// onFlagChange is an optional hook (wired to linkReporter.Nudge) invoked
	// when a config reload changes flags advertised in LinkReport.
	onFlagChange func()
	// chainLog rate-limits chain refusal log lines per (from, to) pair.
	chainLog chainLogLimiter
	// sendControl and startHandshake are optional test hooks (nil in production).
	sendControl    func(f *Interface, hi *HostInfo, msg []byte)
	startHandshake func(f *Interface, addr netip.Addr)
}

func NewRelayManager(ctx context.Context, l *slog.Logger, hostmap *HostMap, c *config.C) *relayManager {
	rm := &relayManager{
		l:       l,
		hostmap: hostmap,
	}
	rm.reload(c, true)
	c.RegisterReloadCallback(func(c *config.C, r *config.Reload) {
		err := rm.reload(c, false)
		if err != nil {
			rm.l.Error("Failed to reload relay_manager", "error", err)
			r.Failed()
		}
	})
	return rm
}

func (rm *relayManager) reload(c *config.C, initial bool) error {
	if initial || c.HasChanged("relay.am_relay") || c.HasChanged("relay.use_relays") || c.HasChanged("relay.low_mtu") ||
		c.HasChanged("relay.use_map") || c.HasChanged("relay.chain_peers") || c.HasChanged("relay.use_chains") {
		oldAmRelay := rm.amRelay.Load()
		oldChainReady := rm.chainReady()
		oldLowMTU := rm.lowMTU.Load()

		amRelay := c.GetBool("relay.am_relay", false)
		rm.amRelay.Store(amRelay)
		// Forwarding for others and using relays of one's own are independent:
		// a relay host may still need another relay to reach peers it has no
		// direct path to. 2-hop chains form only between mutually configured
		// relay.chain_peers and never exceed two transit relays.
		rm.useRelays.Store(c.GetBool("relay.use_relays", true))
		rm.lowMTU.Store(c.GetBool("relay.low_mtu", false))

		useMap := c.GetBool("relay.use_map", false)
		if initial || rm.useMap.Load() != useMap {
			rm.l.Info("relay.use_map", "enabled", useMap)
		}
		rm.useMap.Store(useMap)

		peers := parseChainPeers(c, rm.l)
		rm.chainPeers.Store(&peers)
		rm.useChains.Store(c.GetBool("relay.use_chains", false))

		if !initial && rm.onFlagChange != nil &&
			(oldAmRelay != amRelay || oldChainReady != rm.chainReady() || oldLowMTU != rm.lowMTU.Load()) {
			rm.onFlagChange()
		}
	}
	return nil
}

func parseChainPeers(c *config.C, l *slog.Logger) map[netip.Addr]struct{} {
	peers := map[netip.Addr]struct{}{}
	for _, v := range c.GetStringSlice("relay.chain_peers", nil) {
		a, err := netip.ParseAddr(v)
		if err != nil {
			l.Warn("Parse relay.chain_peers entry failed", "peer", v, "error", err)
			continue
		}
		peers[a.Unmap()] = struct{}{}
	}
	return peers
}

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

func (rm *relayManager) GetLowMTU() bool {
	return rm.lowMTU.Load()
}

// requestRelay sends (or retransmits) a CreateRelayRequest to relayHostInfo
// asking it to relay traffic for peerAddr. Shared by StartRelays and path
// probing so lost or disestablished relays can be rebuilt for an established tunnel.
func (rm *relayManager) requestRelay(f *Interface, hl *slog.Logger, level slog.Level, relayHostInfo *HostInfo, peerAddr netip.Addr) {
	rm.sendRelayRequest(f, hl, level, relayHostInfo, peerAddr, netip.Addr{})
}

// requestChainRelay asks hiR1 to establish a 2-hop chain to target via next.
// Leaves any already-Established single-hop relay on hiR1 untouched.
func (rm *relayManager) requestChainRelay(f *Interface, hl *slog.Logger, level slog.Level, hiR1 *HostInfo, target, next netip.Addr) {
	if existing, ok := hiR1.relayState.QueryRelayForByIp(target); ok && existing.State == Established {
		return
	}
	rm.sendRelayRequest(f, hl, level, hiR1, target, next)
}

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
		idx = existing.LocalIndex
		hl.Log(context.Background(), level, "Re-send CreateRelay request", "relay", relay.String())
	} else {
		var err error
		idx, err = AddRelay(rm.l, relayHostInfo, rm.hostmap, vpnIp, nil, TerminalType, Requested)
		if err != nil {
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

func (rm *relayManager) sendToHost(f *Interface, hi *HostInfo, msg []byte) {
	if rm.sendControl != nil {
		rm.sendControl(f, hi, msg)
		return
	}
	f.SendMessageToHostInfo(header.Control, 0, hi, msg, make([]byte, 12), make([]byte, mtu))
}

func (rm *relayManager) handshakeWith(f *Interface, addr netip.Addr) {
	if rm.startHandshake != nil {
		rm.startHandshake(f, addr)
		return
	}
	f.Handshake(addr)
}

// StartRelays drives the relay-establishment side of an outbound handshake attempt.
// For each candidate relay it either kicks off a handshake to the relay, sends a CreateRelayRequest, retransmits
// one that may have been lost, or, once the relay is Established, forwards the in-progress
// stage 0 handshake packets for vpnIp through it via send.
func (rm *relayManager) StartRelays(f *Interface, vpnIp netip.Addr, hh *HandshakeHostInfo, send func(func([]byte) error) error) {
	hostinfo := hh.hostinfo
	var relays []netip.Addr
	if rm.GetUseRelays() {
		relays = rm.addMapRelays(f, vpnIp, relaysToTry(f, vpnIp, hostinfo), hh.counter, time.Now())
	}
	rm.startChains(f, vpnIp, hh, relays, send)
	if len(relays) == 0 {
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
			if send != nil {
				_ = send(func(p []byte) error {
					f.sendHandshakeVia(relayHostInfo, existingRelay, p)
					return nil
				})
			}
		case Disestablished, Requested:
			rm.requestRelay(f, hl, level, relayHostInfo, vpnIp)
		case PeerRequested:
			// PeerRequested only occurs in Forwarding relays, not Terminal relays, and this is a Terminal relay case.
			fallthrough
		default:
			hl.Error("Relay unexpected state",
				"vpnAddr", vpnIp,
				"state", existingRelay.State,
				"relay", relay,
			)

		}
	}
}

// relaysToTry returns the relays a handshake to vpnIp should try.
//
// Normally that list comes from a lighthouse's response for the target peer.
// However, lighthouses are never queried about other lighthouses (QueryServer
// skips lighthouse addresses) and a lighthouse does not run StartUpdateWorker
// to advertise relays for itself, so hostinfo.remotes.CopyRelays() stays empty
// for lighthouse targets. When no relays were learned for a lighthouse target,
// fall back to this host's own configured relay.relays. A relay only forwards
// to peers it holds a direct tunnel with (establishing that tunnel on demand),
// so any relay unable to reach the lighthouse simply ignores the request.
func relaysToTry(f *Interface, vpnIp netip.Addr, hostinfo *HostInfo) []netip.Addr {
	relays := hostinfo.GetRemotes().CopyRelays()
	if len(relays) > 0 || f.lightHouse == nil {
		return relays
	}
	if !f.lightHouse.IsLighthouseAddr(vpnIp) && !f.lightHouse.roster.keeps([]netip.Addr{vpnIp}) {
		return relays
	}
	return f.lightHouse.GetRelaysForMe()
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

// EstablishRelay updates a Requested Relay to become an Established Relay, which can pass traffic. wasRequested reports
// whether this call is the one that brought it up.
func (rm *relayManager) EstablishRelay(relayHostInfo *HostInfo, m *NebulaControl) (relay *Relay, wasRequested bool, err error) {
	relay, wasRequested, ok := relayHostInfo.relayState.CompleteRelayByIdx(m.InitiatorRelayIndex, m.ResponderRelayIndex)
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
		return nil, false, fmt.Errorf("unknown relay")
	}

	return relay, wasRequested, nil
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

	relay, wasRequested, err := rm.EstablishRelay(h, m)
	if err != nil {
		rm.l.Error("Failed to update relay for relayTo", "error", err)
		return
	}
	// Do I need to complete the relays now?
	if relay.Type == TerminalType {
		if !wasRequested {
			// A late duplicate response, or a replay: the handshake already went when the relay came up, and retries
			// use it from there.
			return
		}
		if f.handshakeManager != nil {
			// The relay I asked for is up; a handshake waiting on it can go now.
			f.handshakeManager.relayEstablished(relay.PeerAddr, h.vpnAddrs[0], func(p []byte) error {
				f.sendHandshakeVia(h, relay, p)
				return nil
			})
		}
		return
	}
	// I'm the middle man. Let the initiator know that I've established the relay they requested.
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

	// A request with Transits > 0 is the second hop of a 2-hop chain; R2
	// enforces Transits == 1 and mutual relay.chain_peers membership.
	if m.Transits > 0 {
		rm.handleChainHop(v, h, f, m, from, target)
		return
	}

	// Is the target of the relay me?
	if f.myVpnAddrsTable.Contains(target) {
		// On a terminal relay request, h is the forwarding relay R (never the
		// originator A behind R). An isolated exit peer can never act as a relay,
		// so reject any terminal request arriving directly from an isolated peer
		// (this also blocks an isolated peer from spoofing a non-isolated `from`).
		if f.isAnyIsolatedExitAddr(h.vpnAddrs) {
			logMsg.Info("Refusing terminal relay request sent by isolated exit peer")
			return
		}
		var fromHost *HostInfo
		if rm.hostmap != nil {
			fromHost = rm.hostmap.QueryVpnAddr(from)
		}
		if (f.isIsolatedExitAddr(from) || (fromHost != nil && f.isAnyIsolatedExitAddr(fromHost.vpnAddrs))) && !f.isAllowedIsolatedTarget(target) {
			logMsg.Info("Refusing terminal relay request from isolated exit peer: target is not an allowed isolated target")
			return
		}
		if (f.isIsolatedExitAddr(target) || f.isAnyIsolatedExitAddr(f.myVpnAddrs)) &&
			(!f.isAllowedIsolatedSender(from, nil) || (fromHost != nil && f.isAnyIsolatedExitAddr(fromHost.vpnAddrs))) {
			logMsg.Info("Refusing terminal relay request to isolated exit peer from non-allowed source")
			return
		}
		existingRelay, ok := h.relayState.QueryRelayForByIp(from)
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
		if !slices.Contains(h.vpnAddrs, from) {
			logMsg.Info("Discarding relay request where relayFrom is not the sending peer")
			return
		}
		if (f.isIsolatedExitAddr(from) || f.isAnyIsolatedExitAddr(h.vpnAddrs)) && !f.isAllowedIsolatedTarget(target) {
			logMsg.Info("Refusing relay request from isolated exit peer to non-allowed target")
			return
		}
		if f.isIsolatedExitAddr(target) && !f.isAllowedIsolatedSender(from, h.vpnAddrs) {
			logMsg.Info("Refusing relay request to isolated exit peer from non-allowed source")
			return
		}
		peer := rm.hostmap.QueryVpnAddr(target)
		if peer == nil {
			// Try to establish a connection to this host. If we get a future relay request,
			// we'll be ready!
			rm.handshakeWith(f, target)
			return
		}
		if f.isAnyIsolatedExitAddr(peer.vpnAddrs) && !f.isAllowedIsolatedSender(from, h.vpnAddrs) {
			logMsg.Info("Refusing relay request to isolated exit peer from non-allowed source")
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
		targetRelay, ok := peer.relayState.QueryForwardingByIp(from)
		if ok {
			index = targetRelay.LocalIndex
		} else {
			// Allocate an index in the hostMap for this relay peer
			index, err = AddRelay(rm.l, peer, f.hostMap, from, nil, ForwardingType, Requested)
			if err != nil {
				return
			}
		}
		peer.relayState.UpdateForwardingByIpState(from, Requested)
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
			rm.sendToHost(f, peer, msg)
			rm.l.Info("send CreateRelayRequest",
				"relayFrom", h.vpnAddrs[0],
				"relayTo", target,
				"initiatorRelayIndex", req.InitiatorRelayIndex,
				"responderRelayIndex", req.ResponderRelayIndex,
				"vpnAddr", target,
			)
		}

		// Also track the half-created Relay state just received and pair both halves
		idxFrom, ok := rm.ensureSenderHalf(h, target, m.InitiatorRelayIndex, f.hostMap, logMsg)
		if ok {
			rm.pairForwardingHalves(peer, index, h, idxFrom)
		}
	}
}

func (rm *relayManager) ensureSenderHalf(h *HostInfo, target netip.Addr, initiatorIdx uint32, hm *HostMap, logMsg *slog.Logger) (uint32, bool) {
	if fromRelay, ok := h.relayState.QueryForwardingByIp(target); ok {
		return fromRelay.LocalIndex, true
	}
	idx, err := AddRelay(rm.l, h, hm, target, &initiatorIdx, ForwardingType, PeerRequested)
	if err != nil {
		logMsg.Error("relayManager Failed to allocate a local index for relay", "error", err)
		return 0, false
	}
	return idx, true
}
