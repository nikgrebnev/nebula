package nebula

import (
	"context"
	"encoding/binary"
	"errors"
	"log/slog"
	"net/netip"
	"slices"
	"time"

	"golang.org/x/net/ipv6"

	"github.com/slackhq/nebula/firewall"
	"github.com/slackhq/nebula/header"
	"github.com/slackhq/nebula/iputil"
	"github.com/slackhq/nebula/overlay/batch"
	"golang.org/x/net/ipv4"
)

const (
	minFwPacketLen = 4
)

var ErrOutOfWindow = errors.New("out of window packet")

// readOutsidePackets processes one received underlay packet.
// Message payloads are decrypted IN PLACE, so packet must stay untouched
// by the caller until the TUN and relay batches for queue q have been flushed.
func (f *Interface) readOutsidePackets(via ViaSender, packet []byte, rxc *rxContext) {
	h := rxc.h
	err := h.Parse(packet)
	if err != nil {
		// Hole punch packets are 0 or 1 byte big, so lets ignore printing those errors
		// TODO: record metrics for rx holepunch/punchy packets?
		if len(packet) > 1 {
			f.messageMetrics.RxInvalid(1)
			if f.l.Enabled(context.Background(), slog.LevelDebug) {
				f.l.Debug("Error while parsing inbound packet",
					"from", via,
					"error", err,
					"packet", packet,
				)
			}
		}
		return
	}

	if h.Version != header.Version {
		f.messageMetrics.RxInvalid(1)
		if f.l.Enabled(context.Background(), slog.LevelDebug) {
			f.l.Debug("Unexpected header version received", "from", via)
		}
		return
	}

	// Check before processing to see if this is a expected type/subtype
	if !h.IsValidSubType() {
		f.messageMetrics.RxInvalid(1)
		if f.l.Enabled(context.Background(), slog.LevelDebug) {
			f.l.Debug("Unexpected packet received", "from", via)
		}
		return
	}

	if !via.IsRelayed {
		if f.myVpnNetworksTable.Contains(via.UdpAddr.Addr()) {
			f.messageMetrics.RxInvalid(1)
			if f.l.Enabled(context.Background(), slog.LevelDebug) {
				f.l.Debug("Refusing to process double encrypted packet", "from", via)
			}
			return
		}
	}

	// don't keep Rx metrics for message type, since you can see those in the tun metrics
	if h.Type != header.Message {
		f.messageMetrics.Rx(h.Type, h.Subtype, 1)
	}

	// Unencrypted packets
	switch h.Type {
	case header.Handshake:
		f.handshakeManager.HandleIncoming(via, packet, h)
		return

	case header.RecvError:
		f.handleRecvError(via.UdpAddr, h)
		return
	}

	// Relay packets are special
	isMessageRelay := (h.Type == header.Message && h.Subtype == header.MessageRelay)

	var hostinfo *HostInfo
	if isMessageRelay {
		hostinfo = f.hostMap.QueryRelayIndex(h.RemoteIndex)
	} else {
		hostinfo = f.hostMap.QueryIndexCached(h.RemoteIndex, rxc.hostmapCache)
	}

	// At this point we should have a valid existing tunnel, verify and send
	// recvError if necessary
	if hostinfo == nil || hostinfo.ConnectionState == nil {
		// An index a handshake is pending under is one we gave out, and the peer may finish its side and send
		// before we finish ours. A RecvError would tear its new tunnel down.
		if !via.IsRelayed && !f.handshakeManager.hasPendingIndex(h.RemoteIndex) {
			f.maybeSendRecvError(via, h.RemoteIndex)
		}
		return
	}

	if len(packet) < header.Len+hostinfo.ConnectionState.dKey.Overhead() {
		f.messageMetrics.RxInvalid(1)
		if f.l.Enabled(context.Background(), slog.LevelDebug) {
			f.l.Debug("packet too small", "from", via, "length", len(packet))
		}
		return
	}

	// All remaining packets are encrypted
	if isMessageRelay {
		// Relay packets are special, this branch should always early-return
		err = hostinfo.ConnectionState.VerifyRelay(f.l, h.MessageCounter, packet, rxc.nb)
		if err != nil {
			if f.l.Enabled(context.Background(), slog.LevelDebug) {
				hostinfo.logger(f.l).Debug("Failed to verify relay packet", "error", err, "from", via, "header", h)
			}
			return
		}
		f.handleOutsideRelayPacket(hostinfo, via, packet, rxc)
		return
	}

	out, err := hostinfo.ConnectionState.Decrypt(f.l, h.MessageCounter, packet, rxc.nb)
	if err != nil {
		if f.l.Enabled(context.Background(), slog.LevelDebug) {
			hostinfo.logger(f.l).Debug("Failed to decrypt packet", "error", err, "from", via, "header", h)
		}
		return
	}

	// Roam before we respond. Packets skipped from roaming (whoami and path
	// probes sent on non-active uplinks) only count as inbound liveness when
	// they arrived on the tunnel's active direct path, and path-probe replies
	// only count when they arrived on the active path, so healthy alternate
	// uplinks or relays cannot mask a dead primary path.
	skip := skipRoam(h, out)
	if !skip {
		f.handleHostRoaming(hostinfo, via)
	}
	probeReply := isPathProbeReply(h, out)
	if (!skip && !probeReply) || (skip && isActiveDirectPath(hostinfo, via)) || (probeReply && isActiveProbeReplyPath(hostinfo, via)) {
		f.connectionManager.In(hostinfo)
	}

	switch h.Type {
	case header.Message:
		switch h.Subtype {
		case header.MessageNone:
			f.handleOutsideMessagePacket(hostinfo, h.MessageCounter, out, rxc)
		default:
			hostinfo.logger(f.l).Error("IsValidSubType was true, but unexpected message subtype seen", "from", via, "header", h)
			return
		}

	case header.LightHouse:
		rxc.lhh.HandleRequestVia(via, hostinfo.vpnAddrs, out, f)

	case header.Test:
		switch h.Subtype {
		case header.TestReply:
			// Useful for the Roaming and connectionManager side-effects above, and records
			// path-probe or bulk-probe replies when enabled.
			if isBulkProbePayload(out) {
				hostinfo.noteBulkProbeReply(out, time.Now())
			} else {
				hostinfo.notePathProbeReply(out, time.Now())
			}
		case header.TestRequest:
			if isDirectPunchPayload(out) {
				f.handleDirectPunchRequest(hostinfo, time.Now())
				return
			}
			if header.MaxOverhead+len(out) > len(rxc.scratch) {
				// A reply that cannot fit in scratch is dropped no matter the log level.
				if f.l.Enabled(context.Background(), slog.LevelDebug) {
					hostinfo.logger(f.l).Debug("dropping oversized test request", "payloadLen", len(out), "from", via)
				}
				return
			}
			f.answerTestRequest(hostinfo, via, h, out, rxc.nb, rxc.scratch[:0])
		default:
			hostinfo.logger(f.l).Error("IsValidSubType was true, but unexpected test subtype seen", "from", via, "header", h)
			return
		}

	case header.CloseTunnel:
		hostinfo.logger(f.l).Info("Close tunnel received, tearing down.", "from", via)
		f.closeTunnel(hostinfo)

	case header.Control:
		f.relayManager.HandleControlMsg(hostinfo, out, f)

	default:
		hostinfo.logger(f.l).Error("IsValidSubType was true, but unexpected message type seen", "from", via, "header", h)
	}
}

func (f *Interface) handleOutsideRelayPacket(hostinfo *HostInfo, via ViaSender, packet []byte, rxc *rxContext) {
	h := rxc.h
	// Successfully validated the thing. Get rid of the Relay header and the AEAD tag
	signedPayload := packet[header.Len : len(packet)-hostinfo.ConnectionState.dKey.Overhead()]
	// Pull the Roaming parts up here, and return in all call paths.
	f.handleHostRoaming(hostinfo, via)
	// Track usage of both the HostInfo and the Relay for the received & authenticated packet
	f.connectionManager.In(hostinfo)
	f.connectionManager.RelayUsed(h.RemoteIndex)

	relay, ok := hostinfo.relayState.QueryRelayForByIdx(h.RemoteIndex)
	if !ok {
		// The only way this happens is if hostmap has an index to the correct HostInfo, but the HostInfo is missing
		// its internal mapping. This should never happen.
		hostinfo.logger(f.l).Error("HostInfo missing remote relay index", "relayRemoteIndex", h.RemoteIndex)
		return
	}

	switch relay.Type {
	case TerminalType:
		// If I am the target of this relay, process the unwrapped packet
		// From this recursive point, all these variables are 'burned'. We shouldn't rely on them again.
		via = ViaSender{
			UdpAddr:   via.UdpAddr,
			relayHI:   hostinfo,
			relay:     relay,
			IsRelayed: true,
		}
		f.readOutsidePackets(via, signedPayload, rxc)
	case ForwardingType:
		// Find the target HostInfo forwarding relay object (pair first, address fallback for non-chain relays)
		targetHI, targetRelay, err := f.forwardTarget(hostinfo, relay)
		if errors.Is(err, errChainNoPair) {
			f.logChainNoPair(hostinfo, relay)
			return
		}
		if err != nil {
			hostinfo.logger(f.l).Info("Failed to find target host info by ip",
				"relayTo", relay.PeerAddr,
				"relayFrom", hostinfo.vpnAddrs[0],
				"error", err,
			)
			return
		}

		// If that relay is Established, forward the payload through it
		if targetRelay.State == Established {
			switch targetRelay.Type {
			case ForwardingType:
				// Forward this packet through the relay tunnel, rebuilding it in place.
				// Encode overwrites the old outer header, and the new AEAD tag lands where the old one was
				fwdBuf := packet[:0]
				out, err := f.prepareSendVia(targetHI, targetRelay, signedPayload, rxc.nb, fwdBuf, true)
				if err == nil {
					// Borrows the receive buffer, the listener's flush callback drains it before the buffer is reused
					targetRemote, targetUplink := targetHI.GetRemoteVia()
					rxc.relayBatch.Commit(out, targetRemote, targetUplink)
					if rxc.relayBatch.Full() {
						rxc.relayBatch.Flush(f, rxc.q)
					}
				}
			case TerminalType:
				hostinfo.logger(f.l).Error("Unexpected Relay Type of Terminal")
				return
			default:
				if f.l.Enabled(context.Background(), slog.LevelDebug) {
					hostinfo.logger(f.l).Debug("Unexpected targetRelay Type", "from", via, "relayType", targetRelay.Type)
				}
				return
			}
		} else {
			hostinfo.logger(f.l).Info("Unexpected target relay state",
				"relayTo", relay.PeerAddr,
				"relayFrom", hostinfo.vpnAddrs[0],
				"targetRelayState", targetRelay.State,
			)
			return
		}
	default:
		if f.l.Enabled(context.Background(), slog.LevelDebug) {
			hostinfo.logger(f.l).Debug("Unexpected relay type", "from", via, "relayType", relay.Type)
		}
	}
}

// closeTunnel closes a tunnel locally, it does not send a closeTunnel packet to the remote
func (f *Interface) closeTunnel(hostInfo *HostInfo) {
	// Hold the hostmap lock across both the delete and the lighthouse eviction,
	// to avoid a race with handshake completion.
	f.hostMap.Lock()
	defer f.hostMap.Unlock()
	if !f.hostMap.unlockedDeleteHostInfo(hostInfo) {
		return
	}

	// We no longer have any tunnels with this vpn addr, clear learned lighthouse state to lower memory usage
	f.lightHouse.DeleteVpnAddrs(hostInfo.vpnAddrs)
}

// sendCloseTunnel is a helper function to send a proper close tunnel packet to a remote
func (f *Interface) sendCloseTunnel(h *HostInfo) {
	f.send(header.CloseTunnel, 0, h.ConnectionState, h, []byte{}, make([]byte, 12, 12), make([]byte, mtu))
}

// skipRoam reports whether a decrypted packet must not trigger host roaming.
// HostWhoami / HostWhoamiReply and direct path probes are intentionally sent
// across every uplink; roaming on them would bounce tunnels onto secondary
// uplinks and pin them there for RoamingSuppressSeconds.
func skipRoam(h *header.H, out []byte) bool {
	if h.Type == header.LightHouse {
		return isWhoamiMeta(out)
	}
	return isPathProbeRequest(h, out)
}

// isPathProbeRequest reports whether a test request is a path probe.
func isPathProbeRequest(h *header.H, out []byte) bool {
	return h.Type == header.Test && h.Subtype == header.TestRequest && len(out) == pathProbePayloadLen
}

// isPathProbeReply reports whether a test reply carries a path-probe payload.
func isPathProbeReply(h *header.H, out []byte) bool {
	return h.Type == header.Test && h.Subtype == header.TestReply && len(out) == pathProbePayloadLen
}

// answerTestRequest echoes a test request. Path probes are answered back over
// the exact leg they arrived on (the direct source address/uplink, or the
// arriving relay when an established terminal relay for this peer exists on
// via.relayHI) so each leg measures its own round trip even if the tunnel's
// active path is different or down.
func (f *Interface) answerTestRequest(hostinfo *HostInfo, via ViaSender, h *header.H, out, nb, scratch []byte) {
	if isPathProbeRequest(h, out) {
		if !via.IsRelayed {
			f.SendMessageToRemote(header.Test, header.TestReply, hostinfo, via.UdpAddr, via.Uplink, out, nb, scratch)
			return
		}
		if relay := findEstablishedTerminalRelay(via.relayHI, hostinfo.vpnAddrs); relay != nil {
			if f.sendMessageViaRelay(header.Test, header.TestReply, hostinfo, via.relayHI, relay, out, nb, scratch) {
				return
			}
		}
	}
	f.send(header.Test, header.TestReply, hostinfo.ConnectionState, hostinfo, out, nb, scratch)
}

func findEstablishedTerminalRelay(relayHI *HostInfo, targetAddrs []netip.Addr) *Relay {
	if relayHI == nil {
		return nil
	}
	for _, addr := range targetAddrs {
		if r, ok := relayHI.relayState.QueryRelayForByIp(addr); ok && r.Type == TerminalType && r.State == Established {
			return r
		}
	}
	return nil
}

// isActiveDirectPath reports whether via matches the tunnel's current direct
// remote address and uplink.
func isActiveDirectPath(hostinfo *HostInfo, via ViaSender) bool {
	if via.IsRelayed {
		return false
	}
	addr, up := hostinfo.GetRemoteVia()
	return via.UdpAddr == addr && via.Uplink == up
}

// isActiveProbeReplyPath reports whether a path-probe TestReply arrived on the
// tunnel's currently active path (matching pinned relay if pinned, an unpinned
// relay-only tunnel when no direct remote exists, or the active direct remote
// address and uplink if unpinned).
func isActiveProbeReplyPath(hostinfo *HostInfo, via ViaSender) bool {
	pinned := hostinfo.PinnedRelay()
	if via.IsRelayed {
		if pinned.IsValid() {
			return via.relayHI != nil && slices.Contains(via.relayHI.vpnAddrs, pinned)
		}
		return !hostinfo.GetRemote().IsValid()
	}
	if pinned.IsValid() {
		return false
	}
	addr, up := hostinfo.GetRemoteVia()
	return addr.IsValid() && via.UdpAddr == addr && via.Uplink == up
}

// roamUnlessSkipped roams on a decrypted packet unless skipRoam says the
// packet carries no information about where the tunnel should run.
func (f *Interface) roamUnlessSkipped(hostinfo *HostInfo, via ViaSender, h *header.H, out []byte) {
	if skipRoam(h, out) {
		return
	}
	f.handleHostRoaming(hostinfo, via)
}

// handleHostRoaming moves the tunnel to a new peer address. Only the remote
// address is compared, not the local uplink: the same peer address may be
// reachable from every local uplink, and which local socket we transmit from
// is chosen by path probing rather than whichever socket received a packet.
func (f *Interface) handleHostRoaming(hostinfo *HostInfo, via ViaSender) {
	curRemote := hostinfo.GetRemote()
	if !via.IsRelayed && curRemote != via.UdpAddr {
		if !f.lightHouse.GetRemoteAllowList().AllowAll(hostinfo.vpnAddrs, via.UdpAddr.Addr()) {
			if f.l.Enabled(context.Background(), slog.LevelDebug) {
				hostinfo.logger(f.l).Debug("lighthouse.remote_allow_list denied roaming", "newAddr", via.UdpAddr)
			}
			return
		}

		hostinfo.roamMu.Lock()
		curRemote = hostinfo.GetRemote()
		if curRemote == via.UdpAddr {
			hostinfo.roamMu.Unlock()
			return
		}
		if !hostinfo.lastRoam.IsZero() && via.UdpAddr == hostinfo.lastRoamRemote && time.Since(hostinfo.lastRoam) < RoamingSuppressSeconds*time.Second {
			hostinfo.roamMu.Unlock()
			if f.l.Enabled(context.Background(), slog.LevelDebug) {
				hostinfo.logger(f.l).Debug("Suppressing roam back to previous remote",
					"suppressSeconds", RoamingSuppressSeconds,
					"udpAddr", curRemote,
					"newAddr", via.UdpAddr,
				)
			}
			return
		}

		hostinfo.lastRoam = time.Now()
		hostinfo.lastRoamRemote = curRemote
		hostinfo.SetRemoteVia(via.UdpAddr, via.Uplink)
		hostinfo.roamMu.Unlock()

		hostinfo.logger(f.l).Info("Host roamed to new udp ip/port.",
			"udpAddr", curRemote,
			"newAddr", via.UdpAddr,
			"uplink", via.Uplink,
		)
	}

}

var (
	ErrPacketTooShort          = errors.New("packet is too short")
	ErrUnknownIPVersion        = errors.New("packet is an unknown ip version")
	ErrIPv4InvalidHeaderLength = errors.New("invalid ipv4 header length")
	ErrIPv4PacketTooShort      = errors.New("ipv4 packet is too short")
	ErrIPv6PacketTooShort      = errors.New("ipv6 packet is too short")
)

// newPacket validates and parses the interesting bits for the firewall out of the ip and sub protocol headers
func newPacket(data []byte, incoming bool, fp *firewall.ParsedPacket) error {
	// fp is reused across packets; reset the parse byproducts so an early-error return cannot
	// leak the previous packet's offsets.
	fp.IPHdrLen = 0
	fp.FragAny = false
	if len(data) < 1 {
		return ErrPacketTooShort
	}

	version := int((data[0] >> 4) & 0x0f)
	switch version {
	case ipv4.Version:
		return parseV4(data, incoming, fp)
	case ipv6.Version:
		return parseV6(data, incoming, fp)
	}
	return ErrUnknownIPVersion
}

func parseV6(data []byte, incoming bool, fp *firewall.ParsedPacket) error {
	dataLen := len(data)
	if dataLen < ipv6.HeaderLen {
		return ErrIPv6PacketTooShort
	}

	if incoming {
		fp.RemoteAddr, _ = netip.AddrFromSlice(data[8:24])
		fp.LocalAddr, _ = netip.AddrFromSlice(data[24:40])
	} else {
		fp.LocalAddr, _ = netip.AddrFromSlice(data[8:24])
		fp.RemoteAddr, _ = netip.AddrFromSlice(data[24:40])
	}

	// Walk the extension header chain to the upper layer protocol. iputil.IPv6FindUpperProtocol is the single
	// source of truth for which headers are extension headers, so this stays in lockstep with the reject path
	// and cannot drift into misreading an unknown protocol (SCTP, GRE, etc.) as a forged transport.
	proto, offset, isFragment, anyFragment, err := iputil.IPv6FindUpperProtocol(data)
	if err != nil {
		return err
	}

	fp.Protocol = proto
	fp.Fragment = isFragment
	fp.FragAny = anyFragment
	fp.IPHdrLen = offset
	if isFragment {
		// Non-first fragments carry no transport header, so we have no ports to read
		fp.RemotePort = 0
		fp.LocalPort = 0
		return nil
	}

	switch proto {
	case iputil.IPProtocolICMPv6:
		// An ICMPv6 message is at least type, code and checksum, 4 bytes. Only echo carries more than we read.
		if dataLen < offset+4 {
			return ErrIPv6PacketTooShort
		}
		fp.LocalPort = 0      //incoming vs outgoing doesn't matter for icmpv6
		switch data[offset] { //icmp type
		case iputil.ICMPv6TypeEchoRequest, iputil.ICMPv6TypeEchoReply:
			if dataLen < offset+6 {
				return ErrIPv6PacketTooShort
			}
			fp.RemotePort = binary.BigEndian.Uint16(data[offset+4 : offset+6]) //identifier
		default:
			fp.RemotePort = 0
		}

	case iputil.IPProtocolTCP, iputil.IPProtocolUDP:
		if dataLen < offset+4 {
			return ErrIPv6PacketTooShort
		}
		if incoming {
			fp.RemotePort = binary.BigEndian.Uint16(data[offset : offset+2])
			fp.LocalPort = binary.BigEndian.Uint16(data[offset+2 : offset+4])
		} else {
			fp.LocalPort = binary.BigEndian.Uint16(data[offset : offset+2])
			fp.RemotePort = binary.BigEndian.Uint16(data[offset+2 : offset+4])
		}

	default:
		// don't set ports for protocols Nebula doesn't inspect
		fp.RemotePort = 0
		fp.LocalPort = 0
	}

	return nil
}

func parseV4(data []byte, incoming bool, fp *firewall.ParsedPacket) error {
	// Do we at least have an ipv4 header worth of data?
	if len(data) < ipv4.HeaderLen {
		return ErrIPv4PacketTooShort
	}

	// Adjust our start position based on the advertised ip header length
	ihl := int(data[0]&0x0f) << 2

	// Well-formed ip header length?
	if ihl < ipv4.HeaderLen {
		return ErrIPv4InvalidHeaderLength
	}

	// Check if this is the second or further fragment of a fragmented packet.
	flagsfrags := binary.BigEndian.Uint16(data[6:8])
	fp.Fragment = (flagsfrags & 0x1FFF) != 0
	// Any fragmentation at all (MF or offset): first fragments have readable ports for the
	// firewall but must never be coalesced.
	fp.FragAny = (flagsfrags & 0x3fff) != 0
	fp.IPHdrLen = ihl

	// Firewall handles protocol checks
	fp.Protocol = data[9]

	// Accounting for a variable header length, do we have enough data for our src/dst tuples?
	minLen := ihl
	if !fp.Fragment {
		if fp.Protocol == iputil.IPProtocolICMP {
			minLen += minFwPacketLen + 2
		} else {
			minLen += minFwPacketLen
		}
	}

	if len(data) < minLen {
		return ErrIPv4InvalidHeaderLength
	}

	if incoming { // Firewall packets are locally oriented
		fp.RemoteAddr, _ = netip.AddrFromSlice(data[12:16])
		fp.LocalAddr, _ = netip.AddrFromSlice(data[16:20])
	} else {
		fp.LocalAddr, _ = netip.AddrFromSlice(data[12:16])
		fp.RemoteAddr, _ = netip.AddrFromSlice(data[16:20])
	}

	if fp.Fragment {
		fp.RemotePort = 0
		fp.LocalPort = 0
	} else if fp.Protocol == iputil.IPProtocolICMP { //note that orientation doesn't matter on ICMP
		fp.RemotePort = binary.BigEndian.Uint16(data[ihl+4 : ihl+6]) //identifier
		fp.LocalPort = 0                                             //code would be uint16(data[ihl+1])
	} else if incoming {
		fp.RemotePort = binary.BigEndian.Uint16(data[ihl : ihl+2])  //src port
		fp.LocalPort = binary.BigEndian.Uint16(data[ihl+2 : ihl+4]) //dst port
	} else {
		fp.LocalPort = binary.BigEndian.Uint16(data[ihl : ihl+2])    //src port
		fp.RemotePort = binary.BigEndian.Uint16(data[ihl+2 : ihl+4]) //dst port
	}

	return nil
}

func (f *Interface) handleOutsideMessagePacket(hostinfo *HostInfo, messageCounter uint64, out []byte, rxc *rxContext) {
	err := newPacket(out, true, rxc.fwPacket)
	if err != nil {
		if f.l.Enabled(context.Background(), slog.LevelDebug) {
			hostinfo.logger(f.l).Debug("Error while validating inbound packet", "error", err, "packet", out)
		}
		return
	}

	dropReason := f.firewall.Drop(rxc.fwPacket.Packet, true, hostinfo, f.pki.GetCAPool(), rxc.ctCache.Get())
	if dropReason != nil {
		f.rejectOutside(out, hostinfo.ConnectionState, hostinfo, rxc.nb, rxc.scratch, rxc.q)
		if f.l.Enabled(context.Background(), slog.LevelDebug) {
			hostinfo.logger(f.l).Debug("dropping inbound packet", "fwPacket", rxc.fwPacket, "reason", dropReason)
		}
		return
	}

	if f.isIsolatedExitAddr(rxc.fwPacket.RemoteAddr) || f.isAnyIsolatedExitAddr(hostinfo.vpnAddrs) {
		if f.exitNat == nil {
			f.incIsolatedDropped()
			if f.l.Enabled(context.Background(), slog.LevelDebug) {
				hostinfo.logger(f.l).Debug("dropping inbound packet from isolated exit peer: exit_nat disabled", "fwPacket", rxc.fwPacket)
			}
			return
		}
		dst := rxc.fwPacket.LocalAddr.Unmap()
		if (f.myVpnAddrsTable != nil && f.myVpnAddrsTable.Contains(dst)) ||
			(f.myBroadcastAddrsTable != nil && f.myBroadcastAddrsTable.Contains(dst)) ||
			dst == ipv4LimitedBroadcast ||
			dst.IsMulticast() {
			f.incIsolatedDropped()
			if f.l.Enabled(context.Background(), slog.LevelDebug) {
				hostinfo.logger(f.l).Debug("dropping inbound packet from isolated exit peer to local/broadcast/multicast destination", "fwPacket", rxc.fwPacket)
			}
			return
		}
		f.exitNat.HandleInboundIsolated(out, rxc.fwPacket.RemoteAddr, dst)
		return
	}

	if f.exitNat != nil {
		dst := rxc.fwPacket.LocalAddr.Unmap()
		if !f.myVpnAddrsTable.Contains(dst) && !f.myBroadcastAddrsTable.Contains(dst) && !dst.IsMulticast() {
			if f.exitNat.HandleInbound(out, rxc.fwPacket.RemoteAddr, dst) {
				return
			}
		}
	}

	f.sampleTraffic(false, hostinfo, out)

	err = rxc.batcher.Commit(out, batch.SortKey{Epoch: hostinfo.ConnectionState.epoch, Counter: messageCounter}, rxc.fwPacket)
	if err != nil {
		f.l.Error("Failed to write to tun", "error", err)
	}
}

func (f *Interface) maybeSendRecvError(via ViaSender, index uint32) {
	if f.sendRecvErrorConfig.ShouldRecvError(via.UdpAddr) {
		f.sendRecvError(via, index)
	}
}

// sendRecvError answers from the uplink the packet arrived on so the peer's
// NAT lets the reply through.
func (f *Interface) sendRecvError(via ViaSender, index uint32) {
	f.messageMetrics.Tx(header.RecvError, 0, 1)

	b := header.Encode(make([]byte, header.Len), header.Version, header.RecvError, 0, index, 0)
	if err := f.replyConn(via.Uplink).WriteTo(b, via.UdpAddr); err != nil {
		// Counted without logging: this answers an unsolicited inbound packet, so a log
		// line here would be remote-controlled log volume.
		f.metricTxDropped.Inc(1)
	}
	if f.l.Enabled(context.Background(), slog.LevelDebug) {
		fields := []any{"index", index, "udpAddr", via.UdpAddr}
		if via.Uplink != 0 {
			fields = append(fields, "uplink", via.Uplink)
		}
		f.l.Debug("Recv error sent", fields...)
	}
}

func (f *Interface) handleRecvError(addr netip.AddrPort, h *header.H) {
	if !f.acceptRecvErrorConfig.ShouldRecvError(addr) {
		f.l.Debug("Recv error received, ignoring",
			"index", h.RemoteIndex,
			"udpAddr", addr,
		)
		return
	}

	if f.l.Enabled(context.Background(), slog.LevelDebug) {
		f.l.Debug("Recv error received",
			"index", h.RemoteIndex,
			"udpAddr", addr,
		)
	}

	hostinfo := f.hostMap.QueryReverseIndex(h.RemoteIndex)
	if hostinfo == nil {
		f.l.Debug("Did not find remote index in main hostmap", "remoteIndex", h.RemoteIndex)
		return
	}

	hr := hostinfo.GetRemote()
	if hr.IsValid() && hr != addr {
		f.l.Info("Someone spoofing recv_errors?",
			"addr", addr,
			"hostinfoRemote", hr,
		)
		return
	}

	f.closeTunnel(hostinfo)
	// We also delete it from pending hostmap to allow for fast reconnect.
	f.handshakeManager.DeleteHostInfo(hostinfo)
}

const (
	directPunchRxCooldown    = 5 * time.Second
	directPunchQueryCooldown = 30 * time.Second
)

// handleDirectPunchRequest responds to an in-tunnel "PNCH" hint sent by a peer
// trying to upgrade a relay-only or relay-pinned tunnel to a direct path.
// Punching back from our own socket opens local stateful firewall/NAT conntrack
// so the peer's direct packets can reach us even when unsolicited inbound UDP
// is dropped by default, while a rate-limited lighthouse query refreshes stale
// remotes (such as a newly active failover WAN IP).
func (f *Interface) handleDirectPunchRequest(hostinfo *HostInfo, now time.Time) {
	if hostinfo == nil || len(hostinfo.vpnAddrs) == 0 {
		return
	}
	hostinfo.probeMu.Lock()
	if !hostinfo.lastDirectPunchRx.IsZero() && now.Sub(hostinfo.lastDirectPunchRx) < directPunchRxCooldown {
		hostinfo.probeMu.Unlock()
		return
	}
	hostinfo.lastDirectPunchRx = now
	hostinfo.probeMu.Unlock()

	rl := f.remotesForDirectRecovery(hostinfo)
	var ral *RemoteAllowList
	if f.lightHouse != nil {
		ral = f.lightHouse.GetRemoteAllowList()
	}
	hasPub := hasAllowedPublicRemoteList(rl, ral)
	if f.lightHouse != nil {
		hostinfo.probeMu.Lock()
		queryDue := !hasPub || hostinfo.lastDirectPunchQuery.IsZero() || now.Sub(hostinfo.lastDirectPunchQuery) >= directPunchQueryCooldown
		if queryDue {
			hostinfo.lastDirectPunchQuery = now
		}
		hostinfo.probeMu.Unlock()
		if queryDue {
			f.lightHouse.QueryServer(hostinfo.vpnAddrs[0])
		}
	}
	if !hasPub {
		return
	}
	if f.connectionManager != nil && f.connectionManager.punchy != nil {
		f.connectionManager.punchy.PunchPublicRemotes(rl)
	}
}
