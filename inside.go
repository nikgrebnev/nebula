package nebula

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/netip"

	"github.com/slackhq/nebula/firewall"
	"github.com/slackhq/nebula/header"
	"github.com/slackhq/nebula/iputil"
	"github.com/slackhq/nebula/logging"
	"github.com/slackhq/nebula/noiseutil"
	"github.com/slackhq/nebula/overlay/tio"
	"github.com/slackhq/nebula/routing"
)

func (f *Interface) consumeInsidePacket(pkt tio.Packet, fwPacket *firewall.ParsedPacket, nb []byte, sendBatch *sendBatches, rejectBuf []byte, q int, localCache firewall.ConntrackCache) {
	// borrowed: pkt.Bytes is owned by the originating tio.Queue and is
	// only valid until the next Read on that queue. Every consumer below
	// (parse, self-forward, handshake cache, sendInsideMessage) reads it
	// synchronously; do not retain pkt outside this call. If a future
	// caller needs to keep the packet, use pkt.Clone() to detach it from
	// the borrow.
	//
	// pkt.Bytes is either one IP datagram (GSO zero) or a TSO/USO
	// superpacket. In both cases the L3+L4 headers at the start describe
	// the same 5-tuple every segment will share, so a single newPacket /
	// firewall check covers the whole superpacket.
	packet := pkt.Bytes
	err := newPacket(packet, false, fwPacket)
	if err != nil {
		if f.l.Enabled(context.Background(), slog.LevelDebug) {
			f.l.Debug("Error while validating outbound packet",
				"packet", packet,
				"error", err,
			)
		}
		return
	}

	// Ignore local broadcast packets
	if f.dropLocalBroadcast {
		if f.myBroadcastAddrsTable.Contains(fwPacket.RemoteAddr) {
			return
		}
	}

	if f.myVpnAddrsTable.Contains(fwPacket.RemoteAddr) {
		// Immediately forward packets from self to self.
		// This should only happen on Darwin-based and FreeBSD hosts, which
		// routes packets from the Nebula addr to the Nebula addr through the Nebula
		// TUN device.
		if immediatelyForwardToSelf {
			// Write copies into the kernel queue synchronously, so seg's lifetime ends at return.
			// A self-forwarded superpacket would be re-handed to the
			// kernel as one giant blob; segment first so the loopback
			// path sees one IP datagram per Write.
			err := tio.SegmentSuperpacket(pkt, func(seg []byte) error {
				// The kernel may have left the transport checksum for hardware
				// offload to finish; nothing between here and the tun will.
				iputil.SetTransportChecksum(seg)
				_, werr := f.queues[q].Write(seg)
				return werr
			})
			if err != nil {
				f.l.Error("Failed to forward to tun", "error", err)
			}
		}
		// Otherwise, drop. On linux, we should never see these packets - Linux
		// routes packets from the nebula addr to the nebula addr through the loopback device.
		return
	}

	// Ignore multicast packets
	if f.dropMulticast && fwPacket.RemoteAddr.IsMulticast() {
		return
	}

	// Host TUN processes must never initiate traffic to isolated exit peers;
	// only userspace exit_nat replies reach them via SendMessageToVpnAddr.
	if f.isIsolatedExitAddr(fwPacket.RemoteAddr) {
		f.incIsolatedDropped()
		if f.l.Enabled(context.Background(), slog.LevelDebug) {
			f.l.Debug("dropping outbound TUN packet to isolated exit peer", "fwPacket", fwPacket)
		}
		return
	}

	hostinfo, ready := f.getOrHandshakeConsiderRouting(&fwPacket.Packet, func(hh *HandshakeHostInfo) {
		// borrowed: SegmentSuperpacket builds each segment in the kernel-supplied pkt
		// bytes underneath. cachePacket explicitly copies its argument (handshake_manager.go cachePacket),
		// so retaining segments past the loop is safe.
		err := tio.SegmentSuperpacket(pkt, func(seg []byte) error {
			hh.cachePacket(f.l, header.Message, 0, seg, f.sendMessageNow, f.cachedPacketMetrics)
			return nil
		})
		if err != nil && f.l.Enabled(context.Background(), slog.LevelDebug) {
			f.l.Debug("Failed to segment superpacket for handshake cache",
				"error", err,
				"vpnAddr", fwPacket.RemoteAddr,
			)
		}
	})

	if hostinfo == nil {
		f.rejectInside(packet, rejectBuf, q)
		if f.l.Enabled(context.Background(), slog.LevelDebug) {
			f.l.Debug("dropping outbound packet, vpnAddr not in our vpn networks or in unsafe networks",
				"vpnAddr", fwPacket.RemoteAddr,
				"fwPacket", fwPacket,
			)
		}
		return
	}

	if !ready {
		return
	}

	dropReason := f.firewall.Drop(fwPacket.Packet, false, hostinfo, f.pki.GetCAPool(), localCache)
	if dropReason == nil {
		f.sendInsideMessage(hostinfo, pkt, nb, sendBatch)
	} else {
		f.rejectInside(packet, rejectBuf, q)
		if f.l.Enabled(context.Background(), slog.LevelDebug) {
			hostinfo.logger(f.l).Debug("dropping outbound packet",
				"fwPacket", fwPacket,
				"reason", dropReason,
			)
		}
	}
}

func (f *Interface) sendInsideEncrypt(hostinfo *HostInfo, ci *ConnectionState, seg, scratch, nb []byte) []byte {
	if noiseutil.EncryptLockNeeded {
		ci.writeLock.Lock()
	}
	c, ok := ci.NextMessageCounter()
	if !ok {
		if noiseutil.EncryptLockNeeded {
			ci.writeLock.Unlock()
		}
		f.dropExhausted(hostinfo, c, "Dropping outbound packets, tunnel message counter is exhausted")
		return nil
	}

	out := header.Encode(scratch, header.Version, header.Message, 0, hostinfo.remoteIndexId, c)

	out, encErr := ci.eKey.EncryptDanger(out, out, seg, c, nb)
	if noiseutil.EncryptLockNeeded {
		ci.writeLock.Unlock()
	}
	if encErr != nil {
		hostinfo.logger(f.l).Error("Failed to encrypt outgoing packet",
			"error", encErr,
			"udpAddr", hostinfo.GetRemote(),
			"counter", c,
		)
		// Skip this segment; the rest of the superpacket can still go out. TCP will retransmit anything we drop here.
		return nil
	}

	f.sampleTraffic(true, hostinfo, seg)
	return out
}

// sendInsideMessage encrypts a firewall-approved inside packet (or every
// segment of a TSO/USO superpacket) into the caller's batch slot for
// later sendmmsg flush. Segmentation is fused with encryption here so the
// kernel-supplied superpacket bytes never get written into a separate
// scratch arena: SegmentSuperpacket builds each segment's plaintext in
// segScratch[:segLen] in turn, and we encrypt directly into a fresh SendBatch slot.
// resolveRelay picks the relay to send this peer's traffic through.
// want names a specific relay; the zero value means any usable relay.
// Unresolvable relay entries are removed from hostinfo.relayState.
func (f *Interface) resolveRelay(hostinfo *HostInfo, want netip.Addr) (*HostInfo, *Relay) {
	if want.IsValid() {
		if !hostinfo.relayState.hasRelay(want) {
			return nil, nil
		}
		relayHostInfo, relay, err := f.hostMap.QueryVpnAddrsRelayFor(hostinfo.vpnAddrs, want)
		if err != nil {
			hostinfo.relayState.DeleteRelay(want)
			hostinfo.logger(f.l).Info("Failed to find a HostInfo for relay",
				"relay", want,
				"error", err,
			)
			return nil, nil
		}
		return relayHostInfo, relay
	}

	for _, relayIP := range hostinfo.relayState.CopyRelayIps() {
		relayHostInfo, relay, err := f.hostMap.QueryVpnAddrsRelayFor(hostinfo.vpnAddrs, relayIP)
		if err != nil {
			hostinfo.relayState.DeleteRelay(relayIP)
			hostinfo.logger(f.l).Info("Failed to find a HostInfo for relay",
				"relay", relayIP,
				"error", err,
			)
			continue
		}
		return relayHostInfo, relay
	}
	return nil, nil
}

// relayForSending decides whether this peer's traffic should be relayed and
// through which relay. An active path-probe pin overrides a direct remote;
// if the pinned relay disappears, the pin is cleared and sending falls back
// to direct or any remaining relay so the peer is never stranded.
func (f *Interface) relayForSending(hostinfo *HostInfo) (*HostInfo, *Relay) {
	pin := hostinfo.PinnedRelay()
	if !pin.IsValid() && hostinfo.GetRemote().IsValid() {
		return nil, nil
	}

	if pin.IsValid() {
		if relayHostInfo, relay := f.resolveRelay(hostinfo, pin); relayHostInfo != nil {
			return relayHostInfo, relay
		}
		hostinfo.pinRelay(netip.Addr{})
		if hostinfo.GetRemote().IsValid() {
			return nil, nil
		}
	}

	return f.resolveRelay(hostinfo, netip.Addr{})
}

func (f *Interface) sendInsideMessage(hostinfo *HostInfo, pkt tio.Packet, nb []byte, sendBatch *sendBatches) {
	ci := hostinfo.ConnectionState
	if ci.eKey == nil {
		return
	}

	// One traffic-out mark covers every segment of the superpacket; doing it
	// per segment in sendInsideEncrypt paid an atomic store up to ~45 extra
	// times per TSO packet, inside writeLock under fips140.
	//
	// We rebound since this tunnel last sent, ask the lighthouse to get the far side punching at us again
	if f.connectionManager.Out(hostinfo) {
		f.lightHouse.QueryServer(hostinfo.vpnAddrs[0])
		if f.l.Enabled(context.Background(), slog.LevelDebug) {
			hostinfo.logger(f.l).Debug("Lighthouse update triggered for punch due to rebind epoch",
				"vpnAddrs", hostinfo.vpnAddrs,
			)
		}
	}

	// Read address and uplink from one atomic snapshot so every segment of
	// this superpacket leaves through the same uplink socket.
	remote, uplink := hostinfo.GetRemoteVia()
	relayHostInfo, relay := f.relayForSending(hostinfo)
	if relayHostInfo == nil && !remote.IsValid() {
		// No direct remote and no usable relay.
		f.metricNoPathDropped.Inc(1)
		return
	}

	if relayHostInfo != nil {
		f.sendInsideRelayed(hostinfo, ci, pkt, nb, sendBatch, relayHostInfo, relay)
		return
	}

	err := tio.SegmentSuperpacket(pkt, func(seg []byte) error {
		// header + plaintext + AEAD tag (16 bytes for both AES-GCM and ChaCha20-Poly1305)
		scratch := sendBatch.Reserve(header.Len+len(seg)+16, uplink)

		out := f.sendInsideEncrypt(hostinfo, ci, seg, scratch, nb)
		if out == nil {
			return nil
		}

		sendBatch.Commit(out, remote, uplink)
		return nil
	})
	if err != nil {
		hostinfo.logger(f.l).Error("Failed to segment superpacket for send", "error", err)
	}
}

// sendInsideRelayed is the relay path of sendInsideMessage. Relayed traffic
// leaves through the uplink of our tunnel to the relay.
func (f *Interface) sendInsideRelayed(hostinfo *HostInfo, ci *ConnectionState, pkt tio.Packet, nb []byte, sendBatch *sendBatches, relayHostInfo *HostInfo, relay *Relay) {
	relayRemote, relayUplink := relayHostInfo.GetRemoteVia()
	err := tio.SegmentSuperpacket(pkt, func(seg []byte) error {
		//relay header + header + plaintext + AEAD tag + relay tag
		scratch := sendBatch.Reserve(len(seg)+header.MaxOverhead, relayUplink)

		innerPacket := f.sendInsideEncrypt(hostinfo, ci, seg, scratch[header.Len:], nb)
		if innerPacket == nil {
			return nil
		}

		//now we need to do a relay-encrypt:
		toSend, err := f.prepareSendVia(relayHostInfo, relay, innerPacket, nb, scratch, true)
		if err != nil {
			//already logged
			return nil
		}

		sendBatch.Commit(toSend, relayRemote, relayUplink)
		return nil
	})
	if err != nil {
		hostinfo.logger(f.l).Error("Failed to segment superpacket for relay send", "error", err)
	}
}

func (f *Interface) rejectInside(packet []byte, out []byte, q int) {
	if !f.firewall.OutboundSendReject {
		return
	}

	out = iputil.CreateRejectPacket(packet, out)
	if len(out) == 0 {
		return
	}

	_, err := f.queues[q].Write(out)
	if err != nil {
		f.l.Error("Failed to write to tun", "error", err)
	}
}

func (f *Interface) rejectOutside(packet []byte, ci *ConnectionState, hostinfo *HostInfo, nb, rejectBuf []byte, q int) {
	if !f.firewall.InboundSendReject {
		return
	}

	// split rejectBuf to make sure we have room to write the plaintext rejection, then encrypt it, without trampling anything
	// we can't re-use packet, if we need to send an icmp reject, it won't be long enough.
	half := len(rejectBuf) / 2
	encryptBuf := rejectBuf[0:0:half] //the first half of rejectBuf's capacity, len set to 0
	buildBuf := rejectBuf[half:]

	out := iputil.CreateRejectPacket(packet, buildBuf)
	if len(out) == 0 {
		return
	}

	if len(out) > iputil.MaxRejectPacketSize {
		if f.l.Enabled(context.Background(), slog.LevelInfo) {
			f.l.Info("rejectOutside: packet too big, not sending", "packet", packet, "outPacket", out)
		}
		return
	}

	f.sendNoMetrics(header.Message, 0, ci, hostinfo, netip.AddrPort{}, out, nb, encryptBuf, q)
}

// Handshake will attempt to initiate a tunnel with the provided vpn address. This is a no-op if the tunnel is already established or being established
// it does not check if it is within our vpn networks!
func (f *Interface) Handshake(vpnAddr netip.Addr) {
	f.handshakeManager.GetOrHandshake(vpnAddr, nil)
}

// getOrHandshakeNoRouting returns nil if the vpnAddr is not routable.
// If the 2nd return var is false then the hostinfo is not ready to be used in a tunnel
func (f *Interface) getOrHandshakeNoRouting(vpnAddr netip.Addr, cacheCallback func(*HandshakeHostInfo)) (*HostInfo, bool) {
	if f.myVpnNetworksTable.Contains(vpnAddr) {
		return f.handshakeManager.GetOrHandshake(vpnAddr, cacheCallback)
	}

	return nil, false
}

// getOrHandshakeConsiderRouting will try to find the HostInfo to handle this packet, starting a handshake if necessary.
// If the 2nd return var is false then the hostinfo is not ready to be used in a tunnel.
func (f *Interface) getOrHandshakeConsiderRouting(fwPacket *firewall.Packet, cacheCallback func(*HandshakeHostInfo)) (*HostInfo, bool) {
	destinationAddr := fwPacket.RemoteAddr

	hostinfo, ready := f.getOrHandshakeNoRouting(destinationAddr, cacheCallback)

	// Host is inside the mesh, no routing required
	if hostinfo != nil {
		return hostinfo, ready
	}

	if f.exitClient != nil {
		var gw netip.Addr
		var handled bool
		if fwPacket != nil {
			gw, handled = f.exitClient.RouteForPacket(fwPacket)
		} else {
			gw, handled = f.exitClient.RouteFor(destinationAddr)
		}
		if handled {
			if !gw.IsValid() {
				return nil, false
			}
			return f.handshakeManager.GetOrHandshake(gw, cacheCallback)
		}
	}

	gateways := f.inside.RoutesFor(destinationAddr)

	switch len(gateways) {
	case 0:
		return nil, false
	case 1:
		// Single gateway route
		return f.handshakeManager.GetOrHandshake(gateways[0].Addr(), cacheCallback)
	default:
		// Multi gateway route, perform ECMP categorization
		gatewayAddr, balancingOk := routing.BalancePacket(fwPacket, gateways)

		if !balancingOk {
			// This happens if the gateway buckets were not calculated, this _should_ never happen
			f.l.Error("Gateway buckets not calculated, fallback from ECMP to random routing. Please report this bug.")
		}

		if hostinfo, ready = f.handshakeManager.GetOrHandshake(gatewayAddr, nil); ready {
			return hostinfo, true
		}

		// Wait for the chosen gateway's handshake, as a single gateway route does. Sending the packet to another
		// gateway would split its flow once the handshake completes. Only a down gateway is passed over, see
		// ecmpGateways for the cases that still split a flow.
		// The packet is cached through GetOrHandshake so it happens under the handshake manager lock: the handshake
		// may have completed since the call above, and a packet cached after its store was sent would be lost.
		if f.handshakeManager.ecmpGateways.isUp(gatewayAddr) {
			return f.handshakeManager.GetOrHandshake(gatewayAddr, cacheCallback)
		}

		// It appears the selected gateway cannot be reached, find another gateway to fallback on.
		// The current implementation breaks ECMP but that seems better than no connectivity.
		// If ECMP is also required when a gateway is down then connectivity status
		// for each gateway needs to be kept and the weights recalculated when they go up or down.
		// This would also need to interact with unsafe_route updates through reloading the config or
		// use of the use_system_route_table option

		if f.l.Enabled(context.Background(), slog.LevelDebug) {
			f.l.Debug("Calculated gateway for ECMP not available, attempting other gateways",
				"destination", destinationAddr,
				"originalGateway", gatewayAddr,
			)
		}

		for i := range gateways {
			// Skip the gateway that failed previously
			if gateways[i].Addr() == gatewayAddr {
				continue
			}

			// We do not need the HandshakeHostInfo since we cache the packet in the originally chosen gateway
			if hostinfo, ready = f.handshakeManager.GetOrHandshake(gateways[i].Addr(), nil); ready {
				return hostinfo, true
			}
		}

		// No gateways reachable, cache the packet in the originally chosen gateway
		return f.handshakeManager.GetOrHandshake(gatewayAddr, cacheCallback)
	}

}

func (f *Interface) sendMessageNow(t header.MessageType, st header.MessageSubType, hostinfo *HostInfo, p, nb, out []byte) {
	fp := &firewall.ParsedPacket{}
	err := newPacket(p, false, fp)
	if err != nil {
		f.l.Warn("error while parsing outgoing packet for firewall check", "error", err)
		return
	}

	// check if packet is in outbound fw rules
	dropReason := f.firewall.Drop(fp.Packet, false, hostinfo, f.pki.GetCAPool(), nil)
	if dropReason != nil {
		if f.l.Enabled(context.Background(), slog.LevelDebug) {
			f.l.Debug("dropping cached packet",
				"fwPacket", fp,
				"reason", dropReason,
			)
		}
		return
	}

	if hostinfo.ConnectionState != nil && hostinfo.ConnectionState.eKey != nil {
		f.sampleTraffic(true, hostinfo, p)
	}

	f.sendNoMetrics(header.Message, st, hostinfo.ConnectionState, hostinfo, netip.AddrPort{}, p, nb, out, 0)
}

// SendMessageToVpnAddr handles real addr:port lookup and sends to the current best known address for vpnAddr.
// This function ignores myVpnNetworksTable, and will always attempt to treat the address as a vpnAddr
func (f *Interface) SendMessageToVpnAddr(t header.MessageType, st header.MessageSubType, vpnAddr netip.Addr, p, nb, out []byte) {
	hostInfo, ready := f.handshakeManager.GetOrHandshake(vpnAddr, func(hh *HandshakeHostInfo) {
		hh.cachePacket(f.l, t, st, p, f.SendMessageToHostInfo, f.cachedPacketMetrics)
	})

	if hostInfo == nil {
		if f.l.Enabled(context.Background(), slog.LevelDebug) {
			f.l.Debug("dropping SendMessageToVpnAddr, vpnAddr not in our vpn networks or in unsafe routes",
				"vpnAddr", vpnAddr,
			)
		}
		return
	}

	if !ready {
		return
	}

	f.SendMessageToHostInfo(t, st, hostInfo, p, nb, out)
}

func (f *Interface) SendMessageToHostInfo(t header.MessageType, st header.MessageSubType, hi *HostInfo, p, nb, out []byte) {
	f.send(t, st, hi.ConnectionState, hi, p, nb, out)
}

func (f *Interface) send(t header.MessageType, st header.MessageSubType, ci *ConnectionState, hostinfo *HostInfo, p, nb, out []byte) {
	f.messageMetrics.Tx(t, st, 1)
	f.sendNoMetrics(t, st, ci, hostinfo, netip.AddrPort{}, p, nb, out, 0)
}

// sendTo answers one exact address over the tunnel's current uplink so
// TryPromoteBest probes do not escape through a dead or unintended uplink 0.
func (f *Interface) sendTo(t header.MessageType, st header.MessageSubType, ci *ConnectionState, hostinfo *HostInfo, remote netip.AddrPort, p, nb, out []byte) {
	f.messageMetrics.Tx(t, st, 1)
	f.sendNoMetrics(t, st, ci, hostinfo, remote, p, nb, out, 0)
}

// SendMessageToRemote sends to remote through uplink, bypassing the tunnel's
// active remote and uplink.
func (f *Interface) SendMessageToRemote(t header.MessageType, st header.MessageSubType, hostinfo *HostInfo, remote netip.AddrPort, uplink uint8, p, nb, out []byte) {
	f.messageMetrics.Tx(t, st, 1)
	f.sendNoMetricsVia(t, st, hostinfo.ConnectionState, hostinfo, remoteVia{addr: remote, uplink: uplink}, netip.Addr{}, p, nb, out, 0)
}

// sendMessageViaRelay encrypts a packet for hostinfo and transmits it directly
// through relayHI/relay without consulting hostinfo.relayState or hostinfo's
// active remote/pin. Reports whether the relay send was handled; returns false
// before consuming a message counter if relayHI cannot currently transmit.
func (f *Interface) sendMessageViaRelay(t header.MessageType, st header.MessageSubType, hostinfo, relayHI *HostInfo, relay *Relay, p, nb, out []byte) bool {
	ci := hostinfo.ConnectionState
	if ci == nil || ci.eKey == nil || relayHI == nil || relay == nil ||
		relayHI.ConnectionState == nil || relayHI.ConnectionState.eKey == nil || !relayHI.GetRemote().IsValid() {
		return false
	}

	need := header.Len + len(p) + ci.eKey.Overhead() + header.Len + relayHI.ConnectionState.eKey.Overhead()
	if cap(out) < need {
		if l, ok := logging.RateLimited(f.l, f.txOversizeLimiter); ok {
			hostinfo.logger(l).Error("Dropping outbound packet, out buffer not large enough", "outCap", cap(out), "payloadLen", len(p), "relayed", true)
		}
		return true
	}

	f.messageMetrics.Tx(t, st, 1)

	fullOut := out
	out = out[header.Len:header.Len]

	if noiseutil.EncryptLockNeeded {
		ci.writeLock.Lock()
	}
	c, ok := ci.NextMessageCounter()
	if !ok {
		if noiseutil.EncryptLockNeeded {
			ci.writeLock.Unlock()
		}
		f.dropExhausted(hostinfo, c, "Dropping outbound packets, tunnel message counter is exhausted")
		return true
	}

	out = header.Encode(out, header.Version, t, st, hostinfo.remoteIndexId, c)
	if t != header.CloseTunnel && f.connectionManager != nil && f.connectionManager.Out(hostinfo) {
		if f.lightHouse != nil && len(hostinfo.vpnAddrs) > 0 {
			f.lightHouse.QueryServer(hostinfo.vpnAddrs[0])
		}
		if f.l.Enabled(context.Background(), slog.LevelDebug) {
			f.l.Debug("Lighthouse update triggered for punch due to rebind epoch",
				"vpnAddrs", hostinfo.vpnAddrs,
			)
		}
	}

	var err error
	out, err = ci.eKey.EncryptDanger(out, out, p, c, nb)
	if noiseutil.EncryptLockNeeded {
		ci.writeLock.Unlock()
	}
	if err != nil {
		hostinfo.logger(f.l).Error("Failed to encrypt outgoing packet",
			"error", err,
			"relay", relayHI.vpnAddrs,
			"counter", c,
		)
		return true
	}

	f.SendVia(relayHI, relay, out, nb, fullOut[:header.Len+len(out)], true, 0)
	return true
}

// dropExhausted records an exhaustion drop and logs once, on the crossing send, for a spent tunnel.
func (f *Interface) dropExhausted(hostinfo *HostInfo, c uint64, msg string) {
	f.messageMetrics.TxExhausted(1)
	if c == RejectAfterMessages {
		hostinfo.logger(f.l).Error(msg)
	}
}

func (f *Interface) prepareSendVia(via *HostInfo,
	relay *Relay,
	ad,
	nb,
	out []byte,
	nocopy bool,
) ([]byte, error) {
	if noiseutil.EncryptLockNeeded {
		// NOTE: for fips140 AESGCMTLS we need to lock because of the nonce check
		via.ConnectionState.writeLock.Lock()
	}
	c, ok := via.ConnectionState.NextMessageCounter()
	if !ok {
		if noiseutil.EncryptLockNeeded {
			via.ConnectionState.writeLock.Unlock()
		}
		f.dropExhausted(via, c, "Dropping outbound relay packets, tunnel message counter is exhausted")
		return nil, fmt.Errorf("tunnel message counter is exhausted")
	}

	out = header.Encode(out, header.Version, header.Message, header.MessageRelay, relay.RemoteIndex, c)
	f.connectionManager.OutNoRebind(via)

	// Authenticate the header and payload, but do not encrypt for this message type.
	// The payload consists of the inner, unencrypted Nebula header, as well as the end-to-end encrypted payload.
	if len(out)+len(ad)+via.ConnectionState.eKey.Overhead() > cap(out) {
		if noiseutil.EncryptLockNeeded {
			via.ConnectionState.writeLock.Unlock()
		}
		via.logger(f.l).Error("SendVia out buffer not large enough for relay",
			"outCap", cap(out),
			"payloadLen", len(ad),
			"headerLen", len(out),
			"cipherOverhead", via.ConnectionState.eKey.Overhead(),
		)
		return nil, io.ErrShortBuffer
	}

	// The header bytes are written to the 'out' slice; Grow the slice to hold the header and associated data payload.
	offset := len(out)
	out = out[:offset+len(ad)]

	// In one call path, the associated data _is_ already stored in out. In other call paths, the associated data must
	// be copied into 'out'.
	if !nocopy {
		copy(out[offset:], ad)
	}

	var err error
	out, err = via.ConnectionState.eKey.EncryptDanger(out, out, nil, c, nb)
	if noiseutil.EncryptLockNeeded {
		via.ConnectionState.writeLock.Unlock()
	}
	if err != nil {
		via.logger(f.l).Info("Failed to EncryptDanger in sendVia", "error", err)
		return nil, err
	}
	f.connectionManager.RelayUsed(relay.LocalIndex)
	return out, nil
}

// SendVia sends a payload through a Relay tunnel. No authentication or encryption is done
// to the payload for the ultimate target host, making this a useful method for sending
// handshake messages to peers through relay tunnels.
// via is the HostInfo through which the message is relayed.
// ad is the plaintext data to authenticate, but not encrypt
// nb is a buffer used to store the nonce value, re-used for performance reasons.
// out is a buffer used to store the result of the Encrypt operation
// q indicates which writer to use to send the packet.
func (f *Interface) SendVia(via *HostInfo, relay *Relay, ad, nb, out []byte, nocopy bool, q int) {
	toSend, err := f.prepareSendVia(via, relay, ad, nb, out, nocopy)
	if err != nil {
		// already logged by prepareSendVia
		return
	}

	addr, uplink := via.GetRemoteVia()
	err = f.writerFor(q, uplink).WriteTo(toSend, addr)
	if err != nil {
		f.metricTxDropped.Inc(1)
		if l, ok := logging.RateLimited(f.l, f.udpRelayTxErrLimiter); ok {
			via.logger(l).Info("Failed to WriteTo in sendVia", "error", err)
		}
	}
}

func (f *Interface) sendNoMetrics(t header.MessageType, st header.MessageSubType, ci *ConnectionState, hostinfo *HostInfo, remote netip.AddrPort, p, nb, out []byte, q int) {
	var via remoteVia
	if remote.IsValid() {
		_, up := hostinfo.GetRemoteVia()
		via = remoteVia{addr: remote, uplink: up}
	}
	f.sendNoMetricsVia(t, st, ci, hostinfo, via, hostinfo.PinnedRelay(), p, nb, out, q)
}

// sendNoMetricsVia sends a control/test packet using either an explicit direct
// remote and uplink, a forced relay (for path probing or an active pin), or
// the tunnel's default path.
func (f *Interface) sendNoMetricsVia(t header.MessageType, st header.MessageSubType, ci *ConnectionState, hostinfo *HostInfo, remote remoteVia, forceRelay netip.Addr, p, nb, out []byte, q int) {
	if ci.eKey == nil {
		return
	}
	if forceRelay.IsValid() && !hostinfo.relayState.hasRelay(forceRelay) {
		forceRelay = netip.Addr{}
	}
	useRelay := !remote.addr.IsValid() && (!hostinfo.GetRemote().IsValid() || forceRelay.IsValid())

	// The encrypt appends to out in place and a relayed packet is then wrapped in place,
	// so out has to fit the whole packet up front or the encrypt reallocates out from under SendVia.
	// We cap the MTU of tun devices and routes we create ourselves, so only a host that set a bigger MTU than we allow gets here.
	need := header.Len + len(p) + ci.eKey.Overhead()
	if useRelay {
		// The relay tunnel runs the same cipher, and adds its own header and tag
		need += header.Len + ci.eKey.Overhead()
	}
	if cap(out) < need {
		if l, ok := logging.RateLimited(f.l, f.txOversizeLimiter); ok {
			hostinfo.logger(l).Error("Dropping outbound packet, out buffer not large enough", "outCap", cap(out), "payloadLen", len(p), "relayed", useRelay)
		}
		return
	}

	fullOut := out
	if useRelay {
		// Save a header's worth of data at the front of the 'out' buffer.
		out = out[header.Len:header.Len]
	}

	if noiseutil.EncryptLockNeeded {
		// NOTE: for fips140 AESGCMTLS we need to lock because of the nonce check
		ci.writeLock.Lock()
	}
	c, ok := ci.NextMessageCounter()
	if !ok {
		if noiseutil.EncryptLockNeeded {
			ci.writeLock.Unlock()
		}
		f.dropExhausted(hostinfo, c, "Dropping outbound packets, tunnel message counter is exhausted")
		return
	}

	//l.WithField("trace", string(debug.Stack())).Error("out Header ", &Header{Version, t, st, 0, hostinfo.remoteIndexId, c}, p)
	out = header.Encode(out, header.Version, t, st, hostinfo.remoteIndexId, c)
	// A closing tunnel is torn down right after this, so skip the connection manager entirely: no point recording
	// traffic or asking the lighthouse for a punch. Otherwise, if we rebound since this tunnel last sent, ask the
	// lighthouse to get the far side punching at us again.
	if t != header.CloseTunnel && f.connectionManager.Out(hostinfo) {
		f.lightHouse.QueryServer(hostinfo.vpnAddrs[0])
		if f.l.Enabled(context.Background(), slog.LevelDebug) {
			f.l.Debug("Lighthouse update triggered for punch due to rebind epoch",
				"vpnAddrs", hostinfo.vpnAddrs,
			)
		}
	}

	var err error
	out, err = ci.eKey.EncryptDanger(out, out, p, c, nb)
	if noiseutil.EncryptLockNeeded {
		ci.writeLock.Unlock()
	}
	if err != nil {
		hostinfo.logger(f.l).Error("Failed to encrypt outgoing packet",
			"error", err,
			"udpAddr", remote.addr,
			"counter", c,
		)
		return
	}

	if remote.addr.IsValid() {
		f.writeOutgoing(hostinfo, q, remote, out)
	} else if hr, up := hostinfo.GetRemoteVia(); hr.IsValid() && !forceRelay.IsValid() {
		f.writeOutgoing(hostinfo, q, remoteVia{addr: hr, uplink: up}, out)
	} else {
		// Try to send via a relay
		if relayHostInfo, relay := f.resolveRelay(hostinfo, forceRelay); relayHostInfo != nil {
			f.SendVia(relayHostInfo, relay, out, nb, fullOut[:header.Len+len(out)], true, q)
		} else {
			// No direct remote and no relay resolved. The message counter was already
			// consumed above, so record the drop on the sending side.
			f.metricNoPathDropped.Inc(1)
		}
	}
}

// writeOutgoing writes one encrypted packet to rv through its uplink socket.
func (f *Interface) writeOutgoing(hostinfo *HostInfo, q int, rv remoteVia, out []byte) {
	if err := f.writerFor(q, rv.uplink).WriteTo(out, rv.addr); err != nil {
		if f.metricTxDropped != nil {
			f.metricTxDropped.Inc(1)
		}
		if l, ok := logging.RateLimited(f.l, f.udpTxErrLimiter); ok {
			hostinfo.logger(l).Error("Failed to write outgoing packet",
				"error", err,
				"udpAddr", rv.addr,
				"uplink", rv.uplink,
			)
		}
	}
}
