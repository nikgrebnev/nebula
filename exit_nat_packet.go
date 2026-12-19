package nebula

import (
	"encoding/binary"

	"github.com/slackhq/nebula/iputil"
	"github.com/slackhq/nebula/overlay/checksum"
)

const (
	tcpFlagSYN           = 0x02
	tcpOptEOL            = 0
	tcpOptNOP            = 1
	tcpOptMSS            = 2
	tcpOptMSSLen         = 4
	exitNatTCPMinHdrLen  = 20
	exitNatIPv4MinHdrLen = 20
	exitNatIPv6HdrLen    = 40
	exitNatICMPHdrLen    = 8
)

// clampTCPMSS lowers the TCP MSS option in place on an IPv4 or IPv6 SYN or
// SYN-ACK packet when its advertised MSS exceeds peerMTU - ipHdrLen - 20, and
// recomputes the TCP checksum. Returning true indicates the packet was modified.
func clampTCPMSS(pkt []byte, peerMTU int) bool {
	ipHdrLen, end, ok := locateTCPExtent(pkt)
	if !ok {
		return false
	}
	maxMSS := peerMTU - ipHdrLen - exitNatTCPMinHdrLen
	if maxMSS <= 0 || maxMSS > 0xffff {
		return false
	}
	tcpHdr := pkt[ipHdrLen:end]
	if !clampTCPHeaderMSS(tcpHdr, uint16(maxMSS)) {
		return false
	}
	iputil.SetTransportChecksum(pkt[:end])
	return true
}

func locateTCPExtent(pkt []byte) (ipHdrLen, end int, ok bool) {
	if len(pkt) < 1 {
		return 0, 0, false
	}
	switch pkt[0] >> 4 {
	case 4:
		if len(pkt) < exitNatIPv4MinHdrLen {
			return 0, 0, false
		}
		ihl := int(pkt[0]&0x0f) << 2
		total := int(binary.BigEndian.Uint16(pkt[2:4]))
		if ihl < exitNatIPv4MinHdrLen || total < ihl+exitNatTCPMinHdrLen || total > len(pkt) {
			return 0, 0, false
		}
		// Skip fragments and non-TCP packets.
		if binary.BigEndian.Uint16(pkt[6:8])&0x3fff != 0 || pkt[9] != iputil.IPProtocolTCP {
			return 0, 0, false
		}
		return ihl, total, true

	case 6:
		if len(pkt) < exitNatIPv6HdrLen {
			return 0, 0, false
		}
		total := exitNatIPv6HdrLen + int(binary.BigEndian.Uint16(pkt[4:6]))
		if total > len(pkt) {
			return 0, 0, false
		}
		proto, off, _, anyFrag, err := iputil.IPv6FindUpperProtocol(pkt[:total])
		if err != nil || anyFrag || proto != iputil.IPProtocolTCP || off+exitNatTCPMinHdrLen > total {
			return 0, 0, false
		}
		return off, total, true

	default:
		return 0, 0, false
	}
}

func clampTCPHeaderMSS(tcpHdr []byte, maxMSS uint16) bool {
	if len(tcpHdr) < exitNatTCPMinHdrLen || tcpHdr[13]&tcpFlagSYN == 0 {
		return false
	}
	dataOff := int(tcpHdr[12]>>4) << 2
	if dataOff <= exitNatTCPMinHdrLen || dataOff > len(tcpHdr) {
		return false
	}
	opts := tcpHdr[exitNatTCPMinHdrLen:dataOff]
	for i := 0; i < len(opts); {
		kind := opts[i]
		if kind == tcpOptEOL {
			break
		}
		if kind == tcpOptNOP {
			i++
			continue
		}
		if i+1 >= len(opts) {
			break
		}
		optLen := int(opts[i+1])
		if optLen < 2 || i+optLen > len(opts) {
			break
		}
		if kind == tcpOptMSS && optLen == tcpOptMSSLen {
			cur := binary.BigEndian.Uint16(opts[i+2 : i+4])
			if cur <= maxMSS {
				return false
			}
			binary.BigEndian.PutUint16(opts[i+2:i+4], maxMSS)
			return true
		}
		i += optLen
	}
	return false
}

// fragmentIPv4 splits an IPv4 packet exceeding mtu into valid <= mtu fragments
// when DF is clear. Returns ok=false when DF is set or the header is malformed.
func fragmentIPv4(pkt []byte, mtu int) ([][]byte, bool) {
	if len(pkt) < exitNatIPv4MinHdrLen || pkt[0]>>4 != 4 {
		return nil, false
	}
	ihl := int(pkt[0]&0x0f) << 2
	total := int(binary.BigEndian.Uint16(pkt[2:4]))
	if ihl < exitNatIPv4MinHdrLen || total < ihl || total > len(pkt) {
		return nil, false
	}
	flagsFrag := binary.BigEndian.Uint16(pkt[6:8])
	if flagsFrag&0x4000 != 0 { // DF bit set
		return nil, false
	}
	origMF := flagsFrag&0x2000 != 0
	baseOff := int(flagsFrag & 0x1fff) // in 8-byte units

	firstMax := ((mtu - ihl) / 8) * 8
	subHdr := buildSubFragmentIPv4Header(pkt[:ihl])
	subMax := ((mtu - len(subHdr)) / 8) * 8
	if firstMax < 8 || subMax < 8 {
		return nil, false
	}

	payload := pkt[ihl:total]
	var frags [][]byte
	for off := 0; off < len(payload); {
		hdr := subHdr
		maxChunk := subMax
		if off == 0 {
			hdr = pkt[:ihl]
			maxChunk = firstMax
		}
		chunk := min(maxChunk, len(payload)-off)
		more := off+chunk < len(payload) || origMF
		frags = append(frags, buildIPv4Fragment(hdr, payload[off:off+chunk], baseOff+off/8, more))
		off += chunk
	}
	return frags, len(frags) > 0
}

// buildSubFragmentIPv4Header keeps the base 20-byte IPv4 header plus only those
// IP options whose copied flag (0x80) is set, per RFC 791 section 3.1.
func buildSubFragmentIPv4Header(hdr []byte) []byte {
	if len(hdr) == exitNatIPv4MinHdrLen {
		return hdr
	}
	out := make([]byte, exitNatIPv4MinHdrLen, len(hdr))
	copy(out, hdr[:exitNatIPv4MinHdrLen])
	opts := hdr[exitNatIPv4MinHdrLen:]
	for i := 0; i < len(opts); {
		opt := opts[i]
		if opt == 0 {
			break
		}
		if opt == 1 {
			i++
			continue
		}
		if i+1 >= len(opts) {
			break
		}
		optLen := int(opts[i+1])
		if optLen < 2 || i+optLen > len(opts) {
			break
		}
		if opt&0x80 != 0 {
			out = append(out, opts[i:i+optLen]...)
		}
		i += optLen
	}
	for len(out)%4 != 0 {
		out = append(out, 0)
	}
	out[0] = (out[0] & 0xf0) | byte(len(out)/4)
	return out
}

func buildIPv4Fragment(hdr, payload []byte, fragOffUnits int, more bool) []byte {
	frag := make([]byte, len(hdr)+len(payload))
	copy(frag, hdr)
	copy(frag[len(hdr):], payload)
	binary.BigEndian.PutUint16(frag[2:4], uint16(len(frag)))
	ff := uint16(fragOffUnits & 0x1fff)
	if more {
		ff |= 0x2000
	}
	binary.BigEndian.PutUint16(frag[6:8], ff)
	setIPv4HeaderChecksum(frag[:len(hdr)])
	return frag
}

func setIPv4HeaderChecksum(hdr []byte) {
	hdr[10], hdr[11] = 0, 0
	sum := ^checksum.Checksum(hdr, 0)
	binary.BigEndian.PutUint16(hdr[10:12], sum)
}

// buildICMPv4FragNeeded builds an ICMPv4 Type 3 Code 4 (Fragmentation Needed)
// packet carrying nextHopMTU for an oversized DF=1 IPv4 packet so gVisor can
// lower its path MTU. Returns nil for ICMP packets or malformed headers.
func buildICMPv4FragNeeded(orig []byte, nextHopMTU int) []byte {
	if len(orig) < exitNatIPv4MinHdrLen || orig[0]>>4 != 4 || nextHopMTU <= 0 || nextHopMTU > 0xffff {
		return nil
	}
	if orig[9] == iputil.IPProtocolICMP {
		return nil
	}
	ihl := int(orig[0]&0x0f) << 2
	if ihl < exitNatIPv4MinHdrLen || ihl > len(orig) {
		return nil
	}
	quoteLen := min(ihl+8, len(orig))
	totalLen := exitNatIPv4MinHdrLen + exitNatICMPHdrLen + quoteLen
	pkt := make([]byte, totalLen)
	pkt[0] = 0x45
	binary.BigEndian.PutUint16(pkt[2:4], uint16(totalLen))
	pkt[8] = 64
	pkt[9] = iputil.IPProtocolICMP
	// Address reply back to orig.Src using orig.Dst as the reporting hop.
	copy(pkt[12:16], orig[16:20])
	copy(pkt[16:20], orig[12:16])
	setIPv4HeaderChecksum(pkt[:exitNatIPv4MinHdrLen])

	icmpMsg := pkt[exitNatIPv4MinHdrLen:]
	icmpMsg[0] = 3 // Destination Unreachable
	icmpMsg[1] = 4 // Fragmentation Needed and DF Set
	binary.BigEndian.PutUint16(icmpMsg[6:8], uint16(nextHopMTU))
	copy(icmpMsg[exitNatICMPHdrLen:], orig[:quoteLen])
	binary.BigEndian.PutUint16(icmpMsg[2:4], ^checksum.Checksum(icmpMsg, 0))
	return pkt
}

// buildICMPv6PacketTooBig builds an RFC 4443 Type 2 Code 0 (Packet Too Big)
// message with a valid IPv6 pseudo-header checksum, quoting as much of origPkt
// as fits in the 1280-byte IPv6 minimum MTU so gVisor lowers its IPv6 path MTU.
func buildICMPv6PacketTooBig(origPkt []byte, mtu uint32) []byte {
	if len(origPkt) < exitNatIPv6HdrLen || origPkt[0]>>4 != 6 || mtu < exitNatMinIPv6MTU {
		return nil
	}
	// RFC 4443 Section 2.4(e.1): never send an ICMPv6 error for an ICMPv6 error (type < 128).
	if proto, off, _, _, err := iputil.IPv6FindUpperProtocol(origPkt); err == nil &&
		proto == iputil.IPProtocolICMPv6 && off < len(origPkt) && origPkt[off] < 128 {
		return nil
	}
	if origPkt[6] == iputil.IPProtocolICMPv6 && len(origPkt) > exitNatIPv6HdrLen && origPkt[exitNatIPv6HdrLen] < 128 {
		return nil
	}

	maxQuote := exitNatMinIPv6MTU - exitNatIPv6HdrLen - exitNatICMPHdrLen
	quoteLen := min(len(origPkt), maxQuote)
	payloadLen := exitNatICMPHdrLen + quoteLen
	pkt := make([]byte, exitNatIPv6HdrLen+payloadLen)

	pkt[0] = 0x60
	binary.BigEndian.PutUint16(pkt[4:6], uint16(payloadLen))
	pkt[6] = iputil.IPProtocolICMPv6
	pkt[7] = 64
	// Address reply back to origPkt.Src using origPkt.Dst as the reporting hop.
	copy(pkt[8:24], origPkt[24:40])
	copy(pkt[24:40], origPkt[8:24])

	icmpMsg := pkt[exitNatIPv6HdrLen:]
	icmpMsg[0] = 2 // Packet Too Big
	icmpMsg[1] = 0 // Code 0
	binary.BigEndian.PutUint32(icmpMsg[4:8], mtu)
	copy(icmpMsg[exitNatICMPHdrLen:], origPkt[:quoteLen])

	var pseudo [40]byte
	copy(pseudo[0:16], pkt[8:24])
	copy(pseudo[16:32], pkt[24:40])
	binary.BigEndian.PutUint32(pseudo[32:36], uint32(payloadLen))
	pseudo[39] = iputil.IPProtocolICMPv6
	sum := checksum.Checksum(pseudo[:], 0)
	sum = checksum.Checksum(icmpMsg, sum)
	binary.BigEndian.PutUint16(icmpMsg[2:4], ^sum)
	return pkt
}

// buildICMPv4EchoReply constructs a complete IPv4 + ICMPv4 Echo Reply packet
// swapping src/dst from req and preserving the peer's original echo ID/Seq.
func buildICMPv4EchoReply(req, payload []byte, id, seq uint16) []byte {
	if len(req) < exitNatIPv4MinHdrLen || req[0]>>4 != 4 {
		return nil
	}
	totalLen := exitNatIPv4MinHdrLen + exitNatICMPHdrLen + len(payload)
	if totalLen > 0xffff {
		return nil
	}
	pkt := make([]byte, totalLen)
	pkt[0] = 0x45
	binary.BigEndian.PutUint16(pkt[2:4], uint16(totalLen))
	pkt[8] = 64
	pkt[9] = iputil.IPProtocolICMP
	copy(pkt[12:16], req[16:20])
	copy(pkt[16:20], req[12:16])
	setIPv4HeaderChecksum(pkt[:exitNatIPv4MinHdrLen])

	icmpMsg := pkt[exitNatIPv4MinHdrLen:]
	icmpMsg[0] = 0 // Echo Reply
	icmpMsg[1] = 0
	binary.BigEndian.PutUint16(icmpMsg[4:6], id)
	binary.BigEndian.PutUint16(icmpMsg[6:8], seq)
	copy(icmpMsg[exitNatICMPHdrLen:], payload)
	binary.BigEndian.PutUint16(icmpMsg[2:4], ^checksum.Checksum(icmpMsg, 0))
	return pkt
}
