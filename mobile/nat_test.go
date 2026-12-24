package mobile

import (
	"encoding/binary"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func rfc1071Sum(b []byte, initSum uint32) uint16 {
	sum := initSum
	for i := 0; i+1 < len(b); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(b[i : i+2]))
	}
	if len(b)%2 == 1 {
		sum += uint32(b[len(b)-1]) << 8
	}
	for sum > 0xffff {
		sum = (sum >> 16) + (sum & 0xffff)
	}
	return ^uint16(sum)
}

func computeIPv4HeaderChecksum(pkt []byte) uint16 {
	ihl := int(pkt[0]&0x0f) << 2
	hdr := append([]byte(nil), pkt[:ihl]...)
	hdr[10], hdr[11] = 0, 0
	return rfc1071Sum(hdr, 0)
}

func computeL4Checksum(pkt []byte) uint16 {
	ihl := int(pkt[0]&0x0f) << 2
	l4 := append([]byte(nil), pkt[ihl:]...)
	proto := pkt[9]
	var csumOff int
	switch proto {
	case ipProtoTCP:
		csumOff = 16
	case ipProtoUDP:
		csumOff = 6
	default:
		return 0
	}
	l4[csumOff], l4[csumOff+1] = 0, 0
	pseudo := uint32(binary.BigEndian.Uint16(pkt[12:14])) +
		uint32(binary.BigEndian.Uint16(pkt[14:16])) +
		uint32(binary.BigEndian.Uint16(pkt[16:18])) +
		uint32(binary.BigEndian.Uint16(pkt[18:20])) +
		uint32(proto) +
		uint32(len(l4))
	sum := rfc1071Sum(l4, pseudo)
	if proto == ipProtoUDP && sum == 0 {
		sum = 0xffff
	}
	return sum
}

func computeICMPChecksum(pkt []byte) uint16 {
	ihl := int(pkt[0]&0x0f) << 2
	icmp := append([]byte(nil), pkt[ihl:]...)
	icmp[2], icmp[3] = 0, 0
	return rfc1071Sum(icmp, 0)
}

func makeIPv4Packet(src, dst [4]byte, proto uint8, options, l4 []byte) []byte {
	ihl := 20 + len(options)
	pkt := make([]byte, ihl+len(l4))
	pkt[0] = 0x40 | uint8(ihl/4)
	binary.BigEndian.PutUint16(pkt[2:4], uint16(len(pkt)))
	pkt[8] = 64
	pkt[9] = proto
	copy(pkt[12:16], src[:])
	copy(pkt[16:20], dst[:])
	copy(pkt[20:ihl], options)
	copy(pkt[ihl:], l4)
	binary.BigEndian.PutUint16(pkt[10:12], computeIPv4HeaderChecksum(pkt))
	if proto == ipProtoTCP || proto == ipProtoUDP {
		binary.BigEndian.PutUint16(pkt[ihl+map[uint8]int{ipProtoTCP: 16, ipProtoUDP: 6}[proto]:], computeL4Checksum(pkt))
	} else if proto == ipProtoICMPv4 {
		binary.BigEndian.PutUint16(pkt[ihl+2:ihl+4], computeICMPChecksum(pkt))
	}
	return pkt
}

func makeTCPPayload(srcPort, dstPort uint16, payload []byte) []byte {
	b := make([]byte, 20+len(payload))
	binary.BigEndian.PutUint16(b[0:2], srcPort)
	binary.BigEndian.PutUint16(b[2:4], dstPort)
	binary.BigEndian.PutUint32(b[4:8], 0x01020304)
	b[12] = 5 << 4
	b[13] = 0x10
	binary.BigEndian.PutUint16(b[14:16], 32768)
	copy(b[20:], payload)
	return b
}

func makeUDPPayload(srcPort, dstPort uint16, payload []byte) []byte {
	b := make([]byte, 8+len(payload))
	binary.BigEndian.PutUint16(b[0:2], srcPort)
	binary.BigEndian.PutUint16(b[2:4], dstPort)
	binary.BigEndian.PutUint16(b[4:6], uint16(len(b)))
	copy(b[8:], payload)
	return b
}

func TestRewriteIPv4_TCPAndIPOptions(t *testing.T) {
	oldSrc := [4]byte{192, 0, 2, 10}
	oldDst := [4]byte{198, 51, 100, 20}
	newSrc := [4]byte{10, 0, 0, 42}
	newDst := [4]byte{10, 0, 0, 99}

	opts := []byte{1, 1, 1, 1, 1, 1, 1, 1} // 8 bytes of NOP options -> IHL=28
	pkt := makeIPv4Packet(oldSrc, oldDst, ipProtoTCP, opts, makeTCPPayload(51234, 443, []byte("hello-tcp")))

	require.True(t, rewriteSrcIPv4(pkt, newSrc))
	assert.Equal(t, newSrc[:], pkt[12:16])
	assert.Equal(t, computeIPv4HeaderChecksum(pkt), binary.BigEndian.Uint16(pkt[10:12]))
	assert.Equal(t, computeL4Checksum(pkt), binary.BigEndian.Uint16(pkt[28+16:28+18]))

	require.True(t, rewriteDstIPv4(pkt, newDst))
	assert.Equal(t, newDst[:], pkt[16:20])
	assert.Equal(t, computeIPv4HeaderChecksum(pkt), binary.BigEndian.Uint16(pkt[10:12]))
	assert.Equal(t, computeL4Checksum(pkt), binary.BigEndian.Uint16(pkt[28+16:28+18]))
}

func TestRewriteIPv4_UDPChecksumsAndZeroWrap(t *testing.T) {
	src := [4]byte{192, 0, 2, 5}
	dst := [4]byte{198, 51, 100, 5}
	newSrc := [4]byte{10, 1, 2, 3}

	// 1. Standard non-zero UDP checksum
	pkt := makeIPv4Packet(src, dst, ipProtoUDP, nil, makeUDPPayload(10000, 53, []byte("dnsq")))
	require.NotZero(t, binary.BigEndian.Uint16(pkt[26:28]))
	require.True(t, rewriteSrcIPv4(pkt, newSrc))
	assert.Equal(t, computeIPv4HeaderChecksum(pkt), binary.BigEndian.Uint16(pkt[10:12]))
	assert.Equal(t, computeL4Checksum(pkt), binary.BigEndian.Uint16(pkt[26:28]))

	// 2. UDP checksum == 0x0000 ("no checksum") must remain 0x0000
	noCsumPkt := makeIPv4Packet(src, dst, ipProtoUDP, nil, makeUDPPayload(10001, 53, []byte("nocsum")))
	noCsumPkt[26], noCsumPkt[27] = 0, 0
	require.True(t, rewriteSrcIPv4(noCsumPkt, newSrc))
	assert.Equal(t, computeIPv4HeaderChecksum(noCsumPkt), binary.BigEndian.Uint16(noCsumPkt[10:12]))
	assert.Equal(t, uint16(0), binary.BigEndian.Uint16(noCsumPkt[26:28]))

	// 3. Computed UDP checksum wrapping to 0x0000 must become 0xFFFF per RFC 768
	// Construct a packet whose updated checksum after rewriting src will be 0xFFFF.
	wrapPkt := makeIPv4Packet(src, dst, ipProtoUDP, nil, makeUDPPayload(10002, 53, []byte{0, 0}))
	// Adjust payload[0:2] so that with newSrc, the full 1's complement sum is 0xFFFF (RFC 768 writes 0xFFFF).
	targetSrc := [4]byte{10, 20, 30, 40}
	probe := makeIPv4Packet(targetSrc, dst, ipProtoUDP, nil, makeUDPPayload(10002, 53, []byte{0, 0}))
	rawSumWithoutPayload := binary.BigEndian.Uint16(probe[26:28])
	// Adding rawSumWithoutPayload into payload makes sum = 0xFFFF -> checksum 0x0000 -> 0xFFFF.
	adj := makeUDPPayload(10002, 53, []byte{byte(rawSumWithoutPayload >> 8), byte(rawSumWithoutPayload)})
	wrapPkt = makeIPv4Packet(src, dst, ipProtoUDP, nil, adj)
	require.True(t, rewriteSrcIPv4(wrapPkt, targetSrc))
	assert.Equal(t, uint16(0xffff), binary.BigEndian.Uint16(wrapPkt[26:28]))
	assert.Equal(t, computeL4Checksum(wrapPkt), binary.BigEndian.Uint16(wrapPkt[26:28]))
}

func TestRewriteIPv4_ICMPEchoAndErrorEmbeddedIPv4(t *testing.T) {
	clientTun := [4]byte{10, 0, 0, 2}
	clientVPN := [4]byte{10, 99, 0, 2}
	remote := [4]byte{203, 0, 113, 50}

	// ICMP Echo Request: outer IP csum updated, ICMP csum untouched.
	echo := make([]byte, 8+4)
	echo[0] = icmpTypeEchoReq
	binary.BigEndian.PutUint16(echo[4:6], 0x1234)
	binary.BigEndian.PutUint16(echo[6:8], 1)
	copy(echo[8:], "abcd")
	echoPkt := makeIPv4Packet(clientTun, remote, ipProtoICMPv4, nil, echo)
	origICMPCsum := binary.BigEndian.Uint16(echoPkt[22:24])
	require.True(t, rewriteSrcIPv4(echoPkt, clientVPN))
	assert.Equal(t, computeIPv4HeaderChecksum(echoPkt), binary.BigEndian.Uint16(echoPkt[10:12]))
	assert.Equal(t, origICMPCsum, binary.BigEndian.Uint16(echoPkt[22:24]))

	// ICMP Type 3 Code 4 (Frag Needed) with embedded inner IPv4 header.
	// Inbound DNAT case: outer src=remote, outer dst=clientVPN -> clientTun.
	// Embedded inner packet had src=clientVPN -> must become clientTun.
	innerPkt := makeIPv4Packet(clientVPN, remote, ipProtoUDP, nil, makeUDPPayload(5000, 443, []byte("xy")))
	icmpErr := make([]byte, 8+28) // 8-byte ICMP + 20-byte inner IPv4 + 8-byte UDP
	icmpErr[0] = icmpTypeDestUnr
	icmpErr[1] = 4 // Frag Needed
	binary.BigEndian.PutUint16(icmpErr[6:8], 1280)
	copy(icmpErr[8:], innerPkt[:28])

	outerErr := makeIPv4Packet(remote, clientVPN, ipProtoICMPv4, nil, icmpErr)
	require.True(t, rewriteDstIPv4(outerErr, clientTun))
	assert.Equal(t, clientTun[:], outerErr[16:20])
	assert.Equal(t, computeIPv4HeaderChecksum(outerErr), binary.BigEndian.Uint16(outerErr[10:12]))

	embedded := outerErr[28:]
	assert.Equal(t, clientTun[:], embedded[12:16])
	assert.Equal(t, computeIPv4HeaderChecksum(embedded), binary.BigEndian.Uint16(embedded[10:12]))
	// Verify quoted inner UDP checksum was also rewritten to match full inner packet.
	fullInnerDNAT := append(append([]byte(nil), embedded...), innerPkt[28:]...)
	assert.Equal(t, computeL4Checksum(fullInnerDNAT), binary.BigEndian.Uint16(embedded[26:28]))
	assert.Equal(t, computeICMPChecksum(outerErr), binary.BigEndian.Uint16(outerErr[22:24]))

	// Outbound SNAT case: outer src=clientTun -> clientVPN, outer dst=remote.
	// Embedded inner packet had dst=clientTun -> must become clientVPN.
	innerSNAT := makeIPv4Packet(remote, clientTun, ipProtoUDP, nil, makeUDPPayload(443, 5000, []byte("xy")))
	icmpErrSNAT := make([]byte, 8+28)
	icmpErrSNAT[0] = icmpTypeTimeEx
	copy(icmpErrSNAT[8:], innerSNAT[:28])
	outerSNAT := makeIPv4Packet(clientTun, remote, ipProtoICMPv4, nil, icmpErrSNAT)

	require.True(t, rewriteSrcIPv4(outerSNAT, clientVPN))
	assert.Equal(t, clientVPN[:], outerSNAT[12:16])
	assert.Equal(t, computeIPv4HeaderChecksum(outerSNAT), binary.BigEndian.Uint16(outerSNAT[10:12]))
	embeddedSNAT := outerSNAT[28:]
	assert.Equal(t, clientVPN[:], embeddedSNAT[16:20])
	assert.Equal(t, computeIPv4HeaderChecksum(embeddedSNAT), binary.BigEndian.Uint16(embeddedSNAT[10:12]))
	fullInnerSNAT := append(append([]byte(nil), embeddedSNAT...), innerSNAT[28:]...)
	assert.Equal(t, computeL4Checksum(fullInnerSNAT), binary.BigEndian.Uint16(embeddedSNAT[26:28]))
	assert.Equal(t, computeICMPChecksum(outerSNAT), binary.BigEndian.Uint16(outerSNAT[22:24]))
}

func TestRewriteIPv4_ICMPErrorInnerL4Checksums(t *testing.T) {
	clientTun := [4]byte{10, 0, 0, 2}
	clientVPN := [4]byte{10, 99, 0, 2}
	remote := [4]byte{203, 0, 113, 50}

	// 1. Full inner UDP quoted (with 0x0000 -> 0xFFFF wrap)
	probe := makeIPv4Packet(clientTun, remote, ipProtoUDP, nil, makeUDPPayload(10002, 53, []byte{0, 0}))
	rawProbeSum := binary.BigEndian.Uint16(probe[26:28])
	innerUDPWrap := makeIPv4Packet(clientVPN, remote, ipProtoUDP, nil, makeUDPPayload(10002, 53, []byte{byte(rawProbeSum >> 8), byte(rawProbeSum)}))
	icmpUDPWrap := append(make([]byte, 8), innerUDPWrap...)
	icmpUDPWrap[0] = icmpTypeDestUnr
	icmpUDPWrap[1] = 4
	outerUDPWrap := makeIPv4Packet(remote, clientVPN, ipProtoICMPv4, nil, icmpUDPWrap)
	require.True(t, rewriteDstIPv4(outerUDPWrap, clientTun))
	embUDPWrap := outerUDPWrap[28:]
	assert.Equal(t, uint16(0xffff), binary.BigEndian.Uint16(embUDPWrap[26:28]))
	assert.Equal(t, computeL4Checksum(embUDPWrap), binary.BigEndian.Uint16(embUDPWrap[26:28]))
	assert.Equal(t, computeICMPChecksum(outerUDPWrap), binary.BigEndian.Uint16(outerUDPWrap[22:24]))

	// 2. Quoted UDP with checksum == 0x0000 stays 0x0000
	innerUDPZero := makeIPv4Packet(clientVPN, remote, ipProtoUDP, nil, makeUDPPayload(10003, 53, []byte("zz")))
	innerUDPZero[26], innerUDPZero[27] = 0, 0
	icmpUDPZero := append(make([]byte, 8), innerUDPZero...)
	icmpUDPZero[0] = icmpTypeDestUnr
	outerUDPZero := makeIPv4Packet(remote, clientVPN, ipProtoICMPv4, nil, icmpUDPZero)
	require.True(t, rewriteDstIPv4(outerUDPZero, clientTun))
	assert.Equal(t, uint16(0), binary.BigEndian.Uint16(outerUDPZero[28+26:28+28]))
	assert.Equal(t, computeICMPChecksum(outerUDPZero), binary.BigEndian.Uint16(outerUDPZero[22:24]))

	// 3. Quoted TCP with >= 18 L4 bytes updates inner TCP checksum and propagates to ICMP checksum
	innerTCPFull := makeIPv4Packet(clientVPN, remote, ipProtoTCP, nil, makeTCPPayload(51234, 443, []byte("tcp-err")))
	icmpTCPFull := append(make([]byte, 8), innerTCPFull...)
	icmpTCPFull[0] = icmpTypeDestUnr
	icmpTCPFull[1] = 4
	outerTCPFull := makeIPv4Packet(remote, clientVPN, ipProtoICMPv4, nil, icmpTCPFull)
	require.True(t, rewriteDstIPv4(outerTCPFull, clientTun))
	embTCPFull := outerTCPFull[28:]
	assert.Equal(t, computeIPv4HeaderChecksum(embTCPFull), binary.BigEndian.Uint16(embTCPFull[10:12]))
	assert.Equal(t, computeL4Checksum(embTCPFull), binary.BigEndian.Uint16(embTCPFull[20+16:20+18]))
	assert.Equal(t, computeICMPChecksum(outerTCPFull), binary.BigEndian.Uint16(outerTCPFull[22:24]))

	// 4. Quoted TCP with only 8 L4 bytes (< 18) leaves L4 untouched and keeps ICMP checksum valid
	icmpTCP8 := make([]byte, 8+28)
	icmpTCP8[0] = icmpTypeDestUnr
	copy(icmpTCP8[8:], innerTCPFull[:28])
	origTCP8 := append([]byte(nil), icmpTCP8[8+20:]...)
	outerTCP8 := makeIPv4Packet(remote, clientVPN, ipProtoICMPv4, nil, icmpTCP8)
	require.True(t, rewriteDstIPv4(outerTCP8, clientTun))
	assert.Equal(t, origTCP8, outerTCP8[28+20:])
	assert.Equal(t, computeICMPChecksum(outerTCP8), binary.BigEndian.Uint16(outerTCP8[22:24]))

	// 5. Quoted non-zero IPv4 fragment leaves inner L4 untouched
	innerFrag := makeIPv4Packet(clientVPN, remote, ipProtoUDP, nil, makeUDPPayload(10004, 53, []byte("frag")))
	binary.BigEndian.PutUint16(innerFrag[6:8], 0x0010)
	binary.BigEndian.PutUint16(innerFrag[10:12], computeIPv4HeaderChecksum(innerFrag))
	origFragL4 := append([]byte(nil), innerFrag[20:]...)
	icmpFrag := append(make([]byte, 8), innerFrag...)
	icmpFrag[0] = icmpTypeTimeEx
	outerFrag := makeIPv4Packet(remote, clientVPN, ipProtoICMPv4, nil, icmpFrag)
	require.True(t, rewriteDstIPv4(outerFrag, clientTun))
	assert.Equal(t, origFragL4, outerFrag[28+20:])
	assert.Equal(t, computeICMPChecksum(outerFrag), binary.BigEndian.Uint16(outerFrag[22:24]))
}

func TestRewriteIPv4_FragmentsAndInvalidPackets(t *testing.T) {
	// Non-zero fragment: IP header checksum updated, L4 bytes untouched.
	src := [4]byte{192, 0, 2, 1}
	dst := [4]byte{198, 51, 100, 1}
	frag := makeIPv4Packet(src, dst, ipProtoTCP, nil, makeTCPPayload(1234, 80, nil))
	binary.BigEndian.PutUint16(frag[6:8], 0x0010) // fragOffset > 0
	binary.BigEndian.PutUint16(frag[10:12], computeIPv4HeaderChecksum(frag))
	origL4 := append([]byte(nil), frag[20:]...)
	require.True(t, rewriteSrcIPv4(frag, [4]byte{10, 0, 0, 1}))
	assert.Equal(t, computeIPv4HeaderChecksum(frag), binary.BigEndian.Uint16(frag[10:12]))
	assert.Equal(t, origL4, frag[20:])

	// Truncated, bad IHL, IPv6 -> false
	assert.False(t, rewriteSrcIPv4(nil, src))
	assert.False(t, rewriteSrcIPv4(make([]byte, 19), src))
	assert.False(t, rewriteDstIPv4([]byte{0x60, 0, 0, 0, 0, 0, 6, 64, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}, dst))
	badIHL := make([]byte, 20)
	badIHL[0] = 0x44 // IHL=4 (<5)
	assert.False(t, rewriteSrcIPv4(badIHL, src))
	optIHL := make([]byte, 24)
	optIHL[0] = 0x47 // IHL=7 (28 bytes) > len(optIHL)
	assert.False(t, rewriteDstIPv4(optIHL, dst))
}

func TestParseFlowKey_ProtocolsAndDirections(t *testing.T) {
	src := [4]byte{10, 0, 0, 2}
	dst := [4]byte{203, 0, 113, 9}

	tcpPkt := makeIPv4Packet(src, dst, ipProtoTCP, nil, makeTCPPayload(50001, 443, nil))
	proto, lp, rip, rp, ok := parseFlowKey(tcpPkt, true)
	require.True(t, ok)
	assert.Equal(t, uint8(ipProtoTCP), proto)
	assert.Equal(t, uint16(50001), lp)
	assert.Equal(t, dst, rip)
	assert.Equal(t, uint16(443), rp)

	proto, lp, rip, rp, ok = parseFlowKey(tcpPkt, false)
	require.True(t, ok)
	assert.Equal(t, uint8(ipProtoTCP), proto)
	assert.Equal(t, uint16(443), lp)
	assert.Equal(t, src, rip)
	assert.Equal(t, uint16(50001), rp)

	udpPkt := makeIPv4Packet(src, dst, ipProtoUDP, nil, makeUDPPayload(40000, 53, []byte("q")))
	proto, lp, rip, rp, ok = parseFlowKey(udpPkt, true)
	require.True(t, ok)
	assert.Equal(t, uint8(ipProtoUDP), proto)
	assert.Equal(t, uint16(40000), lp)
	assert.Equal(t, dst, rip)
	assert.Equal(t, uint16(53), rp)

	echo := make([]byte, 8)
	echo[0] = icmpTypeEchoReq
	binary.BigEndian.PutUint16(echo[4:6], 0xbeef)
	icmpPkt := makeIPv4Packet(src, dst, ipProtoICMPv4, nil, echo)
	proto, lp, rip, rp, ok = parseFlowKey(icmpPkt, true)
	require.True(t, ok)
	assert.Equal(t, uint8(ipProtoICMPv4), proto)
	assert.Equal(t, uint16(0xbeef), lp)
	assert.Equal(t, dst, rip)
	assert.Equal(t, uint16(0), rp)

	echo[0] = icmpTypeEchoReply
	icmpReply := makeIPv4Packet(dst, src, ipProtoICMPv4, nil, echo)
	proto, lp, rip, rp, ok = parseFlowKey(icmpReply, false)
	require.True(t, ok)
	assert.Equal(t, uint8(ipProtoICMPv4), proto)
	assert.Equal(t, uint16(0xbeef), lp)
	assert.Equal(t, dst, rip)
	assert.Equal(t, uint16(0), rp)

	// Non-echo ICMP, fragments, truncated, IPv6 -> false
	icmpErr := make([]byte, 8)
	icmpErr[0] = icmpTypeDestUnr
	_, _, _, _, ok = parseFlowKey(makeIPv4Packet(src, dst, ipProtoICMPv4, nil, icmpErr), true)
	assert.False(t, ok)

	frag := append([]byte(nil), tcpPkt...)
	binary.BigEndian.PutUint16(frag[6:8], 0x0001)
	_, _, _, _, ok = parseFlowKey(frag, true)
	assert.False(t, ok)

	_, _, _, _, ok = parseFlowKey(tcpPkt[:24], true)
	assert.False(t, ok)
	_, _, _, _, ok = parseFlowKey(make([]byte, 40), true)
	assert.False(t, ok)
}

func TestNAT_ZeroAllocations(t *testing.T) {
	src := [4]byte{10, 0, 0, 2}
	dst := [4]byte{203, 0, 113, 9}
	newSrc := [4]byte{10, 99, 0, 2}
	newDst := [4]byte{198, 51, 100, 1}
	pkt := makeIPv4Packet(src, dst, ipProtoTCP, nil, makeTCPPayload(50001, 443, []byte("payload")))

	assert.Zero(t, testing.AllocsPerRun(100, func() {
		rewriteSrcIPv4(pkt, newSrc)
	}))
	assert.Zero(t, testing.AllocsPerRun(100, func() {
		rewriteDstIPv4(pkt, newDst)
	}))
	assert.Zero(t, testing.AllocsPerRun(100, func() {
		parseFlowKey(pkt, true)
	}))
}
