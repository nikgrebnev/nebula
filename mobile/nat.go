package mobile

import "encoding/binary"

const (
	ipv4MinHeaderLen   = 20
	tcpMinHeaderLen    = 20
	udpHeaderLen       = 8
	icmpHeaderLen      = 8
	ipProtoICMPv4      = 1
	ipProtoTCP         = 6
	ipProtoUDP         = 17
	icmpTypeEchoReply  = 0
	icmpTypeDestUnr    = 3
	icmpTypeSrcQuench  = 4
	icmpTypeRedirect   = 5
	icmpTypeEchoReq    = 8
	icmpTypeTimeEx     = 11
	icmpTypeParamProb  = 12
)

// rewriteSrcIPv4 performs an in-place, zero-allocation SNAT rewrite of the
// IPv4 source address and incrementally updates IPv4, TCP, UDP, and ICMPv4
// error-quote checksums per RFC 1624.
func rewriteSrcIPv4(pkt []byte, newSrc [4]byte) bool {
	return rewriteIPv4Addr(pkt, 12, newSrc, true)
}

// rewriteDstIPv4 performs an in-place, zero-allocation DNAT rewrite of the
// IPv4 destination address and incrementally updates IPv4, TCP, UDP, and ICMPv4
// error-quote checksums per RFC 1624.
func rewriteDstIPv4(pkt []byte, newDst [4]byte) bool {
	return rewriteIPv4Addr(pkt, 16, newDst, false)
}

func rewriteIPv4Addr(pkt []byte, addrOff int, newAddr [4]byte, isSNAT bool) bool {
	if len(pkt) < ipv4MinHeaderLen || pkt[0]>>4 != 4 {
		return false
	}
	ihl := int(pkt[0]&0x0f) << 2
	if ihl < ipv4MinHeaderLen || len(pkt) < ihl {
		return false
	}

	var oldAddr [4]byte
	oldAddr[0] = pkt[addrOff]
	oldAddr[1] = pkt[addrOff+1]
	oldAddr[2] = pkt[addrOff+2]
	oldAddr[3] = pkt[addrOff+3]

	// Update outer IPv4 header checksum.
	oldIPCsum := binary.BigEndian.Uint16(pkt[10:12])
	pkt[addrOff] = newAddr[0]
	pkt[addrOff+1] = newAddr[1]
	pkt[addrOff+2] = newAddr[2]
	pkt[addrOff+3] = newAddr[3]
	newIPCsum := csumUpdate4(oldIPCsum, oldAddr, newAddr)
	binary.BigEndian.PutUint16(pkt[10:12], newIPCsum)

	// Non-zero fragments do not carry L4 headers.
	fragOffset := binary.BigEndian.Uint16(pkt[6:8]) & 0x1fff
	if fragOffset != 0 {
		return true
	}

	l4 := pkt[ihl:]
	switch pkt[9] {
	case ipProtoTCP:
		if len(l4) >= tcpMinHeaderLen {
			oldCsum := binary.BigEndian.Uint16(l4[16:18])
			newCsum := csumUpdate4(oldCsum, oldAddr, newAddr)
			binary.BigEndian.PutUint16(l4[16:18], newCsum)
		}

	case ipProtoUDP:
		if len(l4) >= udpHeaderLen {
			oldCsum := binary.BigEndian.Uint16(l4[6:8])
			if oldCsum != 0 {
				newCsum := csumUpdate4(oldCsum, oldAddr, newAddr)
				if newCsum == 0 {
					newCsum = 0xffff
				}
				binary.BigEndian.PutUint16(l4[6:8], newCsum)
			}
		}

	case ipProtoICMPv4:
		if len(l4) >= icmpHeaderLen+ipv4MinHeaderLen && isICMPErrorType(l4[0]) {
			inner := l4[icmpHeaderLen:]
			if inner[0]>>4 == 4 {
				innerIHL := int(inner[0]&0x0f) << 2
				if innerIHL >= ipv4MinHeaderLen && len(inner) >= innerIHL {
					// On DNAT (outer dst rewritten), the embedded packet's src matches old outer dst.
					// On SNAT (outer src rewritten), the embedded packet's dst matches old outer src.
					innerOff := 12
					if isSNAT {
						innerOff = 16
					}
					if inner[innerOff] == oldAddr[0] &&
						inner[innerOff+1] == oldAddr[1] &&
						inner[innerOff+2] == oldAddr[2] &&
						inner[innerOff+3] == oldAddr[3] {
						oldInnerCsum := binary.BigEndian.Uint16(inner[10:12])
						inner[innerOff] = newAddr[0]
						inner[innerOff+1] = newAddr[1]
						inner[innerOff+2] = newAddr[2]
						inner[innerOff+3] = newAddr[3]
						newInnerCsum := csumUpdate4(oldInnerCsum, oldAddr, newAddr)
						binary.BigEndian.PutUint16(inner[10:12], newInnerCsum)

						oldICMPCsum := binary.BigEndian.Uint16(l4[2:4])
						newICMPCsum := csumUpdate4(oldICMPCsum, oldAddr, newAddr)
						newICMPCsum = csumUpdate2(newICMPCsum, oldInnerCsum, newInnerCsum)

						innerFragOffset := binary.BigEndian.Uint16(inner[6:8]) & 0x1fff
						if innerFragOffset == 0 {
							innerL4 := inner[innerIHL:]
							switch inner[9] {
							case ipProtoUDP:
								if len(innerL4) >= udpHeaderLen {
									oldInnerUDPCsum := binary.BigEndian.Uint16(innerL4[6:8])
									if oldInnerUDPCsum != 0 {
										newInnerUDPCsum := csumUpdate4(oldInnerUDPCsum, oldAddr, newAddr)
										if newInnerUDPCsum == 0 {
											newInnerUDPCsum = 0xffff
										}
										binary.BigEndian.PutUint16(innerL4[6:8], newInnerUDPCsum)
										newICMPCsum = csumUpdate2(newICMPCsum, oldInnerUDPCsum, newInnerUDPCsum)
									}
								}
							case ipProtoTCP:
								if len(innerL4) >= 18 {
									oldInnerTCPCsum := binary.BigEndian.Uint16(innerL4[16:18])
									newInnerTCPCsum := csumUpdate4(oldInnerTCPCsum, oldAddr, newAddr)
									binary.BigEndian.PutUint16(innerL4[16:18], newInnerTCPCsum)
									newICMPCsum = csumUpdate2(newICMPCsum, oldInnerTCPCsum, newInnerTCPCsum)
								}
							}
						}

						binary.BigEndian.PutUint16(l4[2:4], newICMPCsum)
					}
				}
			}
		}
	}

	return true
}

func isICMPErrorType(t uint8) bool {
	switch t {
	case icmpTypeDestUnr, icmpTypeSrcQuench, icmpTypeRedirect, icmpTypeTimeEx, icmpTypeParamProb:
		return true
	default:
		return false
	}
}

// parseFlowKey extracts a canonical IPv4 flow key for TCP, UDP, and ICMPv4 Echo
// Request/Reply without allocating.
func parseFlowKey(pkt []byte, outbound bool) (proto uint8, localPort uint16, remoteIP [4]byte, remotePort uint16, ok bool) {
	if len(pkt) < ipv4MinHeaderLen || pkt[0]>>4 != 4 {
		return 0, 0, [4]byte{}, 0, false
	}
	ihl := int(pkt[0]&0x0f) << 2
	if ihl < ipv4MinHeaderLen || len(pkt) < ihl {
		return 0, 0, [4]byte{}, 0, false
	}
	if binary.BigEndian.Uint16(pkt[6:8])&0x1fff != 0 {
		return 0, 0, [4]byte{}, 0, false
	}

	proto = pkt[9]
	if outbound {
		remoteIP[0], remoteIP[1], remoteIP[2], remoteIP[3] = pkt[16], pkt[17], pkt[18], pkt[19]
	} else {
		remoteIP[0], remoteIP[1], remoteIP[2], remoteIP[3] = pkt[12], pkt[13], pkt[14], pkt[15]
	}

	l4 := pkt[ihl:]
	switch proto {
	case ipProtoTCP:
		if len(l4) < tcpMinHeaderLen {
			return 0, 0, [4]byte{}, 0, false
		}
		if outbound {
			localPort = binary.BigEndian.Uint16(l4[0:2])
			remotePort = binary.BigEndian.Uint16(l4[2:4])
		} else {
			remotePort = binary.BigEndian.Uint16(l4[0:2])
			localPort = binary.BigEndian.Uint16(l4[2:4])
		}
		return proto, localPort, remoteIP, remotePort, true

	case ipProtoUDP:
		if len(l4) < udpHeaderLen {
			return 0, 0, [4]byte{}, 0, false
		}
		if outbound {
			localPort = binary.BigEndian.Uint16(l4[0:2])
			remotePort = binary.BigEndian.Uint16(l4[2:4])
		} else {
			remotePort = binary.BigEndian.Uint16(l4[0:2])
			localPort = binary.BigEndian.Uint16(l4[2:4])
		}
		return proto, localPort, remoteIP, remotePort, true

	case ipProtoICMPv4:
		if len(l4) < icmpHeaderLen {
			return 0, 0, [4]byte{}, 0, false
		}
		if l4[0] == icmpTypeEchoReq || l4[0] == icmpTypeEchoReply {
			localPort = binary.BigEndian.Uint16(l4[4:6])
			return proto, localPort, remoteIP, 0, true
		}
		return 0, 0, [4]byte{}, 0, false

	default:
		return 0, 0, [4]byte{}, 0, false
	}
}

// csumUpdate4 incrementally updates an RFC 1071/1624 checksum when a 4-byte
// 16-bit-aligned field changes from oldVal to newVal.
func csumUpdate4(oldCsum uint16, oldVal, newVal [4]byte) uint16 {
	sum := uint32(^oldCsum)
	sum += uint32(^binary.BigEndian.Uint16(oldVal[0:2]))
	sum += uint32(^binary.BigEndian.Uint16(oldVal[2:4]))
	sum += uint32(binary.BigEndian.Uint16(newVal[0:2]))
	sum += uint32(binary.BigEndian.Uint16(newVal[2:4]))
	for sum > 0xffff {
		sum = (sum >> 16) + (sum & 0xffff)
	}
	return ^uint16(sum)
}

// csumUpdate2 incrementally updates an RFC 1071/1624 checksum when a 2-byte
// 16-bit-aligned field changes from oldVal to newVal.
func csumUpdate2(oldCsum, oldVal, newVal uint16) uint16 {
	sum := uint32(^oldCsum)
	sum += uint32(^oldVal)
	sum += uint32(newVal)
	for sum > 0xffff {
		sum = (sum >> 16) + (sum & 0xffff)
	}
	return ^uint16(sum)
}
