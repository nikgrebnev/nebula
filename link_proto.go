package nebula

import "net/netip"

// A LinkReport must fit one underlay packet with room for a relay hop.
// 1000 bytes of entries plus at most 64 of header and the nebula/relay
// overhead stays under 1160 bytes on the wire, below the 1240 the lowmtu
// path to fi1 carries.
const (
	linkReportMaxEntries = 24
	linkReportMaxBytes   = 1000
	linkReportMaxHeader  = 64
)

const (
	linkFlagAmRelay    uint32 = 1 << 0
	linkFlagChainReady uint32 = 1 << 1
)

// chunkBySize splits items into runs of at most maxItems whose encoded
// size stays within maxBytes. Order is kept and no run is empty. An item
// that alone exceeds maxBytes gets a run of its own: a big packet is better
// than a silently lost map entry.
func chunkBySize[T interface{ Size() int }](items []T, maxItems, maxBytes int) [][]T {
	var out [][]T
	start, bytes := 0, 0
	for i, it := range items {
		// 3 covers the field number and length prefix of a repeated field.
		w := it.Size() + 3
		if i > start && (i-start >= maxItems || bytes+w > maxBytes) {
			out = append(out, items[start:i:i])
			start, bytes = i, 0
		}
		bytes += w
	}
	if start < len(items) {
		out = append(out, items[start:len(items):len(items)])
	}
	return out
}

// protoAddrOrNil is netAddrToProtoAddr for optional fields: an invalid
// address must stay absent on the wire, not become "::".
func protoAddrOrNil(a netip.Addr) *Addr {
	if !a.IsValid() {
		return nil
	}
	return netAddrToProtoAddr(a)
}

// protoAddrOrZero is protoAddrToNetAddr for optional fields: a missing
// address is "none", not a panic.
func protoAddrOrZero(a *Addr) netip.Addr {
	if a == nil {
		return netip.Addr{}
	}
	return protoAddrToNetAddr(a)
}
