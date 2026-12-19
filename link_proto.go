package nebula

import "net/netip"

// A LinkReport must fit comfortably inside one underlay packet even when
// carried over a relay hop with a narrow path MTU (~1240 bytes). Capping
// encoded entries at 1000 bytes plus <= 64 bytes of header keeps wire size
// under ~1160 bytes.
const (
	linkReportMaxEntries = 24
	linkReportMaxBytes   = 1000
	linkReportMaxHeader  = 64
)

const (
	linkFlagAmRelay    uint32 = 1 << 0
	linkFlagChainReady uint32 = 1 << 1
	// linkFlagLowMTU marks a relay whose underlay MTU cannot carry full-MTU
	// relayed frames without fragmentation, allowing automatic detours to skip it.
	linkFlagLowMTU uint32 = 1 << 2
	// linkFlagExitNat marks a node running userspace exit NAT (exit_nat.enabled)
	// so peers can discover available exit gateways via the mesh map.
	linkFlagExitNat uint32 = 1 << 3
)

// chunkBySize splits items into non-empty runs of at most maxItems whose
// encoded size stays within maxBytes while preserving order. A single item
// larger than maxBytes gets its own run rather than being silently dropped.
func chunkBySize[T interface{ Size() int }](items []T, maxItems, maxBytes int) [][]T {
	var out [][]T
	start, bytes := 0, 0
	for i, it := range items {
		// 3 bytes cover the field tag and length prefix of a repeated field.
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

// protoAddrOrNil converts an optional netip.Addr to protobuf *Addr, keeping
// invalid addresses absent on the wire instead of encoding "::".
func protoAddrOrNil(a netip.Addr) *Addr {
	if !a.IsValid() {
		return nil
	}
	return netAddrToProtoAddr(a)
}

// protoAddrOrZero converts an optional protobuf *Addr to netip.Addr, returning
// the zero Addr when a is nil.
func protoAddrOrZero(a *Addr) netip.Addr {
	if a == nil {
		return netip.Addr{}
	}
	return protoAddrToNetAddr(a)
}
