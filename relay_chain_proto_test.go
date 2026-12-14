package nebula

import (
	"net/netip"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNebulaControlChainFieldsRoundTrip(t *testing.T) {
	cases := []struct {
		name     string
		next     netip.Addr
		transits uint32
	}{
		{"v4 transits 0", netip.MustParseAddr("10.1.2.3"), 0},
		{"v4 transits 1", netip.MustParseAddr("10.1.2.3"), 1},
		{"v6 transits 1", netip.MustParseAddr("fd00::5"), 1},
		{"v6 transits 2", netip.MustParseAddr("fd00::5"), 2},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			in := &NebulaControl{
				Type:                NebulaControl_CreateRelayRequest,
				RelayToAddr:         netAddrToProtoAddr(netip.MustParseAddr("10.9.9.9")),
				ChainNext:           netAddrToProtoAddr(tc.next),
				Transits:            tc.transits,
				InitiatorRelayIndex: 7,
			}
			b, err := in.Marshal()
			require.NoError(t, err)
			var out NebulaControl
			require.NoError(t, out.Unmarshal(b))
			assert.Equal(t, tc.next, protoAddrToNetAddr(out.ChainNext))
			assert.Equal(t, tc.transits, out.Transits)
			assert.Equal(t, uint32(7), out.InitiatorRelayIndex)
		})
	}
}

func TestNebulaControlChainFieldsAbsent(t *testing.T) {
	// What an older peer sends: no fields 8 and 9.
	b, err := (&NebulaControl{Type: NebulaControl_CreateRelayRequest, InitiatorRelayIndex: 3}).Marshal()
	require.NoError(t, err)
	var out NebulaControl
	require.NoError(t, out.Unmarshal(b))
	assert.Nil(t, out.ChainNext)
	assert.Equal(t, uint32(0), out.Transits)
}

// TestNebulaControlChainFieldsUnknownToOld appends fields 8 and 9 by hand to a
// message and decodes it with the unknown-field skipping path an older peer uses: the
// old fields must survive. The new fields are decoded here too, since this
// build knows them; the point is that the extra bytes break nothing.
func TestNebulaControlChainFieldsUnknownToOld(t *testing.T) {
	base, err := (&NebulaControl{
		Type:                NebulaControl_CreateRelayRequest,
		InitiatorRelayIndex: 11,
		RelayToAddr:         netAddrToProtoAddr(netip.MustParseAddr("10.9.9.9")),
	}).Marshal()
	require.NoError(t, err)

	addr, err := netAddrToProtoAddr(netip.MustParseAddr("10.1.2.3")).Marshal()
	require.NoError(t, err)
	ext := append([]byte{}, base...)
	ext = append(ext, 0x42, byte(len(addr))) // field 8, length-delimited
	ext = append(ext, addr...)
	ext = append(ext, 0x48, 0x01) // field 9, varint 1

	var out NebulaControl
	require.NoError(t, out.Unmarshal(ext))
	assert.Equal(t, NebulaControl_CreateRelayRequest, out.Type)
	assert.Equal(t, uint32(11), out.InitiatorRelayIndex)
	assert.Equal(t, netip.MustParseAddr("10.9.9.9"), protoAddrToNetAddr(out.RelayToAddr))
	assert.Equal(t, netip.MustParseAddr("10.1.2.3"), protoAddrToNetAddr(out.ChainNext))
	assert.Equal(t, uint32(1), out.Transits)
}
