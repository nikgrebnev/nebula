package nebula

import (
	"net/netip"
	"testing"

	"github.com/slackhq/nebula/udp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// sendRecConn is a udp.Conn that records what is written to it. Only the
// write methods are used here; the embedded nil interface panics on the rest.
type sendRecConn struct {
	udp.Conn
	name    string
	written []string
}

func (c *sendRecConn) WriteTo(b []byte, _ netip.AddrPort) error {
	c.written = append(c.written, string(b))
	return nil
}

func (c *sendRecConn) WriteBatch(bufs [][]byte, _ []netip.AddrPort) (int, error) {
	for _, b := range bufs {
		c.written = append(c.written, string(b))
	}
	return len(bufs), nil
}

func uplinkSendIface(n int) (*Interface, []*sendRecConn) {
	conns := []*sendRecConn{{name: "w0"}}
	f := &Interface{writers: []udp.Conn{conns[0]}}
	for k := 0; k < n; k++ {
		if k > 0 {
			conns = append(conns, &sendRecConn{name: "u" + string(rune('0'+k))})
		}
		f.uplinks = append(f.uplinks, UplinkConn{Conn: conns[k]})
	}
	return f, conns
}

func TestWriterFor(t *testing.T) {
	tests := []struct {
		name    string
		uplinks int
		uplink  uint8
		want    string
	}{
		{"no uplinks", 0, 0, "w0"},
		{"no uplinks, stray number", 0, 1, "w0"},
		{"uplink 0", 2, 0, "w0"},
		{"uplink 1", 2, 1, "u1"},
		{"out of range", 2, 9, "w0"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f, _ := uplinkSendIface(tt.uplinks)
			got := f.writerFor(0, tt.uplink).(*sendRecConn)
			assert.Equal(t, tt.want, got.name)
		})
	}
}

// TestSendBatchesPerUplink checks that each commit leaves through the socket
// of its own uplink and that order within one socket is kept.
func TestSendBatchesPerUplink(t *testing.T) {
	f, conns := uplinkSendIface(2)
	sb := f.newSendBatches(0, 4096)
	dst := netip.MustParseAddrPort("192.0.2.1:4242")

	for _, c := range []struct {
		p  string
		up uint8
	}{{"a0", 0}, {"b1", 1}, {"c0", 0}, {"d1", 1}, {"e9", 9}} {
		buf := sb.Reserve(len(c.p), c.up)
		copy(buf, c.p)
		sb.Commit(buf[:len(c.p)], dst, c.up)
	}
	assert.False(t, sb.Full())
	sb.Flush(f, 0)

	assert.Equal(t, []string{"a0", "c0", "e9"}, conns[0].written, "uplink 0 and the out-of-range number")
	assert.Equal(t, []string{"b1", "d1"}, conns[1].written)
}

// TestSendBatchesNoUplinksAllocs holds the data path without uplinks to what
// it was before 084: one batch on writers[q] and no allocation per packet.
func TestSendBatchesNoUplinksAllocs(t *testing.T) {
	f, _ := uplinkSendIface(0)
	// The arena holds every slot of the run; past it Reserve allocates a new buffer.
	sb := f.newSendBatches(0, 16384)
	require.Len(t, sb.b, 1)
	dst := netip.MustParseAddrPort("192.0.2.1:4242")

	// Warm the batch so the slices behind it have grown to their final size.
	sb.Commit(sb.Reserve(64, 0), dst, 0)
	sb.Flush(f, 0)

	allocs := testing.AllocsPerRun(100, func() {
		buf := sb.Reserve(64, 0)
		sb.Commit(buf, dst, 0)
		_ = sb.Full()
	})
	assert.Zero(t, allocs)
}
