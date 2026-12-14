package nebula

import (
	"net/netip"

	"github.com/rcrowley/go-metrics"
	"github.com/slackhq/nebula/overlay/batch"
	"github.com/slackhq/nebula/udp"
)

// writerFor returns the socket a send to a peer on uplink leaves through.
// With listen.uplinks routines is 1, so q is always 0 and only uplink picks
// the socket; without uplinks it is writers[q] as before.
func (f *Interface) writerFor(q int, uplink uint8) udp.Conn {
	if uplink == 0 || len(f.uplinks) == 0 {
		return f.writers[q]
	}
	if int(uplink) < len(f.uplinks) {
		return f.uplinks[uplink].Conn
	}
	// Defensive fallback: uplinks are fixed at start, so an out-of-range index
	// should not happen, but the data path must never panic.
	countUplinkOutOfRange()
	return f.writers[q]
}

// replyConn returns the socket a reply to a packet that came in on uplink
// leaves from (handshake responses, cookies, recv_error). Without uplinks, or
// on uplink 0, it is outside as before; outside is writers[0] in Main, while
// unit tests may construct Interface with outside alone.
func (f *Interface) replyConn(uplink uint8) udp.Conn {
	if uplink == 0 || len(f.uplinks) == 0 {
		return f.outside
	}
	return f.writerFor(0, uplink)
}

// countUplinkOutOfRange counts sends that referenced an uplink index beyond
// len(f.uplinks). Looked up lazily because the path is exceptional and unit
// tests may construct Interface without registering metrics.
func countUplinkOutOfRange() {
	metrics.GetOrRegisterCounter("uplink.out_of_range", nil).Inc(1)
}

// sendBatches holds one SendBatch per uplink socket. Each tunnel commits into
// the batch of its own uplink so a whole sendmmsg/GSO run leaves through one
// socket and one upstream provider.
type sendBatches struct {
	b []*batch.SendBatch
}

// newSendBatches creates the batches for queue q: one on writers[q] without
// uplinks, or one per uplink socket. Each batch owns its own arena because
// Flush resets the arena backing every slot in that batch.
func (f *Interface) newSendBatches(q int, arenaSize int) *sendBatches {
	if len(f.uplinks) == 0 {
		return &sendBatches{b: []*batch.SendBatch{batch.NewSendBatch(f.writers[q], batch.SendBatchCap, arenaSize)}}
	}
	s := &sendBatches{b: make([]*batch.SendBatch, len(f.uplinks))}
	for k, u := range f.uplinks {
		s.b[k] = batch.NewSendBatch(u.Conn, batch.SendBatchCap, arenaSize)
	}
	return s
}

// pick returns the batch of uplink, falling back to batch 0 if out of range.
func (s *sendBatches) pick(uplink uint8) *batch.SendBatch {
	if int(uplink) < len(s.b) {
		return s.b[uplink]
	}
	countUplinkOutOfRange()
	return s.b[0]
}

// Reserve allocates a slot in the batch of uplink. The packet written into it
// must be committed with the same uplink.
func (s *sendBatches) Reserve(sz int, uplink uint8) []byte {
	return s.pick(uplink).Reserve(sz)
}

// Commit queues out for remote in the batch of uplink.
func (s *sendBatches) Commit(out []byte, remote netip.AddrPort, uplink uint8) {
	s.pick(uplink).Commit(out, remote)
}

// Full reports whether any uplink batch holds a full sendmmsg worth of packets.
func (s *sendBatches) Full() bool {
	for _, b := range s.b {
		if b.Len() >= batch.SendBatchCap {
			return true
		}
	}
	return false
}

// Flush drains every batch through flushSendBatch so drop accounting matches
// single-socket mode.
func (s *sendBatches) Flush(f *Interface, q int) {
	for _, b := range s.b {
		f.flushSendBatch(b, q)
	}
}
