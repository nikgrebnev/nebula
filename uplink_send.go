package nebula

import (
	"net/netip"

	"github.com/rcrowley/go-metrics"
	"github.com/slackhq/nebula/overlay/batch"
	"github.com/slackhq/nebula/udp"
)

// writerFor is the socket a send to a peer on this uplink leaves through.
// With listen.uplinks routines is 1 (081), so q is always 0 there and only
// the uplink picks the socket; without uplinks it is writers[q] as before.
func (f *Interface) writerFor(q int, uplink uint8) udp.Conn {
	if uplink == 0 || len(f.uplinks) == 0 {
		return f.writers[q]
	}
	if int(uplink) < len(f.uplinks) {
		return f.uplinks[uplink].Conn
	}
	// The number came from older state. Uplinks are fixed at start, so this
	// should not happen, but a bad index must never panic the data path:
	// send on the primary socket and count it.
	countUplinkOutOfRange()
	return f.writers[q]
}

// replyConn is the socket a reply to a packet that came in on uplink leaves
// from: the handshake response and recv_error (Р21). Without uplinks, or on
// uplink 0, it is outside as before; outside is writers[0] in Main, but
// tests build Interface with outside alone.
func (f *Interface) replyConn(uplink uint8) udp.Conn {
	if uplink == 0 || len(f.uplinks) == 0 {
		return f.outside
	}
	return f.writerFor(0, uplink)
}

// countUplinkOutOfRange counts sends that named an uplink we do not have.
// It is looked up on use rather than kept on Interface: the path is rare,
// and tests build Interface by hand without registering metrics.
func countUplinkOutOfRange() {
	metrics.GetOrRegisterCounter("uplink.out_of_range", nil).Inc(1)
}

// sendBatches is one SendBatch per uplink socket. A tunnel commits
// into the batch of its own uplink so a whole GSO run leaves through
// one socket and one provider.
type sendBatches struct {
	b []*batch.SendBatch
}

// newSendBatches makes the batches of tun reader q: one on writers[q]
// without uplinks, exactly as before, or one per uplink socket. Each batch
// has an arena of its own, because a slot reserved in one batch must be
// flushed with that batch: Flush resets the arena under every slot in it.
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

// pick is the batch of an uplink. An unknown uplink goes to batch 0, the
// same fallback writerFor takes.
func (s *sendBatches) pick(uplink uint8) *batch.SendBatch {
	if int(uplink) < len(s.b) {
		return s.b[uplink]
	}
	countUplinkOutOfRange()
	return s.b[0]
}

// Reserve takes a slot in the batch of uplink. The packet built in it must
// be committed with the same uplink.
func (s *sendBatches) Reserve(sz int, uplink uint8) []byte {
	return s.pick(uplink).Reserve(sz)
}

// Commit queues out for remote in the batch of uplink.
func (s *sendBatches) Commit(out []byte, remote netip.AddrPort, uplink uint8) {
	s.pick(uplink).Commit(out, remote)
}

// Full reports whether any batch holds a full sendmmsg worth of packets.
func (s *sendBatches) Full() bool {
	for _, b := range s.b {
		if b.Len() >= batch.SendBatchCap {
			return true
		}
	}
	return false
}

// Flush drains every batch through flushSendBatch, so drops are counted
// the same way with uplinks as without.
func (s *sendBatches) Flush(f *Interface, q int) {
	for _, b := range s.b {
		f.flushSendBatch(b, q)
	}
}
