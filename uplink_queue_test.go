package nebula

import (
	"sync"
	"sync/atomic"
	"testing"

	"github.com/slackhq/nebula/overlay/tio"
	"github.com/stretchr/testify/assert"
)

// overlapGSOQueue records whether two WriteGSO calls were ever inside it at
// the same time, which is what a real tun queue cannot tolerate.
type overlapGSOQueue struct {
	inside  atomic.Int32
	overlap atomic.Bool
	calls   atomic.Int32
}

func (q *overlapGSOQueue) Write(p []byte) (int, error) { return len(p), nil }

func (q *overlapGSOQueue) Capabilities() tio.Capabilities {
	return tio.Capabilities{TSO: true, USO: true}
}

func (q *overlapGSOQueue) WriteGSO(_, _ []byte, _ [][]byte, _ tio.GSOProto) error {
	if q.inside.Add(1) > 1 {
		q.overlap.Store(true)
	}
	// Stay inside long enough for the other writer to arrive if nothing
	// keeps it out; a bare increment-decrement rarely overlaps.
	for range 1000 {
		if q.inside.Load() > 1 {
			q.overlap.Store(true)
		}
	}
	q.calls.Add(1)
	q.inside.Add(-1)
	return nil
}

func TestSerialGSOQueue(t *testing.T) {
	const writers, perWriter = 2, 2000
	fake := &overlapGSOQueue{}
	q := &serialGSOQueue{q: fake}

	gw, ok := tio.SupportsGSO(q, tio.GSOProtoTCP)
	assert.True(t, ok, "the wrapper must still advertise TSO to the coalescer")
	assert.Same(t, q, gw)

	var wg sync.WaitGroup
	start := make(chan struct{})
	for range writers {
		wg.Go(func() {
			<-start
			for range perWriter {
				_ = q.WriteGSO([]byte{0}, make([]byte, 20), [][]byte{{1}}, tio.GSOProtoTCP)
			}
		})
	}
	close(start)
	wg.Wait()

	assert.False(t, fake.overlap.Load(), "WriteGSO calls overlapped")
	assert.Equal(t, int32(writers*perWriter), fake.calls.Load())
}
