package nebula

import (
	"sync"

	"github.com/slackhq/nebula/overlay/tio"
)

// serialGSOQueue lets several underlay readers share one tun queue. With
// listen.uplinks every uplink socket has a reader of its own, and all of them
// deliver into tun queue 0 (uplinks require routines: 1). Plain Write is safe
// for concurrent callers, but WriteGSO is single-writer per queue: it emits
// one writev led by a virtio_net_hdr, and the backend reuses per-queue state
// for it. So WriteGSO is serialized here and everything else passes straight
// through. A node without uplinks has one reader per queue and never gets
// this wrapper, so its write path takes no lock.
type serialGSOQueue struct {
	q  tio.GSOWriter
	mu sync.Mutex
}

func (s *serialGSOQueue) Write(p []byte) (int, error) {
	return s.q.Write(p)
}

func (s *serialGSOQueue) Capabilities() tio.Capabilities {
	return s.q.Capabilities()
}

func (s *serialGSOQueue) WriteGSO(hdr []byte, transportHdr []byte, pays [][]byte, proto tio.GSOProto) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.q.WriteGSO(hdr, transportHdr, pays, proto)
}
