package mobile

import (
	"cmp"
	"encoding/json"
	"slices"
	"sync"
	"time"
)

const (
	statsRingBuckets     = 60
	statsCurrentRateSecs = 3
	maxStatsDeltaEntries = 2048
	maxStatsExits        = 256
)

type statBucket struct {
	ts int64
	rx uint64
	tx uint64
}

type statRing struct {
	stepSec int64
	buckets [statsRingBuckets]statBucket
}

func (r *statRing) add(nowSec int64, outbound bool, n uint64) {
	aligned := (nowSec / r.stepSec) * r.stepSec
	slot := (aligned / r.stepSec) % statsRingBuckets
	if slot < 0 {
		slot += statsRingBuckets
	}
	idx := int(slot)
	if aligned < r.buckets[idx].ts {
		return
	}
	if r.buckets[idx].ts != aligned {
		r.buckets[idx] = statBucket{ts: aligned}
	}
	if outbound {
		r.buckets[idx].tx += n
	} else {
		r.buckets[idx].rx += n
	}
}

func (r *statRing) recentRateBps(nowSec int64) (rxBps, txBps uint64) {
	var rxBytes, txBytes uint64
	for off := int64(0); off < statsCurrentRateSecs; off++ {
		ts := nowSec - off
		slot := ts % statsRingBuckets
		if slot < 0 {
			slot += statsRingBuckets
		}
		b := r.buckets[int(slot)]
		if b.ts == ts {
			rxBytes += b.rx
			txBytes += b.tx
		}
	}
	return (rxBytes * 8) / statsCurrentRateSecs, (txBytes * 8) / statsCurrentRateSecs
}

type statsPoint struct {
	TS    int64  `json:"ts"`
	RxBps uint64 `json:"rx_bps"`
	TxBps uint64 `json:"tx_bps"`
}

func (r *statRing) points(nowSec int64, numBuckets int) []statsPoint {
	if numBuckets < 1 {
		numBuckets = 1
	} else if numBuckets > statsRingBuckets {
		numBuckets = statsRingBuckets
	}
	curTS := (nowSec / r.stepSec) * r.stepSec
	startTS := curTS - int64(numBuckets-1)*r.stepSec
	out := make([]statsPoint, 0, numBuckets)
	for i := 0; i < numBuckets; i++ {
		ts := startTS + int64(i)*r.stepSec
		slot := (ts / r.stepSec) % statsRingBuckets
		if slot < 0 {
			slot += statsRingBuckets
		}
		b := r.buckets[int(slot)]
		var rxBps, txBps uint64
		if b.ts == ts {
			rxBps = (b.rx * 8) / uint64(r.stepSec)
			txBps = (b.tx * 8) / uint64(r.stepSec)
		}
		out = append(out, statsPoint{
			TS:    ts,
			RxBps: rxBps,
			TxBps: txBps,
		})
	}
	return out
}

type statsExitKey struct {
	networkID string
	exitIP    string
}

type statsExitEntry struct {
	rxBytes uint64
	txBytes uint64
	recent  [statsCurrentRateSecs + 1]statBucket
}

func (e *statsExitEntry) add(nowSec int64, outbound bool, n uint64) {
	if outbound {
		e.txBytes += n
	} else {
		e.rxBytes += n
	}
	slot := nowSec % int64(len(e.recent))
	if slot < 0 {
		slot += int64(len(e.recent))
	}
	idx := int(slot)
	if nowSec < e.recent[idx].ts {
		return
	}
	if e.recent[idx].ts != nowSec {
		e.recent[idx] = statBucket{ts: nowSec}
	}
	if outbound {
		e.recent[idx].tx += n
	} else {
		e.recent[idx].rx += n
	}
}

func (e *statsExitEntry) rateBps(nowSec int64) (rxBps, txBps uint64) {
	var rxBytes, txBytes uint64
	nSlots := int64(len(e.recent))
	for off := int64(0); off < statsCurrentRateSecs; off++ {
		ts := nowSec - off
		slot := ts % nSlots
		if slot < 0 {
			slot += nSlots
		}
		b := e.recent[int(slot)]
		if b.ts == ts {
			rxBytes += b.rx
			txBytes += b.tx
		}
	}
	return (rxBytes * 8) / statsCurrentRateSecs, (txBytes * 8) / statsCurrentRateSecs
}

type statsDeltaKey struct {
	networkID string
	exitIP    string
	uid       int32
}

type statsDeltaCounters struct {
	rxBytes uint64
	txBytes uint64
}

type statsExitSnapshot struct {
	NetworkID string `json:"network_id"`
	ExitIP    string `json:"exit_ip"`
	RxBps     uint64 `json:"rx_bps"`
	TxBps     uint64 `json:"tx_bps"`
	RxBytes   uint64 `json:"rx_bytes"`
	TxBytes   uint64 `json:"tx_bytes"`
}

type statsLiveSnapshot struct {
	WindowSec  int                 `json:"window_sec"`
	TotalRxBps uint64              `json:"total_rx_bps"`
	TotalTxBps uint64              `json:"total_tx_bps"`
	Points     []statsPoint        `json:"points"`
	Exits      []statsExitSnapshot `json:"exits"`
}

type statsDeltaEntry struct {
	NetworkID string `json:"network_id"`
	ExitIP    string `json:"exit_ip"`
	UID       int32  `json:"uid"`
	RxBytes   uint64 `json:"rx_bytes"`
	TxBytes   uint64 `json:"tx_bytes"`
}

type statsDrainPayload struct {
	Deltas []statsDeltaEntry `json:"deltas"`
}

// statsCollector aggregates per-second/15s/60s traffic rings, per-exit byte/rate
// summaries, and bounded drainable per-UID byte deltas.
type statsCollector struct {
	mu    sync.Mutex
	nowFn func() time.Time

	ring1s  statRing
	ring15s statRing
	ring60s statRing

	exits  map[statsExitKey]*statsExitEntry
	deltas map[statsDeltaKey]statsDeltaCounters
}

func newStatsCollector(nowFn func() time.Time) *statsCollector {
	if nowFn == nil {
		nowFn = time.Now
	}
	return &statsCollector{
		nowFn:   nowFn,
		ring1s:  statRing{stepSec: 1},
		ring15s: statRing{stepSec: 15},
		ring60s: statRing{stepSec: 60},
		exits:   make(map[statsExitKey]*statsExitEntry),
		deltas:  make(map[statsDeltaKey]statsDeltaCounters),
	}
}

func (s *statsCollector) record(networkID, exitIP string, uid int32, outbound bool, n int) {
	if s == nil || n <= 0 {
		return
	}
	bytes := uint64(n)
	nowSec := s.nowFn().Unix()

	s.mu.Lock()
	defer s.mu.Unlock()

	s.ring1s.add(nowSec, outbound, bytes)
	s.ring15s.add(nowSec, outbound, bytes)
	s.ring60s.add(nowSec, outbound, bytes)

	ek := statsExitKey{networkID: networkID, exitIP: exitIP}
	ee := s.exits[ek]
	if ee == nil {
		overflowExit := statsExitKey{}
		_, hasOverflow := s.exits[overflowExit]
		limit := maxStatsExits
		if !hasOverflow {
			limit = maxStatsExits - 1
		}
		if len(s.exits) >= limit {
			ek = overflowExit
			ee = s.exits[ek]
		}
		if ee == nil {
			ee = &statsExitEntry{}
			s.exits[ek] = ee
		}
	}
	ee.add(nowSec, outbound, bytes)

	dk := statsDeltaKey{networkID: networkID, exitIP: exitIP, uid: uid}
	dc, ok := s.deltas[dk]
	if !ok {
		// Reserve a slot for the global uid=-1 overflow sentinel so map size stays <= maxStatsDeltaEntries.
		overflowKey := statsDeltaKey{uid: -1}
		_, hasOverflow := s.deltas[overflowKey]
		limit := maxStatsDeltaEntries
		if !hasOverflow {
			limit = maxStatsDeltaEntries - 1
		}
		if len(s.deltas) >= limit {
			dk = overflowKey
			dc = s.deltas[dk]
		}
	}
	if outbound {
		dc.txBytes += bytes
	} else {
		dc.rxBytes += bytes
	}
	s.deltas[dk] = dc
}

func (s *statsCollector) snapshotLiveJSON(windowSec int) string {
	if windowSec <= 0 {
		windowSec = 60
	} else if windowSec > 3600 {
		windowSec = 3600
	}
	if s == nil {
		raw, _ := json.Marshal(statsLiveSnapshot{
			WindowSec: windowSec,
			Points:    []statsPoint{},
			Exits:     []statsExitSnapshot{},
		})
		return string(raw)
	}

	nowSec := s.nowFn().Unix()

	s.mu.Lock()
	totalRxBps, totalTxBps := s.ring1s.recentRateBps(nowSec)
	var points []statsPoint
	switch {
	case windowSec <= 60:
		points = s.ring1s.points(nowSec, windowSec)
	case windowSec <= 900:
		numBuckets := (windowSec + 14) / 15
		points = s.ring15s.points(nowSec, numBuckets)
	default:
		numBuckets := (windowSec + 59) / 60
		points = s.ring60s.points(nowSec, numBuckets)
	}

	exits := make([]statsExitSnapshot, 0, len(s.exits))
	for ek, ee := range s.exits {
		rxBps, txBps := ee.rateBps(nowSec)
		exits = append(exits, statsExitSnapshot{
			NetworkID: ek.networkID,
			ExitIP:    ek.exitIP,
			RxBps:     rxBps,
			TxBps:     txBps,
			RxBytes:   ee.rxBytes,
			TxBytes:   ee.txBytes,
		})
	}
	s.mu.Unlock()

	slices.SortFunc(exits, func(a, b statsExitSnapshot) int {
		if c := cmp.Compare(a.NetworkID, b.NetworkID); c != 0 {
			return c
		}
		return cmp.Compare(a.ExitIP, b.ExitIP)
	})

	snap := statsLiveSnapshot{
		WindowSec:  windowSec,
		TotalRxBps: totalRxBps,
		TotalTxBps: totalTxBps,
		Points:     points,
		Exits:      exits,
	}
	raw, err := json.Marshal(snap)
	if err != nil {
		return `{"window_sec":60,"total_rx_bps":0,"total_tx_bps":0,"points":[],"exits":[]}`
	}
	return string(raw)
}

func (s *statsCollector) drainDeltasJSON() string {
	if s == nil {
		return `{"deltas":[]}`
	}

	s.mu.Lock()
	drained := s.deltas
	s.deltas = make(map[statsDeltaKey]statsDeltaCounters)
	s.mu.Unlock()

	entries := make([]statsDeltaEntry, 0, len(drained))
	for k, v := range drained {
		entries = append(entries, statsDeltaEntry{
			NetworkID: k.networkID,
			ExitIP:    k.exitIP,
			UID:       k.uid,
			RxBytes:   v.rxBytes,
			TxBytes:   v.txBytes,
		})
	}

	slices.SortFunc(entries, func(a, b statsDeltaEntry) int {
		if c := cmp.Compare(a.NetworkID, b.NetworkID); c != 0 {
			return c
		}
		if c := cmp.Compare(a.ExitIP, b.ExitIP); c != 0 {
			return c
		}
		return cmp.Compare(a.UID, b.UID)
	})

	raw, err := json.Marshal(statsDrainPayload{Deltas: entries})
	if err != nil {
		return `{"deltas":[]}`
	}
	return string(raw)
}
