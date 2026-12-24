package mobile

import (
	"encoding/json"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestStatsCollector_WindowsAndGapZeroing(t *testing.T) {
	now := time.Unix(1700000000, 0).UTC()
	sc := newStatsCollector(func() time.Time { return now })

	// Empty collector returns valid JSON with empty exits slice and zero rates.
	var empty statsLiveSnapshot
	require.NoError(t, json.Unmarshal([]byte(sc.snapshotLiveJSON(60)), &empty))
	assert.Equal(t, 60, empty.WindowSec)
	assert.Zero(t, empty.TotalRxBps)
	assert.Zero(t, empty.TotalTxBps)
	assert.Len(t, empty.Points, 60)
	assert.NotNil(t, empty.Exits)
	assert.Empty(t, empty.Exits)

	// Record traffic at t=1700000000 (outbound=tx, inbound=rx)
	sc.record("net-1", "10.0.0.2", 1001, false, 300) // 2400 bits
	sc.record("net-1", "10.0.0.1", 1002, true, 150)  // 1200 bits

	var snap1m statsLiveSnapshot
	require.NoError(t, json.Unmarshal([]byte(sc.snapshotLiveJSON(60)), &snap1m))
	require.Len(t, snap1m.Points, 60)
	// Chronological order: last point is current second.
	assert.Equal(t, int64(1700000000-59), snap1m.Points[0].TS)
	assert.Equal(t, int64(1700000000), snap1m.Points[59].TS)
	assert.Equal(t, uint64(300*8), snap1m.Points[59].RxBps)
	assert.Equal(t, uint64(150*8), snap1m.Points[59].TxBps)
	assert.Equal(t, uint64(300*8/3), snap1m.TotalRxBps)
	assert.Equal(t, uint64(150*8/3), snap1m.TotalTxBps)

	// Advance clock by 5 seconds with no traffic -> current rate decays to 0, gap buckets are 0.
	now = now.Add(5 * time.Second)
	require.NoError(t, json.Unmarshal([]byte(sc.snapshotLiveJSON(60)), &snap1m))
	assert.Zero(t, snap1m.TotalRxBps)
	assert.Zero(t, snap1m.TotalTxBps)
	assert.Equal(t, int64(1700000005), snap1m.Points[59].TS)
	assert.Zero(t, snap1m.Points[59].RxBps)
	assert.Equal(t, uint64(300*8), snap1m.Points[54].RxBps)
	assert.Equal(t, uint64(150*8), snap1m.Points[54].TxBps)

	// Exits sorted deterministically by (network_id, exit_ip), cumulative bytes preserved.
	require.Len(t, snap1m.Exits, 2)
	assert.Equal(t, "10.0.0.1", snap1m.Exits[0].ExitIP)
	assert.Equal(t, uint64(150), snap1m.Exits[0].TxBytes)
	assert.Zero(t, snap1m.Exits[0].TxBps)
	assert.Equal(t, "10.0.0.2", snap1m.Exits[1].ExitIP)
	assert.Equal(t, uint64(300), snap1m.Exits[1].RxBytes)
	assert.Zero(t, snap1m.Exits[1].RxBps)

	// 15m window (60 x 15s) and 1h window (60 x 60s)
	var snap15m, snap1h statsLiveSnapshot
	require.NoError(t, json.Unmarshal([]byte(sc.snapshotLiveJSON(900)), &snap15m))
	assert.Equal(t, 900, snap15m.WindowSec)
	assert.Len(t, snap15m.Points, 60)
	assert.Equal(t, int64(15), snap15m.Points[1].TS-snap15m.Points[0].TS)

	require.NoError(t, json.Unmarshal([]byte(sc.snapshotLiveJSON(3600)), &snap1h))
	assert.Equal(t, 3600, snap1h.WindowSec)
	assert.Len(t, snap1h.Points, 60)
	assert.Equal(t, int64(60), snap1h.Points[1].TS-snap1h.Points[0].TS)
}

func TestStatsCollector_DrainDeltasAtomicityAndCap(t *testing.T) {
	now := time.Unix(1700000000, 0).UTC()
	sc := newStatsCollector(func() time.Time { return now })

	// Empty drain returns [] (never null).
	rawEmpty := sc.drainDeltasJSON()
	assert.Equal(t, `{"deltas":[]}`, rawEmpty)

	sc.record("net-b", "10.0.0.2", 200, true, 100)
	sc.record("net-a", "10.0.0.1", 100, false, 50)
	sc.record("net-a", "10.0.0.1", 100, true, 25)

	var p1 statsDrainPayload
	require.NoError(t, json.Unmarshal([]byte(sc.drainDeltasJSON()), &p1))
	require.Equal(t, []statsDeltaEntry{
		{NetworkID: "net-a", ExitIP: "10.0.0.1", UID: 100, RxBytes: 50, TxBytes: 25},
		{NetworkID: "net-b", ExitIP: "10.0.0.2", UID: 200, RxBytes: 0, TxBytes: 100},
	}, p1.Deltas)

	// Second drain is immediately empty.
	assert.Equal(t, `{"deltas":[]}`, sc.drainDeltasJSON())

	// Overflow cap at 2048 entries across multiple (network_id, exit_ip) pairs
	// and uid=-1 entries enforces len <= maxStatsDeltaEntries with exact byte conservation.
	var totalTx, totalRx uint64
	for uid := int32(1); uid <= 1200; uid++ {
		sc.record("net-1", "10.0.0.1", uid, true, 10)
		totalTx += 10
	}
	for uid := int32(1); uid <= 1100; uid++ {
		sc.record("net-2", "10.0.0.2", uid, false, 15)
		totalRx += 15
	}
	sc.record("net-3", "10.0.0.3", -1, true, 7)
	totalTx += 7
	sc.record("net-4", "10.0.0.4", -1, false, 9)
	totalRx += 9

	var p2 statsDrainPayload
	require.NoError(t, json.Unmarshal([]byte(sc.drainDeltasJSON()), &p2))
	assert.LessOrEqual(t, len(p2.Deltas), maxStatsDeltaEntries)

	var gotTx, gotRx uint64
	var sawOverflow bool
	for _, d := range p2.Deltas {
		gotTx += d.TxBytes
		gotRx += d.RxBytes
		if d.UID == -1 {
			sawOverflow = true
		}
	}
	assert.True(t, sawOverflow)
	assert.Equal(t, totalTx, gotTx)
	assert.Equal(t, totalRx, gotRx)
}

func TestStatsCollector_ExitsCapAndBackwardsClock(t *testing.T) {
	now := time.Unix(1700000060, 0).UTC()
	sc := newStatsCollector(func() time.Time { return now })

	// Record > maxStatsExits distinct (network_id, exit_ip) pairs.
	var totalTx, totalRx uint64
	for i := 0; i < maxStatsExits+40; i++ {
		netID := "net-1"
		if i%2 == 1 {
			netID = "net-2"
		}
		exitIP := "10.0." + string(rune('0'+i/100)) + "." + string(rune('0'+(i/10)%10)) + string(rune('0'+i%10))
		sc.record(netID, exitIP, 1001, true, 20)
		sc.record(netID, exitIP, 1001, false, 12)
		totalTx += 20
		totalRx += 12
	}

	var capSnap statsLiveSnapshot
	require.NoError(t, json.Unmarshal([]byte(sc.snapshotLiveJSON(60)), &capSnap))
	assert.LessOrEqual(t, len(capSnap.Exits), maxStatsExits)
	var gotExitTx, gotExitRx uint64
	for _, ex := range capSnap.Exits {
		gotExitTx += ex.TxBytes
		gotExitRx += ex.RxBytes
	}
	assert.Equal(t, totalTx, gotExitTx)
	assert.Equal(t, totalRx, gotExitRx)

	// Backwards wall-clock jump must not wipe/corrupt an existing newer bucket.
	tNow := time.Unix(1700000060, 0).UTC()
	sc2 := newStatsCollector(func() time.Time { return tNow })
	sc2.record("net-1", "10.0.0.1", 100, true, 1000)
	sc2.record("net-1", "10.0.0.1", 100, false, 500)

	// Jump backwards by 60s (collides with ring1s slot) and 4s (collides with exit recent slot).
	tNow = time.Unix(1700000000, 0).UTC()
	sc2.record("net-1", "10.0.0.1", 100, true, 50)
	tNow = time.Unix(1700000056, 0).UTC()
	sc2.record("net-1", "10.0.0.1", 100, true, 25)

	tNow = time.Unix(1700000060, 0).UTC()
	var backSnap statsLiveSnapshot
	require.NoError(t, json.Unmarshal([]byte(sc2.snapshotLiveJSON(60)), &backSnap))
	require.Len(t, backSnap.Points, 60)
	assert.Equal(t, uint64(1000*8), backSnap.Points[59].TxBps)
	assert.Equal(t, uint64(500*8), backSnap.Points[59].RxBps)
	require.Len(t, backSnap.Exits, 1)
	assert.Equal(t, uint64(1000*8/3), backSnap.Exits[0].TxBps)
	assert.Equal(t, uint64(500*8/3), backSnap.Exits[0].RxBps)
}

func TestStatsCollector_Concurrency(t *testing.T) {
	sc := newStatsCollector(nil)
	var wg sync.WaitGroup
	for g := 0; g < 6; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < 100; i++ {
				sc.record("net-1", "10.0.0.1", int32(id*100+i), i%2 == 0, 128)
				if i%10 == 0 {
					_ = sc.snapshotLiveJSON(60)
				}
				if i%25 == 0 {
					_ = sc.drainDeltasJSON()
				}
			}
		}(g)
	}
	wg.Wait()
}
