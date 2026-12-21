package nebula

import (
	"context"
	"encoding/binary"
	"errors"
	"math"
	"net/netip"
	"slices"
	"time"

	"github.com/slackhq/nebula/header"
)

// Bulk probing sends a 32+ KB burst of MTU-sized TestRequest packets over a
// specific candidate path (direct or relay) and counts echoed TestReply
// packets. Tiny 16-byte path probes and ICMP pings pass straight through
// mid-stream DPI cutoffs (e.g. ~16 KB flow caps) and PMTUD blackholes; a
// 34.5 KB bidirectional burst detects both.
const (
	// bulkProbeHeaderLen is [4B magic "BPRB"][8B round][2B seq][2B total][4B reserved].
	bulkProbeHeaderLen = 20

	// bulkProbePacketBytes is 1152B payload (+ up to 64B relay/AEAD overhead = 1216B),
	// safely inside the default 1300-byte MTU and IPv6/PPPoE 1280 while catching low-MTU drops.
	bulkProbePacketBytes = 1152

	// bulkProbePacketCount * bulkProbePacketBytes = 34,560 bytes (~33.75 KB) in
	// each direction (request + echoed reply), reliably exceeding a 16 KB cap.
	bulkProbePacketCount = 30

	// bulkProbePassPkts is the minimum echoed packets (~30 KB, 86.7%) to treat
	// the 32 KB transfer as healthy.
	bulkProbePassPkts = 26

	// bulkProbeCutMinPkts is the minimum echoed packets to classify a failure as
	// a mid-stream "cut" (head packets pass, tail drops) rather than a total
	// "fail" (MTU blackhole or dead leg).
	bulkProbeCutMinPkts = 3

	// bulkProbePacing spaces packets across ~45ms to avoid local UDP socket drops.
	bulkProbePacing = 1500 * time.Microsecond

	// bulkProbeWait is the maximum wait for remaining replies after the last
	// packet of a burst leaves. Healthy bursts finish in one RTT.
	bulkProbeWait = 1200 * time.Millisecond

	// bulkProbeBlockTTL is how long a failed/cut bulk measurement keeps a leg
	// excluded when timers.bulk_probe_gate is enabled, and how long a passing
	// measurement stays fresh for direct-promotion checks.
	bulkProbeBlockTTL = 15 * time.Minute

	// bulkBgMinGap staggers background bulk probes to at most one peer every 15s
	// (~2.3 KB/s average across the node).
	bulkBgMinGap = 15 * time.Second

	// bulkDefaultInterval is the background bulk probe cadence per peer when
	// timers.path_probe_interval > 0 and timers.bulk_probe_interval is unset.
	bulkDefaultInterval = 5 * time.Minute

	// bulkTestCooldown rate-limits on-demand RunBulkTest calls to prevent
	// repeated traffic bursts.
	bulkTestCooldown = 30 * time.Second

	// bulkHandshakeGrace is how long an on-demand sweep waits once for newly
	// handshaken idle peers from the link map to finish establishing tunnels.
	bulkHandshakeGrace = 600 * time.Millisecond
)

var (
	bulkProbeMagic = [4]byte{'B', 'P', 'R', 'B'}

	errBulkTestInProgress = errors.New("bulk test already in progress")
	errBulkTestCooldown   = errors.New("bulk test cooldown active")
)

// bulkProbeState tracks an in-flight 32 KB burst for one peer.
type bulkProbeState struct {
	round      uint64
	key        pathKey
	started    time.Time
	total      uint16
	pktBytes   uint16
	received   uint64 // bitmask for seq 0..total-1 (total <= 64)
	firstReply time.Time
	lastReply  time.Time
	done       chan struct{}
}

// bulkResult is the finished outcome of one 32 KB burst on one pathKey.
type bulkResult struct {
	At             time.Time
	SentPackets    uint16
	RecvPackets    uint16
	SentBytes      uint32
	RecvBytes      uint32
	MaxContigBytes uint32
	RttMs          float64
	DurationMs     float64
	State          string // "ok", "cut", "fail"
}

// ControlBulkStat is the exported shape of bulkResult for control queries.
type ControlBulkStat struct {
	State          string  `json:"state"` // "ok", "cut", "fail"
	SentBytes      uint32  `json:"sentBytes"`
	RecvBytes      uint32  `json:"recvBytes"`
	MaxContigBytes uint32  `json:"maxContigBytes"`
	SentPackets    uint16  `json:"sentPackets"`
	RecvPackets    uint16  `json:"recvPackets"`
	RttMs          float64 `json:"rttMs,omitempty"`
	DurationMs     float64 `json:"durationMs,omitempty"`
	AgeS           int     `json:"ageS"`
}

// BulkTestPeerResult is one peer's outcome from an on-demand 32 KB sweep.
type BulkTestPeerResult struct {
	Peer           string           `json:"peer"`
	ActivePath     string           `json:"activePath"`
	Via            string           `json:"via"`
	Chain          string           `json:"chain,omitempty"`
	Hops           int              `json:"hops"`
	State          string           `json:"state"` // "ok", "cut", "fail", "no_tunnel"
	SentBytes      uint32           `json:"sentBytes"`
	RecvBytes      uint32           `json:"recvBytes"`
	MaxContigBytes uint32           `json:"maxContigBytes"`
	SentPackets    uint16           `json:"sentPackets"`
	RecvPackets    uint16           `json:"recvPackets"`
	RttMs          float64          `json:"rttMs,omitempty"`
	DurationMs     float64          `json:"durationMs,omitempty"`
	DirectBulk     *ControlBulkStat `json:"directBulk,omitempty"`
}

// BulkTestSummary summarizes a 32 KB sweep.
type BulkTestSummary struct {
	Total    int `json:"total"`
	OK       int `json:"ok"`
	Cut      int `json:"cut"`
	Fail     int `json:"fail"`
	NoTunnel int `json:"noTunnel"`
}

// BulkTestReport is returned by Control.LastBulkTest and Control.RunBulkTest.
type BulkTestReport struct {
	Origin    string               `json:"origin"`
	StartedAt string               `json:"startedAt,omitempty"`
	ElapsedMs int64                `json:"elapsedMs"`
	PacketB   int                  `json:"packetBytes"`
	BurstB    int                  `json:"burstBytes"`
	BulkGate  bool                 `json:"bulkGate"`
	Summary   BulkTestSummary      `json:"summary"`
	Results   []BulkTestPeerResult `json:"results"`
}

// bulkProbePayload builds one packet of a 32 KB bulk probe. The body past the
// 20-byte header is filled with deterministic high-entropy bytes so middleboxes
// performing compression or zero-run shortcuts cannot skew results.
func bulkProbePayload(round uint64, seq, total uint16, size int) []byte {
	if size < bulkProbeHeaderLen {
		size = bulkProbeHeaderLen
	}
	b := make([]byte, size)
	copy(b[0:4], bulkProbeMagic[:])
	binary.BigEndian.PutUint64(b[4:12], round)
	binary.BigEndian.PutUint16(b[12:14], seq)
	binary.BigEndian.PutUint16(b[14:16], total)
	x := round ^ (uint64(seq)+1)*0x9e3779b97f4a7c15
	for off := bulkProbeHeaderLen; off < size; off += 8 {
		x ^= x << 13
		x ^= x >> 7
		x ^= x << 17
		rem := size - off
		if rem >= 8 {
			binary.LittleEndian.PutUint64(b[off:off+8], x)
		} else {
			var tmp [8]byte
			binary.LittleEndian.PutUint64(tmp[:], x)
			copy(b[off:], tmp[:rem])
		}
	}
	return b
}

// isBulkProbePayload reports whether b carries the bulk probe header.
func isBulkProbePayload(b []byte) bool {
	return len(b) >= bulkProbeHeaderLen &&
		b[0] == bulkProbeMagic[0] &&
		b[1] == bulkProbeMagic[1] &&
		b[2] == bulkProbeMagic[2] &&
		b[3] == bulkProbeMagic[3]
}

// parseBulkProbePayload extracts round, seq, total from a bulk probe payload.
func parseBulkProbePayload(b []byte) (round uint64, seq, total uint16, ok bool) {
	if !isBulkProbePayload(b) {
		return 0, 0, 0, false
	}
	round = binary.BigEndian.Uint64(b[4:12])
	seq = binary.BigEndian.Uint16(b[12:14])
	total = binary.BigEndian.Uint16(b[14:16])
	if total == 0 || total > 64 || seq >= total {
		return 0, 0, 0, false
	}
	return round, seq, total, true
}

// isBulkProbeRequest reports whether a TestRequest is a bulk probe packet.
func isBulkProbeRequest(h *header.H, out []byte) bool {
	return h.Type == header.Test && h.Subtype == header.TestRequest && isBulkProbePayload(out)
}

// bulkStateCode encodes a bulk probe state string for LinkEntry.BulkState.
func bulkStateCode(state string) uint32 {
	switch state {
	case "ok":
		return 1
	case "cut":
		return 2
	case "fail":
		return 3
	default:
		return 0
	}
}

// bulkStateName decodes LinkEntry.BulkState for /map.json.
func bulkStateName(code uint32) string {
	switch code {
	case 1:
		return "ok"
	case 2:
		return "cut"
	case 3:
		return "fail"
	default:
		return ""
	}
}

// classifyBulkProbe classifies a finished burst into "ok", "cut" (head arrived,
// tail dropped — mid-stream cutoff signature), or "fail" (MTU/dead leg).
func classifyBulkProbe(recvPkts, totalPkts uint16) string {
	pass := uint16(bulkProbePassPkts)
	if totalPkts < pass {
		pass = uint16(math.Ceil(float64(totalPkts) * 0.85))
	}
	if recvPkts >= pass {
		return "ok"
	}
	if recvPkts >= bulkProbeCutMinPkts {
		return "cut"
	}
	return "fail"
}

// startBulkProbe opens an in-flight bulk burst on HostInfo. Returns nil if a
// bulk burst is already running for this peer.
func (i *HostInfo) startBulkProbe(round uint64, key pathKey, total, pktBytes uint16, now time.Time) *bulkProbeState {
	i.probeMu.Lock()
	defer i.probeMu.Unlock()
	if i.bulkProbe != nil {
		return nil
	}
	st := &bulkProbeState{
		round:    round,
		key:      key,
		started:  now,
		total:    total,
		pktBytes: pktBytes,
		done:     make(chan struct{}),
	}
	i.bulkProbe = st
	return st
}

// noteBulkProbeReply records an echoed bulk TestReply packet.
func (i *HostInfo) noteBulkProbeReply(payload []byte, now time.Time) bool {
	round, seq, total, ok := parseBulkProbePayload(payload)
	if !ok {
		return false
	}
	i.probeMu.Lock()
	defer i.probeMu.Unlock()
	st := i.bulkProbe
	if st == nil || st.round != round || st.total != total || seq >= st.total {
		return false
	}
	bit := uint64(1) << seq
	if st.received&bit == 0 {
		st.received |= bit
		if st.firstReply.IsZero() {
			st.firstReply = now
		}
		st.lastReply = now
		allMask := uint64(math.MaxUint64)
		if st.total < 64 {
			allMask = (uint64(1) << st.total) - 1
		}
		if st.received == allMask {
			select {
			case <-st.done:
			default:
				close(st.done)
			}
		}
	}
	return true
}

// finishBulkProbe closes the in-flight burst (if it still matches round),
// computes its bulkResult, and saves it into bulkStats[key].
func (i *HostInfo) finishBulkProbe(round uint64, now time.Time) (bulkResult, bool) {
	i.probeMu.Lock()
	defer i.probeMu.Unlock()
	st := i.bulkProbe
	if st == nil || st.round != round {
		return bulkResult{}, false
	}
	i.bulkProbe = nil
	select {
	case <-st.done:
	default:
		close(st.done)
	}

	var recvPkts, maxContig uint16
	contigBroken := false
	for seq := uint16(0); seq < st.total; seq++ {
		if st.received&(uint64(1)<<seq) != 0 {
			recvPkts++
			if !contigBroken {
				maxContig++
			}
		} else {
			contigBroken = true
		}
	}

	res := bulkResult{
		At:             now,
		SentPackets:    st.total,
		RecvPackets:    recvPkts,
		SentBytes:      uint32(st.total) * uint32(st.pktBytes),
		RecvBytes:      uint32(recvPkts) * uint32(st.pktBytes),
		MaxContigBytes: uint32(maxContig) * uint32(st.pktBytes),
		State:          classifyBulkProbe(recvPkts, st.total),
	}
	if !st.firstReply.IsZero() && st.firstReply.After(st.started) {
		res.RttMs = roundTenth(float64(st.firstReply.Sub(st.started)) / float64(time.Millisecond))
	}
	if !st.lastReply.IsZero() && st.lastReply.After(st.started) {
		res.DurationMs = roundTenth(float64(st.lastReply.Sub(st.started)) / float64(time.Millisecond))
	} else {
		res.DurationMs = roundTenth(float64(now.Sub(st.started)) / float64(time.Millisecond))
	}

	if i.bulkStats == nil {
		i.bulkStats = make(map[pathKey]bulkResult)
	}
	i.bulkStats[st.key] = res
	i.lastBulkAt = now
	return res, true
}

func (i *HostInfo) bulkResultFor(k pathKey) (bulkResult, bool) {
	i.probeMu.Lock()
	defer i.probeMu.Unlock()
	if i.bulkStats == nil {
		return bulkResult{}, false
	}
	r, ok := i.bulkStats[k]
	return r, ok
}

// bulkBlocked reports whether k has a fresh failing/cut bulk measurement.
func (i *HostInfo) bulkBlocked(k pathKey, now time.Time) bool {
	i.probeMu.Lock()
	defer i.probeMu.Unlock()
	if i.bulkStats == nil {
		return false
	}
	r, ok := i.bulkStats[k]
	if !ok || now.Sub(r.At) > bulkProbeBlockTTL {
		return false
	}
	return r.State == "cut" || r.State == "fail"
}

// bulkPassedRecently reports whether k passed a 32 KB burst within ttl.
func (i *HostInfo) bulkPassedRecently(k pathKey, now time.Time, ttl time.Duration) bool {
	i.probeMu.Lock()
	defer i.probeMu.Unlock()
	if i.bulkStats == nil {
		return false
	}
	r, ok := i.bulkStats[k]
	if !ok || now.Sub(r.At) > ttl {
		return false
	}
	return r.State == "ok"
}

func (i *HostInfo) bulkDue(now time.Time, interval time.Duration) bool {
	if interval <= 0 {
		return false
	}
	i.probeMu.Lock()
	defer i.probeMu.Unlock()
	if i.bulkProbe != nil {
		return false
	}
	return i.lastBulkAt.IsZero() || now.Sub(i.lastBulkAt) >= interval
}

func (i *HostInfo) copyBulkStats() map[pathKey]bulkResult {
	i.probeMu.Lock()
	defer i.probeMu.Unlock()
	if len(i.bulkStats) == 0 {
		return nil
	}
	cp := make(map[pathKey]bulkResult, len(i.bulkStats))
	for k, v := range i.bulkStats {
		cp[k] = v
	}
	return cp
}

func (i *HostInfo) adoptBulkStats(stats map[pathKey]bulkResult) {
	if len(stats) == 0 {
		return
	}
	i.probeMu.Lock()
	defer i.probeMu.Unlock()
	if i.bulkStats == nil {
		i.bulkStats = make(map[pathKey]bulkResult, len(stats))
	}
	for k, v := range stats {
		if cur, ok := i.bulkStats[k]; !ok || v.At.After(cur.At) {
			i.bulkStats[k] = v
		}
	}
}

func controlBulkStatOf(r bulkResult, now time.Time) *ControlBulkStat {
	age := max(now.Sub(r.At), 0)
	return &ControlBulkStat{
		State:          r.State,
		SentBytes:      r.SentBytes,
		RecvBytes:      r.RecvBytes,
		MaxContigBytes: r.MaxContigBytes,
		SentPackets:    r.SentPackets,
		RecvPackets:    r.RecvPackets,
		RttMs:          r.RttMs,
		DurationMs:     r.DurationMs,
		AgeS:           int(age / time.Second),
	}
}

// runBulkProbeLeg executes one paced 32 KB burst against hostinfo over key and
// waits for replies (up to bulkProbeWait, returning early when all packets echo).
func (cm *connectionManager) runBulkProbeLeg(ctx context.Context, hostinfo *HostInfo, key pathKey) (bulkResult, bool) {
	if cm == nil || cm.intf == nil || hostinfo == nil || hostinfo.ConnectionState == nil {
		return bulkResult{}, false
	}
	round := cm.probeRound.Add(1)
	now := time.Now()
	st := hostinfo.startBulkProbe(round, key, bulkProbePacketCount, bulkProbePacketBytes, now)
	if st == nil {
		return bulkResult{}, false
	}

	var remote remoteVia
	var via netip.Addr
	if key.relay.IsValid() {
		via = key.relay
	} else {
		addr := hostinfo.GetRemote()
		if !addr.IsValid() {
			return hostinfo.finishBulkProbe(round, time.Now())
		}
		remote = remoteVia{addr: addr, uplink: key.uplink}
	}

	nb := make([]byte, 12)
	out := make([]byte, mtu)
sendLoop:
	for seq := uint16(0); seq < st.total; seq++ {
		if ctx.Err() != nil {
			break
		}
		payload := bulkProbePayload(round, seq, st.total, int(st.pktBytes))
		cm.intf.sendNoMetricsVia(header.Test, header.TestRequest, hostinfo.ConnectionState,
			hostinfo, remote, via, payload, nb, out, 0)
		if seq+1 < st.total {
			t := time.NewTimer(bulkProbePacing)
			select {
			case <-ctx.Done():
				t.Stop()
				break sendLoop
			case <-t.C:
			}
		}
	}

	waitTimer := time.NewTimer(bulkProbeWait)
	defer waitTimer.Stop()
	select {
	case <-st.done:
	case <-waitTimer.C:
	case <-ctx.Done():
	}

	res, ok := hostinfo.finishBulkProbe(round, time.Now())
	if ok && res.State != "ok" {
		cm.l.Info("Bulk 32KB probe degraded",
			"vpnAddrs", hostinfo.vpnAddrs,
			"via", bulkKeyLabel(key),
			"state", res.State,
			"recvPkts", res.RecvPackets,
			"sentPkts", res.SentPackets,
			"maxContigBytes", res.MaxContigBytes,
			"bulkGate", cm.bulkProbeGate.Load(),
		)
		if cm.bulkProbeGate.Load() && cm.linkReporter != nil {
			cm.linkReporter.Nudge()
		}
		if (res.State == "cut" || res.State == "fail") && cm.intf != nil && cm.intf.exitClient != nil && len(hostinfo.vpnAddrs) > 0 {
			if curKey, haveCur := hostinfo.currentPathKey(); haveCur && key == curKey {
				cm.intf.exitClient.NotifyPeerDegraded(hostinfo.vpnAddrs[0])
			}
		}
	}
	return res, ok
}

func bulkKeyLabel(k pathKey) string {
	if !k.relay.IsValid() {
		return "direct"
	}
	if k.chainNext.IsValid() {
		return k.relay.String() + "->" + k.chainNext.String()
	}
	return k.relay.String()
}

// maybeBulkProbe schedules at most one staggered background 32 KB probe across
// the node every bulkBgMinGap so peers get periodic bulk verification without
// blocking the connectionManager tick loop or creating traffic spikes.
func (cm *connectionManager) maybeBulkProbe(hostinfo *HostInfo, now time.Time) {
	interval := time.Duration(cm.bulkProbeInterval.Load())
	if interval <= 0 || hostinfo == nil || cm.intf == nil {
		return
	}
	if !hostinfo.bulkDue(now, interval) {
		return
	}
	key, ok := hostinfo.currentPathKey()
	if !ok {
		return
	}
	// On a multi-uplink lighthouse, avoid sending 34 KB background bursts over
	// u0 (:4242): wait for path probing to migrate the tunnel onto u1..u3 (and
	// keep :4242 under 16 KB TSPU/DPI caps if a peer stays on u0 behind NAT).
	if cm.isMultiUplinkLighthouse() && !key.relay.IsValid() && key.uplink == 0 {
		return
	}
	cm.triggerAsyncBulkProbe(hostinfo, key, now, true)
}

// triggerAsyncBulkProbe starts an asynchronous single-flight bulk probe on key.
// When staggered is true it enforces bulkBgMinGap between background probes.
func (cm *connectionManager) triggerAsyncBulkProbe(hostinfo *HostInfo, key pathKey, now time.Time, staggered bool) bool {
	cm.bulkBgMu.Lock()
	if cm.bulkBgBusy {
		cm.bulkBgMu.Unlock()
		return false
	}
	if staggered && !cm.bulkBgNextAt.IsZero() && now.Before(cm.bulkBgNextAt) {
		cm.bulkBgMu.Unlock()
		return false
	}
	cm.bulkBgBusy = true
	if staggered {
		cm.bulkBgNextAt = now.Add(bulkBgMinGap)
	}
	ctx := cm.bulkCtx
	if ctx == nil {
		ctx = context.Background()
	}
	cm.bulkBgMu.Unlock()

	go func() {
		defer func() {
			cm.bulkBgMu.Lock()
			cm.bulkBgBusy = false
			cm.bulkBgMu.Unlock()
		}()
		if _, ok := cm.runBulkProbeLeg(ctx, hostinfo, key); ok {
			cm.linkReporter.Nudge()
		}
	}()
	return true
}

// filterBulkBlocked removes legs with fresh "cut"/"fail" 32 KB measurements
// when timers.bulk_probe_gate is enabled. Never removes every leg (keeps
// fallback if all candidate paths are failing bulk).
func filterBulkBlocked(hostinfo *HostInfo, live []probeLeg, now time.Time) []probeLeg {
	if len(live) <= 1 {
		return live
	}
	var kept []probeLeg
	for _, l := range live {
		if !hostinfo.bulkBlocked(l.key(), now) {
			kept = append(kept, l)
		}
	}
	if len(kept) == 0 {
		return live
	}
	return kept
}

// LastBulkTest returns the last completed on-demand 32 KB test sweep, or an
// empty report seeded with node metadata if none has run yet.
func (c *Control) LastBulkTest() BulkTestReport {
	c.bulkMu.Lock()
	rep := c.bulkLastReport
	c.bulkMu.Unlock()
	if rep.Origin == "" && c.f != nil && len(c.f.myVpnAddrs) > 0 {
		rep.Origin = c.f.myVpnAddrs[0].String()
	}
	if rep.PacketB == 0 {
		rep.PacketB = bulkProbePacketBytes
		rep.BurstB = bulkProbePacketBytes * bulkProbePacketCount
	}
	if c.f != nil && c.f.connectionManager != nil {
		rep.BulkGate = c.f.connectionManager.bulkProbeGate.Load()
	}
	if rep.Results == nil {
		rep.Results = []BulkTestPeerResult{}
	}
	return rep
}

// RunBulkTest executes a rate-limited, single-flight 32 KB sweep from this node
// to every peer currently in the hostmap. Returns errBulkTestInProgress or
// errBulkTestCooldown (with remaining wait) when throttled.
func (c *Control) RunBulkTest(ctx context.Context) (BulkTestReport, time.Duration, error) {
	now := time.Now()
	c.bulkMu.Lock()
	if c.bulkRunning {
		c.bulkMu.Unlock()
		return BulkTestReport{}, 0, errBulkTestInProgress
	}
	if !c.bulkLastAt.IsZero() {
		if rem := bulkTestCooldown - now.Sub(c.bulkLastAt); rem > 0 {
			c.bulkMu.Unlock()
			return BulkTestReport{}, rem, errBulkTestCooldown
		}
	}
	c.bulkRunning = true
	c.bulkMu.Unlock()

	defer func() {
		c.bulkMu.Lock()
		c.bulkRunning = false
		c.bulkLastAt = time.Now()
		c.bulkMu.Unlock()
	}()

	started := time.Now()
	if c.f == nil || c.f.hostMap == nil || c.f.connectionManager == nil {
		return BulkTestReport{
			StartedAt: started.UTC().Format(time.RFC3339),
			PacketB:   bulkProbePacketBytes,
			BurstB:    bulkProbePacketBytes * bulkProbePacketCount,
			Results:   []BulkTestPeerResult{},
		}, 0, nil
	}
	selfAddr := netip.Addr{}
	if len(c.f.myVpnAddrs) > 0 {
		selfAddr = c.f.myVpnAddrs[0]
	}

	targetSet := make(map[netip.Addr]struct{})
	if rows, ok := c.linkMapView(started); ok {
		for _, r := range rows {
			if r.Origin.IsValid() && r.Origin != selfAddr {
				targetSet[r.Origin] = struct{}{}
			}
		}
	}
	for _, h := range c.f.hostMap.uniqueHosts() {
		if len(h.vpnAddrs) > 0 && h.vpnAddrs[0] != selfAddr {
			targetSet[h.vpnAddrs[0]] = struct{}{}
		}
	}

	targets := make([]netip.Addr, 0, len(targetSet))
	for a := range targetSet {
		targets = append(targets, a)
	}
	slices.SortFunc(targets, func(a, b netip.Addr) int { return a.Compare(b) })

	// Wake any idle on-demand peers from the link map in parallel before testing.
	woke := false
	for _, a := range targets {
		if c.f.handshakeManager != nil && c.f.hostMap.QueryVpnAddr(a) == nil {
			c.f.Handshake(a)
			woke = true
		}
	}
	if woke {
		t := time.NewTimer(bulkHandshakeGrace)
		select {
		case <-ctx.Done():
			t.Stop()
		case <-t.C:
		}
	}

	rep := BulkTestReport{
		Origin:    selfAddr.String(),
		StartedAt: started.UTC().Format(time.RFC3339),
		PacketB:   bulkProbePacketBytes,
		BurstB:    bulkProbePacketBytes * bulkProbePacketCount,
		BulkGate:  c.f.connectionManager.bulkProbeGate.Load(),
		Results:   make([]BulkTestPeerResult, 0, len(targets)),
	}

	cm := c.f.connectionManager
	for _, a := range targets {
		if ctx.Err() != nil {
			break
		}
		hi := c.f.hostMap.QueryVpnAddr(a)
		if hi == nil {
			rep.Results = append(rep.Results, BulkTestPeerResult{
				Peer:       a.String(),
				ActivePath: "none",
				Via:        "none",
				Hops:       0,
				State:      "no_tunnel",
			})
			rep.Summary.Total++
			rep.Summary.NoTunnel++
			continue
		}

		key, ok := hi.currentPathKey()
		if !ok {
			rep.Results = append(rep.Results, BulkTestPeerResult{
				Peer:       a.String(),
				ActivePath: "unknown",
				Via:        "none",
				Hops:       0,
				State:      "no_tunnel",
			})
			rep.Summary.Total++
			rep.Summary.NoTunnel++
			continue
		}

		res, ran := cm.runBulkProbeLeg(ctx, hi, key)
		pr := BulkTestPeerResult{
			Peer:       a.String(),
			ActivePath: bulkKeyLabel(key),
			Via:        "direct",
			Hops:       1,
		}
		if key.relay.IsValid() {
			pr.Via = key.relay.String()
			pr.Hops = 2
			if key.chainNext.IsValid() {
				pr.Chain = key.chainNext.String()
				pr.Hops = 3
			}
		}
		if ran {
			pr.State = res.State
			pr.SentBytes = res.SentBytes
			pr.RecvBytes = res.RecvBytes
			pr.MaxContigBytes = res.MaxContigBytes
			pr.SentPackets = res.SentPackets
			pr.RecvPackets = res.RecvPackets
			pr.RttMs = res.RttMs
			pr.DurationMs = res.DurationMs
		} else {
			pr.State = "fail"
		}

		// If currently routed via relay and a direct remote is known, also probe
		// the direct leg so operators can see whether direct is bulk-capped.
		if key.relay.IsValid() && hi.GetRemote().IsValid() && ctx.Err() == nil {
			_, up := hi.GetRemoteVia()
			if dres, dok := cm.runBulkProbeLeg(ctx, hi, pathKey{uplink: up}); dok {
				pr.DirectBulk = controlBulkStatOf(dres, time.Now())
			}
		}

		rep.Results = append(rep.Results, pr)
		rep.Summary.Total++
		switch pr.State {
		case "ok":
			rep.Summary.OK++
		case "cut":
			rep.Summary.Cut++
		default:
			rep.Summary.Fail++
		}
	}

	rep.ElapsedMs = time.Since(started).Milliseconds()

	c.bulkMu.Lock()
	c.bulkLastReport = rep
	c.bulkMu.Unlock()
	cm.linkReporter.Nudge()
	return rep, 0, nil
}
