package nebula

import (
	"net/netip"
	"sync"
	"testing"

	"github.com/gaissmai/bart"
	"github.com/rcrowley/go-metrics"
	"github.com/slackhq/nebula/firewall"
	"github.com/slackhq/nebula/noiseutil"
	"github.com/slackhq/nebula/overlay/batch"
	"github.com/slackhq/nebula/overlay/tio"
	"github.com/slackhq/nebula/test"
	"github.com/slackhq/nebula/udp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type trafficSampleEvent struct {
	outbound bool
	peerIP   netip.Addr
	packet   []byte
}

func newTrafficSampleTestInterface(t *testing.T, selfPrefix netip.Prefix, ec *exitClient) (*Interface, *Control, *capturingTun, *rxContext) {
	t.Helper()
	f, tun, rxc := newDataPlaneTestInterface(t, selfPrefix, nil, "listen:\n  port: 4242\n", nil)
	require.NoError(t, f.firewall.AddRule(false, firewall.ProtoAny, firewall.PortAny, firewall.PortAny, nil, "any", "", "any", "", ""))
	f.exitClient = ec
	f.writers = []udp.Conn{udp.NoopConn{}}
	f.metricNoPathDropped = metrics.NewCounter()
	f.metricTxDropped = metrics.NewCounter()
	f.connectionManager = &connectionManager{
		intf:          f,
		relayUsed:     make(map[uint32]struct{}),
		relayUsedLock: &sync.RWMutex{},
	}
	hm := newHostMap(f.l)
	var emptyRanges []netip.Prefix
	hm.preferredRanges.Store(&emptyRanges)
	f.hostMap = hm
	f.tryPromoteEvery.Store(1000)
	f.reQueryEvery.Store(1000)
	f.handshakeManager = NewHandshakeManager(f.l, hm, &LightHouse{}, f.writers[0], defaultHandshakeConfig)
	f.handshakeManager.f = f
	ctrl := &Control{f: f, l: f.l}
	return f, ctrl, tun, rxc
}

func addReadyPeer(t *testing.T, f *Interface, name string, vpnIP netip.Addr, remote netip.AddrPort) *HostInfo {
	t.Helper()
	initR, _ := runTestHandshake(t)
	ci, err := newConnectionStateFromResult(initR)
	require.NoError(t, err)

	hi := newTestPeerHostInfo(name, []netip.Addr{vpnIP}, []string{"peers"})
	ci.peerCert = hi.ConnectionState.peerCert
	ci.epoch = 1
	hi.ConnectionState = ci
	hi.remote.Store(&remoteVia{addr: remote})
	f.hostMap.unlockedAddHostInfo(hi, f)
	return hi
}

func TestTrafficSample_NilSafetyAndZeroAllocWhenDisabled(t *testing.T) {
	var nilCtrl *Control
	nilCtrl.SetTrafficSampleCallback(func(bool, netip.Addr, []byte) {})
	nilCtrl.SetTrafficSampleCallback(nil)

	emptyCtrl := &Control{}
	emptyCtrl.SetTrafficSampleCallback(func(bool, netip.Addr, []byte) {})

	f, ctrl, _, _ := newTrafficSampleTestInterface(t, netip.MustParsePrefix("10.42.0.10/16"), nil)
	hi := &HostInfo{vpnAddrs: []netip.Addr{netip.MustParseAddr("10.42.0.20")}}
	pkt := buildIPv4(netip.MustParseAddr("10.42.0.10"), netip.MustParseAddr("10.42.0.20"), udpDatagram)

	// Nil callback never panics and allocates 0 bytes on fast path.
	f.sampleTraffic(true, hi, pkt)
	allocs := testing.AllocsPerRun(50, func() {
		f.sampleTraffic(true, hi, pkt)
	})
	assert.Zero(t, allocs)

	called := 0
	ctrl.SetTrafficSampleCallback(func(outbound bool, peerIP netip.Addr, packet []byte) {
		called++
	})
	f.sampleTraffic(true, hi, pkt)
	assert.Equal(t, 1, called)

	// Passing nil disables the callback cleanly.
	ctrl.SetTrafficSampleCallback(nil)
	f.sampleTraffic(true, hi, pkt)
	assert.Equal(t, 1, called)

	allocsAfterDisable := testing.AllocsPerRun(50, func() {
		f.sampleTraffic(true, hi, pkt)
	})
	assert.Zero(t, allocsAfterDisable)
}

func TestTrafficSample_OutboundAndInboundPaths(t *testing.T) {
	selfPrefix := netip.MustParsePrefix("10.42.0.10/16")
	selfIP := selfPrefix.Addr()
	normalPeerIP := netip.MustParseAddr("10.42.0.20")
	exitPeerIP := netip.MustParseAddr("10.42.0.50")

	ec, err := newExitClient(exitClientOptions{
		Config: ExitClientConfig{
			DefaultEnabled: true,
			Exits:          []netip.Addr{exitPeerIP},
		},
		Logger: test.NewLogger(),
	})
	require.NoError(t, err)
	require.NoError(t, ec.SelectActiveExit(exitPeerIP))

	f, ctrl, tun, rxc := newTrafficSampleTestInterface(t, selfPrefix, ec)
	normalHI := addReadyPeer(t, f, "peer-a", normalPeerIP, netip.MustParseAddrPort("198.51.100.10:4242"))
	exitHI := addReadyPeer(t, f, "exit-a", exitPeerIP, netip.MustParseAddrPort("198.51.100.50:4242"))
	exitHI.networks = new(bart.Table[NetworkType])
	exitHI.networks.Insert(netip.MustParsePrefix("0.0.0.0/0"), NetworkTypeUnsafe)
	exitHI.networks.Insert(netip.PrefixFrom(exitPeerIP, 32), NetworkTypeVPN)

	var samples []trafficSampleEvent
	ctrl.SetTrafficSampleCallback(func(outbound bool, peerIP netip.Addr, packet []byte) {
		samples = append(samples, trafficSampleEvent{
			outbound: outbound,
			peerIP:   peerIP,
			packet:   append([]byte(nil), packet...),
		})
	})

	sb := f.newSendBatches(0, batch.SendBatchCap*(udp.MTU+32))
	nb := make([]byte, 12)
	rejectBuf := make([]byte, mtu)

	// 1. Outbound to normal mesh peer.
	meshOutPkt := buildIPv4(selfIP, normalPeerIP, udpDatagram)
	f.consumeInsidePacket(tio.Packet{Bytes: meshOutPkt}, &firewall.ParsedPacket{}, nb, sb, rejectBuf, 0, nil)

	// 2. Outbound to internet destination via exit_client default route.
	exitOutPkt := buildIPv4(selfIP, netip.MustParseAddr("203.0.113.7"), tcpSyn)
	f.consumeInsidePacket(tio.Packet{Bytes: exitOutPkt}, &firewall.ParsedPacket{}, nb, sb, rejectBuf, 0, nil)

	// 3. Outbound handshake-cached packet path (sendMessageNow).
	cachedPkt := buildIPv4(selfIP, normalPeerIP, icmpEcho)
	f.sendMessageNow(0, 0, normalHI, cachedPkt, make([]byte, 12), make([]byte, mtu))

	// 4. Inbound allowed packet right before batcher.Commit.
	inPkt := buildIPv4(normalPeerIP, selfIP, udpDatagram)
	f.handleOutsideMessagePacket(normalHI, 1, inPkt, rxc)
	require.NoError(t, rxc.batcher.Flush())
	require.Len(t, tun.writes, 1)

	require.Len(t, samples, 4)

	assert.Equal(t, trafficSampleEvent{outbound: true, peerIP: normalPeerIP, packet: meshOutPkt}, samples[0])
	assert.Equal(t, trafficSampleEvent{outbound: true, peerIP: exitPeerIP, packet: exitOutPkt}, samples[1])
	assert.Equal(t, trafficSampleEvent{outbound: true, peerIP: normalPeerIP, packet: cachedPkt}, samples[2])
	assert.Equal(t, trafficSampleEvent{outbound: false, peerIP: normalPeerIP, packet: inPkt}, samples[3])
}

func TestTrafficSample_FailedEncryptNotCounted(t *testing.T) {
	selfPrefix := netip.MustParsePrefix("10.42.0.10/16")
	peerIP := netip.MustParseAddr("10.42.0.20")
	f, ctrl, _, _ := newTrafficSampleTestInterface(t, selfPrefix, nil)
	hi := addReadyPeer(t, f, "peer-err", peerIP, netip.MustParseAddrPort("198.51.100.10:4242"))

	var called int
	ctrl.SetTrafficSampleCallback(func(bool, netip.Addr, []byte) {
		called++
	})

	// Force EncryptDanger to fail by using a typed-nil cipher state on a packet segment.
	hi.ConnectionState.eKey = (*noiseutil.CipherStateAESGCM)(nil)
	pkt := buildIPv4(selfPrefix.Addr(), peerIP, udpDatagram)
	out := f.sendInsideEncrypt(hi, hi.ConnectionState, pkt, make([]byte, mtu), make([]byte, 12))
	assert.Nil(t, out)
	assert.Zero(t, called, "failed encrypt must not be sampled")
}
