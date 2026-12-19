package nebula

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gaissmai/bart"
	"github.com/slackhq/nebula/config"
	"github.com/slackhq/nebula/iputil"
	"github.com/slackhq/nebula/overlay/checksum"
	"github.com/slackhq/nebula/test"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/goleak"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	gvheader "gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	gvipv4 "gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	gvipv6 "gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	gvtcp "gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	gvudp "gvisor.dev/gvisor/pkg/tcpip/transport/udp"
)

type stubMTUProvider map[netip.Addr]int

func (m stubMTUProvider) MTUFor(ip netip.Addr) int {
	return m[ip.Unmap()]
}

func TestExitNatPolicyAndReload(t *testing.T) {
	ignore := goleak.IgnoreCurrent()
	defer goleak.VerifyNone(t, ignore)
	l := test.NewLogger()

	t.Run("defaults and deny_cidrs omission vs explicit empty", func(t *testing.T) {
		c := config.NewC(l)
		require.NoError(t, c.LoadString("exit_nat:\n  enabled: true\n  mark: \"0x5b\"\n"))
		pol, err := parseExitNatPolicy(c)
		require.NoError(t, err)
		assert.Equal(t, 0x5b, pol.mark)
		assert.Equal(t, defaultExitNatMaxTCPConns, pol.maxTCPConns)
		assert.Equal(t, defaultExitNatMaxUDPSessions, pol.maxUDPSessions)
		assert.True(t, pol.icmpEnabled)
		assert.False(t, pol.hasAllowList)

		vpnNets := new(bart.Lite)
		vpnNets.Insert(netip.MustParsePrefix("10.42.0.0/16"))
		en, err := newExitNat(context.Background(), exitNatOptions{
			Policy:      pol,
			VpnNetworks: vpnNets,
			Logger:      l,
			SendReply:   func(netip.Addr, []byte) {},
		})
		require.NoError(t, err)
		defer en.Close()

		// Default deny_cidrs blocks RFC1918/link-local/CGNAT/ULA and always-denied ranges.
		for _, ip := range []string{
			"10.1.2.3", "172.16.0.1", "192.168.1.5", "169.254.1.1", "100.64.0.1",
			"fc00::1", "fe80::1", "127.0.0.1", "::1", "0.0.0.1", "::", "224.0.0.1", "ff02::1", "10.42.0.9",
		} {
			assert.True(t, en.isDenied(pol, netip.MustParseAddr(ip)), "expected %s denied by default", ip)
		}
		assert.False(t, en.isDenied(pol, netip.MustParseAddr("1.1.1.1")))
		assert.False(t, en.isDenied(pol, netip.MustParseAddr("2606:4700::1")))

		// Explicit deny_cidrs: [] permits RFC1918 LAN targets, but STILL denies loopback/unspecified/multicast/VPN.
		res := c.ReloadConfigString("exit_nat:\n  enabled: true\n  deny_cidrs: []\n")
		require.NoError(t, res.Err)
		en.ReloadConfig(c, nil)
		pol2 := en.policy.Load()
		assert.False(t, en.isDenied(pol2, netip.MustParseAddr("192.168.1.5")))
		assert.False(t, en.isDenied(pol2, netip.MustParseAddr("172.16.1.1")))
		for _, ip := range []string{"127.0.0.1", "::1", "0.0.0.0", "::", "224.0.0.1", "ff02::1", "10.42.0.9"} {
			assert.True(t, en.isDenied(pol2, netip.MustParseAddr(ip)), "expected %s unconditionally denied", ip)
		}
	})

	t.Run("ownership allow_cidrs and reload errors", func(t *testing.T) {
		c := config.NewC(l)
		require.NoError(t, c.LoadString(`
exit_nat:
  enabled: true
  allow_cidrs:
    - 1.1.1.0/24
    - 192.168.1.0/24
`))
		pol, err := parseExitNatPolicy(c)
		require.NoError(t, err)
		en, err := newExitNat(context.Background(), exitNatOptions{
			Policy:    pol,
			Logger:    l,
			SendReply: func(netip.Addr, []byte) {},
		})
		require.NoError(t, err)
		defer en.Close()
		c.RegisterReloadCallback(en.ReloadConfig)

		src := netip.MustParseAddr("10.42.0.2")
		// Outside allow_cidrs -> returns false (can fall through to TUN).
		assert.False(t, en.HandleInbound([]byte{0x45}, src, netip.MustParseAddr("8.8.8.8")))
		// Inside allow_cidrs AND denied by default deny_cidrs -> owned (returns true), dropped & counted.
		assert.True(t, en.HandleInbound([]byte{0x45}, src, netip.MustParseAddr("192.168.1.10")))
		assert.Equal(t, int64(1), en.Status().DroppedDenied)

		// Invalid reload fails cleanly and preserves existing policy.
		res := c.ReloadConfigString("exit_nat:\n  enabled: true\n  allow_cidrs:\n    - not-a-cidr\n")
		require.NoError(t, res.Err)
		assert.True(t, res.Failed)
		assert.True(t, en.policy.Load().hasAllowList)

		// Changing exit_nat.enabled flags restart required.
		res = c.ReloadConfigString("exit_nat:\n  enabled: false\n  mtu: 1200\n")
		require.NoError(t, res.Err)
		assert.False(t, res.Failed)
		assert.True(t, res.RestartRequired)
		assert.Equal(t, 1200, en.policy.Load().mtu)
	})

	t.Run("validation errors and effective MTU clamping", func(t *testing.T) {
		cases := []struct {
			name string
			yaml string
		}{
			{"negative mtu", "exit_nat:\n  mtu: -1\n"},
			{"bad mark", "exit_nat:\n  mark: xyz\n"},
			{"zero max_tcp_conns", "exit_nat:\n  max_tcp_conns: 0\n"},
			{"zero max_udp_sessions", "exit_nat:\n  max_udp_sessions: 0\n"},
			{"bad duration", "exit_nat:\n  tcp_dial_timeout: bogus\n"},
			{"non-positive duration", "exit_nat:\n  udp_idle_timeout: 0s\n"},
			{"bad deny_cidrs scalar", "exit_nat:\n  deny_cidrs: 10.0.0.0/8\n"},
			{"bad cidr", "exit_nat:\n  deny_cidrs:\n    - 999.999.0.0/24\n"},
			{"ipv4-mapped ipv6 deny_cidrs", "exit_nat:\n  deny_cidrs:\n    - \"::ffff:192.168.0.0/112\"\n"},
			{"ipv4-mapped ipv6 allow_cidrs", "exit_nat:\n  allow_cidrs:\n    - \"::ffff:1.1.1.0/120\"\n"},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				c := config.NewC(l)
				require.NoError(t, c.LoadString(tc.yaml))
				_, err := parseExitNatPolicy(c)
				assert.Error(t, err)
			})
		}

		peerLow := netip.MustParseAddr("10.42.0.5")
		peerHigh := netip.MustParseAddr("10.42.0.6")
		en, err := newExitNat(context.Background(), exitNatOptions{
			Policy:      &exitNatPolicy{mtu: 1250},
			MTUProvider: stubMTUProvider{peerLow: 1180, peerHigh: 1400},
			FallbackMTU: 1300,
			Logger:      l,
			SendReply:   func(netip.Addr, []byte) {},
		})
		require.NoError(t, err)
		defer en.Close()

		assert.Equal(t, 1180, en.effectiveMTU(en.policy.Load(), peerLow, false))
		assert.Equal(t, 1250, en.effectiveMTU(en.policy.Load(), peerHigh, false))
		assert.Equal(t, 1280, en.effectiveMTU(en.policy.Load(), peerLow, true))
		assert.Equal(t, 576, en.effectiveMTU(&exitNatPolicy{mtu: 300}, peerLow, false))
	})
}

func TestExitNatClampTCPMSS(t *testing.T) {
	cases := []struct {
		name      string
		build     func() []byte
		peerMTU   int
		wantMod   bool
		wantMSS   uint16
		hasMSSOpt bool
	}{
		{
			name:      "ipv4 SYN clamped",
			build:     func() []byte { return makeTestTCPIPv4Packet(tcpFlagSYN, true, 1460, false) },
			peerMTU:   1180,
			wantMod:   true,
			wantMSS:   1140,
			hasMSSOpt: true,
		},
		{
			name:      "ipv4 SYN-ACK with leading NOP clamped",
			build:     func() []byte { return makeTestTCPIPv4Packet(tcpFlagSYN|0x10, true, 1460, true) },
			peerMTU:   1180,
			wantMod:   true,
			wantMSS:   1140,
			hasMSSOpt: true,
		},
		{
			name:      "ipv4 SYN smaller MSS untouched",
			build:     func() []byte { return makeTestTCPIPv4Packet(tcpFlagSYN, true, 1000, false) },
			peerMTU:   1180,
			wantMod:   false,
			wantMSS:   1000,
			hasMSSOpt: true,
		},
		{
			name:      "ipv4 SYN without MSS option untouched",
			build:     func() []byte { return makeTestTCPIPv4Packet(tcpFlagSYN, false, 0, false) },
			peerMTU:   1180,
			wantMod:   false,
			hasMSSOpt: false,
		},
		{
			name:      "ipv4 non-SYN ACK untouched",
			build:     func() []byte { return makeTestTCPIPv4Packet(0x10, true, 1460, false) },
			peerMTU:   1180,
			wantMod:   false,
			wantMSS:   1460,
			hasMSSOpt: true,
		},
		{
			name:      "ipv6 SYN clamped",
			build:     func() []byte { return makeTestTCPIPv6Packet(tcpFlagSYN, true, 1440) },
			peerMTU:   1280,
			wantMod:   true,
			wantMSS:   1220,
			hasMSSOpt: true,
		},
		{
			name:      "ipv6 SYN-ACK clamped",
			build:     func() []byte { return makeTestTCPIPv6Packet(tcpFlagSYN|0x10, true, 1440) },
			peerMTU:   1300,
			wantMod:   true,
			wantMSS:   1240,
			hasMSSOpt: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			pkt := tc.build()
			mod := clampTCPMSS(pkt, tc.peerMTU)
			assert.Equal(t, tc.wantMod, mod)
			if tc.hasMSSOpt {
				gotMSS, ok := readTestTCPMSS(pkt)
				require.True(t, ok)
				assert.Equal(t, tc.wantMSS, gotMSS)
			}
			// Recomputing checksum must yield the exact same value on the wire.
			before := append([]byte(nil), pkt...)
			iputil.SetTransportChecksum(pkt)
			assert.Equal(t, before, pkt, "TCP checksum must be valid after clamp")
		})
	}
}

func TestExitNatFragmentIPv4AndICMPNeeded(t *testing.T) {
	payload := bytes.Repeat([]byte("nebula-exit-nat!"), 120) // 1920 bytes
	pkt := makeTestUDPIPv4Packet(payload, false)

	frags, ok := fragmentIPv4(pkt, 1180)
	require.True(t, ok)
	require.GreaterOrEqual(t, len(frags), 2)

	var reassembled []byte
	for i, f := range frags {
		assert.LessOrEqual(t, len(f), 1180)
		assert.Equal(t, len(f), int(binary.BigEndian.Uint16(f[2:4])))
		// Valid IPv4 header checksum sums to 0xffff (complement == 0).
		assert.Equal(t, uint16(0), ^checksum.Checksum(f[:20], 0))

		ff := binary.BigEndian.Uint16(f[6:8])
		off := int(ff&0x1fff) * 8
		assert.Equal(t, len(reassembled), off)
		if i < len(frags)-1 {
			assert.NotZero(t, ff&0x2000, "MF must be set on non-final fragment")
		} else {
			assert.Zero(t, ff&0x2000, "MF must be clear on final fragment")
		}
		reassembled = append(reassembled, f[20:]...)
	}
	assert.Equal(t, pkt[20:], reassembled)

	// DF=1 packet must not be fragmented, and ICMPv4 Type 3 Code 4 must carry nextHopMTU.
	dfPkt := makeTestUDPIPv4Packet(payload, true)
	_, ok = fragmentIPv4(dfPkt, 1180)
	assert.False(t, ok)

	icmpErr := buildICMPv4FragNeeded(dfPkt, 1180)
	require.NotNil(t, icmpErr)
	assert.Equal(t, uint16(0), ^checksum.Checksum(icmpErr[:20], 0))
	assert.Equal(t, byte(3), icmpErr[20])
	assert.Equal(t, byte(4), icmpErr[21])
	assert.Equal(t, uint16(1180), binary.BigEndian.Uint16(icmpErr[26:28]))
	assert.Equal(t, uint16(0), ^checksum.Checksum(icmpErr[20:], 0))
	// Must never generate ICMP error for an ICMP packet.
	assert.Nil(t, buildICMPv4FragNeeded(icmpErr, 1180))
}

func TestExitNatBuildICMPv6PacketTooBig(t *testing.T) {
	// Build an oversized 1500-byte IPv6 TCP packet.
	origPayload := bytes.Repeat([]byte("ipv6-ptb-payload"), 90) // 1440 bytes
	orig := make([]byte, exitNatIPv6HdrLen+20+len(origPayload))
	orig[0] = 0x60
	binary.BigEndian.PutUint16(orig[4:6], uint16(20+len(origPayload)))
	orig[6] = iputil.IPProtocolTCP
	orig[7] = 64
	origSrc := netip.MustParseAddr("2606:4700::1")
	origDst := netip.MustParseAddr("fd00::2")
	copy(orig[8:24], origSrc.AsSlice())
	copy(orig[24:40], origDst.AsSlice())
	copy(orig[exitNatIPv6HdrLen+20:], origPayload)

	ptb := buildICMPv6PacketTooBig(orig, 1280)
	require.NotNil(t, ptb)
	assert.Equal(t, exitNatMinIPv6MTU, len(ptb), "ICMPv6 PTB must cap total packet size at 1280 bytes")
	assert.Equal(t, byte(6), ptb[0]>>4)
	assert.Equal(t, uint16(exitNatMinIPv6MTU-exitNatIPv6HdrLen), binary.BigEndian.Uint16(ptb[4:6]))
	assert.Equal(t, byte(iputil.IPProtocolICMPv6), ptb[6])
	assert.Equal(t, origDst.AsSlice(), ptb[8:24])
	assert.Equal(t, origSrc.AsSlice(), ptb[24:40])

	icmpMsg := ptb[exitNatIPv6HdrLen:]
	assert.Equal(t, byte(2), icmpMsg[0], "RFC 4443 Type 2 Packet Too Big")
	assert.Equal(t, byte(0), icmpMsg[1], "RFC 4443 Code 0")
	assert.Equal(t, uint32(1280), binary.BigEndian.Uint32(icmpMsg[4:8]))
	assert.Equal(t, orig[:exitNatMinIPv6MTU-exitNatIPv6HdrLen-exitNatICMPHdrLen], icmpMsg[exitNatICMPHdrLen:])

	// Verify RFC 4443 / IPv6 pseudo-header checksum using gVisor's ICMPv6Checksum.
	hdrCheck := bytes.Clone(icmpMsg)
	hdrCheck[2], hdrCheck[3] = 0, 0
	wantCsum := gvheader.ICMPv6Checksum(gvheader.ICMPv6ChecksumParams{
		Header: gvheader.ICMPv6(hdrCheck),
		Src:    tcpip.AddrFrom16([16]byte(ptb[8:24])),
		Dst:    tcpip.AddrFrom16([16]byte(ptb[24:40])),
	})
	assert.Equal(t, wantCsum, binary.BigEndian.Uint16(icmpMsg[2:4]))

	// Never generate ICMPv6 PTB in response to an ICMPv6 error, IPv4, short packet, or MTU < 1280.
	assert.Nil(t, buildICMPv6PacketTooBig(ptb, 1280))
	assert.Nil(t, buildICMPv6PacketTooBig(makeTestUDPIPv4Packet([]byte("v4"), true), 1280))
	assert.Nil(t, buildICMPv6PacketTooBig(orig[:20], 1280))
	assert.Nil(t, buildICMPv6PacketTooBig(orig, 1279))
}

// testPeerNet wires a real client gVisor netstack directly to an exitNat instance
// so TCP/UDP end-to-end tests exercise real packet framing, MSS clamping, RSTs,
// and MTU enforcement with zero time.Sleep.
type testPeerNet struct {
	clientIP netip.Addr
	clientS  *stack.Stack
	clientEP *channel.Endpoint
	exitNat  *exitNat

	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup

	mu          sync.Mutex
	maxReplyLen int
	sawSYNACK   bool
	synAckMSS   uint16
	sawRST      bool
}

func newTestPeerNet(t *testing.T, peerMTU int, pol *exitNatPolicy) *testPeerNet {
	t.Helper()
	clientIP := netip.MustParseAddr("10.42.0.2")
	vpnNets := new(bart.Lite)
	vpnNets.Insert(netip.MustParsePrefix("10.42.0.0/16"))

	ctx, cancel := context.WithCancel(context.Background())
	p := &testPeerNet{clientIP: clientIP, ctx: ctx, cancel: cancel}

	s := stack.New(stack.Options{
		NetworkProtocols: []stack.NetworkProtocolFactory{
			gvipv4.NewProtocolWithOptions(gvipv4.Options{AllowExternalLoopbackTraffic: true}),
			gvipv6.NewProtocol,
		},
		TransportProtocols: []stack.TransportProtocolFactory{gvtcp.NewProtocol, gvudp.NewProtocol},
	})
	sack := tcpip.TCPSACKEnabled(true)
	require.Nil(t, s.SetTransportProtocolOption(gvtcp.ProtocolNumber, &sack))
	ep := channel.New(1024, 1500, "")
	require.Nil(t, s.CreateNIC(1, ep))
	require.Nil(t, s.AddProtocolAddress(1, tcpip.ProtocolAddress{
		Protocol:          gvipv4.ProtocolNumber,
		AddressWithPrefix: tcpip.AddrFrom4(clientIP.As4()).WithPrefix(),
	}, stack.AddressProperties{}))
	v4Sub, _ := tcpip.NewSubnet(tcpip.AddrFrom4([4]byte{}), tcpip.MaskFrom(strings.Repeat("\x00", 4)))
	s.SetRouteTable([]tcpip.Route{{Destination: v4Sub, NIC: 1}})
	p.clientS = s
	p.clientEP = ep

	en, err := newExitNat(ctx, exitNatOptions{
		Policy:        pol,
		VpnNetworks:   vpnNets,
		MTUProvider:   stubMTUProvider{clientIP: peerMTU},
		FallbackMTU:   1400,
		Logger:        test.NewLogger(),
		allowLoopback: true,
		SendReply: func(dstVpnIP netip.Addr, raw []byte) {
			p.recordReply(raw)
			if dstVpnIP != clientIP || ctx.Err() != nil {
				return
			}
			pb := stack.NewPacketBuffer(stack.PacketBufferOptions{
				Payload: buffer.MakeWithData(bytes.Clone(raw)),
			})
			ep.InjectInbound(gvheader.IPv4ProtocolNumber, pb)
			pb.DecRef()
		},
	})
	require.NoError(t, err)
	p.exitNat = en

	p.wg.Add(1)
	go func() {
		defer p.wg.Done()
		for {
			pkt := ep.ReadContext(ctx)
			if pkt == nil {
				return
			}
			v := pkt.ToView()
			raw := bytes.Clone(v.AsSlice())
			v.Release()
			pkt.DecRef()
			if len(raw) >= 20 && raw[0]>>4 == 4 {
				src, _ := netip.AddrFromSlice(raw[12:16])
				dst, _ := netip.AddrFromSlice(raw[16:20])
				en.HandleInbound(raw, src, dst)
			}
		}
	}()
	return p
}

func (p *testPeerNet) recordReply(raw []byte) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(raw) > p.maxReplyLen {
		p.maxReplyLen = len(raw)
	}
	if len(raw) >= 40 && raw[0]>>4 == 4 && raw[9] == iputil.IPProtocolTCP {
		ihl := int(raw[0]&0x0f) << 2
		if len(raw) >= ihl+20 {
			flags := raw[ihl+13]
			if flags&(tcpFlagSYN|0x10) == (tcpFlagSYN | 0x10) {
				p.sawSYNACK = true
				if mss, ok := readTestTCPMSS(raw); ok {
					p.synAckMSS = mss
				}
			}
			if flags&0x04 != 0 {
				p.sawRST = true
			}
		}
	}
}

func (p *testPeerNet) close() {
	p.cancel()
	p.clientEP.Close()
	p.wg.Wait()
	_ = p.exitNat.Close()
	_ = p.clientS.RemoveNIC(1)
	p.clientS.Destroy()
}

func TestExitNatEndToEndTCPAndMTU(t *testing.T) {
	ignore := goleak.IgnoreCurrent()
	defer goleak.VerifyNone(t, ignore)

	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	require.NoError(t, err)
	defer ln.Close()

	var srvWG sync.WaitGroup
	srvWG.Add(1)
	go func() {
		defer srvWG.Done()
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_, _ = io.Copy(c, c)
	}()

	const peerMTU = 1180
	pol := &exitNatPolicy{
		maxTCPConns:    64,
		maxUDPSessions: 64,
		tcpDialTimeout: 5 * time.Second,
		tcpIdleTimeout: 30 * time.Second,
		udpIdleTimeout: 30 * time.Second,
		denyTable:      exitNatDefaultDenyTable,
	}
	pn := newTestPeerNet(t, peerMTU, pol)
	defer func() {
		pn.close()
		srvWG.Wait()
	}()

	srvAddr := ln.Addr().(*net.TCPAddr)
	dst := tcpip.FullAddress{
		NIC:  1,
		Addr: tcpip.AddrFrom4([4]byte{127, 0, 0, 1}),
		Port: uint16(srvAddr.Port),
	}
	conn, err := gonet.DialContextTCP(context.Background(), pn.clientS, dst, gvipv4.ProtocolNumber)
	require.NoError(t, err)

	payload := bytes.Repeat([]byte("0123456789abcdef"), 4096) // 64 KiB
	errCh := make(chan error, 1)
	go func() {
		_, werr := conn.Write(payload)
		_ = conn.CloseWrite()
		errCh <- werr
	}()

	got, err := io.ReadAll(conn)
	require.NoError(t, err)
	require.NoError(t, <-errCh)
	require.NoError(t, conn.Close())
	assert.Equal(t, payload, got)

	pn.mu.Lock()
	maxLen := pn.maxReplyLen
	sawSynAck := pn.sawSYNACK
	synAckMSS := pn.synAckMSS
	pn.mu.Unlock()

	assert.True(t, sawSynAck)
	assert.LessOrEqual(t, synAckMSS, uint16(peerMTU-40))
	assert.LessOrEqual(t, maxLen, peerMTU, "every returned TCP packet must respect peerMTU")
}

func TestExitNatTCPClosedPortRST(t *testing.T) {
	ignore := goleak.IgnoreCurrent()
	defer goleak.VerifyNone(t, ignore)

	// Grab and immediately close an ephemeral TCP port so dialing it refuses cleanly.
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	require.NoError(t, err)
	closedPort := ln.Addr().(*net.TCPAddr).Port
	require.NoError(t, ln.Close())

	pol := &exitNatPolicy{
		maxTCPConns:    64,
		maxUDPSessions: 64,
		tcpDialTimeout: 5 * time.Second,
		tcpIdleTimeout: 30 * time.Second,
		udpIdleTimeout: 30 * time.Second,
		denyTable:      exitNatDefaultDenyTable,
	}
	pn := newTestPeerNet(t, 1300, pol)
	defer pn.close()

	dst := tcpip.FullAddress{
		NIC:  1,
		Addr: tcpip.AddrFrom4([4]byte{127, 0, 0, 1}),
		Port: uint16(closedPort),
	}
	dialCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_, err = gonet.DialContextTCP(dialCtx, pn.clientS, dst, gvipv4.ProtocolNumber)
	require.Error(t, err)
	assert.NoError(t, dialCtx.Err(), "closed port must receive honest RST, not time out")

	pn.mu.Lock()
	sawRST := pn.sawRST
	pn.mu.Unlock()
	assert.True(t, sawRST)
	assert.GreaterOrEqual(t, pn.exitNat.Status().TCPDialErrors, int64(1))
}

func TestExitNatMaxTCPConns(t *testing.T) {
	ignore := goleak.IgnoreCurrent()
	defer goleak.VerifyNone(t, ignore)

	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	require.NoError(t, err)
	defer ln.Close()

	accepted := make(chan net.Conn, 1)
	go func() {
		c, err := ln.Accept()
		if err == nil {
			accepted <- c
		}
	}()

	pol := &exitNatPolicy{
		maxTCPConns:    1,
		maxUDPSessions: 64,
		tcpDialTimeout: 5 * time.Second,
		tcpIdleTimeout: 30 * time.Second,
		udpIdleTimeout: 30 * time.Second,
		denyTable:      exitNatDefaultDenyTable,
	}
	pn := newTestPeerNet(t, 1300, pol)
	defer pn.close()

	dst := tcpip.FullAddress{
		NIC:  1,
		Addr: tcpip.AddrFrom4([4]byte{127, 0, 0, 1}),
		Port: uint16(ln.Addr().(*net.TCPAddr).Port),
	}
	c1, err := gonet.DialContextTCP(context.Background(), pn.clientS, dst, gvipv4.ProtocolNumber)
	require.NoError(t, err)
	srvConn := <-accepted
	defer srvConn.Close()
	defer c1.Close()

	// Second connection must be rejected immediately with RST because max_tcp_conns == 1.
	dialCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_, err = gonet.DialContextTCP(dialCtx, pn.clientS, dst, gvipv4.ProtocolNumber)
	require.Error(t, err)
	assert.NoError(t, dialCtx.Err())
	assert.GreaterOrEqual(t, pn.exitNat.Status().TCPRejected, int64(1))
}

func TestExitNatEndToEndUDPAndLimit(t *testing.T) {
	ignore := goleak.IgnoreCurrent()
	defer goleak.VerifyNone(t, ignore)

	srvPC, err := net.ListenPacket("udp4", "127.0.0.1:0")
	require.NoError(t, err)
	defer srvPC.Close()

	var srvPackets atomic.Int64
	srvDone := make(chan struct{})
	go func() {
		defer close(srvDone)
		buf := make([]byte, 2048)
		for {
			n, addr, err := srvPC.ReadFrom(buf)
			if err != nil {
				return
			}
			srvPackets.Add(1)
			_, _ = srvPC.WriteTo(buf[:n], addr)
		}
	}()

	pol := &exitNatPolicy{
		maxTCPConns:    64,
		maxUDPSessions: 1,
		tcpDialTimeout: 5 * time.Second,
		tcpIdleTimeout: 30 * time.Second,
		udpIdleTimeout: 30 * time.Second,
		denyTable:      exitNatDefaultDenyTable,
	}
	pn := newTestPeerNet(t, 1300, pol)
	defer func() {
		pn.close()
		_ = srvPC.Close()
		<-srvDone
	}()

	srvPort := uint16(srvPC.LocalAddr().(*net.UDPAddr).Port)
	dst := &tcpip.FullAddress{
		NIC:  1,
		Addr: tcpip.AddrFrom4([4]byte{127, 0, 0, 1}),
		Port: srvPort,
	}

	u1, err := gonet.DialUDP(pn.clientS, &tcpip.FullAddress{NIC: 1, Port: 40001}, dst, gvipv4.ProtocolNumber)
	require.NoError(t, err)
	defer u1.Close()

	_, err = u1.Write([]byte("hello-udp"))
	require.NoError(t, err)
	reply := make([]byte, 64)
	_ = u1.SetReadDeadline(time.Now().Add(3 * time.Second))
	n, err := u1.Read(reply)
	require.NoError(t, err)
	assert.Equal(t, "hello-udp", string(reply[:n]))

	// While u1 occupies the single UDP session slot, a second 4-tuple must be rejected.
	u2, err := gonet.DialUDP(pn.clientS, &tcpip.FullAddress{NIC: 1, Port: 40002}, dst, gvipv4.ProtocolNumber)
	require.NoError(t, err)
	defer u2.Close()
	_, err = u2.Write([]byte("blocked-udp"))
	require.NoError(t, err)

	require.Eventually(t, func() bool {
		return pn.exitNat.Status().UDPRejected >= 1
	}, 2*time.Second, 5*time.Millisecond)
	assert.Equal(t, int64(1), srvPackets.Load())
}

func TestExitNatStatusJSON(t *testing.T) {
	rep := statusReport{
		Version: "v-test",
		Uptime:  "1s",
		ExitNat: &statusExitNat{
			Enabled:   true,
			MTU:       1300,
			TCPActive: 2,
			UDPActive: 3,
			RxPackets: 10,
			TxPackets: 12,
		},
	}
	b, err := json.Marshal(rep)
	require.NoError(t, err)
	assert.Contains(t, string(b), `"exitNat"`)

	var back statusReport
	require.NoError(t, json.Unmarshal(b, &back))
	require.NotNil(t, back.ExitNat)
	assert.Equal(t, rep.ExitNat, back.ExitNat)

	rep.ExitNat = nil
	b2, err := json.Marshal(rep)
	require.NoError(t, err)
	assert.NotContains(t, string(b2), `"exitNat"`)
}

// --- Packet builder helpers for pure unit tests ---

func makeTestTCPIPv4Packet(flags byte, withMSS bool, mss uint16, leadingNOP bool) []byte {
	var opts []byte
	if withMSS {
		if leadingNOP {
			opts = append(opts, tcpOptNOP, tcpOptNOP)
		}
		opts = append(opts, tcpOptMSS, tcpOptMSSLen, byte(mss>>8), byte(mss))
		for len(opts)%4 != 0 {
			opts = append(opts, tcpOptEOL)
		}
	}
	tcpLen := exitNatTCPMinHdrLen + len(opts)
	total := exitNatIPv4MinHdrLen + tcpLen
	pkt := make([]byte, total)
	pkt[0] = 0x45
	binary.BigEndian.PutUint16(pkt[2:4], uint16(total))
	pkt[8] = 64
	pkt[9] = iputil.IPProtocolTCP
	copy(pkt[12:16], []byte{10, 42, 0, 2})
	copy(pkt[16:20], []byte{1, 1, 1, 1})
	setIPv4HeaderChecksum(pkt[:20])

	tcpHdr := pkt[20:]
	binary.BigEndian.PutUint16(tcpHdr[0:2], 50000)
	binary.BigEndian.PutUint16(tcpHdr[2:4], 443)
	tcpHdr[12] = byte((tcpLen / 4) << 4)
	tcpHdr[13] = flags
	binary.BigEndian.PutUint16(tcpHdr[14:16], 65535)
	copy(tcpHdr[20:], opts)
	iputil.SetTransportChecksum(pkt)
	return pkt
}

func makeTestTCPIPv6Packet(flags byte, withMSS bool, mss uint16) []byte {
	var opts []byte
	if withMSS {
		opts = []byte{tcpOptMSS, tcpOptMSSLen, byte(mss >> 8), byte(mss)}
	}
	tcpLen := exitNatTCPMinHdrLen + len(opts)
	pkt := make([]byte, exitNatIPv6HdrLen+tcpLen)
	pkt[0] = 0x60
	binary.BigEndian.PutUint16(pkt[4:6], uint16(tcpLen))
	pkt[6] = iputil.IPProtocolTCP
	pkt[7] = 64
	copy(pkt[8:24], netip.MustParseAddr("fd00::2").AsSlice())
	copy(pkt[24:40], netip.MustParseAddr("2606:4700::1").AsSlice())

	tcpHdr := pkt[exitNatIPv6HdrLen:]
	binary.BigEndian.PutUint16(tcpHdr[0:2], 50000)
	binary.BigEndian.PutUint16(tcpHdr[2:4], 443)
	tcpHdr[12] = byte((tcpLen / 4) << 4)
	tcpHdr[13] = flags
	binary.BigEndian.PutUint16(tcpHdr[14:16], 65535)
	copy(tcpHdr[20:], opts)
	iputil.SetTransportChecksum(pkt)
	return pkt
}

func readTestTCPMSS(pkt []byte) (uint16, bool) {
	ipHdrLen, end, ok := locateTCPExtent(pkt)
	if !ok {
		return 0, false
	}
	tcpHdr := pkt[ipHdrLen:end]
	dataOff := int(tcpHdr[12]>>4) << 2
	opts := tcpHdr[exitNatTCPMinHdrLen:dataOff]
	for i := 0; i < len(opts); {
		if opts[i] == tcpOptEOL {
			break
		}
		if opts[i] == tcpOptNOP {
			i++
			continue
		}
		optLen := int(opts[i+1])
		if opts[i] == tcpOptMSS && optLen == tcpOptMSSLen {
			return binary.BigEndian.Uint16(opts[i+2 : i+4]), true
		}
		i += optLen
	}
	return 0, false
}

func makeTestUDPIPv4Packet(payload []byte, df bool) []byte {
	udpLen := 8 + len(payload)
	total := exitNatIPv4MinHdrLen + udpLen
	pkt := make([]byte, total)
	pkt[0] = 0x45
	binary.BigEndian.PutUint16(pkt[2:4], uint16(total))
	binary.BigEndian.PutUint16(pkt[4:6], 0x1234)
	if df {
		binary.BigEndian.PutUint16(pkt[6:8], 0x4000)
	}
	pkt[8] = 64
	pkt[9] = iputil.IPProtocolUDP
	copy(pkt[12:16], []byte{1, 1, 1, 1})
	copy(pkt[16:20], []byte{10, 42, 0, 2})
	setIPv4HeaderChecksum(pkt[:20])

	udpHdr := pkt[20:]
	binary.BigEndian.PutUint16(udpHdr[0:2], 53)
	binary.BigEndian.PutUint16(udpHdr[2:4], 54321)
	binary.BigEndian.PutUint16(udpHdr[4:6], uint16(udpLen))
	copy(udpHdr[8:], payload)
	iputil.SetTransportChecksum(pkt)
	return pkt
}

func TestExitNat_AdvertisesDefaultExit(t *testing.T) {
	ignore := goleak.IgnoreCurrent()
	defer goleak.VerifyNone(t, ignore)
	l := test.NewLogger()

	var nilExitNat *exitNat
	assert.False(t, nilExitNat.AdvertisesDefaultExit([]netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}))

	cases := []struct {
		name       string
		yaml       string
		unsafeNets []netip.Prefix
		want       bool
	}{
		{
			name:       "default ipv4 cert with empty allow_cidrs advertises default exit",
			yaml:       "exit_nat:\n  enabled: true\n",
			unsafeNets: []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")},
			want:       true,
		},
		{
			name:       "default ipv6 cert with empty allow_cidrs advertises default exit",
			yaml:       "exit_nat:\n  enabled: true\n",
			unsafeNets: []netip.Prefix{netip.MustParsePrefix("::/0")},
			want:       true,
		},
		{
			name: "LAN-only cert subnets do not advertise default exit",
			yaml: "exit_nat:\n  enabled: true\n  deny_cidrs: []\n",
			unsafeNets: []netip.Prefix{
				netip.MustParsePrefix("192.168.15.0/24"),
				netip.MustParsePrefix("192.168.0.60/30"),
				netip.MustParsePrefix("192.168.0.64/30"),
			},
			want: false,
		},
		{
			name:       "empty unsafeNets does not advertise default exit",
			yaml:       "exit_nat:\n  enabled: true\n",
			unsafeNets: nil,
			want:       false,
		},
		{
			name:       "default cert with narrow allow_cidrs does not advertise default exit",
			yaml:       "exit_nat:\n  enabled: true\n  allow_cidrs:\n    - 192.168.15.0/24\n    - 192.168.0.60/30\n",
			unsafeNets: []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")},
			want:       false,
		},
		{
			name:       "default cert with allow_cidrs containing 0.0.0.0/0 advertises default exit",
			yaml:       "exit_nat:\n  enabled: true\n  allow_cidrs:\n    - 192.168.15.0/24\n    - 0.0.0.0/0\n",
			unsafeNets: []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")},
			want:       true,
		},
		{
			name:       "default cert with allow_cidrs containing ::/0 advertises default exit",
			yaml:       "exit_nat:\n  enabled: true\n  allow_cidrs:\n    - \"::/0\"\n",
			unsafeNets: []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")},
			want:       true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := config.NewC(l)
			require.NoError(t, c.LoadString(tc.yaml))
			pol, err := parseExitNatPolicy(c)
			require.NoError(t, err)

			en, err := newExitNat(t.Context(), exitNatOptions{
				Policy:    pol,
				Logger:    l,
				SendReply: func(netip.Addr, []byte) {},
			})
			require.NoError(t, err)
			defer en.Close()

			assert.Equal(t, tc.want, en.AdvertisesDefaultExit(tc.unsafeNets))
		})
	}
}
