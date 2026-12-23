package nebula

import (
	"context"
	"encoding/binary"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/flynn/noise"
	"github.com/gaissmai/bart"
	"github.com/rcrowley/go-metrics"
	"github.com/slackhq/nebula/cert"
	"github.com/slackhq/nebula/config"
	"github.com/slackhq/nebula/firewall"
	"github.com/slackhq/nebula/header"
	"github.com/slackhq/nebula/iputil"
	"github.com/slackhq/nebula/overlay/batch"
	"github.com/slackhq/nebula/overlay/tio"
	"github.com/slackhq/nebula/test"
	"github.com/slackhq/nebula/udp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func mustIsolatedPolicy(t *testing.T, yaml string) *isolatedExitPolicy {
	t.Helper()
	l := test.NewLogger()
	c := config.NewC(l)
	require.NoError(t, c.LoadString(yaml))
	p, err := newIsolatedExitPolicyFromConfig(c)
	require.NoError(t, err)
	return p
}

func makeTCPPacketV4(src, dst netip.Addr, srcPort, dstPort uint16) []byte {
	l4 := make([]byte, 20)
	binary.BigEndian.PutUint16(l4[0:2], srcPort)
	binary.BigEndian.PutUint16(l4[2:4], dstPort)
	binary.BigEndian.PutUint32(l4[4:8], 1)
	l4[12] = 5 << 4
	l4[13] = 0x02 // SYN
	binary.BigEndian.PutUint16(l4[14:16], 65535)

	pkt := make([]byte, ipv4HeaderLen+len(l4))
	pkt[0] = 0x45
	binary.BigEndian.PutUint16(pkt[2:4], uint16(len(pkt)))
	pkt[8] = 64
	pkt[9] = iputil.IPProtocolTCP
	copy(pkt[12:16], src.AsSlice())
	copy(pkt[16:20], dst.AsSlice())
	copy(pkt[ipv4HeaderLen:], l4)
	return pkt
}

func newTestPeerHostInfo(name string, vpnAddrs []netip.Addr, groups []string) *HostInfo {
	nets := make([]netip.Prefix, len(vpnAddrs))
	for i, a := range vpnAddrs {
		nets[i] = netip.PrefixFrom(a, 16)
	}
	c := &dummyCert{
		version:  cert.Version2,
		name:     name,
		networks: nets,
		groups:   groups,
	}
	cc := &cert.CachedCertificate{
		Certificate:    c,
		InvertedGroups: make(map[string]struct{}, len(groups)),
	}
	for _, g := range groups {
		cc.InvertedGroups[g] = struct{}{}
	}
	hi := &HostInfo{
		vpnAddrs: vpnAddrs,
		ConnectionState: &ConnectionState{
			peerCert: cc,
			epoch:    1,
		},
		relayState: RelayState{
			relayForByAddr: map[netip.Addr]*Relay{},
			relayForByIdx:  map[uint32]*Relay{},
		},
	}
	if len(vpnAddrs) > 1 {
		hi.networks = new(bart.Table[NetworkType])
		for _, a := range vpnAddrs {
			hi.networks.Insert(netip.PrefixFrom(a, a.BitLen()), NetworkTypeVPN)
		}
	}
	return hi
}

func newDataPlaneTestInterface(t *testing.T, selfPrefix netip.Prefix, unsafeNets []netip.Prefix, isolatedYAML string, en *exitNat) (*Interface, *capturingTun, *rxContext) {
	t.Helper()
	l := test.NewLogger()
	myCert := &dummyCert{
		version:        cert.Version2,
		name:           "exit-node",
		networks:       []netip.Prefix{selfPrefix},
		unsafeNetworks: unsafeNets,
	}
	cs, err := newCertState(cert.Version2, nil, myCert, false, cert.Curve_CURVE25519, nil, "aes")
	require.NoError(t, err)

	pki := &PKI{}
	pki.cs.Store(cs)
	pki.caPool.Store(&cert.CAPool{})

	fw := NewFirewall(l, time.Minute, time.Minute, time.Minute, myCert)
	fw.myVpnAddrsTable = cs.myVpnAddrsTable
	fw.myBroadcastAddrsTable = cs.myVpnBroadcastAddrsTable
	// Deliberately permissive firewall ("host: any", "local_cidr: any") to prove
	// data-plane isolation enforces hard containment independently of firewall rules.
	require.NoError(t, fw.AddRule(true, firewall.ProtoAny, firewall.PortAny, firewall.PortAny, nil, "any", "", "any", "", ""))

	tun := &capturingTun{}
	pol := mustIsolatedPolicy(t, isolatedYAML)
	f := &Interface{
		l:                     l,
		pki:                   pki,
		firewall:              fw,
		exitNat:               en,
		isolatedExit:          pol,
		myVpnAddrs:            cs.myVpnAddrs,
		myVpnAddrsTable:       cs.myVpnAddrsTable,
		myBroadcastAddrsTable: cs.myVpnBroadcastAddrsTable,
		myVpnNetworks:         cs.myVpnNetworks,
		myVpnNetworksTable:    cs.myVpnNetworksTable,
		queues:                []tio.Queue{tun},
		metricIsolatedDropped: metrics.NewCounter(),
	}
	rxc := &rxContext{
		fwPacket: &firewall.ParsedPacket{},
		nb:       make([]byte, 12),
		scratch:  make([]byte, mtu),
		batcher:  batch.NewMultiCoalescer(tun, l),
		ctCache:  firewall.NewConntrackCacheTicker(t.Context(), l, 0),
	}
	return f, tun, rxc
}

func TestIsolatedExit_ConfigAndReload(t *testing.T) {
	l := test.NewLogger()

	t.Run("strict validation errors on initial config", func(t *testing.T) {
		badCases := []struct {
			name string
			yaml string
		}{
			{"cidrs scalar", "isolated_exit_cidrs: 10.250.0.0/24\n"},
			{"cidrs bad prefix", "isolated_exit_cidrs:\n  - not-a-cidr\n"},
			{"cidrs bare ip", "isolated_exit_cidrs:\n  - 10.250.0.1\n"},
			{"cidrs v4-in-v6", "isolated_exit_cidrs:\n  - \"::ffff:10.250.0.0/120\"\n"},
			{"allowed_targets scalar", "isolated_exit_allowed_targets: 10.42.0.1\n"},
			{"allowed_targets invalid", "isolated_exit_allowed_targets:\n  - bogus\n"},
			{"allowed_targets v4-in-v6 ip", "isolated_exit_allowed_targets:\n  - \"::ffff:10.42.0.1\"\n"},
			{"allowed_targets v4-in-v6 cidr", "isolated_exit_allowed_targets:\n  - \"::ffff:10.42.0.0/120\"\n"},
		}
		for _, tc := range badCases {
			t.Run(tc.name, func(t *testing.T) {
				c := config.NewC(l)
				require.NoError(t, c.LoadString(tc.yaml))
				_, err := newIsolatedExitPolicyFromConfig(c)
				assert.Error(t, err)
			})
		}
	})

	t.Run("reload via RegisterConfigChangeCallbacks updates shared policy and preserves on error", func(t *testing.T) {
		c := config.NewC(l)
		require.NoError(t, c.LoadString(`
listen:
  port: 4242
lighthouse:
  am_lighthouse: false
isolated_exit_cidrs:
  - 10.250.0.0/24
isolated_exit_allowed_targets:
  - 10.42.0.5
  - 10.42.1.0/28
`))
		cs := testCertState(netip.MustParsePrefix("10.42.0.1/16"))
		lh, err := NewLightHouseFromConfig(t.Context(), l, c, cs, nil, nil)
		require.NoError(t, err)

		f := &Interface{
			l:               l,
			lightHouse:      lh,
			isolatedExit:    lh.isolatedExit,
			myVpnAddrsTable: cs.myVpnAddrsTable,
		}
		c.RegisterReloadCallback(f.reloadIsolatedExit)

		phone1 := netip.MustParseAddr("10.250.0.10")
		phone2 := netip.MustParseAddr("10.251.0.10")
		allow1 := netip.MustParseAddr("10.42.0.5")
		allow2 := netip.MustParseAddr("10.42.1.9")
		other := netip.MustParseAddr("10.42.0.99")

		assert.True(t, f.isIsolatedExitAddr(phone1))
		assert.True(t, lh.isIsolatedExitAddr(phone1))
		assert.False(t, f.isIsolatedExitAddr(phone2))
		assert.True(t, f.isAnyIsolatedExitAddr([]netip.Addr{other, phone1}))
		assert.False(t, f.isAnyIsolatedExitAddr([]netip.Addr{other}))
		assert.True(t, f.isAllowedIsolatedTarget(allow1))
		assert.True(t, f.isAllowedIsolatedTarget(allow2))
		assert.False(t, f.isAllowedIsolatedTarget(other))

		// Invalid reload must fail and preserve previous policy.
		res := c.ReloadConfigString(`
listen:
  port: 4242
lighthouse:
  am_lighthouse: false
isolated_exit_cidrs:
  - not-a-cidr
`)
		require.NoError(t, res.Err)
		assert.True(t, res.Failed)
		assert.True(t, f.isIsolatedExitAddr(phone1), "old cidrs must remain active on failed reload")
		assert.True(t, f.isAllowedIsolatedTarget(allow1), "old allowed targets must remain active on failed reload")

		// Valid reload swaps both cidrs and allowed_targets atomically for both Interface and LightHouse.
		res = c.ReloadConfigString(`
listen:
  port: 4242
lighthouse:
  am_lighthouse: false
isolated_exit_cidrs:
  - 10.251.0.0/24
isolated_exit_allowed_targets:
  - 10.42.0.99
`)
		require.NoError(t, res.Err)
		assert.False(t, res.Failed)
		assert.False(t, f.isIsolatedExitAddr(phone1))
		assert.True(t, f.isIsolatedExitAddr(phone2))
		assert.True(t, lh.isIsolatedExitAddr(phone2))
		assert.False(t, f.isAllowedIsolatedTarget(allow1))
		assert.True(t, f.isAllowedIsolatedTarget(other))

		// Clearing to empty disables isolation.
		res = c.ReloadConfigString("listen:\n  port: 4242\nlighthouse:\n  am_lighthouse: false\n")
		require.NoError(t, res.Err)
		assert.False(t, res.Failed)
		assert.False(t, f.isIsolatedExitAddr(phone2))
	})

	t.Run("isAllowedIsolatedTarget sources and linkMap expiry", func(t *testing.T) {
		lhSelf := netip.MustParseAddr("10.42.0.1")
		lhPeer := netip.MustParseAddr("10.42.0.2")
		exitAddr := netip.MustParseAddr("10.42.0.10")
		internalAddr := netip.MustParseAddr("10.42.0.50")
		allowedCfg := netip.MustParseAddr("10.42.0.60")
		otherPhone := netip.MustParseAddr("10.250.0.99")

		// 1. When isolated_exit_allowed_targets is empty, live non-isolated linkFlagExitNat is allowed.
		c := config.NewC(l)
		require.NoError(t, c.LoadString(`
listen:
  port: 4242
lighthouse:
  am_lighthouse: true
  sync_with:
    - 10.42.0.2
isolated_exit_cidrs:
  - 10.250.0.0/24
`))
		cs := testCertState(netip.MustParsePrefix("10.42.0.1/16"))
		lh, err := NewLightHouseFromConfig(t.Context(), l, c, cs, nil, nil)
		require.NoError(t, err)
		now := time.Now()
		lh.linkMap.apply(exitAddr, 1, linkFlagExitNat, nil, now)
		lh.linkMap.apply(internalAddr, 1, linkFlagAmRelay, nil, now)
		// Even if linkMap were somehow poisoned with linkFlagExitNat on an isolated addr, it must NEVER be allowed.
		lh.linkMap.apply(otherPhone, 1, linkFlagExitNat, nil, now)

		f := &Interface{
			l:               l,
			lightHouse:      lh,
			isolatedExit:    lh.isolatedExit,
			myVpnAddrsTable: cs.myVpnAddrsTable,
		}

		assert.True(t, f.isAllowedIsolatedTarget(lhSelf), "self lighthouse")
		assert.True(t, f.isAllowedIsolatedTarget(lhPeer), "sync_with lighthouse")
		assert.True(t, f.isAllowedIsolatedTarget(exitAddr), "live linkFlagExitNat in linkMap when allowlist empty")
		assert.False(t, f.isAllowedIsolatedTarget(internalAddr), "internal relay without exit_nat flag")
		assert.False(t, f.isAllowedIsolatedTarget(otherPhone), "isolated peer can never be an allowed target even with linkFlagExitNat")

		// Expired linkMap entry must no longer count as live exit_nat.
		assert.True(t, lh.linkMap.hasExitNatFlag(exitAddr))
		assert.False(t, lh.linkMap.hasExitNatFlagAt(exitAddr, now.Add(linkMapTTL+time.Second)))
		assert.False(t, f.isAllowedIsolatedTargetAt(exitAddr, now.Add(linkMapTTL+time.Second)))

		// 2. When isolated_exit_allowed_targets is explicitly configured, self-reported linkFlagExitNat
		// from arbitrary non-listed peers must NOT be trusted, and isolated addrs remain rejected even if listed.
		cExplicit := config.NewC(l)
		require.NoError(t, cExplicit.LoadString(`
listen:
  port: 4242
lighthouse:
  am_lighthouse: true
  sync_with:
    - 10.42.0.2
isolated_exit_cidrs:
  - 10.250.0.0/24
isolated_exit_allowed_targets:
  - 10.42.0.60
  - 10.250.0.99
`))
		lhExplicit, err := NewLightHouseFromConfig(t.Context(), l, cExplicit, cs, nil, nil)
		require.NoError(t, err)
		lhExplicit.linkMap.apply(exitAddr, 1, linkFlagExitNat, nil, now)

		fExplicit := &Interface{
			l:               l,
			lightHouse:      lhExplicit,
			isolatedExit:    lhExplicit.isolatedExit,
			myVpnAddrsTable: cs.myVpnAddrsTable,
		}
		assert.True(t, fExplicit.isAllowedIsolatedTarget(lhSelf), "self lighthouse")
		assert.True(t, fExplicit.isAllowedIsolatedTarget(lhPeer), "sync_with lighthouse")
		assert.True(t, fExplicit.isAllowedIsolatedTarget(allowedCfg), "explicitly allowed target")
		assert.False(t, fExplicit.isAllowedIsolatedTarget(exitAddr), "spoofed/unlisted linkFlagExitNat blocked when isolated_exit_allowed_targets is set")
		assert.False(t, fExplicit.isAllowedIsolatedTarget(otherPhone), "isolated addr blocked even if present in isolated_exit_allowed_targets")
	})

	t.Run("handleLinkReport strips exit_nat and relay flags from isolated peers before storing and forwarding", func(t *testing.T) {
		phone := netip.MustParseAddr("10.250.0.5")
		syncPeer := netip.MustParseAddr("10.42.0.2")

		c := config.NewC(l)
		require.NoError(t, c.LoadString(`
listen:
  port: 4242
lighthouse:
  am_lighthouse: true
  sync_with:
    - 10.42.0.2
isolated_exit_cidrs:
  - 10.250.0.0/24
`))
		cs := testCertState(netip.MustParsePrefix("10.42.0.1/16"))
		lh, err := NewLightHouseFromConfig(t.Context(), l, c, cs, nil, nil)
		require.NoError(t, err)

		var forwarded []*NebulaMeta
		tw := &hostQueryCaptureWriter{
			onSend: func(_ netip.Addr, p []byte) {
				m := &NebulaMeta{}
				require.NoError(t, m.Unmarshal(p))
				forwarded = append(forwarded, m)
			},
		}
		req := &NebulaMeta{
			Type: NebulaMeta_LinkReport,
			Details: &NebulaMetaDetails{
				Seq:   1,
				Flags: linkFlagExitNat | linkFlagAmRelay | linkFlagChainReady | linkFlagLowMTU,
			},
		}
		b, err := req.Marshal()
		require.NoError(t, err)
		lh.NewRequestHandler().HandleRequest(netip.MustParseAddrPort("192.0.2.5:4242"), []netip.Addr{phone}, b, tw)

		// Stored row must have exit_nat/am_relay/chain_ready stripped (low_mtu may remain).
		assert.False(t, lh.linkMap.hasExitNatFlag(phone))
		rows := lh.linkMap.snapshot(time.Now())
		require.Len(t, rows, 1)
		assert.Equal(t, linkFlagLowMTU, rows[0].Flags)

		// Forwarded LinkReportForward to sync_with must ALSO carry stripped flags.
		require.Len(t, forwarded, 1)
		assert.Equal(t, NebulaMeta_LinkReportForward, forwarded[0].Type)
		assert.Equal(t, linkFlagLowMTU, forwarded[0].Details.Flags)

		// Defense-in-depth: handleLinkReportForward from peer lighthouse also strips flags for isolated origin.
		fwdIn := &NebulaMeta{
			Type: NebulaMeta_LinkReportForward,
			Details: &NebulaMetaDetails{
				Origin: netAddrToProtoAddr(phone),
				Seq:    2,
				Flags:  linkFlagExitNat | linkFlagAmRelay | linkFlagChainReady,
			},
		}
		bFwd, err := fwdIn.Marshal()
		require.NoError(t, err)
		lh.NewRequestHandler().HandleRequest(netip.MustParseAddrPort("192.0.2.2:4242"), []netip.Addr{syncPeer}, bFwd, tw)
		assert.False(t, lh.linkMap.hasExitNatFlag(phone))
	})
}

func TestIsolatedExit_DataPlane_ExitNode(t *testing.T) {
	l := test.NewLogger()
	selfPrefix := netip.MustParsePrefix("10.42.0.1/16")
	selfIP := selfPrefix.Addr()
	broadcastIP := netip.MustParseAddr("10.42.255.255")
	multicastIP := netip.MustParseAddr("224.0.0.1")
	phoneIP := netip.MustParseAddr("10.250.0.5")
	normalIP := netip.MustParseAddr("10.42.0.77")
	publicIP := netip.MustParseAddr("1.1.1.1")
	rfc1918IP := netip.MustParseAddr("192.168.10.20")
	isoDenyIP := netip.MustParseAddr("198.51.100.42")

	c := config.NewC(l)
	require.NoError(t, c.LoadString(`
exit_nat:
  enabled: true
  isolated_deny_cidrs:
    - 198.51.100.0/24
`))
	pol, err := parseExitNatPolicy(c)
	require.NoError(t, err)
	vpnNets := new(bart.Lite)
	vpnNets.Insert(selfPrefix.Masked())
	en, err := newExitNat(context.Background(), exitNatOptions{
		Policy:      pol,
		VpnNetworks: vpnNets,
		Logger:      l,
		SendReply:   func(netip.Addr, []byte) {},
	})
	require.NoError(t, err)
	defer en.Close()

	f, tun, rxc := newDataPlaneTestInterface(
		t,
		selfPrefix,
		[]netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")},
		"isolated_exit_cidrs:\n  - 10.250.0.0/24\n",
		en,
	)

	phoneHI := newTestPeerHostInfo("phone-1", []netip.Addr{phoneIP}, []string{"phones"})
	normalHI := newTestPeerHostInfo("server-1", []netip.Addr{normalIP}, []string{"servers"})
	altPhoneHI := newTestPeerHostInfo("phone-multi", []netip.Addr{netip.MustParseAddr("10.42.0.99"), phoneIP}, []string{"phones"})

	var ctr uint64 = 1
	sendInbound := func(hi *HostInfo, src, dst netip.Addr, dstPort uint16) {
		pkt := makeTCPPacketV4(src, dst, 50000, dstPort)
		f.handleOutsideMessagePacket(hi, ctr, pkt, rxc)
		require.NoError(t, rxc.batcher.Flush())
		ctr++
	}

	// 1. Public internet IP reaches exitNat and NEVER writes to TUN.
	sendInbound(phoneHI, phoneIP, publicIP, 443)
	assert.Empty(t, tun.writes, "isolated peer packet to public IP must never hit TUN")
	assert.Equal(t, int64(1), en.Status().RxPackets, "public IP packet must reach exitNat")

	// 2. Exit node's own overlay IP (:22, :4280, :4289), broadcast, limited broadcast, multicast are DROPPED before TUN and exitNat.
	rxBefore := en.Status().RxPackets
	for _, tc := range []struct {
		dst  netip.Addr
		port uint16
	}{
		{selfIP, 22},
		{selfIP, 4280},
		{selfIP, 4289},
		{broadcastIP, 443},
		{netip.MustParseAddr("255.255.255.255"), 67},
		{multicastIP, 5353},
	} {
		sendInbound(phoneHI, phoneIP, tc.dst, tc.port)
	}
	assert.Empty(t, tun.writes, "isolated peer must never reach own overlay IP/broadcast/multicast TUN")
	assert.Equal(t, rxBefore, en.Status().RxPackets, "local/broadcast/multicast packets must not enter exitNat")
	assert.Equal(t, int64(6), f.metricIsolatedDropped.Count())
	assert.True(t, exitNatAlwaysDenyTable.Contains(netip.MustParseAddr("255.255.255.255")), "limited broadcast must be in exitNatAlwaysDenyTable")

	// 3. RFC1918 and exit_nat.isolated_deny_cidrs are DROPPED inside exitNat and NEVER reach TUN.
	deniedBefore := en.Status().DroppedDenied
	sendInbound(phoneHI, phoneIP, rfc1918IP, 80)
	sendInbound(phoneHI, phoneIP, isoDenyIP, 443)
	assert.Empty(t, tun.writes, "RFC1918 and isolated_deny_cidrs must never fall through to TUN")
	assert.Equal(t, deniedBefore+2, en.Status().DroppedDenied)

	// 4. Even if the isolated peer uses a secondary non-isolated cert address, hostinfo.vpnAddrs still isolates it.
	sendInbound(altPhoneHI, netip.MustParseAddr("10.42.0.99"), selfIP, 22)
	assert.Empty(t, tun.writes, "alternate cert addr on isolated HostInfo must never reach TUN")

	// 5. allow_cidrs mismatch for isolated peer STILL drops in exitNat and NEVER falls through to TUN.
	cAllow := config.NewC(l)
	require.NoError(t, cAllow.LoadString("exit_nat:\n  enabled: true\n  allow_cidrs:\n    - 1.1.1.0/24\n"))
	en.ReloadConfig(cAllow, nil)
	deniedBefore = en.Status().DroppedDenied
	sendInbound(phoneHI, phoneIP, netip.MustParseAddr("8.8.8.8"), 443)
	assert.Empty(t, tun.writes, "allow_cidrs miss for isolated peer must never fall through to TUN")
	assert.Equal(t, deniedBefore+1, en.Status().DroppedDenied)

	// 6. Control: non-isolated peer CAN still reach the exit node's own overlay IP via TUN.
	sendInbound(normalHI, normalIP, selfIP, 22)
	assert.Len(t, tun.writes, 1, "non-isolated peer must still reach own overlay IP")
}

func TestIsolatedExit_DataPlane_NonExitNode(t *testing.T) {
	selfPrefix := netip.MustParsePrefix("10.42.0.2/16")
	selfIP := selfPrefix.Addr()
	phoneIP := netip.MustParseAddr("10.250.0.7")
	normalIP := netip.MustParseAddr("10.42.0.77")

	f, tun, rxc := newDataPlaneTestInterface(
		t,
		selfPrefix,
		[]netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")},
		"isolated_exit_cidrs:\n  - 10.250.0.0/24\n",
		nil, // exitNat == nil (e.g., lighthouse, relay, or regular server)
	)
	phoneHI := newTestPeerHostInfo("phone-2", []netip.Addr{phoneIP}, []string{"phones"})
	normalHI := newTestPeerHostInfo("server-2", []netip.Addr{normalIP}, []string{"servers"})

	// Even with firewall "host: any", ALL header.Message packets from isolated peer are dropped!
	f.handleOutsideMessagePacket(phoneHI, 1, makeTCPPacketV4(phoneIP, selfIP, 50000, 22), rxc)
	f.handleOutsideMessagePacket(phoneHI, 2, makeTCPPacketV4(phoneIP, netip.MustParseAddr("1.1.1.1"), 50001, 443), rxc)
	require.NoError(t, rxc.batcher.Flush())
	assert.Empty(t, tun.writes, "non-exit node must drop all header.Message packets from isolated_exit_cidrs")
	assert.Equal(t, int64(2), f.metricIsolatedDropped.Count())

	// Control: normal peer still reaches TUN.
	f.handleOutsideMessagePacket(normalHI, 3, makeTCPPacketV4(normalIP, selfIP, 50002, 22), rxc)
	require.NoError(t, rxc.batcher.Flush())
	assert.Len(t, tun.writes, 1)
}

func TestIsolatedExit_InsideDropsHostOutboundToIsolated(t *testing.T) {
	selfIP := netip.MustParseAddr("10.42.0.1")
	phoneIP := netip.MustParseAddr("10.250.0.10")

	f, _ := newSelfForwardInterface(selfIP)
	f.isolatedExit = mustIsolatedPolicy(t, "isolated_exit_cidrs:\n  - 10.250.0.0/24\n")
	f.metricIsolatedDropped = metrics.NewCounter()

	// Note: f.hostMap is nil; if consumeInsidePacket did not drop early before
	// getOrHandshakeConsiderRouting, this would panic.
	pkt := makeTCPPacketV4(selfIP, phoneIP, 40000, 80)
	consumeInside(f, pkt)
	assert.Equal(t, int64(1), f.metricIsolatedDropped.Count(), "outbound TUN packet to isolated_exit_cidrs must be dropped unconditionally")
}

func TestExitNat_IsolatedDenyCIDRs(t *testing.T) {
	l := test.NewLogger()

	t.Run("config validation errors", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			yaml string
		}{
			{"scalar", "exit_nat:\n  isolated_deny_cidrs: 198.51.100.0/24\n"},
			{"bad cidr", "exit_nat:\n  isolated_deny_cidrs:\n    - bad-cidr\n"},
			{"v4-in-v6", "exit_nat:\n  isolated_deny_cidrs:\n    - \"::ffff:198.51.100.0/120\"\n"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				c := config.NewC(l)
				require.NoError(t, c.LoadString(tc.yaml))
				_, err := parseExitNatPolicy(c)
				assert.Error(t, err)
			})
		}
	})

	t.Run("isolated_deny_cidrs applies only to HandleInboundIsolated and reloads", func(t *testing.T) {
		c := config.NewC(l)
		require.NoError(t, c.LoadString(`
exit_nat:
  enabled: true
  deny_cidrs: []
  isolated_deny_cidrs:
    - 198.51.100.0/24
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

		src := netip.MustParseAddr("10.250.0.5")
		target := netip.MustParseAddr("198.51.100.7")

		// Isolated path denies target and increments DroppedDenied.
		assert.True(t, en.HandleInboundIsolated([]byte{0x45}, src, target))
		assert.Equal(t, int64(1), en.Status().DroppedDenied)

		// Non-isolated path does NOT apply isolated_deny_cidrs (empty deny_cidrs lets it through).
		assert.True(t, en.HandleInbound([]byte{0x45}, netip.MustParseAddr("10.42.0.5"), target))
		assert.Equal(t, int64(1), en.Status().DroppedDenied)

		// Reloading isolated_deny_cidrs swaps policy cleanly.
		cReload := config.NewC(l)
		require.NoError(t, cReload.LoadString(`
exit_nat:
  enabled: true
  deny_cidrs: []
  isolated_deny_cidrs:
    - 203.0.113.0/24
`))
		en.ReloadConfig(cReload, nil)
		assert.True(t, en.HandleInboundIsolated([]byte{0x45}, src, netip.MustParseAddr("203.0.113.9")))
		assert.Equal(t, int64(2), en.Status().DroppedDenied)
	})
}

func TestFirewall_ExitNatOnly(t *testing.T) {
	l := test.NewLogger()
	myCert := &dummyCert{
		version:        cert.Version2,
		name:           "exit-node",
		networks:       []netip.Prefix{netip.MustParsePrefix("10.42.0.1/16")},
		unsafeNetworks: []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")},
	}
	cs, err := newCertState(cert.Version2, nil, myCert, false, cert.Curve_CURVE25519, nil, "aes")
	require.NoError(t, err)

	t.Run("rejects exit_nat_only on outbound rules and non-boolean values", func(t *testing.T) {
		c := config.NewC(l)
		require.NoError(t, c.LoadString(`
firewall:
  outbound:
    - port: any
      proto: any
      host: any
      exit_nat_only: true
`))
		_, err := NewFirewallFromConfig(l, cs, c)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "exit_nat_only")

		cBad := config.NewC(l)
		require.NoError(t, cBad.LoadString(`
firewall:
  inbound:
    - port: any
      proto: any
      host: any
      exit_nat_only: maybe
`))
		_, err = NewFirewallFromConfig(l, cs, cBad)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "exit_nat_only must be a boolean")
	})

	t.Run("inbound exit_nat_only blocks own IP, broadcast, limited broadcast, multicast while allowing external destinations when exit_nat is enabled", func(t *testing.T) {
		c := config.NewC(l)
		require.NoError(t, c.LoadString(`
exit_nat:
  enabled: true
firewall:
  inbound:
    - port: any
      proto: any
      group: isolated
      local_cidr: 0.0.0.0/0
      exit_nat_only: true
    - port: 22
      proto: tcp
      group: admins
`))
		fw, err := NewFirewallFromConfig(l, cs, c)
		require.NoError(t, err)

		caPool := &cert.CAPool{}
		isoHI := newTestPeerHostInfo("phone", []netip.Addr{netip.MustParseAddr("10.250.0.5")}, []string{"isolated"})
		adminHI := newTestPeerHostInfo("admin", []netip.Addr{netip.MustParseAddr("10.42.0.50")}, []string{"admins"})

		// External public destination allowed for isolated peer.
		extPkt := firewall.Packet{
			LocalAddr:  netip.MustParseAddr("1.1.1.1"),
			RemoteAddr: netip.MustParseAddr("10.250.0.5"),
			LocalPort:  443,
			RemotePort: 51234,
			Protocol:   iputil.IPProtocolTCP,
		}
		assert.NoError(t, fw.Drop(extPkt, true, isoHI, caPool, nil))

		// Own overlay IP (:22, :4280, :4289), subnet broadcast, limited broadcast, and multicast all rejected for isolated peer.
		for _, tc := range []struct {
			dst  string
			port uint16
		}{
			{"10.42.0.1", 22},
			{"10.42.0.1", 4280},
			{"10.42.0.1", 4289},
			{"10.42.255.255", 443},
			{"255.255.255.255", 67},
			{"224.0.0.1", 5353},
		} {
			p := firewall.Packet{
				LocalAddr:  netip.MustParseAddr(tc.dst),
				RemoteAddr: netip.MustParseAddr("10.250.0.5"),
				LocalPort:  tc.port,
				RemotePort: 51235,
				Protocol:   iputil.IPProtocolTCP,
			}
			assert.ErrorIs(t, fw.Drop(p, true, isoHI, caPool, nil), ErrNoMatchingRule, "expected %s:%d rejected", tc.dst, tc.port)
		}

		// Admin group can still reach own overlay IP :22 via separate non-exit_nat_only rule.
		adminPkt := firewall.Packet{
			LocalAddr:  netip.MustParseAddr("10.42.0.1"),
			RemoteAddr: netip.MustParseAddr("10.42.0.50"),
			LocalPort:  22,
			RemotePort: 51236,
			Protocol:   iputil.IPProtocolTCP,
		}
		assert.NoError(t, fw.Drop(adminPkt, true, adminHI, caPool, nil))
	})

	t.Run("inbound exit_nat_only NEVER matches when exit_nat is disabled", func(t *testing.T) {
		c := config.NewC(l)
		require.NoError(t, c.LoadString(`
exit_nat:
  enabled: false
firewall:
  inbound:
    - port: any
      proto: any
      host: any
      local_cidr: 0.0.0.0/0
      exit_nat_only: true
`))
		fw, err := NewFirewallFromConfig(l, cs, c)
		require.NoError(t, err)

		caPool := &cert.CAPool{}
		normalHI := newTestPeerHostInfo("server-1", []netip.Addr{netip.MustParseAddr("10.42.0.50")}, []string{"servers"})
		extPkt := firewall.Packet{
			LocalAddr:  netip.MustParseAddr("1.1.1.1"),
			RemoteAddr: netip.MustParseAddr("10.42.0.50"),
			LocalPort:  443,
			RemotePort: 51234,
			Protocol:   iputil.IPProtocolTCP,
		}
		// Must be dropped before conntrack insertion so traffic never reaches TUN.
		assert.ErrorIs(t, fw.Drop(extPkt, true, normalHI, caPool, nil), ErrNoMatchingRule)
		assert.Empty(t, fw.Conntrack.Conns, "dropped exit_nat_only packet must not insert conntrack entry")

		// Toggling SetExitNatEnabled(true) allows the exact same packet.
		fw.SetExitNatEnabled(true)
		assert.NoError(t, fw.Drop(extPkt, true, normalHI, caPool, nil))
	})

	t.Run("rule hash changes when exit_nat_only is toggled", func(t *testing.T) {
		c1 := config.NewC(l)
		require.NoError(t, c1.LoadString(`
firewall:
  inbound:
    - port: any
      proto: any
      host: any
      local_cidr: any
`))
		fw1, err := NewFirewallFromConfig(l, cs, c1)
		require.NoError(t, err)

		c2 := config.NewC(l)
		require.NoError(t, c2.LoadString(`
firewall:
  inbound:
    - port: any
      proto: any
      host: any
      local_cidr: any
      exit_nat_only: true
`))
		fw2, err := NewFirewallFromConfig(l, cs, c2)
		require.NoError(t, err)

		assert.NotEqual(t, fw1.GetRuleHash(), fw2.GetRuleHash())
		assert.NotEqual(t, fw1.GetRuleHashFNV(), fw2.GetRuleHashFNV())
	})
}

func TestFirewall_SubCA_CANameAndCASha(t *testing.T) {
	l := test.NewLogger()
	now := time.Now().Round(time.Second)

	rootPub, rootPriv, err := cert.GenerateSigningKeypair(cert.Curve_CURVE25519)
	require.NoError(t, err)
	root, err := (&cert.TBSCertificate{
		Version:   cert.Version2,
		Name:      "corp-root-ca",
		Networks:  []netip.Prefix{netip.MustParsePrefix("10.42.0.0/16")},
		Groups:    []string{"phones"},
		NotBefore: now.Add(-time.Hour),
		NotAfter:  now.Add(24 * time.Hour),
		PublicKey: rootPub,
		IsCA:      true,
		Curve:     cert.Curve_CURVE25519,
	}).Sign(nil, cert.Curve_CURVE25519, rootPriv)
	require.NoError(t, err)
	rootFp, err := root.Fingerprint()
	require.NoError(t, err)

	subPub, subPriv, err := cert.GenerateSigningKeypair(cert.Curve_CURVE25519)
	require.NoError(t, err)
	subCA, err := (&cert.TBSCertificate{
		Version:   cert.Version2,
		Name:      "phones-subca",
		Networks:  []netip.Prefix{netip.MustParsePrefix("10.42.100.160/27")},
		Groups:    []string{"phones"},
		NotBefore: now.Add(-30 * time.Minute),
		NotAfter:  now.Add(12 * time.Hour),
		PublicKey: subPub,
		IsCA:      true,
		Curve:     cert.Curve_CURVE25519,
	}).Sign(root, cert.Curve_CURVE25519, rootPriv)
	require.NoError(t, err)
	subFp, err := subCA.Fingerprint()
	require.NoError(t, err)

	leafPub, _, err := cert.GenerateKeypair(cert.Curve_CURVE25519)
	require.NoError(t, err)
	leaf, err := (&cert.TBSCertificate{
		Version:   cert.Version2,
		Name:      "phone-1",
		Networks:  []netip.Prefix{netip.MustParsePrefix("10.42.100.165/16")},
		Groups:    []string{"phones"},
		NotBefore: now.Add(-10 * time.Minute),
		NotAfter:  now.Add(6 * time.Hour),
		PublicKey: leafPub,
		IsCA:      false,
		Curve:     cert.Curve_CURVE25519,
	}).Sign(subCA, cert.Curve_CURVE25519, subPriv)
	require.NoError(t, err)

	pool := cert.NewCAPool()
	require.NoError(t, pool.AddCA(root))
	cachedLeaf, err := pool.VerifyCertificateChain(now, leaf, subCA)
	require.NoError(t, err)
	assert.Equal(t, rootFp, cachedLeaf.RootFingerprint())

	myCert := &dummyCert{
		version:  cert.Version2,
		name:     "server-1",
		networks: []netip.Prefix{netip.MustParsePrefix("10.42.0.1/16")},
	}
	hi := &HostInfo{
		vpnAddrs: []netip.Addr{netip.MustParseAddr("10.42.100.165")},
		ConnectionState: &ConnectionState{
			peerCert: cachedLeaf,
		},
	}
	pkt := firewall.Packet{
		LocalAddr:  netip.MustParseAddr("10.42.0.1"),
		RemoteAddr: netip.MustParseAddr("10.42.100.165"),
		LocalPort:  443,
		RemotePort: 50000,
		Protocol:   iputil.IPProtocolTCP,
	}

	// Matches ca_name of the root CA.
	fwByRootName := NewFirewall(l, time.Minute, time.Minute, time.Minute, myCert)
	require.NoError(t, fwByRootName.AddRule(true, iputil.IPProtocolTCP, 443, 443, []string{"phones"}, "", "", "", "corp-root-ca", ""))
	assert.NoError(t, fwByRootName.Drop(pkt, true, hi, pool, nil))

	// Matches ca_sha of the root CA.
	fwByRootSha := NewFirewall(l, time.Minute, time.Minute, time.Minute, myCert)
	require.NoError(t, fwByRootSha.AddRule(true, iputil.IPProtocolTCP, 443, 443, []string{"phones"}, "", "", "", "", rootFp))
	assert.NoError(t, fwByRootSha.Drop(pkt, true, hi, pool, nil))

	// Matches ca_sha of the Sub-CA directly.
	fwBySubSha := NewFirewall(l, time.Minute, time.Minute, time.Minute, myCert)
	require.NoError(t, fwBySubSha.AddRule(true, iputil.IPProtocolTCP, 443, 443, []string{"phones"}, "", "", "", "", subFp))
	assert.NoError(t, fwBySubSha.Drop(pkt, true, hi, pool, nil))

	// Rejects non-matching ca_name and ca_sha.
	fwWrong := NewFirewall(l, time.Minute, time.Minute, time.Minute, myCert)
	require.NoError(t, fwWrong.AddRule(true, iputil.IPProtocolTCP, 443, 443, []string{"phones"}, "", "", "", "other-ca", ""))
	require.NoError(t, fwWrong.AddRule(true, iputil.IPProtocolTCP, 443, 443, []string{"phones"}, "", "", "", "", "0000000000000000"))
	assert.ErrorIs(t, fwWrong.Drop(pkt, true, hi, pool, nil), ErrNoMatchingRule)
}

func TestMapPush_IsolatedExitFiltering(t *testing.T) {
	lhSelf := netip.MustParseAddr("10.42.0.1")
	lhPeer := netip.MustParseAddr("10.42.0.2")
	exitNode := netip.MustParseAddr("10.42.0.10")
	internalSrv := netip.MustParseAddr("10.42.0.50")
	phone := netip.MustParseAddr("10.250.0.5")
	t0 := time.Unix(1000, 0)

	l := test.NewLogger()
	c := config.NewC(l)
	require.NoError(t, c.LoadString(`
listen:
  port: 4242
lighthouse:
  am_lighthouse: true
  sync_with:
    - 10.42.0.2
  map_push_interval: 30s
isolated_exit_cidrs:
  - 10.250.0.0/24
`))
	cs := testCertState(netip.MustParsePrefix("10.42.0.1/16"))
	lh, err := NewLightHouseFromConfig(t.Context(), l, c, cs, nil, nil)
	require.NoError(t, err)

	w := newMapPushTestWriter(phone, internalSrv)
	lh.ifce = w

	rows := []linkRowView{
		{
			Origin: lhSelf, Seq: 1, Updated: t0, Flags: linkFlagAmRelay,
			Entries: []linkEntryView{
				{Peer: internalSrv, RttUs: 500, At: t0},
				{Peer: exitNode, RttUs: 1000, At: t0},
				{Peer: lhPeer, RttUs: 800, At: t0},
				{Peer: phone, RttUs: 2000, At: t0},
			},
		},
		{
			Origin: lhPeer, Seq: 1, Updated: t0, Flags: linkFlagAmRelay,
			Entries: []linkEntryView{
				{Peer: internalSrv, RttUs: 600, At: t0},
				{Peer: exitNode, RttUs: 1100, At: t0},
			},
		},
		{
			Origin: exitNode, Seq: 1, Updated: t0, Flags: linkFlagExitNat | linkFlagAmRelay,
			Entries: []linkEntryView{
				{Peer: internalSrv, RttUs: 700, At: t0},
				{Peer: lhSelf, RttUs: 1000, At: t0},
				{Peer: phone, RttUs: 2500, At: t0},
			},
		},
		{
			Origin: internalSrv, Seq: 1, Updated: t0, Flags: linkFlagAmRelay,
			Entries: []linkEntryView{
				{Peer: lhSelf, RttUs: 500, At: t0},
				{Peer: exitNode, RttUs: 700, At: t0},
			},
		},
		{
			Origin: phone, Seq: 1, Updated: t0,
			Entries: []linkEntryView{
				{Peer: lhSelf, RttUs: 2000, At: t0},
			},
		},
	}

	pw := newMapPushWorker()
	lh.pushRows(pw, rows, 30*time.Second, t0)

	w.mu.Lock()
	sent := append([]linkTestSent(nil), w.sent...)
	w.mu.Unlock()

	phoneOrigins := map[netip.Addr][]netip.Addr{}
	srvOrigins := map[netip.Addr][]netip.Addr{}
	for _, s := range sent {
		origin := protoAddrOrZero(s.msg.Details.Origin)
		var peers []netip.Addr
		for _, le := range s.msg.Details.Links {
			peers = append(peers, protoAddrOrZero(le.Peer))
		}
		if s.to == phone {
			phoneOrigins[origin] = append(phoneOrigins[origin], peers...)
		} else if s.to == internalSrv {
			srvOrigins[origin] = append(srvOrigins[origin], peers...)
		}
	}

	// Phone receives ONLY lighthouse rows + exitNode row; NEVER internalSrv.
	assert.Contains(t, phoneOrigins, lhSelf)
	assert.Contains(t, phoneOrigins, lhPeer)
	assert.Contains(t, phoneOrigins, exitNode)
	assert.NotContains(t, phoneOrigins, internalSrv, "internal server row must never be pushed to isolated peer")

	// Inside every row received by phone, internalSrv must be stripped from Links,
	// while phone's own link and allowed targets (lighthouses + exitNode) remain.
	assert.NotContains(t, phoneOrigins[lhSelf], internalSrv)
	assert.Contains(t, phoneOrigins[lhSelf], phone)
	assert.Contains(t, phoneOrigins[lhSelf], exitNode)
	assert.Contains(t, phoneOrigins[lhSelf], lhPeer)

	assert.NotContains(t, phoneOrigins[lhPeer], internalSrv)
	assert.Contains(t, phoneOrigins[lhPeer], exitNode)

	assert.NotContains(t, phoneOrigins[exitNode], internalSrv)
	assert.Contains(t, phoneOrigins[exitNode], phone)
	assert.Contains(t, phoneOrigins[exitNode], lhSelf)

	// Normal internal server still gets full unstripped rows.
	assert.Contains(t, srvOrigins, lhSelf)
	assert.Contains(t, srvOrigins, exitNode)
	assert.Contains(t, srvOrigins[exitNode], internalSrv)

	t.Run("isolated peer spoofing linkFlagExitNat is never pushed or exposed in Links", func(t *testing.T) {
		phone2 := netip.MustParseAddr("10.250.0.6")
		w2 := newMapPushTestWriter(phone, phone2)
		lh.ifce = w2
		poisonedRows := append(append([]linkRowView(nil), rows...), linkRowView{
			Origin: phone2, Seq: 1, Updated: t0, Flags: linkFlagExitNat,
			Entries: []linkEntryView{{Peer: lhSelf, RttUs: 1000, At: t0}},
		})
		// Also inject a link to phone2 inside lhSelf's row.
		poisonedRows[0].Entries = append(append([]linkEntryView(nil), poisonedRows[0].Entries...), linkEntryView{Peer: phone2, RttUs: 1000, At: t0})
		lh.pushRows(newMapPushWorker(), poisonedRows, 30*time.Second, t0)

		w2.mu.Lock()
		sent2 := append([]linkTestSent(nil), w2.sent...)
		w2.mu.Unlock()
		for _, s := range sent2 {
			if s.to != phone {
				continue
			}
			origin := protoAddrOrZero(s.msg.Details.Origin)
			assert.NotEqual(t, phone2, origin, "spoofed isolated peer row must not be pushed to another isolated peer")
			for _, le := range s.msg.Details.Links {
				assert.NotEqual(t, phone2, protoAddrOrZero(le.Peer), "spoofed isolated peer must not appear in Links")
			}
		}
	})

	t.Run("explicit isolated_exit_allowed_targets blocks non-listed spoofed linkFlagExitNat in MapPush", func(t *testing.T) {
		spoofedExit := netip.MustParseAddr("10.42.0.88")
		cExp := config.NewC(l)
		require.NoError(t, cExp.LoadString(`
listen:
  port: 4242
lighthouse:
  am_lighthouse: true
  sync_with:
    - 10.42.0.2
  map_push_interval: 30s
isolated_exit_cidrs:
  - 10.250.0.0/24
isolated_exit_allowed_targets:
  - 10.42.0.10
`))
		lhExp, err := NewLightHouseFromConfig(t.Context(), l, cExp, cs, nil, nil)
		require.NoError(t, err)
		wExp := newMapPushTestWriter(phone)
		lhExp.ifce = wExp

		expRows := []linkRowView{
			{
				Origin: lhSelf, Seq: 1, Updated: t0, Flags: linkFlagAmRelay,
				Entries: []linkEntryView{
					{Peer: exitNode, RttUs: 1000, At: t0},
					{Peer: spoofedExit, RttUs: 500, At: t0},
				},
			},
			{Origin: exitNode, Seq: 1, Updated: t0, Flags: linkFlagExitNat},
			{Origin: spoofedExit, Seq: 1, Updated: t0, Flags: linkFlagExitNat},
			{Origin: phone, Seq: 1, Updated: t0},
		}
		lhExp.pushRows(newMapPushWorker(), expRows, 30*time.Second, t0)

		wExp.mu.Lock()
		sentExp := append([]linkTestSent(nil), wExp.sent...)
		wExp.mu.Unlock()
		gotOrigins := map[netip.Addr]bool{}
		for _, s := range sentExp {
			if s.to != phone {
				continue
			}
			origin := protoAddrOrZero(s.msg.Details.Origin)
			gotOrigins[origin] = true
			for _, le := range s.msg.Details.Links {
				assert.NotEqual(t, spoofedExit, protoAddrOrZero(le.Peer), "unlisted spoofed exit_nat must not appear in Links")
			}
		}
		assert.True(t, gotOrigins[exitNode], "listed exit node must be pushed")
		assert.False(t, gotOrigins[spoofedExit], "unlisted spoofed exit_nat row must not be pushed")
	})
}

func TestLightHouse_HostQuery_IsolatedExitFiltering(t *testing.T) {
	l := test.NewLogger()
	lhPeer := netip.MustParseAddr("10.42.0.2")
	exitNode := netip.MustParseAddr("10.42.0.10")
	allowedTarget := netip.MustParseAddr("10.42.0.20")
	spoofedExit := netip.MustParseAddr("10.42.0.30")
	internalSrv := netip.MustParseAddr("10.42.0.50")
	phone := netip.MustParseAddr("10.250.0.5")
	phone2 := netip.MustParseAddr("10.250.0.6")
	normalNode := netip.MustParseAddr("10.42.0.60")

	setupLH := func(yaml string) (*LightHouse, func(from, target netip.Addr) (bool, bool)) {
		c := config.NewC(l)
		require.NoError(t, c.LoadString(yaml))
		cs := testCertState(netip.MustParsePrefix("10.42.0.1/16"))
		lh, err := NewLightHouseFromConfig(t.Context(), l, c, cs, nil, nil)
		require.NoError(t, err)
		lh.ifce = &mockEncWriter{}

		now := time.Now()
		lh.linkMap.apply(exitNode, 1, linkFlagExitNat, nil, now)
		lh.linkMap.apply(spoofedExit, 1, linkFlagExitNat, nil, now)
		lh.linkMap.apply(internalSrv, 1, linkFlagAmRelay, nil, now)
		lh.linkMap.apply(phone2, 1, linkFlagExitNat, nil, now)

		for i, a := range []netip.Addr{lhPeer, exitNode, allowedTarget, spoofedExit, internalSrv, phone, phone2, normalNode} {
			rl := NewRemoteList([]netip.Addr{a}, nil)
			rl.unlockedSetV4(a, a, []*V4AddrPort{
				{Addr: binary.BigEndian.Uint32([]byte{192, 0, 2, byte(10 + i)}), Port: 4242},
			}, func(netip.Addr, *V4AddrPort) bool { return true })
			lh.addrMap[a] = rl
		}

		query := func(from, target netip.Addr) (gotReply, gotPunch bool) {
			type captured struct {
				to  netip.Addr
				msg *NebulaMeta
			}
			var mu sync.Mutex
			var msgs []captured
			tw := &hostQueryCaptureWriter{
				onSend: func(to netip.Addr, p []byte) {
					m := &NebulaMeta{}
					require.NoError(t, m.Unmarshal(p))
					mu.Lock()
					msgs = append(msgs, captured{to: to, msg: m})
					mu.Unlock()
				},
			}
			req := &NebulaMeta{
				Type:    NebulaMeta_HostQuery,
				Details: &NebulaMetaDetails{VpnAddr: netAddrToProtoAddr(target)},
			}
			b, err := req.Marshal()
			require.NoError(t, err)
			lh.NewRequestHandler().HandleRequest(netip.MustParseAddrPort("192.0.2.1:4242"), []netip.Addr{from}, b, tw)
			for _, c := range msgs {
				if c.to == from && c.msg.Type == NebulaMeta_HostQueryReply {
					gotReply = true
				}
				if c.to == target && c.msg.Type == NebulaMeta_HostPunchNotification {
					gotPunch = true
				}
			}
			return gotReply, gotPunch
		}
		return lh, query
	}

	t.Run("empty isolated_exit_allowed_targets allows live exit_nat and blocks internal and reverse queries", func(t *testing.T) {
		_, query := setupLH(`
listen:
  port: 4242
lighthouse:
  am_lighthouse: true
  sync_with:
    - 10.42.0.2
isolated_exit_cidrs:
  - 10.250.0.0/24
`)
		// Forward: phone -> lhPeer, exitNode allowed.
		for _, target := range []netip.Addr{lhPeer, exitNode} {
			gotReply, gotPunch := query(phone, target)
			assert.True(t, gotReply, "expected HostQueryReply for allowed target %s", target)
			assert.True(t, gotPunch, "expected HostPunchNotification for allowed target %s", target)
		}
		// Forward: phone -> internalSrv or another isolated phone (even with poisoned linkFlagExitNat) blocked.
		for _, target := range []netip.Addr{internalSrv, phone2} {
			gotReply, gotPunch := query(phone, target)
			assert.False(t, gotReply, "isolated peer must not receive HostQueryReply for %s", target)
			assert.False(t, gotPunch, "%s must not receive HostPunchNotification from isolated peer", target)
		}
		// Reverse: internalSrv or phone2 querying isolated phone -> NEITHER reply NOR punch!
		for _, src := range []netip.Addr{internalSrv, normalNode, phone2} {
			gotReply, gotPunch := query(src, phone)
			assert.False(t, gotReply, "non-allowed source %s must not receive HostQueryReply for isolated peer", src)
			assert.False(t, gotPunch, "isolated peer must not receive HostPunchNotification from non-allowed source %s", src)
		}
		// Reverse: allowed targets (lhPeer, exitNode) querying isolated phone -> allowed!
		for _, src := range []netip.Addr{lhPeer, exitNode} {
			gotReply, gotPunch := query(src, phone)
			assert.True(t, gotReply, "allowed target %s must be able to query isolated peer", src)
			assert.True(t, gotPunch, "isolated peer should receive HostPunchNotification from allowed target %s", src)
		}
		// Control: non-isolated peer querying internal server gets both.
		gotReply, gotPunch := query(normalNode, internalSrv)
		assert.True(t, gotReply)
		assert.True(t, gotPunch)
	})

	t.Run("explicit isolated_exit_allowed_targets blocks spoofed linkFlagExitNat in both directions", func(t *testing.T) {
		_, query := setupLH(`
listen:
  port: 4242
lighthouse:
  am_lighthouse: true
  sync_with:
    - 10.42.0.2
isolated_exit_cidrs:
  - 10.250.0.0/24
isolated_exit_allowed_targets:
  - 10.42.0.20
`)
		// Allowed: lhPeer and explicit allowedTarget (both directions).
		for _, target := range []netip.Addr{lhPeer, allowedTarget} {
			gotReply, gotPunch := query(phone, target)
			assert.True(t, gotReply)
			assert.True(t, gotPunch)
			gotReply, gotPunch = query(target, phone)
			assert.True(t, gotReply)
			assert.True(t, gotPunch)
		}
		// Blocked: unlisted peer self-reporting linkFlagExitNat (both directions).
		gotReply, gotPunch := query(phone, spoofedExit)
		assert.False(t, gotReply, "spoofed linkFlagExitNat must be blocked when explicit allowlist is set")
		assert.False(t, gotPunch)
		gotReply, gotPunch = query(spoofedExit, phone)
		assert.False(t, gotReply, "reverse query from spoofed linkFlagExitNat must be blocked when explicit allowlist is set")
		assert.False(t, gotPunch)
	})
}

type hostQueryCaptureWriter struct {
	mockEncWriter
	onSend func(to netip.Addr, p []byte)
}

func (w *hostQueryCaptureWriter) SendMessageToVpnAddr(_ header.MessageType, _ header.MessageSubType, vpnAddr netip.Addr, p, _, _ []byte) {
	w.onSend(vpnAddr, p)
}

func (w *hostQueryCaptureWriter) GetCertState() *CertState {
	return &CertState{initiatingVersion: cert.Version2}
}

func TestRelay_IsolatedExitFiltering(t *testing.T) {
	l := test.NewLogger()
	phoneAddr := netip.MustParseAddr("10.250.0.5")
	exitAddr := netip.MustParseAddr("10.42.0.10")
	lhAddr := netip.MustParseAddr("10.42.0.2")
	internalAddr := netip.MustParseAddr("10.42.0.50")
	relaySelf := netip.MustParseAddr("10.42.0.9")

	t.Run("single-hop forwarding allows exit_nat and lighthouse, rejects internal", func(t *testing.T) {
		c := config.NewC(l)
		require.NoError(t, c.LoadString(`
listen:
  port: 4242
static_host_map:
  10.42.0.2: ["192.0.2.2:4242"]
lighthouse:
  am_lighthouse: false
  hosts:
    - 10.42.0.2
isolated_exit_cidrs:
  - 10.250.0.0/24
`))
		cs := testCertState(netip.MustParsePrefix("10.42.0.9/16"))
		lh, err := NewLightHouseFromConfig(t.Context(), l, c, cs, nil, nil)
		require.NoError(t, err)
		lh.nodeMap.apply(exitAddr, 1, linkFlagExitNat, nil, time.Now())
		lh.nodeMap.apply(internalAddr, 1, linkFlagAmRelay, nil, time.Now())

		hm := newHostMap(l)
		f := &Interface{
			l:               l,
			hostMap:         hm,
			lightHouse:      lh,
			isolatedExit:    lh.isolatedExit,
			myVpnAddrsTable: cs.myVpnAddrsTable,
			myVpnAddrs:      cs.myVpnAddrs,
		}
		rm := &relayManager{l: l, hostmap: hm}
		rm.amRelay.Store(true)
		var sent []sentControl
		rm.sendControl = func(_ *Interface, hi *HostInfo, msg []byte) {
			var m NebulaControl
			require.NoError(t, m.Unmarshal(msg))
			sent = append(sent, sentControl{to: hi.vpnAddrs[0], msg: m})
		}

		addHost := func(addr netip.Addr, idx uint32, ep string) *HostInfo {
			hi := newChainTestHost(addr.String())
			hi.localIndexId = idx
			hi.remote.Store(&remoteVia{addr: netip.MustParseAddrPort(ep)})
			hm.Hosts[addr] = hi
			hm.Indexes[idx] = hi
			return hi
		}
		phoneHI := addHost(phoneAddr, 10, "192.0.2.10:4242")
		addHost(exitAddr, 11, "192.0.2.11:4242")
		addHost(lhAddr, 12, "192.0.2.12:4242")
		internalHI := addHost(internalAddr, 13, "192.0.2.13:4242")

		// Isolated -> internal: REFUSED.
		rm.handleCreateRelayRequest(cert.Version2, phoneHI, f, &NebulaControl{
			Type:                NebulaControl_CreateRelayRequest,
			InitiatorRelayIndex: 1001,
			RelayFromAddr:       netAddrToProtoAddr(phoneAddr),
			RelayToAddr:         netAddrToProtoAddr(internalAddr),
		})
		assert.Empty(t, sent, "relay must refuse isolated -> internal")
		assert.Empty(t, internalHI.relayState.CopyAllRelayFor())

		// Internal -> isolated: REFUSED.
		rm.handleCreateRelayRequest(cert.Version2, internalHI, f, &NebulaControl{
			Type:                NebulaControl_CreateRelayRequest,
			InitiatorRelayIndex: 1002,
			RelayFromAddr:       netAddrToProtoAddr(internalAddr),
			RelayToAddr:         netAddrToProtoAddr(phoneAddr),
		})
		assert.Empty(t, sent, "relay must refuse internal -> isolated")

		// Isolated -> exit_nat: ALLOWED.
		rm.handleCreateRelayRequest(cert.Version2, phoneHI, f, &NebulaControl{
			Type:                NebulaControl_CreateRelayRequest,
			InitiatorRelayIndex: 1003,
			RelayFromAddr:       netAddrToProtoAddr(phoneAddr),
			RelayToAddr:         netAddrToProtoAddr(exitAddr),
		})
		require.Len(t, sent, 1)
		assert.Equal(t, exitAddr, sent[0].to)

		// Isolated -> lighthouse: ALLOWED.
		rm.handleCreateRelayRequest(cert.Version2, phoneHI, f, &NebulaControl{
			Type:                NebulaControl_CreateRelayRequest,
			InitiatorRelayIndex: 1004,
			RelayFromAddr:       netAddrToProtoAddr(phoneAddr),
			RelayToAddr:         netAddrToProtoAddr(lhAddr),
		})
		require.Len(t, sent, 2)
		assert.Equal(t, lhAddr, sent[1].to)

		// Reverse-direction via secondary non-isolated addr on a multi-IP isolated peer: REFUSED.
		altTarget := netip.MustParseAddr("10.42.0.89")
		multiPhoneHI := addHost(altTarget, 14, "192.0.2.14:4242")
		multiPhoneHI.vpnAddrs = []netip.Addr{altTarget, netip.MustParseAddr("10.250.0.89")}
		rm.handleCreateRelayRequest(cert.Version2, internalHI, f, &NebulaControl{
			Type:                NebulaControl_CreateRelayRequest,
			InitiatorRelayIndex: 1005,
			RelayFromAddr:       netAddrToProtoAddr(internalAddr),
			RelayToAddr:         netAddrToProtoAddr(altTarget),
		})
		assert.Len(t, sent, 2, "relay must refuse internal -> multi-IP isolated peer via its non-isolated vpnAddr")
	})

	t.Run("terminal relay refuses on non-exit non-lighthouse node, allows on exit_nat node", func(t *testing.T) {
		cs := testCertState(netip.MustParsePrefix("10.42.0.9/16"))
		hm := newHostMap(l)
		relayPeer := newChainTestHost("10.42.0.2")
		relayPeer.localIndexId = 20
		hm.Hosts[relayPeer.vpnAddrs[0]] = relayPeer
		hm.Indexes[relayPeer.localIndexId] = relayPeer

		f := &Interface{
			l:               l,
			hostMap:         hm,
			isolatedExit:    mustIsolatedPolicy(t, "isolated_exit_cidrs:\n  - 10.250.0.0/24\n"),
			myVpnAddrsTable: cs.myVpnAddrsTable,
			myVpnAddrs:      cs.myVpnAddrs,
			writers:         []udp.Conn{&relayBatchConn{}},
			messageMetrics:  newMessageMetrics(),
		}
		rm := &relayManager{l: l, hostmap: hm}

		req := &NebulaControl{
			Type:                NebulaControl_CreateRelayRequest,
			InitiatorRelayIndex: 2001,
			RelayFromAddr:       netAddrToProtoAddr(phoneAddr),
			RelayToAddr:         netAddrToProtoAddr(relaySelf),
		}

		// Non-exit, non-lighthouse node refuses terminal relay from isolated peer.
		rm.handleCreateRelayRequest(cert.Version2, relayPeer, f, req)
		_, ok := relayPeer.relayState.QueryRelayForByIp(phoneAddr)
		assert.False(t, ok, "non-exit non-lighthouse node must refuse terminal relay from isolated peer")

		// Enable exitNat on this node -> terminal relay is now allowed.
		en, err := newExitNat(context.Background(), exitNatOptions{
			Policy:    &exitNatPolicy{},
			Logger:    l,
			SendReply: func(netip.Addr, []byte) {},
		})
		require.NoError(t, err)
		defer en.Close()
		f.exitNat = en
		relayPeer.SetRemotes(NewRemoteList(relayPeer.vpnAddrs, nil))
		relayPeer.SetRemote(netip.MustParseAddrPort("192.0.2.2:4242"))
		f.connectionManager = &connectionManager{intf: f, relayUsed: map[uint32]struct{}{}, relayUsedLock: &sync.RWMutex{}}
		relayPeer.ConnectionState = &ConnectionState{
			eKey:   relayBatchKey(noise.CipherChaChaPoly, 1),
			dKey:   relayBatchKey(noise.CipherChaChaPoly, 1),
			window: NewBits(ReplayWindow),
		}

		rm.handleCreateRelayRequest(cert.Version2, relayPeer, f, req)
		r, ok := relayPeer.relayState.QueryRelayForByIp(phoneAddr)
		require.True(t, ok, "exit_nat node must allow terminal relay from isolated peer")
		assert.Equal(t, TerminalType, r.Type)
		assert.Equal(t, Established, r.State)

		// Isolated peer directly sending a terminal relay request spoofing a non-isolated `from`: REFUSED
		// even on an exit_nat node (an isolated peer can never act as a relay).
		spoofingPhone := newChainTestHost(phoneAddr.String())
		spoofingPhone.localIndexId = 21
		hm.Hosts[phoneAddr] = spoofingPhone
		hm.Indexes[spoofingPhone.localIndexId] = spoofingPhone
		spoofReq := &NebulaControl{
			Type:                NebulaControl_CreateRelayRequest,
			InitiatorRelayIndex: 2002,
			RelayFromAddr:       netAddrToProtoAddr(internalAddr),
			RelayToAddr:         netAddrToProtoAddr(relaySelf),
		}
		rm.handleCreateRelayRequest(cert.Version2, spoofingPhone, f, spoofReq)
		_, ok = spoofingPhone.relayState.QueryRelayForByIp(internalAddr)
		assert.False(t, ok, "terminal relay sent directly by an isolated peer spoofing from must be refused")
	})

	t.Run("2-hop chain R1 refuses isolated -> internal and allows isolated -> exit_nat", func(t *testing.T) {
		e := newR1Env(t, phoneAddr.String(), "10.42.0.8", internalAddr.String(), relaySelf.String())
		c := config.NewC(l)
		require.NoError(t, c.LoadString("listen:\n  port: 4242\nlighthouse:\n  am_lighthouse: false\nisolated_exit_cidrs:\n  - 10.250.0.0/24\n"))
		lh, err := NewLightHouseFromConfig(t.Context(), l, c, testCertState(netip.MustParsePrefix("10.42.0.9/16")), nil, nil)
		require.NoError(t, err)
		lh.nodeMap.apply(exitAddr, 1, linkFlagExitNat, nil, time.Now())
		e.f.lightHouse = lh
		e.f.isolatedExit = lh.isolatedExit

		// Isolated -> internal: refused at R1.
		e.request(cert.Version2, 4100, e.r2.vpnAddrs[0], 0)
		e.untouched(t)

		// Isolated -> exit_nat: allowed at R1.
		e.b = newChainTestHost(exitAddr.String())
		e.request(cert.Version2, 4101, e.r2.vpnAddrs[0], 0)
		require.Len(t, e.sent, 1)
		assert.Equal(t, exitAddr, protoAddrToNetAddr(e.sent[0].msg.RelayToAddr))
	})

	t.Run("2-hop chain R2 refuses isolated -> internal and allows isolated -> exit_nat", func(t *testing.T) {
		e := newR2Env(t, "10.42.0.8", internalAddr.String(), phoneAddr.String(), relaySelf.String())
		c := config.NewC(l)
		require.NoError(t, c.LoadString("listen:\n  port: 4242\nlighthouse:\n  am_lighthouse: false\nisolated_exit_cidrs:\n  - 10.250.0.0/24\n"))
		lh, err := NewLightHouseFromConfig(t.Context(), l, c, testCertState(netip.MustParsePrefix("10.42.0.9/16")), nil, nil)
		require.NoError(t, err)
		lh.nodeMap.apply(exitAddr, 1, linkFlagExitNat, nil, time.Now())
		e.f.lightHouse = lh
		e.f.isolatedExit = lh.isolatedExit

		// Isolated -> internal: refused at R2.
		e.request(cert.Version2, 5100, 1, nil)
		e.untouched(t)

		// Isolated -> exit_nat: allowed at R2.
		exitHI := newChainTestHost(exitAddr.String())
		exitHI.localIndexId = 205
		exitHI.remote.Store(&remoteVia{addr: netip.MustParseAddrPort("192.0.2.5:4242")})
		e.hm.Hosts[exitAddr] = exitHI
		e.hm.Indexes[exitHI.localIndexId] = exitHI
		e.b = exitHI

		e.request(cert.Version2, 5101, 1, nil)
		require.Len(t, e.sent, 1)
		assert.Equal(t, exitAddr, e.sent[0].to)
		assert.Equal(t, exitAddr, protoAddrToNetAddr(e.sent[0].msg.RelayToAddr))

		// Reverse-direction at R2 to a multi-IP isolated peer targeted via its non-isolated vpnAddr: REFUSED.
		altTarget := netip.MustParseAddr("10.42.0.89")
		eRev := newR2Env(t, "10.42.0.8", altTarget.String(), internalAddr.String(), relaySelf.String())
		eRev.f.lightHouse = lh
		eRev.f.isolatedExit = lh.isolatedExit
		eRev.b.vpnAddrs = []netip.Addr{altTarget, netip.MustParseAddr("10.250.0.89")}
		eRev.request(cert.Version2, 5102, 1, nil)
		eRev.untouched(t)

		// Reverse-direction at R1 when target peer has a secondary isolated vpnAddr in R1's hostmap: REFUSED.
		eR1Rev := newR1Env(t, internalAddr.String(), "10.42.0.8", altTarget.String(), relaySelf.String())
		eR1Rev.f.lightHouse = lh
		eR1Rev.f.isolatedExit = lh.isolatedExit
		eR1Rev.b.vpnAddrs = []netip.Addr{altTarget, netip.MustParseAddr("10.250.0.89")}
		eR1Rev.hm.Hosts[altTarget] = eR1Rev.b
		eR1Rev.request(cert.Version2, 5103, eR1Rev.r2.vpnAddrs[0], 0)
		eR1Rev.untouched(t)
	})
}
