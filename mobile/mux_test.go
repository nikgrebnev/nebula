package mobile

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/slackhq/nebula"
	"github.com/slackhq/nebula/cert"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func buildTestPhoneQRWithCIDR(t *testing.T, name string, caNet, subNet, phonePfx, lhVPN netip.Prefix, lhEP netip.AddrPort, exits []nebula.PhoneProfileExit) (string, *nebula.PhoneProfile) {
	t.Helper()
	now := time.Now().UTC().Truncate(time.Second)
	curve := cert.Curve_CURVE25519

	caPub, caPriv, err := cert.GenerateSigningKeypair(curve)
	require.NoError(t, err)
	rootCA, err := (&cert.TBSCertificate{
		Version:   cert.Version2,
		Name:      name + "-root-ca",
		Networks:  []netip.Prefix{caNet},
		NotBefore: now.Add(-24 * time.Hour),
		NotAfter:  now.Add(3650 * 24 * time.Hour),
		PublicKey: caPub,
		IsCA:      true,
		Curve:     curve,
	}).Sign(nil, curve, caPriv)
	require.NoError(t, err)

	subPub, subPriv, err := cert.GenerateSigningKeypair(curve)
	require.NoError(t, err)
	issuerCert, err := (&cert.TBSCertificate{
		Version:   cert.Version2,
		Name:      name + "-issuer",
		Groups:    []string{"phones"},
		Networks:  []netip.Prefix{subNet},
		NotBefore: now.Add(-1 * time.Hour),
		NotAfter:  now.Add(365 * 24 * time.Hour),
		PublicKey: subPub,
		IsCA:      true,
		Curve:     curve,
	}).Sign(rootCA, curve, caPriv)
	require.NoError(t, err)

	phonePub, phonePriv, err := cert.GenerateKeypair(curve)
	require.NoError(t, err)
	phoneCert, err := (&cert.TBSCertificate{
		Version:   cert.Version2,
		Name:      name + "-phone",
		Groups:    []string{"phones"},
		Networks:  []netip.Prefix{phonePfx},
		NotBefore: now.Add(-1 * time.Minute),
		NotAfter:  now.Add(180 * 24 * time.Hour),
		PublicKey: phonePub,
		IsCA:      false,
		Curve:     curve,
	}).Sign(issuerCert, curve, subPriv)
	require.NoError(t, err)

	rootRaw, err := rootCA.Marshal()
	require.NoError(t, err)
	issuerRaw, err := issuerCert.Marshal()
	require.NoError(t, err)
	phoneRaw, err := phoneCert.Marshal()
	require.NoError(t, err)

	prof := &nebula.PhoneProfile{
		Version:           1,
		Name:              name + "-phone",
		VpnPrefix:         phonePfx,
		RootCACert:        rootRaw,
		RootCACertVersion: rootCA.Version(),
		IssuerCert:        issuerRaw,
		IssuerCertVersion: issuerCert.Version(),
		PhoneCert:         phoneRaw,
		PhoneCertVersion:  phoneCert.Version(),
		PhoneKey:          phonePriv,
		Curve:             curve,
		Lighthouses: []nebula.PhoneProfileLighthouse{
			{
				VpnIP:     lhVPN.Addr(),
				Endpoints: []netip.AddrPort{lhEP},
				Name:      name + "-lh-01",
			},
		},
		Exits:  exits,
		Relays: []netip.Addr{lhVPN.Addr()},
	}

	qr, err := nebula.EncodePhoneProfileQR(prof)
	require.NoError(t, err)
	return qr, prof
}

type mockTunIO struct {
	readCh  chan []byte
	writeCh chan []byte
	done    chan struct{}
	once    sync.Once
	closed  atomic.Bool
}

func newMockTunIO() *mockTunIO {
	return &mockTunIO{
		readCh:  make(chan []byte, 64),
		writeCh: make(chan []byte, 64),
		done:    make(chan struct{}),
	}
}

func (m *mockTunIO) Read(p []byte) (int, error) {
	select {
	case <-m.done:
		return 0, io.EOF
	case pkt := <-m.readCh:
		n := copy(p, pkt)
		return n, nil
	}
}

func (m *mockTunIO) Write(p []byte) (int, error) {
	select {
	case <-m.done:
		return 0, io.ErrClosedPipe
	default:
	}
	cp := append([]byte(nil), p...)
	select {
	case <-m.done:
		return 0, io.ErrClosedPipe
	case m.writeCh <- cp:
		return len(p), nil
	}
}

func (m *mockTunIO) Close() error {
	m.once.Do(func() {
		m.closed.Store(true)
		close(m.done)
	})
	return nil
}

type resolveRecord struct {
	proto   int
	srcIP   string
	srcPort int
	dstIP   string
	dstPort int
}

type muxTestCallback struct {
	mu           sync.Mutex
	protectCalls []int
	resolveFn    func(proto int, srcIP string, srcPort int, dstIP string, dstPort int) int
	resolveLog   []resolveRecord
	states       []string
	logs         []string
}

func (c *muxTestCallback) ProtectSocket(fd int) bool {
	c.mu.Lock()
	c.protectCalls = append(c.protectCalls, fd)
	c.mu.Unlock()
	return true
}

func (c *muxTestCallback) ResolveConnectionUID(proto int, srcIP string, srcPort int, dstIP string, dstPort int) int {
	c.mu.Lock()
	c.resolveLog = append(c.resolveLog, resolveRecord{
		proto:   proto,
		srcIP:   srcIP,
		srcPort: srcPort,
		dstIP:   dstIP,
		dstPort: dstPort,
	})
	fn := c.resolveFn
	c.mu.Unlock()
	if fn != nil {
		return fn(proto, srcIP, srcPort, dstIP, dstPort)
	}
	return -1
}

func (c *muxTestCallback) OnLog(level string, line string) {
	c.mu.Lock()
	c.logs = append(c.logs, level+":"+line)
	c.mu.Unlock()
}

func (c *muxTestCallback) OnStateChanged(state string) {
	c.mu.Lock()
	c.states = append(c.states, state)
	c.mu.Unlock()
}

func (c *muxTestCallback) OnConfigSynced(string, string)        {}
func (c *muxTestCallback) OnCertRenewed(string, string, int64)  {}
func (c *muxTestCallback) OnSyncPendingApproval(string, string) {}

func (c *muxTestCallback) resolveCount() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.resolveLog)
}

func (c *muxTestCallback) lastResolve() resolveRecord {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.resolveLog[len(c.resolveLog)-1]
}

func (c *muxTestCallback) stateList() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]string(nil), c.states...)
}

func buildTestTwoNetworkJSON(t *testing.T, qr1, qr2 string, appRoutes []map[string]any) string {
	t.Helper()
	cfg := map[string]any{
		"tun_ip":             "100.64.250.2",
		"default_network_id": "net-1",
		"networks": []map[string]any{
			{
				"id":            "net-1",
				"name":          "Main",
				"qr":            qr1,
				"primary":       true,
				"panel_listen":  "127.0.0.1:0",
				"status_listen": "127.0.0.1:0",
			},
			{
				"id":            "net-2",
				"name":          "Secondary",
				"qr":            qr2,
				"primary":       false,
				"panel_listen":  "127.0.0.1:0",
				"status_listen": "127.0.0.1:0",
			},
		},
	}
	if appRoutes != nil {
		cfg["app_routes"] = appRoutes
	}
	raw, err := json.Marshal(cfg)
	require.NoError(t, err)
	return string(raw)
}

func buildTwoTestQRs(t *testing.T) (string, string) {
	t.Helper()
	qr1, _ := buildTestPhoneQRWithCIDR(
		t,
		"alpha",
		netip.MustParsePrefix("10.99.0.0/16"),
		netip.MustParsePrefix("10.99.100.0/24"),
		netip.MustParsePrefix("10.99.100.42/16"),
		netip.MustParsePrefix("10.99.0.1/16"),
		netip.MustParseAddrPort("198.51.100.10:4242"),
		[]nebula.PhoneProfileExit{
			{VpnIP: netip.MustParseAddr("10.99.1.10"), Name: "alpha-exit-1"},
			{VpnIP: netip.MustParseAddr("10.99.1.11"), Name: "alpha-exit-2"},
		},
	)
	qr2, _ := buildTestPhoneQRWithCIDR(
		t,
		"beta",
		netip.MustParsePrefix("10.88.0.0/16"),
		netip.MustParsePrefix("10.88.100.0/24"),
		netip.MustParsePrefix("10.88.100.42/16"),
		netip.MustParsePrefix("10.88.0.1/16"),
		netip.MustParseAddrPort("203.0.113.10:4242"),
		[]nebula.PhoneProfileExit{
			{VpnIP: netip.MustParseAddr("10.88.1.10"), Name: "beta-exit-1"},
			{VpnIP: netip.MustParseAddr("10.88.1.11"), Name: "beta-exit-2"},
		},
	)
	return qr1, qr2
}

func TestMultiNode_SimultaneousStartupStatusRebindSelectExitAndStop(t *testing.T) {
	qr1, qr2 := buildTwoTestQRs(t)
	dataDir := t.TempDir()
	tun := newMockTunIO()
	cb := &muxTestCallback{}

	cfgJSON := buildTestTwoNetworkJSON(t, qr1, qr2, []map[string]any{
		{"uid": 1001, "network_id": "net-1", "exits": []string{"10.99.1.10"}},
		{"uid": 1002, "network_id": "net-2", "exits": []string{"10.88.1.11"}},
	})

	mn, err := startMultiNodeWithIO(cfgJSON, tun, dataDir, cb)
	require.NoError(t, err)
	require.NotNil(t, mn)
	defer func() { _ = mn.Stop() }()

	// Distinct per-network state directories exist.
	_, err = os.Stat(filepath.Join(dataDir, "nets", "net-1"))
	require.NoError(t, err)
	_, err = os.Stat(filepath.Join(dataDir, "nets", "net-2"))
	require.NoError(t, err)

	// Verify initial AppExitRules pushed to each network's Control.
	require.Len(t, mn.networks, 2)
	assert.Equal(t, []nebula.AppExitRule{
		{UID: 1001, Exits: []netip.Addr{netip.MustParseAddr("10.99.1.10")}},
	}, mn.networks[0].ctrl.AppExitRules())
	assert.Equal(t, []nebula.AppExitRule{
		{UID: 1002, Exits: []netip.Addr{netip.MustParseAddr("10.88.1.11")}},
	}, mn.networks[1].ctrl.AppExitRules())

	// Verify GetStatusJSON returns bound non-:0 addresses and parsed child statuses.
	var status struct {
		Running          bool   `json:"running"`
		TunIP            string `json:"tun_ip"`
		DefaultNetworkID string `json:"default_network_id"`
		Networks         []struct {
			ID         string `json:"id"`
			Name       string `json:"name"`
			Primary    bool   `json:"primary"`
			VpnIP      string `json:"vpn_ip"`
			PanelAddr  string `json:"panel_addr"`
			StatusAddr string `json:"status_addr"`
			Status     struct {
				Running bool   `json:"running"`
				VpnIP   string `json:"vpn_ip"`
			} `json:"status"`
		} `json:"networks"`
	}
	require.NoError(t, json.Unmarshal([]byte(mn.GetStatusJSON()), &status))
	assert.True(t, status.Running)
	assert.Equal(t, "100.64.250.2", status.TunIP)
	assert.Equal(t, "net-1", status.DefaultNetworkID)
	require.Len(t, status.Networks, 2)

	assert.Equal(t, "net-1", status.Networks[0].ID)
	assert.Equal(t, "Main", status.Networks[0].Name)
	assert.True(t, status.Networks[0].Primary)
	assert.Equal(t, "10.99.100.42", status.Networks[0].VpnIP)
	assert.NotEmpty(t, status.Networks[0].PanelAddr)
	assert.NotEmpty(t, status.Networks[0].StatusAddr)
	assert.False(t, len(status.Networks[0].PanelAddr) > 2 && status.Networks[0].PanelAddr[len(status.Networks[0].PanelAddr)-2:] == ":0")
	assert.False(t, len(status.Networks[0].StatusAddr) > 2 && status.Networks[0].StatusAddr[len(status.Networks[0].StatusAddr)-2:] == ":0")
	assert.True(t, status.Networks[0].Status.Running)
	assert.Equal(t, "10.99.100.42", status.Networks[0].Status.VpnIP)

	assert.Equal(t, "net-2", status.Networks[1].ID)
	assert.Equal(t, "Secondary", status.Networks[1].Name)
	assert.False(t, status.Networks[1].Primary)
	assert.Equal(t, "10.88.100.42", status.Networks[1].VpnIP)
	assert.NotEmpty(t, status.Networks[1].PanelAddr)
	assert.NotEmpty(t, status.Networks[1].StatusAddr)
	assert.NotEqual(t, status.Networks[0].PanelAddr, status.Networks[1].PanelAddr)
	assert.NotEqual(t, status.Networks[0].StatusAddr, status.Networks[1].StatusAddr)
	assert.True(t, status.Networks[1].Status.Running)

	// SelectExit targets only the specified network and persists in its isolated state dir.
	require.NoError(t, mn.SelectExit("net-2", "10.88.1.11"))
	require.Error(t, mn.SelectExit("no-such-net", "10.88.1.11"))

	// SetAppRoutes accepts both {"routes":[...]} and raw array, and SetDefaultNetwork re-applies rules.
	require.NoError(t, mn.SetAppRoutes(`{"routes":[{"uid":1001,"network_id":"","exits":["10.99.1.11"]},{"uid":1002,"network_id":"net-2","exits":[]}]}`))
	assert.Equal(t, []nebula.AppExitRule{
		{UID: 1001, Exits: []netip.Addr{netip.MustParseAddr("10.99.1.11")}},
	}, mn.networks[0].ctrl.AppExitRules())
	assert.Empty(t, mn.networks[1].ctrl.AppExitRules())

	// Switch default network to net-2 with a compatible empty-network_id rule.
	require.NoError(t, mn.SetAppRoutes(`[{"uid":1003,"network_id":"","exits":[]}]`))
	require.NoError(t, mn.SetDefaultNetwork("net-2"))
	require.Error(t, mn.SetDefaultNetwork("unknown-net"))

	// Rebind succeeds across all active networks.
	require.NoError(t, mn.Rebind())

	// Idempotent Stop.
	require.NoError(t, mn.Stop())
	require.NoError(t, mn.Stop())
	assert.True(t, tun.closed.Load())
	assert.Equal(t, []string{"running", "stopped"}, cb.stateList())

	var stoppedStatus struct {
		Running  bool  `json:"running"`
		Networks []any `json:"networks"`
	}
	require.NoError(t, json.Unmarshal([]byte(mn.GetStatusJSON()), &stoppedStatus))
	assert.False(t, stoppedStatus.Running)
	assert.Empty(t, stoppedStatus.Networks)

	require.Error(t, mn.Rebind())
	require.Error(t, mn.SelectExit("net-1", "10.99.1.10"))
	require.Error(t, mn.SetAppRoutes("[]"))
	require.Error(t, mn.SetDefaultNetwork("net-1"))
}

func makeTCPSegment(srcPort, dstPort uint16, flags byte, payload []byte) []byte {
	l4 := make([]byte, tcpMinHeaderLen+len(payload))
	binary.BigEndian.PutUint16(l4[0:2], srcPort)
	binary.BigEndian.PutUint16(l4[2:4], dstPort)
	binary.BigEndian.PutUint32(l4[4:8], 1)
	l4[12] = 5 << 4
	l4[13] = flags
	binary.BigEndian.PutUint16(l4[14:16], 65535)
	copy(l4[tcpMinHeaderLen:], payload)
	return l4
}

func makeUDPSegment(srcPort, dstPort uint16, payload []byte) []byte {
	l4 := make([]byte, udpHeaderLen+len(payload))
	binary.BigEndian.PutUint16(l4[0:2], srcPort)
	binary.BigEndian.PutUint16(l4[2:4], dstPort)
	binary.BigEndian.PutUint16(l4[4:6], uint16(len(l4)))
	copy(l4[udpHeaderLen:], payload)
	return l4
}

func TestMultiNode_PacketMultiplexingSNATDNATAndUIDResolver(t *testing.T) {
	tun := newMockTunIO()
	tunIP := netip.MustParseAddr("100.64.250.2")
	net1VPN := netip.MustParseAddr("10.99.100.42")
	net2VPN := netip.MustParseAddr("10.88.100.42")

	uidByPort := map[uint16]int{
		40001: 1001,
		40002: 1002,
		40003: 1003,
	}
	cb := &muxTestCallback{
		resolveFn: func(_ int, _ string, srcPort int, _ string, _ int) int {
			if uid, ok := uidByPort[uint16(srcPort)]; ok {
				return uid
			}
			return -1
		},
	}

	m := &MultiNode{
		cb:               cb,
		tun:              tun,
		tunIP:            tunIP,
		tunIPStr:         tunIP.String(),
		tunIP4:           tunIP.As4(),
		defaultNetworkID: "net-1",
		appNetworkMap: map[int32]string{
			1001: "net-1",
			1002: "net-2",
			1003: "",
		},
		flowTable: newFlowTable(maxFlowEntries, flowIdleTTL),
		stats:     newStatsCollector(time.Now),
		toTunCh:   make(chan []byte, muxToTunQueueCap),
		stopCh:    make(chan struct{}),
		nowFn:     time.Now,
	}

	net1 := &muxNetwork{
		id:          "net-1",
		name:        "Main",
		primary:     true,
		vpnIP:       net1VPN,
		vpnIP4:      net1VPN.As4(),
		vpnNetworks: []netip.Prefix{netip.MustParsePrefix("10.99.0.0/16")},
	}
	net2 := &muxNetwork{
		id:          "net-2",
		name:        "Secondary",
		primary:     false,
		vpnIP:       net2VPN,
		vpnIP4:      net2VPN.As4(),
		vpnNetworks: []netip.Prefix{netip.MustParsePrefix("10.88.0.0/16")},
	}
	net1.memDev = newMemDevice(net1.vpnNetworks, func(pkt []byte) { m.onFromNebula(pkt) })
	net2.memDev = newMemDevice(net2.vpnNetworks, func(pkt []byte) { m.onFromNebula(pkt) })

	m.networks = []*muxNetwork{net1, net2}
	m.networksByID = map[string]*muxNetwork{"net-1": net1, "net-2": net2}

	m.wg.Add(2)
	go m.tunWriter()
	go m.tunReader()
	defer func() { _ = m.Stop() }()

	readMem := func(dev *memDevice) []byte {
		t.Helper()
		ch := make(chan []byte, 1)
		go func() {
			buf := make([]byte, 2048)
			n, err := dev.Read(buf)
			if err == nil {
				ch <- buf[:n]
			}
		}()
		select {
		case pkt := <-ch:
			return pkt
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for packet on memDevice")
			return nil
		}
	}

	readTun := func() []byte {
		t.Helper()
		select {
		case pkt := <-tun.writeCh:
			return pkt
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for packet on tun")
			return nil
		}
	}

	remoteInternet := [4]byte{198, 51, 100, 77}

	// 1) UID 1001 routes to net-1 with net-1 VPN src IP and valid IP/L4 checksums.
	pkt1 := makeIPv4Packet(m.tunIP4, remoteInternet, ipProtoUDP, nil, makeUDPSegment(40001, 443, []byte("alpha")))
	tun.readCh <- pkt1
	out1 := readMem(net1.memDev)
	assert.Equal(t, net1.vpnIP4[:], out1[12:16])
	assert.Equal(t, computeIPv4HeaderChecksum(out1), binary.BigEndian.Uint16(out1[10:12]))
	assert.Equal(t, computeL4Checksum(out1), binary.BigEndian.Uint16(out1[20+6:20+8]))

	// 2) UID 1002 routes to net-2 with net-2 VPN src IP and valid IP/L4 checksums.
	pkt2 := makeIPv4Packet(m.tunIP4, remoteInternet, ipProtoUDP, nil, makeUDPSegment(40002, 443, []byte("beta")))
	tun.readCh <- pkt2
	out2 := readMem(net2.memDev)
	assert.Equal(t, net2.vpnIP4[:], out2[12:16])
	assert.Equal(t, computeIPv4HeaderChecksum(out2), binary.BigEndian.Uint16(out2[10:12]))
	assert.Equal(t, computeL4Checksum(out2), binary.BigEndian.Uint16(out2[20+6:20+8]))

	// 3) exitClient UID resolver closure: flow-table hit avoids extra ResolveConnectionUID;
	//    flow-table miss substitutes tunIP instead of net.vpnIP.
	resolver := m.makeUIDResolver(cb)
	countBeforeHit := cb.resolveCount()
	gotUID := resolver(ipProtoUDP, net1.vpnIP, 40001, netip.AddrFrom4(remoteInternet), 443)
	assert.Equal(t, int32(1001), gotUID)
	assert.Equal(t, countBeforeHit, cb.resolveCount(), "flow-table hit must avoid JNI ResolveConnectionUID")

	gotMissUID := resolver(ipProtoUDP, net2.vpnIP, 40002, netip.MustParseAddr("198.51.100.88"), 8443)
	assert.Equal(t, int32(1002), gotMissUID)
	assert.Equal(t, countBeforeHit+1, cb.resolveCount())
	assert.Equal(t, m.tunIPStr, cb.lastResolve().srcIP, "miss must substitute tun_ip instead of net.vpn_ip")

	// 4) TCP flow caching vs TCP SYN re-evaluating updated appRoutes & SetDefaultNetwork.
	syn1 := makeIPv4Packet(m.tunIP4, remoteInternet, ipProtoTCP, nil, makeTCPSegment(40003, 80, 0x02, nil))
	tun.readCh <- syn1
	outSyn1 := readMem(net1.memDev) // default_network_id == net-1
	assert.Equal(t, net1.vpnIP4[:], outSyn1[12:16])

	// Update default network to net-2 and verify ACK for existing flow stays on net-1,
	// while a new TCP SYN on the same 4-tuple picks up net-2.
	m.mu.Lock()
	m.defaultNetworkID = "net-2"
	m.mu.Unlock()

	ack1 := makeIPv4Packet(m.tunIP4, remoteInternet, ipProtoTCP, nil, makeTCPSegment(40003, 80, 0x10, []byte("get")))
	tun.readCh <- ack1
	outAck1 := readMem(net1.memDev)
	assert.Equal(t, net1.vpnIP4[:], outAck1[12:16])

	syn2 := makeIPv4Packet(m.tunIP4, remoteInternet, ipProtoTCP, nil, makeTCPSegment(40003, 80, 0x02, nil))
	tun.readCh <- syn2
	outSyn2 := readMem(net2.memDev)
	assert.Equal(t, net2.vpnIP4[:], outSyn2[12:16])
	assert.Equal(t, computeIPv4HeaderChecksum(outSyn2), binary.BigEndian.Uint16(outSyn2[10:12]))
	assert.Equal(t, computeL4Checksum(outSyn2), binary.BigEndian.Uint16(outSyn2[20+16:20+18]))

	// 5) Overlay CIDR match routes to owning network regardless of app_routes.
	// UID 1001 is pinned to net-1, but dst 10.88.0.50 belongs to net-2's overlay CIDR.
	overlayDst := [4]byte{10, 88, 0, 50}
	pktOverlay := makeIPv4Packet(m.tunIP4, overlayDst, ipProtoUDP, nil, makeUDPSegment(40001, 5353, []byte("mesh")))
	tun.readCh <- pktOverlay
	outOverlay := readMem(net2.memDev)
	assert.Equal(t, net2.vpnIP4[:], outOverlay[12:16])

	// 6) Inbound packets from both networks DNAT back to tun_ip with valid checksums.
	in1 := makeIPv4Packet(remoteInternet, net1.vpnIP4, ipProtoUDP, nil, makeUDPSegment(443, 40001, []byte("reply1")))
	_, err := net1.memDev.Write(in1)
	require.NoError(t, err)
	dn1 := readTun()
	assert.Equal(t, m.tunIP4[:], dn1[16:20])
	assert.Equal(t, computeIPv4HeaderChecksum(dn1), binary.BigEndian.Uint16(dn1[10:12]))
	assert.Equal(t, computeL4Checksum(dn1), binary.BigEndian.Uint16(dn1[20+6:20+8]))

	in2 := makeIPv4Packet(remoteInternet, net2.vpnIP4, ipProtoTCP, nil, makeTCPSegment(80, 40003, 0x12, []byte("synack")))
	_, err = net2.memDev.Write(in2)
	require.NoError(t, err)
	dn2 := readTun()
	assert.Equal(t, m.tunIP4[:], dn2[16:20])
	assert.Equal(t, computeIPv4HeaderChecksum(dn2), binary.BigEndian.Uint16(dn2[10:12]))
	assert.Equal(t, computeL4Checksum(dn2), binary.BigEndian.Uint16(dn2[20+16:20+18]))
}

func TestMultiNode_TrafficStatsIntegration(t *testing.T) {
	now := time.Unix(1700000000, 0)
	m := &MultiNode{
		flowTable: newFlowTable(maxFlowEntries, flowIdleTTL),
		stats:     newStatsCollector(func() time.Time { return now }),
		nowFn:     func() time.Time { return now },
	}

	remoteA := [4]byte{198, 51, 100, 11}
	remoteB := [4]byte{203, 0, 113, 22}
	vpn1 := [4]byte{10, 99, 100, 42}
	vpn2 := [4]byte{10, 88, 100, 42}

	m.flowTable.put(flowKey{proto: ipProtoUDP, localPort: 50001, remoteIP: remoteA, remotePort: 443}, flowEntry{
		uid: 1001, netID: "net-1", lastSeen: now.UnixNano(),
	}, now.UnixNano())
	m.flowTable.put(flowKey{proto: ipProtoTCP, localPort: 50002, remoteIP: remoteB, remotePort: 8443}, flowEntry{
		uid: 1002, netID: "net-2", lastSeen: now.UnixNano(),
	}, now.UnixNano())

	outPkt1 := makeIPv4Packet(vpn1, remoteA, ipProtoUDP, nil, makeUDPSegment(50001, 443, make([]byte, 72)))
	inPkt1 := makeIPv4Packet(remoteA, vpn1, ipProtoUDP, nil, makeUDPSegment(443, 50001, make([]byte, 122)))
	outPkt2 := makeIPv4Packet(vpn2, remoteB, ipProtoTCP, nil, makeTCPSegment(50002, 8443, 0x10, make([]byte, 160)))

	exit1 := netip.MustParseAddr("10.99.1.10")
	exit2 := netip.MustParseAddr("10.88.1.10")
	m.recordTrafficSample("net-1", true, exit1, outPkt1)
	m.recordTrafficSample("net-1", false, exit1, inPkt1)
	m.recordTrafficSample("net-2", true, exit2, outPkt2)

	var live struct {
		WindowSec  int    `json:"window_sec"`
		TotalRxBps uint64 `json:"total_rx_bps"`
		TotalTxBps uint64 `json:"total_tx_bps"`
		Exits      []struct {
			NetworkID string `json:"network_id"`
			ExitIP    string `json:"exit_ip"`
			RxBytes   uint64 `json:"rx_bytes"`
			TxBytes   uint64 `json:"tx_bytes"`
		} `json:"exits"`
	}
	require.NoError(t, json.Unmarshal([]byte(m.GetLiveStatsJSON(60)), &live))
	assert.Equal(t, 60, live.WindowSec)
	assert.Greater(t, live.TotalRxBps, uint64(0))
	assert.Greater(t, live.TotalTxBps, uint64(0))
	require.Len(t, live.Exits, 2)
	assert.Equal(t, "net-1", live.Exits[0].NetworkID)
	assert.Equal(t, "10.99.1.10", live.Exits[0].ExitIP)
	assert.Equal(t, uint64(len(inPkt1)), live.Exits[0].RxBytes)
	assert.Equal(t, uint64(len(outPkt1)), live.Exits[0].TxBytes)
	assert.Equal(t, "net-2", live.Exits[1].NetworkID)
	assert.Equal(t, "10.88.1.10", live.Exits[1].ExitIP)
	assert.Equal(t, uint64(0), live.Exits[1].RxBytes)
	assert.Equal(t, uint64(len(outPkt2)), live.Exits[1].TxBytes)

	var deltas struct {
		Deltas []struct {
			NetworkID string `json:"network_id"`
			ExitIP    string `json:"exit_ip"`
			UID       int32  `json:"uid"`
			RxBytes   uint64 `json:"rx_bytes"`
			TxBytes   uint64 `json:"tx_bytes"`
		} `json:"deltas"`
	}
	require.NoError(t, json.Unmarshal([]byte(m.DrainStatsDeltasJSON()), &deltas))
	require.Len(t, deltas.Deltas, 2)
	assert.Equal(t, "net-1", deltas.Deltas[0].NetworkID)
	assert.Equal(t, "10.99.1.10", deltas.Deltas[0].ExitIP)
	assert.Equal(t, int32(1001), deltas.Deltas[0].UID)
	assert.Equal(t, uint64(len(inPkt1)), deltas.Deltas[0].RxBytes)
	assert.Equal(t, uint64(len(outPkt1)), deltas.Deltas[0].TxBytes)

	assert.Equal(t, "net-2", deltas.Deltas[1].NetworkID)
	assert.Equal(t, "10.88.1.10", deltas.Deltas[1].ExitIP)
	assert.Equal(t, int32(1002), deltas.Deltas[1].UID)
	assert.Equal(t, uint64(0), deltas.Deltas[1].RxBytes)
	assert.Equal(t, uint64(len(outPkt2)), deltas.Deltas[1].TxBytes)

	// Subsequent drain is empty.
	assert.Equal(t, `{"deltas":[]}`, m.DrainStatsDeltasJSON())
}

type protectStubCB struct {
	id int
}

func (p *protectStubCB) ProtectSocket(fd int) bool                                 { return fd == p.id }
func (p *protectStubCB) ResolveConnectionUID(int, string, int, string, int) int    { return -1 }
func (p *protectStubCB) OnLog(string, string)                                      {}
func (p *protectStubCB) OnStateChanged(string)                                     {}
func (p *protectStubCB) OnConfigSynced(string, string)                             {}
func (p *protectStubCB) OnCertRenewed(string, string, int64)                       {}
func (p *protectStubCB) OnSyncPendingApproval(string, string)                      {}

func TestProtectManager_Refcount(t *testing.T) {
	var currentFn func(int) bool
	var calls int
	var nilCalls int
	mgr := newProtectManager(func(fn func(int) bool) {
		calls++
		currentFn = fn
		if fn == nil {
			nilCalls++
		}
	})

	cb1 := &protectStubCB{id: 11}
	cb2 := &protectStubCB{id: 22}

	tok1 := mgr.acquire(cb1)
	require.NotZero(t, tok1)
	require.NotNil(t, currentFn)
	assert.True(t, currentFn(11))
	assert.Equal(t, 0, nilCalls)

	tok2 := mgr.acquire(cb2)
	require.NotZero(t, tok2)
	require.NotEqual(t, tok1, tok2)
	require.NotNil(t, currentFn)
	assert.True(t, currentFn(22))
	assert.Equal(t, 0, nilCalls)

	// Releasing first token must keep protection active (using cb2).
	mgr.release(tok1)
	require.NotNil(t, currentFn)
	assert.True(t, currentFn(22))
	assert.Equal(t, 0, nilCalls)

	// Releasing same token twice is a no-op.
	prevCalls := calls
	mgr.release(tok1)
	assert.Equal(t, prevCalls, calls)

	// Releasing second (last) token must clear protection.
	mgr.release(tok2)
	assert.Nil(t, currentFn)
	assert.Equal(t, 1, nilCalls)

	// Also verify releasing newest token switches back to older active token.
	tok3 := mgr.acquire(cb1)
	tok4 := mgr.acquire(cb2)
	mgr.release(tok4)
	require.NotNil(t, currentFn)
	assert.True(t, currentFn(11))
	assert.Equal(t, 1, nilCalls)
	mgr.release(tok3)
	assert.Nil(t, currentFn)
	assert.Equal(t, 2, nilCalls)
}

func TestProtectManager_ConcurrentAcquireRelease(t *testing.T) {
	var mu sync.Mutex
	var currentFn func(int) bool
	mgr := newProtectManager(func(fn func(int) bool) {
		mu.Lock()
		currentFn = fn
		mu.Unlock()
	})

	var wg sync.WaitGroup
	for g := 0; g < 16; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			cb := &protectStubCB{id: id + 1}
			for i := 0; i < 100; i++ {
				tok := mgr.acquire(cb)
				assert.NotZero(t, tok)
				if i%3 == 0 {
					_ = mgr.acquire(nil)
				}
				mgr.release(tok)
			}
		}(g)
	}
	wg.Wait()

	mu.Lock()
	finalFn := currentFn
	mu.Unlock()
	assert.Nil(t, finalFn, "after all tokens released, active protect callback must be nil")
}

func TestMultiNode_ValidationAndRollback(t *testing.T) {
	qr1, qr2 := buildTwoTestQRs(t)

	badConfigs := []struct {
		name string
		json string
	}{
		{
			name: "empty JSON",
			json: "",
		},
		{
			name: "invalid tun_ip",
			json: fmt.Sprintf(`{"tun_ip":"not-an-ip","networks":[{"id":"net-1","qr":%q,"panel_listen":"127.0.0.1:0","status_listen":"127.0.0.1:0"}]}`, qr1),
		},
		{
			name: "ipv6 tun_ip",
			json: fmt.Sprintf(`{"tun_ip":"::1","networks":[{"id":"net-1","qr":%q,"panel_listen":"127.0.0.1:0","status_listen":"127.0.0.1:0"}]}`, qr1),
		},
		{
			name: "empty networks",
			json: `{"tun_ip":"100.64.250.2","networks":[]}`,
		},
		{
			name: "path traversal network id",
			json: fmt.Sprintf(`{"tun_ip":"100.64.250.2","networks":[{"id":"../evil","qr":%q,"panel_listen":"127.0.0.1:0","status_listen":"127.0.0.1:0"}]}`, qr1),
		},
		{
			name: "duplicate network ids",
			json: fmt.Sprintf(`{"tun_ip":"100.64.250.2","networks":[{"id":"dup","qr":%q,"panel_listen":"127.0.0.1:0","status_listen":"127.0.0.1:0"},{"id":"dup","qr":%q,"panel_listen":"127.0.0.1:0","status_listen":"127.0.0.1:0"}]}`, qr1, qr2),
		},
		{
			name: "invalid QR",
			json: `{"tun_ip":"100.64.250.2","networks":[{"id":"net-1","qr":"dabula1:bad","panel_listen":"127.0.0.1:0","status_listen":"127.0.0.1:0"}]}`,
		},
		{
			name: "unknown default_network_id",
			json: fmt.Sprintf(`{"tun_ip":"100.64.250.2","default_network_id":"missing","networks":[{"id":"net-1","qr":%q,"panel_listen":"127.0.0.1:0","status_listen":"127.0.0.1:0"}]}`, qr1),
		},
		{
			name: "too many networks",
			json: func() string {
				nets := make([]map[string]any, maxMuxNetworks+1)
				for i := range nets {
					nets[i] = map[string]any{
						"id":            fmt.Sprintf("net-%d", i),
						"qr":            qr1,
						"panel_listen":  "127.0.0.1:0",
						"status_listen": "127.0.0.1:0",
					}
				}
				b, _ := json.Marshal(map[string]any{"tun_ip": "100.64.250.2", "networks": nets})
				return string(b)
			}(),
		},
		{
			name: "unknown top-level field",
			json: fmt.Sprintf(`{"tun_ip":"100.64.250.2","extra":1,"networks":[{"id":"net-1","qr":%q,"panel_listen":"127.0.0.1:0","status_listen":"127.0.0.1:0"}]}`, qr1),
		},
		{
			name: "unknown network field",
			json: fmt.Sprintf(`{"tun_ip":"100.64.250.2","networks":[{"id":"net-1","qr":%q,"panel_listen":"127.0.0.1:0","status_listen":"127.0.0.1:0","bogus":true}]}`, qr1),
		},
		{
			name: "unknown app_route field",
			json: fmt.Sprintf(`{"tun_ip":"100.64.250.2","networks":[{"id":"net-1","qr":%q,"panel_listen":"127.0.0.1:0","status_listen":"127.0.0.1:0"}],"app_routes":[{"uid":1001,"network_id":"net-1","unknown_field":1}]}`, qr1),
		},
		{
			name: "duplicate uid in app_routes",
			json: fmt.Sprintf(`{"tun_ip":"100.64.250.2","networks":[{"id":"net-1","qr":%q,"panel_listen":"127.0.0.1:0","status_listen":"127.0.0.1:0"},{"id":"net-2","qr":%q,"panel_listen":"127.0.0.1:0","status_listen":"127.0.0.1:0"}],"app_routes":[{"uid":1001,"network_id":"net-1","exits":["10.99.1.10"]},{"uid":1001,"network_id":"net-2","exits":["10.88.1.10"]}]}`, qr1, qr2),
		},
	}

	for _, tc := range badConfigs {
		t.Run(tc.name, func(t *testing.T) {
			tun := newMockTunIO()
			mn, err := startMultiNodeWithIO(tc.json, tun, t.TempDir(), nil)
			require.Error(t, err)
			assert.Nil(t, mn)
			assert.True(t, tun.closed.Load(), "tun must be closed on startup error")
		})
	}

	// Startup rollback when network 1 starts cleanly and applying initial app_routes fails
	// (loopback exit IP 127.0.0.1 is invalid on net-1), or network 2 fails to start.
	t.Run("rollback after first network starts", func(t *testing.T) {
		tun := newMockTunIO()
		badRoutesCfg := buildTestTwoNetworkJSON(t, qr1, qr2, []map[string]any{
			{"uid": 1001, "network_id": "net-1", "exits": []string{"127.0.0.1"}},
		})
		mn, err := startMultiNodeWithIO(badRoutesCfg, tun, t.TempDir(), nil)
		require.Error(t, err)
		assert.Nil(t, mn)
		assert.True(t, tun.closed.Load(), "tun must be closed on startup rollback")
	})

	// SetAppRoutes rejects duplicate UIDs without mutating existing rules.
	t.Run("SetAppRoutes rejects duplicate UIDs", func(t *testing.T) {
		tun := newMockTunIO()
		cfgJSON := buildTestTwoNetworkJSON(t, qr1, qr2, []map[string]any{
			{"uid": 1001, "network_id": "net-1", "exits": []string{"10.99.1.10"}},
		})
		mn, err := startMultiNodeWithIO(cfgJSON, tun, t.TempDir(), nil)
		require.NoError(t, err)
		defer func() { _ = mn.Stop() }()

		err = mn.SetAppRoutes(`[{"uid":1001,"network_id":"net-1","exits":["10.99.1.10"]},{"uid":1001,"network_id":"net-2","exits":["10.88.1.10"]}]`)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "duplicate uid")
		assert.Equal(t, []nebula.AppExitRule{
			{UID: 1001, Exits: []netip.Addr{netip.MustParseAddr("10.99.1.10")}},
		}, mn.networks[0].ctrl.AppExitRules())
		assert.Empty(t, mn.networks[1].ctrl.AppExitRules())
	})

	// Invalid tunFd must fail immediately without panicking.
	mn, err := StartMultiNode(`{}`, -1, t.TempDir(), nil)
	require.Error(t, err)
	assert.Nil(t, mn)
}

func TestMultiNode_FlowRefreshAcrossTTLAndUnknownUID(t *testing.T) {
	tun := newMockTunIO()
	tunIP := netip.MustParseAddr("100.64.250.2")
	net1VPN := netip.MustParseAddr("10.99.100.42")
	net2VPN := netip.MustParseAddr("10.88.100.42")

	var nowNano atomic.Int64
	baseTime := time.Unix(1700000000, 0).UnixNano()
	nowNano.Store(baseTime)

	var resolveUID atomic.Int32
	resolveUID.Store(1003)
	var resolveCalls atomic.Int32
	cb := &muxTestCallback{
		resolveFn: func(_ int, _ string, _ int, _ string, _ int) int {
			resolveCalls.Add(1)
			return int(resolveUID.Load())
		},
	}

	m := &MultiNode{
		cb:               cb,
		tun:              tun,
		tunIP:            tunIP,
		tunIPStr:         tunIP.String(),
		tunIP4:           tunIP.As4(),
		defaultNetworkID: "net-1",
		appNetworkMap:    map[int32]string{},
		flowTable:        newFlowTable(maxFlowEntries, flowIdleTTL),
		stats:            newStatsCollector(func() time.Time { return time.Unix(0, nowNano.Load()) }),
		toTunCh:          make(chan []byte, muxToTunQueueCap),
		stopCh:           make(chan struct{}),
		nowFn:            func() time.Time { return time.Unix(0, nowNano.Load()) },
	}

	net1 := &muxNetwork{
		id:          "net-1",
		name:        "Main",
		primary:     true,
		vpnIP:       net1VPN,
		vpnIP4:      net1VPN.As4(),
		vpnNetworks: []netip.Prefix{netip.MustParsePrefix("10.99.0.0/16")},
	}
	net2 := &muxNetwork{
		id:          "net-2",
		name:        "Secondary",
		primary:     false,
		vpnIP:       net2VPN,
		vpnIP4:      net2VPN.As4(),
		vpnNetworks: []netip.Prefix{netip.MustParsePrefix("10.88.0.0/16")},
	}
	net1.memDev = newMemDevice(net1.vpnNetworks, func(pkt []byte) { m.onFromNebula(pkt) })
	net2.memDev = newMemDevice(net2.vpnNetworks, func(pkt []byte) { m.onFromNebula(pkt) })
	m.networks = []*muxNetwork{net1, net2}
	m.networksByID = map[string]*muxNetwork{"net-1": net1, "net-2": net2}

	m.wg.Add(2)
	go m.tunWriter()
	go m.tunReader()
	defer func() { _ = m.Stop() }()

	readMem := func(dev *memDevice) []byte {
		t.Helper()
		ch := make(chan []byte, 1)
		go func() {
			buf := make([]byte, 2048)
			n, err := dev.Read(buf)
			if err == nil {
				ch <- buf[:n]
			}
		}()
		select {
		case pkt := <-ch:
			return pkt
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for packet on memDevice")
			return nil
		}
	}

	remote := [4]byte{198, 51, 100, 77}

	// 1. Start TCP flow at t=0 on net-1.
	tun.readCh <- makeIPv4Packet(m.tunIP4, remote, ipProtoTCP, nil, makeTCPSegment(41001, 443, 0x02, nil))
	out := readMem(net1.memDev)
	assert.Equal(t, net1.vpnIP4[:], out[12:16])
	assert.Equal(t, int32(1), resolveCalls.Load())

	// 2. At t=35s (before 60s TTL expires), send ACK on existing flow while routes are unchanged:
	// it must hit flowTable, stay on net-1, and refresh lastSeen.
	nowNano.Store(baseTime + int64(35*time.Second))
	tun.readCh <- makeIPv4Packet(m.tunIP4, remote, ipProtoTCP, nil, makeTCPSegment(41001, 443, 0x10, []byte("ack1")))
	out = readMem(net1.memDev)
	assert.Equal(t, net1.vpnIP4[:], out[12:16], "active flow at 35s must stay pinned to net-1 and refresh lastSeen")
	assert.Equal(t, int32(1), resolveCalls.Load())

	// 3. Advance past initial 60s TTL (to t=70s, 35s after refresh). Existing flow must STILL stay on net-1!
	nowNano.Store(baseTime + int64(70*time.Second))
	tun.readCh <- makeIPv4Packet(m.tunIP4, remote, ipProtoTCP, nil, makeTCPSegment(41001, 443, 0x10, []byte("ack2")))
	out = readMem(net1.memDev)
	assert.Equal(t, net1.vpnIP4[:], out[12:16], "refreshed active flow >60s must stay pinned to net-1")
	assert.Equal(t, int32(1), resolveCalls.Load())

	// 4. Switching default network and updating app routes invalidates stale flowTable entries
	// and a new TCP SYN on the same 4-tuple picks up the updated route (net-2).
	require.NoError(t, m.SetDefaultNetwork("net-2"))
	require.NoError(t, m.SetAppRoutes(`[{"uid":1003,"network_id":"net-2","exits":[]}]`))
	tun.readCh <- makeIPv4Packet(m.tunIP4, remote, ipProtoTCP, nil, makeTCPSegment(41001, 443, 0x02, nil))
	out = readMem(net2.memDev)
	assert.Equal(t, net2.vpnIP4[:], out[12:16], "new TCP SYN must pick up updated route")
	assert.Equal(t, int32(2), resolveCalls.Load())

	// 5. Unresolved UID (< 0) uses short 2s retry TTL instead of pinning -1 for 60s.
	resolveUID.Store(-1)
	nowNano.Store(baseTime + int64(100*time.Second))
	tun.readCh <- makeIPv4Packet(m.tunIP4, remote, ipProtoUDP, nil, makeUDPSegment(41002, 5353, []byte("u1")))
	out = readMem(net2.memDev)
	assert.Equal(t, net2.vpnIP4[:], out[12:16])
	assert.Equal(t, int32(3), resolveCalls.Load())

	// Within 2s retry TTL -> cached, no extra ResolveConnectionUID call.
	nowNano.Store(baseTime + int64(101*time.Second))
	tun.readCh <- makeIPv4Packet(m.tunIP4, remote, ipProtoUDP, nil, makeUDPSegment(41002, 5353, []byte("u2")))
	_ = readMem(net2.memDev)
	assert.Equal(t, int32(3), resolveCalls.Load())

	// After 2s retry TTL -> retries ResolveConnectionUID and picks up resolved UID + net-1 route.
	resolveUID.Store(1004)
	require.NoError(t, m.SetAppRoutes(`[{"uid":1004,"network_id":"net-1","exits":[]}]`))
	nowNano.Store(baseTime + int64(103*time.Second))
	tun.readCh <- makeIPv4Packet(m.tunIP4, remote, ipProtoUDP, nil, makeUDPSegment(41002, 5353, []byte("u3")))
	out = readMem(net1.memDev)
	assert.Equal(t, net1.vpnIP4[:], out[12:16], "resolved retry after 2s must route to net-1")
	assert.Equal(t, int32(4), resolveCalls.Load())

	// 6. ICMP / nil cb / flow-table miss default to uid = -1 (never 0).
	echo := make([]byte, 8)
	echo[0] = icmpTypeEchoReq
	binary.BigEndian.PutUint16(echo[4:6], 0x4242)
	tun.readCh <- makeIPv4Packet(m.tunIP4, remote, ipProtoICMPv4, nil, echo)
	_ = readMem(net2.memDev)
	entry, hit := m.flowTable.lookup(flowKey{proto: ipProtoICMPv4, localPort: 0x4242, remoteIP: remote}, nowNano.Load())
	require.True(t, hit)
	assert.Equal(t, int32(-1), entry.uid)

	missPkt := makeIPv4Packet(net1.vpnIP4, remote, ipProtoUDP, nil, makeUDPSegment(59999, 443, []byte("miss")))
	m.recordTrafficSample("net-1", true, netip.MustParseAddr("10.99.1.10"), missPkt)
	var deltas struct {
		Deltas []struct {
			UID int32 `json:"uid"`
		} `json:"deltas"`
	}
	require.NoError(t, json.Unmarshal([]byte(m.DrainStatsDeltasJSON()), &deltas))
	require.Len(t, deltas.Deltas, 1)
	assert.Equal(t, int32(-1), deltas.Deltas[0].UID)
}

func TestMultiNode_StartMutualExclusionAndFDCleanup(t *testing.T) {
	qr1, qr2 := buildTwoTestQRs(t)
	cfgJSON := buildTestTwoNetworkJSON(t, qr1, qr2, nil)

	// 1. SetNonblock failure on closed fd returns cleanly and does not wedge activeStarting.
	var closedPipe [2]int
	require.NoError(t, syscall.Pipe(closedPipe[:]))
	_ = syscall.Close(closedPipe[0])
	_ = syscall.Close(closedPipe[1])
	mnBad, err := StartMultiNode(cfgJSON, closedPipe[0], t.TempDir(), nil)
	require.Error(t, err)
	assert.Nil(t, mnBad)

	// 2. StartMultiNode with a real pipe fd succeeds and blocks StartNode until Stop().
	var pipeFDs [2]int
	require.NoError(t, syscall.Pipe(pipeFDs[:]))
	defer func() { _ = syscall.Close(pipeFDs[1]) }()

	mn, err := StartMultiNode(cfgJSON, pipeFDs[0], t.TempDir(), nil)
	require.NoError(t, err)
	require.NotNil(t, mn)

	var nodePipe [2]int
	require.NoError(t, syscall.Pipe(nodePipe[:]))
	defer func() { _ = syscall.Close(nodePipe[1]) }()
	node, err := StartNode(qr1, nodePipe[0], t.TempDir(), nil)
	require.Error(t, err)
	assert.Nil(t, node)
	// StartNode must have closed nodePipe[0] on rejection.
	assert.Error(t, syscall.Close(nodePipe[0]), "rejected StartNode must close tunFd")

	require.NoError(t, mn.Stop())

	// 3. When activeNode is set, StartMultiNode must reject and close its tunFd.
	activeMu.Lock()
	activeNode = &Node{stopped: true}
	activeMu.Unlock()
	defer func() {
		activeMu.Lock()
		activeNode = nil
		activeMu.Unlock()
	}()

	var muxPipe [2]int
	require.NoError(t, syscall.Pipe(muxPipe[:]))
	defer func() { _ = syscall.Close(muxPipe[1]) }()
	mn2, err := StartMultiNode(cfgJSON, muxPipe[0], t.TempDir(), nil)
	require.Error(t, err)
	assert.Nil(t, mn2)
	assert.Error(t, syscall.Close(muxPipe[0]), "rejected StartMultiNode must close tunFd")
}

func TestMultiNode_SetAppRoutesDiscoveredExitAndFlowInvalidation(t *testing.T) {
	qr1, qr2 := buildTwoTestQRs(t)

	// 1. SetAppRoutes targeting a mesh-discovered exit NOT in the static QR Exits list succeeds without rollback.
	tun := newMockTunIO()
	cfgJSON := buildTestTwoNetworkJSON(t, qr1, qr2, []map[string]any{
		{"uid": 1001, "network_id": "net-1", "exits": []string{"10.99.1.10"}},
	})
	mn, err := startMultiNodeWithIO(cfgJSON, tun, t.TempDir(), nil)
	require.NoError(t, err)
	defer func() { _ = mn.Stop() }()

	discoveredExit := "10.99.55.55"
	require.NoError(t, mn.SetAppRoutes(fmt.Sprintf(`[{"uid":1001,"network_id":"net-1","exits":[%q]}]`, discoveredExit)))
	assert.Equal(t, []nebula.AppExitRule{
		{UID: 1001, Exits: []netip.Addr{netip.MustParseAddr(discoveredExit)}},
	}, mn.networks[0].ctrl.AppExitRules())
	assert.Empty(t, mn.networks[1].ctrl.AppExitRules())

	// 2. applyAppRoutes invalidates stale flowTable entries whose netID changed while preserving unaffected flows.
	tun2 := newMockTunIO()
	tunIP := netip.MustParseAddr("100.64.250.2")
	net1VPN := netip.MustParseAddr("10.99.100.42")
	net2VPN := netip.MustParseAddr("10.88.100.42")

	cb := &muxTestCallback{
		resolveFn: func(_ int, _ string, srcPort int, _ string, _ int) int {
			switch srcPort {
			case 51001:
				return 1001
			case 51002:
				return 1002
			default:
				return -1
			}
		},
	}

	now := time.Unix(1700000000, 0)
	m := &MultiNode{
		cb:               cb,
		tun:              tun2,
		tunIP:            tunIP,
		tunIPStr:         tunIP.String(),
		tunIP4:           tunIP.As4(),
		defaultNetworkID: "net-1",
		appNetworkMap: map[int32]string{
			1001: "net-1",
			1002: "net-1",
		},
		flowTable: newFlowTable(maxFlowEntries, flowIdleTTL),
		stats:     newStatsCollector(func() time.Time { return now }),
		toTunCh:   make(chan []byte, muxToTunQueueCap),
		stopCh:    make(chan struct{}),
		nowFn:     func() time.Time { return now },
	}

	net1 := &muxNetwork{
		id:          "net-1",
		name:        "Main",
		primary:     true,
		vpnIP:       net1VPN,
		vpnIP4:      net1VPN.As4(),
		vpnNetworks: []netip.Prefix{netip.MustParsePrefix("10.99.0.0/16")},
	}
	net2 := &muxNetwork{
		id:          "net-2",
		name:        "Secondary",
		primary:     false,
		vpnIP:       net2VPN,
		vpnIP4:      net2VPN.As4(),
		vpnNetworks: []netip.Prefix{netip.MustParsePrefix("10.88.0.0/16")},
	}
	net1.memDev = newMemDevice(net1.vpnNetworks, func(pkt []byte) { m.onFromNebula(pkt) })
	net2.memDev = newMemDevice(net2.vpnNetworks, func(pkt []byte) { m.onFromNebula(pkt) })
	m.networks = []*muxNetwork{net1, net2}
	m.networksByID = map[string]*muxNetwork{"net-1": net1, "net-2": net2}

	m.wg.Add(2)
	go m.tunWriter()
	go m.tunReader()
	defer func() { _ = m.Stop() }()

	readMem := func(dev *memDevice) []byte {
		t.Helper()
		ch := make(chan []byte, 1)
		go func() {
			buf := make([]byte, 2048)
			n, err := dev.Read(buf)
			if err == nil {
				ch <- buf[:n]
			}
		}()
		select {
		case pkt := <-ch:
			return pkt
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for packet on memDevice")
			return nil
		}
	}

	remote := [4]byte{198, 51, 100, 77}
	// Establish active UDP flows for UID 1001 and UID 1002 on net-1.
	tun2.readCh <- makeIPv4Packet(m.tunIP4, remote, ipProtoUDP, nil, makeUDPSegment(51001, 443, []byte("a1")))
	assert.Equal(t, net1.vpnIP4[:], readMem(net1.memDev)[12:16])
	tun2.readCh <- makeIPv4Packet(m.tunIP4, remote, ipProtoUDP, nil, makeUDPSegment(51002, 443, []byte("b1")))
	assert.Equal(t, net1.vpnIP4[:], readMem(net1.memDev)[12:16])
	assert.Equal(t, 2, m.flowTable.len())

	// Reassign UID 1001 to net-2 while keeping UID 1002 on net-1.
	require.NoError(t, m.SetAppRoutes(`[{"uid":1001,"network_id":"net-2","exits":[]},{"uid":1002,"network_id":"net-1","exits":[]}]`))

	// Stale flowTable entry for UID 1001 must be invalidated, while UID 1002 remains cached.
	_, hit1001 := m.flowTable.lookup(flowKey{proto: ipProtoUDP, localPort: 51001, remoteIP: remote, remotePort: 443}, now.UnixNano())
	assert.False(t, hit1001, "reassigned UID 1001 flow must be invalidated")
	_, hit1002 := m.flowTable.lookup(flowKey{proto: ipProtoUDP, localPort: 51002, remoteIP: remote, remotePort: 443}, now.UnixNano())
	assert.True(t, hit1002, "unchanged UID 1002 flow must remain cached")

	// Subsequent UDP packet for UID 1001 must immediately route via net-2 (not stuck on net-1).
	tun2.readCh <- makeIPv4Packet(m.tunIP4, remote, ipProtoUDP, nil, makeUDPSegment(51001, 443, []byte("a2")))
	assert.Equal(t, net2.vpnIP4[:], readMem(net2.memDev)[12:16])
}

func TestMultiNode_PreferredExitAllowedExitsAndSetExitPool(t *testing.T) {
	qr1, qr2 := buildTwoTestQRs(t)
	cfgPayload := map[string]any{
		"tun_ip":             "100.64.250.2",
		"default_network_id": "net-1",
		"networks": []map[string]any{
			{
				"id":             "net-1",
				"name":           "Main",
				"qr":             qr1,
				"primary":        true,
				"panel_listen":   "127.0.0.1:0",
				"status_listen":  "127.0.0.1:0",
				"allowed_exits":  []string{"10.99.1.11", "10.99.1.12"},
				"preferred_exit": "10.99.1.12",
			},
			{
				"id":            "net-2",
				"name":          "Work",
				"qr":            qr2,
				"primary":       false,
				"panel_listen":  "127.0.0.1:0",
				"status_listen": "127.0.0.1:0",
			},
		},
	}
	rawJSON, err := json.Marshal(cfgPayload)
	require.NoError(t, err)

	tun := newMockTunIO()
	mn, err := startMultiNodeWithIO(string(rawJSON), tun, t.TempDir(), nil)
	require.NoError(t, err)
	defer func() { _ = mn.Stop() }()

	// Initial preferred_exit is selected on net-1.
	assert.Equal(t, "10.99.1.12", mn.networks[0].ctrl.MobileStatus().ActiveExit)

	// Clearing manual pin (SelectExit("")) switches into allowed_exits pool (10.99.1.11), not 10.99.1.10.
	require.NoError(t, mn.SelectExit("net-1", ""))
	assert.Equal(t, "10.99.1.11", mn.networks[0].ctrl.MobileStatus().ActiveExit)

	// Live SetExitPool updates active exit to new pool without reconnect.
	require.NoError(t, mn.SetExitPool("net-1", `["10.99.1.12"]`))
	assert.Equal(t, "10.99.1.12", mn.networks[0].ctrl.MobileStatus().ActiveExit)

	// Empty array or empty string clears exit pool filter cleanly.
	require.NoError(t, mn.SetExitPool("net-1", `[]`))
	require.NoError(t, mn.SetExitPool("net-1", ``))

	// Invalid JSON or invalid IP or unknown network returns error.
	assert.Error(t, mn.SetExitPool("net-1", `null`))
	assert.Error(t, mn.SetExitPool("net-1", `{}`))
	assert.Error(t, mn.SetExitPool("net-1", `["not-an-ip"]`))
	assert.Error(t, mn.SetExitPool("unknown-net", `[]`))

	// parseMuxConfigJSON rejects invalid preferred_exit / allowed_exits.
	badPref, _ := json.Marshal(map[string]any{
		"networks": []map[string]any{{"id": "net-1", "qr": qr1, "preferred_exit": "bad-ip"}},
	})
	_, err = parseMuxConfigJSON(string(badPref))
	require.Error(t, err)

	badPool, _ := json.Marshal(map[string]any{
		"networks": []map[string]any{{"id": "net-1", "qr": qr1, "allowed_exits": []string{"0.0.0.0"}}},
	})
	_, err = parseMuxConfigJSON(string(badPool))
	require.Error(t, err)
}
