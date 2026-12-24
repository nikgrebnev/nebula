package mobile

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/slackhq/nebula"
	"github.com/slackhq/nebula/cert"
	"github.com/slackhq/nebula/controlplane"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	gvheader "gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	gvipv4 "gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	gvtcp "gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
)

type syncTestCallback struct {
	mu              sync.Mutex
	syncedCalls     []syncCallbackEvent
	pendingCalls    []syncCallbackEvent
	renewedCalls    []renewCallbackEvent
	states          []string
	logs            []string
	onSyncedHook    func(networkID, summary string)
	syncedNotifyCh  chan struct{}
	pendingNotifyCh chan struct{}
	renewedNotifyCh chan struct{}
}

type syncCallbackEvent struct {
	networkID string
	summary   string
}

type renewCallbackEvent struct {
	networkID string
	qrPayload string
	notAfter  int64
}

func newSyncTestCallback() *syncTestCallback {
	return &syncTestCallback{
		syncedNotifyCh:  make(chan struct{}, 16),
		pendingNotifyCh: make(chan struct{}, 16),
		renewedNotifyCh: make(chan struct{}, 16),
	}
}

func (c *syncTestCallback) ProtectSocket(int) bool                                 { return true }
func (c *syncTestCallback) ResolveConnectionUID(int, string, int, string, int) int { return -1 }

func (c *syncTestCallback) OnLog(level, line string) {
	c.mu.Lock()
	c.logs = append(c.logs, level+":"+line)
	c.mu.Unlock()
}

func (c *syncTestCallback) OnStateChanged(state string) {
	c.mu.Lock()
	c.states = append(c.states, state)
	c.mu.Unlock()
}

func (c *syncTestCallback) OnConfigSynced(networkID, bundleSummaryJSON string) {
	c.mu.Lock()
	c.syncedCalls = append(c.syncedCalls, syncCallbackEvent{networkID: networkID, summary: bundleSummaryJSON})
	hook := c.onSyncedHook
	c.mu.Unlock()
	if hook != nil {
		hook(networkID, bundleSummaryJSON)
	}
	select {
	case c.syncedNotifyCh <- struct{}{}:
	default:
	}
}

func (c *syncTestCallback) OnCertRenewed(networkID, newQRPayload string, notAfterEpochSec int64) {
	c.mu.Lock()
	c.renewedCalls = append(c.renewedCalls, renewCallbackEvent{
		networkID: networkID,
		qrPayload: newQRPayload,
		notAfter:  notAfterEpochSec,
	})
	c.mu.Unlock()
	select {
	case c.renewedNotifyCh <- struct{}{}:
	default:
	}
}

func (c *syncTestCallback) OnSyncPendingApproval(networkID, bundleSummaryJSON string) {
	c.mu.Lock()
	c.pendingCalls = append(c.pendingCalls, syncCallbackEvent{networkID: networkID, summary: bundleSummaryJSON})
	c.mu.Unlock()
	select {
	case c.pendingNotifyCh <- struct{}{}:
	default:
	}
}

func (c *syncTestCallback) syncedCount() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.syncedCalls)
}

func (c *syncTestCallback) pendingCount() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.pendingCalls)
}

func (c *syncTestCallback) renewedCount() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.renewedCalls)
}

type syncTestCA struct {
	curve      cert.Curve
	rootCA     cert.Certificate
	rootRaw    []byte
	issuerCert cert.Certificate
	issuerRaw  []byte
	issuerPriv []byte
}

func buildSyncTestCAAndPhoneQR(t *testing.T, nodeName string, notAfter time.Time) (syncTestCA, string, *nebula.PhoneProfile) {
	t.Helper()
	now := time.Now().UTC().Truncate(time.Second)
	curve := cert.Curve_CURVE25519

	caPub, caPriv, err := cert.GenerateSigningKeypair(curve)
	require.NoError(t, err)
	rootCA, err := (&cert.TBSCertificate{
		Version:   cert.Version2,
		Name:      "test-root-ca",
		Networks:  []netip.Prefix{netip.MustParsePrefix("10.100.0.0/16")},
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
		Name:      "test-issuer-ca",
		Groups:    []string{"phones"},
		Networks:  []netip.Prefix{netip.MustParsePrefix("10.100.200.0/24")},
		NotBefore: now.Add(-1 * time.Hour),
		NotAfter:  now.Add(365 * 24 * time.Hour),
		PublicKey: subPub,
		IsCA:      true,
		Curve:     curve,
	}).Sign(rootCA, curve, caPriv)
	require.NoError(t, err)

	phonePub, phonePriv, err := cert.GenerateKeypair(curve)
	require.NoError(t, err)
	phonePfx := netip.MustParsePrefix("10.100.200.10/16")
	phoneCert, err := (&cert.TBSCertificate{
		Version:   cert.Version2,
		Name:      nodeName,
		Groups:    []string{"phones"},
		Networks:  []netip.Prefix{phonePfx},
		NotBefore: now.Add(-1 * time.Minute),
		NotAfter:  notAfter.UTC().Truncate(time.Second),
		PublicKey: phonePub,
		IsCA:      false,
		Curve:     curve,
	}).Sign(issuerCert, curve, subPriv)
	require.NoError(t, err)

	peerCAPub, peerCAPriv, err := cert.GenerateSigningKeypair(curve)
	require.NoError(t, err)
	peerCACert, err := (&cert.TBSCertificate{
		Version:   cert.Version2,
		Name:      "test-peer-ca",
		Networks:  []netip.Prefix{netip.MustParsePrefix("10.101.0.0/16")},
		NotBefore: now.Add(-24 * time.Hour),
		NotAfter:  now.Add(3650 * 24 * time.Hour),
		PublicKey: peerCAPub,
		IsCA:      true,
		Curve:     curve,
	}).Sign(nil, curve, peerCAPriv)
	require.NoError(t, err)
	peerCAPEM, err := peerCACert.MarshalPEM()
	require.NoError(t, err)

	rootRaw, err := rootCA.Marshal()
	require.NoError(t, err)
	issuerRaw, err := issuerCert.Marshal()
	require.NoError(t, err)
	phoneRaw, err := phoneCert.Marshal()
	require.NoError(t, err)

	prof := &nebula.PhoneProfile{
		Version:           1,
		Name:              nodeName,
		VpnPrefix:         phonePfx,
		RootCACert:        rootRaw,
		RootCACertVersion: rootCA.Version(),
		IssuerCert:        issuerRaw,
		IssuerCertVersion: issuerCert.Version(),
		PhoneCert:         phoneRaw,
		PhoneCertVersion:  phoneCert.Version(),
		PhoneKey:          phonePriv,
		Curve:             curve,
		PeerCACertPEM:     string(peerCAPEM),
		Lighthouses: []nebula.PhoneProfileLighthouse{
			{
				VpnIP:     netip.MustParseAddr("10.100.0.1"),
				Endpoints: []netip.AddrPort{netip.MustParseAddrPort("198.51.100.10:4242")},
				Name:      "lh-01",
			},
		},
		Exits: []nebula.PhoneProfileExit{
			{VpnIP: netip.MustParseAddr("10.100.0.20"), Name: "exit-eu-1"},
			{VpnIP: netip.MustParseAddr("10.100.0.21"), Name: "exit-us-1"},
		},
		Relays: []netip.Addr{netip.MustParseAddr("10.100.0.1")},
	}
	qr, err := nebula.EncodePhoneProfileQR(prof)
	require.NoError(t, err)

	return syncTestCA{
		curve:      curve,
		rootCA:     rootCA,
		rootRaw:    rootRaw,
		issuerCert: issuerCert,
		issuerRaw:  issuerRaw,
		issuerPriv: subPriv,
	}, qr, prof
}

func makeSyncTestTopology(netName, phoneNodeID string) *controlplane.Topology {
	trueVal := true
	lhPort := 4242
	return &controlplane.Topology{
		Version: controlplane.SchemaVersion,
		Network: controlplane.NetworkConfig{
			Name:      netName,
			CIDR:      "10.100.0.0/16",
			DNSDomain: "mesh",
			CACert:    "ca.crt",
			PhoneVPN: &controlplane.PhoneVPNNetworkConfig{
				PoolCIDR:  "10.100.200.0/24",
				ExitGroup: "eu",
			},
		},
		Nodes: []controlplane.NodeSpec{
			{
				ID:              "lh-01",
				Name:            "lh-01",
				Role:            "lighthouse",
				VPNIP:           "10.100.0.1",
				AmLighthouse:    &trueVal,
				Port:            &lhPort,
				PublicEndpoints: []string{"198.51.100.10:4242"},
			},
			{
				ID:          "exit-eu-1",
				Name:        "exit-eu-1",
				Role:        "exit",
				VPNIP:       "10.100.0.20",
				CertSubnets: []string{"0.0.0.0/0"},
				ExitNAT:     &controlplane.ExitNATSpec{Mode: "internet"},
			},
			{
				ID:          "exit-us-1",
				Name:        "exit-us-1",
				Role:        "exit",
				VPNIP:       "10.100.0.21",
				CertSubnets: []string{"0.0.0.0/0"},
				ExitNAT:     &controlplane.ExitNATSpec{Mode: "internet"},
			},
			{
				ID:    "portal",
				Name:  "portal",
				Role:  "server",
				VPNIP: "10.100.0.50",
			},
			{
				ID:    "files",
				Name:  "files",
				Role:  "server",
				VPNIP: "10.100.0.51",
			},
			{
				ID:         phoneNodeID,
				Name:       phoneNodeID,
				Role:       "phone",
				VPNIP:      "10.100.200.10",
				Groups:     []string{"phones"},
				ExitClient: &controlplane.ExitClientSpec{ExitGroup: "eu"},
				Platform:   "android",
			},
		},
		ExitGroups: map[string]controlplane.ExitGroup{
			"eu": {Label: "Europe", Exits: []string{"exit-eu-1"}},
			"us": {Label: "Americas", Exits: []string{"exit-us-1"}},
		},
		DomainRoutes: []controlplane.DomainRoute{
			{Pattern: "service.example.test", ExitGroup: "eu"},
			{Pattern: "local.example.test", Action: "direct"},
		},
	}
}

func startSyncTestMultiNode(t *testing.T, netID, qr string, cb PlatformCallback) *MultiNode {
	t.Helper()
	muxCfg := fmt.Sprintf(`{
		"tun_ip": "100.64.250.2",
		"default_network_id": %q,
		"networks": [
			{
				"id": %q,
				"name": "home",
				"qr": %q,
				"primary": true,
				"panel_listen": "127.0.0.1:0",
				"status_listen": "127.0.0.1:0"
			}
		]
	}`, netID, netID, qr)
	tun := newMockTunIO()
	m, err := startMultiNodeWithIO(muxCfg, tun, t.TempDir(), cb)
	require.NoError(t, err)
	return m
}

func buildSyncConfigJSON(cpURL, cpNetID, nodeID, pubKeyB64, stateDir, qr string, autoApply, autoRenew bool, renewBeforeHours int) string {
	payload := map[string]any{
		"enabled":                  true,
		"control_plane_url":        cpURL,
		"network_id":               cpNetID,
		"node_id":                  nodeID,
		"control_plane_public_key": pubKeyB64,
		"state_dir":                stateDir,
		"qr_payload":               qr,
		"poll_interval_sec":        3600,
		"auto_apply":               autoApply,
		"auto_renew":               autoRenew,
		"renew_before_hours":       renewBeforeHours,
		"binary_version":           "0.3.0-test",
	}
	raw, _ := json.Marshal(payload)
	return string(raw)
}

func TestMobileSyncBridge_AutoApplyHotUpdatesDNSBridgeAndCallbacks(t *testing.T) {
	nodeID := "phone-1"
	netID := "net1"
	cpNetID := "home-mesh"

	_, qr, _ := buildSyncTestCAAndPhoneQR(t, nodeID, time.Now().Add(180*24*time.Hour))

	store := controlplane.NewStore(t.TempDir())
	topo := makeSyncTestTopology(cpNetID, nodeID)
	_, err := store.Save(topo)
	require.NoError(t, err)

	srv, err := controlplane.NewServer(controlplane.ServerConfig{Store: store})
	require.NoError(t, err)
	ts := httptest.NewServer(srv.AdminHandler())
	defer ts.Close()

	cb := newSyncTestCallback()
	m := startSyncTestMultiNode(t, netID, qr, cb)
	defer func() { _ = m.Stop() }()

	// Verify OnConfigSynced can safely call GetSyncStatusJSON without deadlocking SyncAgent.opMu.
	var reentrantStatusOK sync.WaitGroup
	var reentrantSawEnabled atomic.Bool
	cb.onSyncedHook = func(cbNetID, _ string) {
		raw := m.GetSyncStatusJSON(cbNetID)
		var st mobileSyncStatusJSON
		if json.Unmarshal([]byte(raw), &st) == nil && st.Enabled {
			reentrantSawEnabled.Store(true)
		}
	}
	_ = &reentrantStatusOK

	sb := m.syncBridge.Load()
	require.NotNil(t, sb)
	sb.httpClientOverride = func(string) *http.Client { return ts.Client() }

	syncCfg := buildSyncConfigJSON(
		ts.URL,
		cpNetID,
		nodeID,
		controlplane.EncodePublicKey(srv.PublicKey()),
		filepath.Join(t.TempDir(), "sync", netID),
		qr,
		true,
		false,
		336,
	)
	require.NoError(t, m.ConfigureControlPlaneSync(netID, syncCfg))

	// Trigger immediate sync (idempotent with startup poll; guarantees rev 1 is applied).
	require.NoError(t, m.TriggerSyncNow(netID))
	require.Eventually(t, func() bool { return cb.syncedCount() >= 1 }, 3*time.Second, 10*time.Millisecond)
	assert.True(t, reentrantSawEnabled.Load())

	// Verify mobileDNSBridge received hosts, exit_groups, and domain_routes.
	dnsCfgRaw := m.GetMeshDNSConfigJSON(netID)
	var dnsCfg struct {
		Hosts        map[string][]string    `json:"hosts"`
		ExitGroups   map[string][]string    `json:"exit_groups"`
		DomainRoutes []rawMobileDomainRoute `json:"domain_routes"`
	}
	require.NoError(t, json.Unmarshal([]byte(dnsCfgRaw), &dnsCfg))
	assert.Equal(t, []string{"10.100.0.50"}, dnsCfg.Hosts["portal.mesh"])
	assert.Equal(t, []string{"10.100.0.51"}, dnsCfg.Hosts["files.mesh"])
	assert.Equal(t, []string{"10.100.0.20"}, dnsCfg.ExitGroups["eu"])
	assert.Equal(t, []string{"10.100.0.21"}, dnsCfg.ExitGroups["us"])
	require.Len(t, dnsCfg.DomainRoutes, 2)

	// Push rev 2 on Control Plane and verify live hot-reload via TriggerSyncNow.
	topo2, err := store.Load()
	require.NoError(t, err)
	topo2.Nodes = append(topo2.Nodes, controlplane.NodeSpec{
		ID:    "wiki",
		Name:  "wiki",
		Role:  "server",
		VPNIP: "10.100.0.52",
	})
	topo2.DomainRoutes = append(topo2.DomainRoutes, controlplane.DomainRoute{
		Pattern:   "media.example.test",
		ExitGroup: "us",
	})
	_, err = store.Save(topo2)
	require.NoError(t, err)

	prevCount := cb.syncedCount()
	require.NoError(t, m.TriggerSyncNow(netID))
	require.Eventually(t, func() bool { return cb.syncedCount() >= prevCount+1 }, 3*time.Second, 10*time.Millisecond)

	cb.mu.Lock()
	lastEvt := cb.syncedCalls[len(cb.syncedCalls)-1]
	cb.mu.Unlock()
	assert.Equal(t, netID, lastEvt.networkID)

	var summary syncBundleSummaryJSON
	require.NoError(t, json.Unmarshal([]byte(lastEvt.summary), &summary))
	assert.Equal(t, uint64(2), summary.Rev)
	assert.Equal(t, cpNetID, summary.NetworkID)
	assert.Equal(t, nodeID, summary.NodeID)
	assert.Equal(t, "eu", summary.DefaultExitGroup)
	assert.GreaterOrEqual(t, summary.DNSHostCount, 6)
	assert.NotZero(t, summary.AppliedAt)
	assert.Len(t, summary.DomainRoutes, 3)

	// Verify GetSyncStatusJSON reflects rev 2 and cached state.
	var status mobileSyncStatusJSON
	require.NoError(t, json.Unmarshal([]byte(m.GetSyncStatusJSON(netID)), &status))
	assert.True(t, status.Enabled)
	assert.Equal(t, uint64(2), status.CurrentRev)
	assert.Equal(t, uint64(2), status.LastGoodRev)
	assert.False(t, status.PendingApproval)
	assert.Equal(t, "eu", status.DefaultExitGroup)
	assert.NotZero(t, status.CertNotAfterEpoch)
	assert.NotZero(t, status.LastAckEpoch)
	assert.Empty(t, status.LastError)
	assert.Len(t, status.DomainRoutes, 3)
}

func TestMobileSyncBridge_ManualApprovalFlow(t *testing.T) {
	nodeID := "phone-1"
	netID := "net1"
	cpNetID := "home-mesh"

	_, qr, _ := buildSyncTestCAAndPhoneQR(t, nodeID, time.Now().Add(180*24*time.Hour))

	store := controlplane.NewStore(t.TempDir())
	_, err := store.Save(makeSyncTestTopology(cpNetID, nodeID))
	require.NoError(t, err)

	srv, err := controlplane.NewServer(controlplane.ServerConfig{Store: store})
	require.NoError(t, err)
	ts := httptest.NewServer(srv.AdminHandler())
	defer ts.Close()

	cb := newSyncTestCallback()
	m := startSyncTestMultiNode(t, netID, qr, cb)
	defer func() { _ = m.Stop() }()

	sb := m.syncBridge.Load()
	sb.httpClientOverride = func(string) *http.Client { return ts.Client() }

	syncCfg := buildSyncConfigJSON(
		ts.URL,
		cpNetID,
		nodeID,
		controlplane.EncodePublicKey(srv.PublicKey()),
		filepath.Join(t.TempDir(), "sync", netID),
		qr,
		true,
		false,
		336,
	)
	require.NoError(t, m.ConfigureControlPlaneSync(netID, syncCfg))
	require.NoError(t, m.TriggerSyncNow(netID))

	// Switch to manual approval mode.
	require.NoError(t, m.SetSyncAutoApply(netID, false))

	// Publish rev 2 on Control Plane.
	topo2, err := store.Load()
	require.NoError(t, err)
	topo2.Nodes = append(topo2.Nodes, controlplane.NodeSpec{
		ID:    "staging",
		Name:  "staging",
		Role:  "server",
		VPNIP: "10.100.0.99",
	})
	_, err = store.Save(topo2)
	require.NoError(t, err)

	syncedBefore := cb.syncedCount()
	require.NoError(t, m.TriggerSyncNow(netID))

	// Must have fired OnSyncPendingApproval and NOT updated mobileDNSBridge yet.
	require.Eventually(t, func() bool { return cb.pendingCount() >= 1 }, 3*time.Second, 10*time.Millisecond)
	assert.Equal(t, syncedBefore, cb.syncedCount())

	var dnsCfg struct {
		Hosts map[string][]string `json:"hosts"`
	}
	require.NoError(t, json.Unmarshal([]byte(m.GetMeshDNSConfigJSON(netID)), &dnsCfg))
	assert.NotContains(t, dnsCfg.Hosts, "staging.mesh")

	var status mobileSyncStatusJSON
	require.NoError(t, json.Unmarshal([]byte(m.GetSyncStatusJSON(netID)), &status))
	assert.True(t, status.PendingApproval)
	assert.Equal(t, uint64(2), status.PendingRev)
	assert.Equal(t, uint64(1), status.CurrentRev)

	// Approve pending sync -> applies immediately and fires OnConfigSynced.
	require.NoError(t, m.ApprovePendingSync(netID))
	require.Eventually(t, func() bool { return cb.syncedCount() >= syncedBefore+1 }, 3*time.Second, 10*time.Millisecond)

	require.NoError(t, json.Unmarshal([]byte(m.GetMeshDNSConfigJSON(netID)), &dnsCfg))
	assert.Equal(t, []string{"10.100.0.99"}, dnsCfg.Hosts["staging.mesh"])

	require.NoError(t, json.Unmarshal([]byte(m.GetSyncStatusJSON(netID)), &status))
	assert.False(t, status.PendingApproval)
	assert.Equal(t, uint64(0), status.PendingRev)
	assert.Equal(t, uint64(2), status.CurrentRev)
}

func TestMobileSyncBridge_InMeshCertRenewalAndForceRotate(t *testing.T) {
	nodeID := "phone-1"
	netID := "net1"
	cpNetID := "home-mesh"

	// Initial cert expires in 48 hours (within 336h renew window), plus we test force_rotate.
	now := time.Now().UTC().Truncate(time.Second)
	ca, qr, initialProf := buildSyncTestCAAndPhoneQR(t, nodeID, now.Add(48*time.Hour))

	store := controlplane.NewStore(t.TempDir())
	_, err := store.Save(makeSyncTestTopology(cpNetID, nodeID))
	require.NoError(t, err)

	_, cpPriv, err := controlplane.GenerateSigningKeyPair()
	require.NoError(t, err)
	dhPriv, err := controlplane.DeriveRenewalDHKey(cpPriv)
	require.NoError(t, err)

	// Track the active public key for proof-of-possession verification and check
	// that the private key NEVER appears in RenewRequest.
	initialPhoneCert, err := cert.UnmarshalCertificate(initialProf.PhoneCertVersion, initialProf.PhoneCert)
	require.NoError(t, err)
	var pubMu sync.Mutex
	activePubKey := slices.Clone(initialPhoneCert.PublicKey())
	var seenRenewRequests []controlplane.RenewRequest

	renewSvc := controlplane.NewRenewalService(controlplane.RenewalServiceConfig{
		Store:      store,
		SigningKey: cpPriv,
		ProofVerifier: func(_ context.Context, _ *controlplane.NodeSpec, req controlplane.RenewRequest, payload []byte) error {
			pubMu.Lock()
			pub := slices.Clone(activePubKey)
			seenRenewRequests = append(seenRenewRequests, req)
			pubMu.Unlock()
			if strings.TrimSpace(req.CurrentCertPEM) == "" {
				return fmt.Errorf("%w: missing current_cert_pem", controlplane.ErrRenewalProofFailed)
			}
			return controlplane.VerifyX25519RenewalProof(dhPriv, pub, payload, req.Signature)
		},
		Renewer: func(_ context.Context, _ *controlplane.Topology, node *controlplane.NodeSpec, newPubKeyPEM string) (string, string, string, time.Time, error) {
			newPub, rest, curve, err := cert.UnmarshalPublicKeyFromPEM([]byte(newPubKeyPEM))
			if err != nil || len(bytes.TrimSpace(rest)) > 0 {
				return "", "", "", time.Time{}, fmt.Errorf("%w: invalid public key PEM", controlplane.ErrRenewalInvalidReq)
			}
			if curve != ca.curve {
				return "", "", "", time.Time{}, fmt.Errorf("%w: unexpected curve %s", controlplane.ErrRenewalInvalidReq, curve)
			}
			newExp := time.Now().UTC().Truncate(time.Second).Add(180 * 24 * time.Hour)
			newCert, err := (&cert.TBSCertificate{
				Version:   cert.Version2,
				Name:      node.ID,
				Groups:    append([]string(nil), node.Groups...),
				Networks:  []netip.Prefix{netip.MustParsePrefix("10.100.200.10/16")},
				NotBefore: time.Now().UTC().Add(-1 * time.Minute),
				NotAfter:  newExp,
				PublicKey: newPub,
				IsCA:      false,
				Curve:     ca.curve,
			}).Sign(ca.issuerCert, ca.curve, ca.issuerPriv)
			if err != nil {
				return "", "", "", time.Time{}, err
			}
			certPEM, err := newCert.MarshalPEM()
			if err != nil {
				return "", "", "", time.Time{}, err
			}
			issuerPEM, err := ca.issuerCert.MarshalPEM()
			if err != nil {
				return "", "", "", time.Time{}, err
			}
			pubMu.Lock()
			activePubKey = slices.Clone(newPub)
			pubMu.Unlock()
			// Return a deliberately different resp.NotAfter to prove mobile trusts
			// the CA-signed certificate's NotAfter over unauthenticated JSON metadata.
			return string(certPEM), "", string(issuerPEM), newExp.Add(999 * time.Hour), nil
		},
	})

	srv, err := controlplane.NewServer(controlplane.ServerConfig{
		Store:          store,
		SigningKey:     cpPriv,
		RenewalService: renewSvc,
	})
	require.NoError(t, err)
	ts := httptest.NewServer(srv.AdminHandler())
	defer ts.Close()

	cb := newSyncTestCallback()
	m := startSyncTestMultiNode(t, netID, qr, cb)
	defer func() { _ = m.Stop() }()

	sb := m.syncBridge.Load()
	sb.httpClientOverride = func(string) *http.Client { return ts.Client() }

	syncCfg := buildSyncConfigJSON(
		ts.URL,
		cpNetID,
		nodeID,
		controlplane.EncodePublicKey(srv.PublicKey()),
		filepath.Join(t.TempDir(), "sync", netID),
		qr,
		true,
		true,
		336,
	)
	require.NoError(t, m.ConfigureControlPlaneSync(netID, syncCfg))

	// Wait for near-expiry auto-renewal to complete and fire OnCertRenewed.
	select {
	case <-cb.renewedNotifyCh:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for near-expiry OnCertRenewed")
	}

	cb.mu.Lock()
	firstRenew := cb.renewedCalls[0]
	cb.mu.Unlock()
	assert.Equal(t, netID, firstRenew.networkID)
	assert.Greater(t, firstRenew.notAfter, initialPhoneCert.NotAfter().Unix())

	// Decode re-encoded dabula1: payload and verify all profile metadata + CA chain + PeerCACertPEM are preserved with rotated key+cert.
	renewedProf, err := nebula.DecodePhoneProfileQR(firstRenew.qrPayload)
	require.NoError(t, err)
	renewedPhoneCert, err := cert.UnmarshalCertificate(renewedProf.PhoneCertVersion, renewedProf.PhoneCert)
	require.NoError(t, err)
	assert.Equal(t, renewedPhoneCert.NotAfter().Unix(), firstRenew.notAfter)
	assert.Equal(t, initialProf.Name, renewedProf.Name)
	assert.Equal(t, initialProf.VpnPrefix, renewedProf.VpnPrefix)
	assert.Equal(t, initialProf.RootCACert, renewedProf.RootCACert)
	assert.Equal(t, initialProf.IssuerCert, renewedProf.IssuerCert)
	assert.Equal(t, initialProf.PeerCACertPEM, renewedProf.PeerCACertPEM)
	assert.Equal(t, initialProf.Lighthouses, renewedProf.Lighthouses)
	assert.Equal(t, initialProf.Exits, renewedProf.Exits)
	assert.Equal(t, initialProf.Relays, renewedProf.Relays)
	assert.NotEqual(t, initialProf.PhoneKey, renewedProf.PhoneKey)
	assert.NotEqual(t, initialProf.PhoneCert, renewedProf.PhoneCert)

	// Report the renewed CertNotAfter to the Control Plane before triggering force_rotate.
	require.NoError(t, m.TriggerSyncNow(netID))

	// Now trigger force_rotate via Control Plane Admin API -> SyncAgent receives force_rotate=true -> RenewalAgent rotates again!
	req, err := http.NewRequest(http.MethodPost, ts.URL+"/api/cp/nodes/"+nodeID+"/force-rotate", nil)
	require.NoError(t, err)
	req.Header.Set("X-Dabula-Admin-Token", srv.AdminToken())
	resp, err := ts.Client().Do(req)
	require.NoError(t, err)
	_ = resp.Body.Close()
	require.Equal(t, http.StatusOK, resp.StatusCode)

	require.NoError(t, m.TriggerSyncNow(netID))

	deadline := time.Now().Add(5 * time.Second)
	for cb.renewedCount() < 2 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if cb.renewedCount() < 2 {
		t.Logf("sync status after force_rotate: %s", m.GetSyncStatusJSON(netID))
	}
	require.GreaterOrEqual(t, cb.renewedCount(), 2, "expected force_rotate to trigger second renewal")

	// Verify private key material was never sent to Control Plane.
	pubMu.Lock()
	for _, rreq := range seenRenewRequests {
		assert.NotContains(t, rreq.NewPublicKeyPEM, "PRIVATE")
	}
	pubMu.Unlock()
}

func TestMobileSyncBridge_RevokedNode403SurfacesStatusWithoutCrash(t *testing.T) {
	nodeID := "phone-1"
	netID := "net1"
	cpNetID := "home-mesh"

	_, qr, _ := buildSyncTestCAAndPhoneQR(t, nodeID, time.Now().Add(180*24*time.Hour))

	store := controlplane.NewStore(t.TempDir())
	topo := makeSyncTestTopology(cpNetID, nodeID)
	_, err := store.Save(topo)
	require.NoError(t, err)

	srv, err := controlplane.NewServer(controlplane.ServerConfig{Store: store})
	require.NoError(t, err)
	ts := httptest.NewServer(srv.AdminHandler())
	defer ts.Close()

	cb := newSyncTestCallback()
	m := startSyncTestMultiNode(t, netID, qr, cb)
	defer func() { _ = m.Stop() }()

	sb := m.syncBridge.Load()
	sb.httpClientOverride = func(string) *http.Client { return ts.Client() }

	syncCfg := buildSyncConfigJSON(
		ts.URL,
		cpNetID,
		nodeID,
		controlplane.EncodePublicKey(srv.PublicKey()),
		filepath.Join(t.TempDir(), "sync", netID),
		qr,
		true,
		false,
		336,
	)
	require.NoError(t, m.ConfigureControlPlaneSync(netID, syncCfg))
	require.NoError(t, m.TriggerSyncNow(netID))

	// Revoke phone-1 in Control Plane topology.
	topo2, err := store.Load()
	require.NoError(t, err)
	n, ok := topo2.NodeByID(nodeID)
	require.True(t, ok)
	n.Revoked = true
	_, err = store.Save(topo2)
	require.NoError(t, err)

	err = m.TriggerSyncNow(netID)
	require.Error(t, err)
	assert.ErrorIs(t, err, controlplane.ErrNodeRevoked)

	var status mobileSyncStatusJSON
	require.NoError(t, json.Unmarshal([]byte(m.GetSyncStatusJSON(netID)), &status))
	assert.True(t, status.Enabled)
	assert.True(t, status.Revoked)
	assert.Contains(t, status.LastError, "revoked")
	assert.Equal(t, uint64(1), status.CurrentRev)
}

func TestMobileMeshHTTPClient_GvisorOverMemDeviceAndCleanShutdown(t *testing.T) {
	beforeGoroutines := runtime.NumGoroutine()

	phoneIP := netip.MustParseAddr("10.100.200.10")
	cpIP := netip.MustParseAddr("10.100.0.1")

	var memDev *memDevice
	factory := newMemDeviceFactory(func([]byte) {}, &memDev)
	_ = factory // build directly below to verify gVisor<->memDevice wire exchange

	fromNebulaCh := make(chan []byte, 64)
	_ = fromNebulaCh

	// Build a standalone gVisor peer stack representing the Control Plane HTTP endpoint.
	const nicID = tcpip.NICID(1)
	cpStack := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{gvipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{gvtcp.NewProtocol},
	})
	cpEp := channel.New(gvisorLinkQueueSize, defaultMobileMTU, "")
	require.Empty(t, cpStack.CreateNIC(nicID, cpEp))
	require.Empty(t, cpStack.AddProtocolAddress(nicID, tcpip.ProtocolAddress{
		Protocol:          gvipv4.ProtocolNumber,
		AddressWithPrefix: tcpip.AddrFrom4(cpIP.As4()).WithPrefix(),
	}, stack.AddressProperties{}))
	v4Sub, _ := tcpip.NewSubnet(tcpip.AddrFrom4([4]byte{}), tcpip.MaskFrom("\x00\x00\x00\x00"))
	cpStack.SetRouteTable([]tcpip.Route{{Destination: v4Sub, NIC: nicID}})

	ln, err := gonet.ListenTCP(cpStack, tcpip.FullAddress{
		NIC:  nicID,
		Addr: tcpip.AddrFrom4(cpIP.As4()),
		Port: 4299,
	}, gvipv4.ProtocolNumber)
	require.NoError(t, err)

	var srvWG sync.WaitGroup
	httpSrv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, `{"ok":true}`)
		}),
	}
	srvWG.Add(1)
	go func() {
		defer srvWG.Done()
		_ = httpSrv.Serve(ln)
	}()

	var mc *mobileMeshHTTPClient
	memDev = newMemDevice([]netip.Prefix{netip.MustParsePrefix("10.100.0.0/16")}, nil)

	mn := &muxNetwork{
		id:     "net1",
		vpnIP:  phoneIP,
		vpnIP4: phoneIP.As4(),
		memDev: memDev,
	}
	mc, err = newMobileMeshHTTPClient(mn, 5*time.Second)
	require.NoError(t, err)

	pumpCtx, pumpCancel := context.WithCancel(context.Background())
	var pumpWG sync.WaitGroup
	pumpWG.Add(2)
	go func() {
		defer pumpWG.Done()
		buf := make([]byte, defaultMobileMTU+64)
		for {
			n, readErr := memDev.Read(buf)
			if readErr != nil {
				return
			}
			pb := stack.NewPacketBuffer(stack.PacketBufferOptions{
				Payload: buffer.MakeWithData(bytes.Clone(buf[:n])),
			})
			cpEp.InjectInbound(gvheader.IPv4ProtocolNumber, pb)
			pb.DecRef()
		}
	}()
	go func() {
		defer pumpWG.Done()
		for {
			pkt := cpEp.ReadContext(pumpCtx)
			if pkt == nil {
				return
			}
			v := pkt.ToView()
			raw := bytes.Clone(v.AsSlice())
			v.Release()
			pkt.DecRef()
			mc.maybeInterceptFromNebula(raw)
		}
	}()

	resp, err := mc.httpClient.Get("http://10.100.0.1:4299/healthz")
	require.NoError(t, err)
	body, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	require.NoError(t, err)
	assert.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Equal(t, `{"ok":true}`, string(body))

	require.NoError(t, mc.Close())
	pumpCancel()
	_ = httpSrv.Close()
	_ = ln.Close()
	_ = memDev.Close()
	cpEp.Close()
	cpStack.Close()
	cpStack.Wait()
	pumpWG.Wait()
	srvWG.Wait()

	// Verify goroutines settle back down after Close().
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if runtime.NumGoroutine() <= beforeGoroutines+3 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	assert.LessOrEqual(t, runtime.NumGoroutine(), beforeGoroutines+3)
}

func TestMobileSyncBridge_ValidationAndDisabledMode(t *testing.T) {
	nodeID := "phone-1"
	netID := "net1"
	_, qr, _ := buildSyncTestCAAndPhoneQR(t, nodeID, time.Now().Add(180*24*time.Hour))

	cb := newSyncTestCallback()
	m := startSyncTestMultiNode(t, netID, qr, cb)
	defer func() { _ = m.Stop() }()

	// Unknown network returns error.
	require.Error(t, m.ConfigureControlPlaneSync("missing", `{"enabled":false}`))
	require.Error(t, m.TriggerSyncNow("missing"))
	require.Error(t, m.SetSyncAutoApply("missing", false))
	require.Error(t, m.ApprovePendingSync("missing"))

	// Invalid JSON rejected.
	require.Error(t, m.ConfigureControlPlaneSync(netID, `{"enabled":true,"unknown_field":1}`))

	// Disabled mode succeeds and reports enabled=false.
	require.NoError(t, m.ConfigureControlPlaneSync(netID, `{"enabled":false}`))
	var status mobileSyncStatusJSON
	require.NoError(t, json.Unmarshal([]byte(m.GetSyncStatusJSON(netID)), &status))
	assert.False(t, status.Enabled)

	// Re-configure with invalid state_dir fails cleanly without leaving runner active.
	require.Error(t, m.ConfigureControlPlaneSync(netID, `{"enabled":true,"control_plane_url":"http://10.100.0.1:4299","control_plane_public_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="}`))
}

func TestMobileSyncBridge_StructuralBundleRestartRecommendedAndReconfigureSafety(t *testing.T) {
	nodeID := "phone-1"
	netID := "net1"
	cpNetID := "home-mesh"

	_, qr, _ := buildSyncTestCAAndPhoneQR(t, nodeID, time.Now().Add(180*24*time.Hour))

	store := controlplane.NewStore(t.TempDir())
	_, err := store.Save(makeSyncTestTopology(cpNetID, nodeID))
	require.NoError(t, err)

	srv, err := controlplane.NewServer(controlplane.ServerConfig{Store: store})
	require.NoError(t, err)
	ts := httptest.NewServer(srv.AdminHandler())
	defer ts.Close()

	cb := newSyncTestCallback()
	m := startSyncTestMultiNode(t, netID, qr, cb)
	defer func() { _ = m.Stop() }()

	sb := m.syncBridge.Load()
	sb.httpClientOverride = func(string) *http.Client { return ts.Client() }

	syncCfg := buildSyncConfigJSON(
		ts.URL,
		cpNetID,
		nodeID,
		controlplane.EncodePublicKey(srv.PublicKey()),
		filepath.Join(t.TempDir(), "sync", netID),
		qr,
		true,
		false,
		336,
	)
	require.NoError(t, m.ConfigureControlPlaneSync(netID, syncCfg))
	require.NoError(t, m.TriggerSyncNow(netID))
	require.Eventually(t, func() bool { return cb.syncedCount() >= 1 }, 3*time.Second, 10*time.Millisecond)

	// Failed reconfigure must preserve the previous active runner intact.
	require.Error(t, m.ConfigureControlPlaneSync(netID, `{"enabled":true,"control_plane_url":"http://10.100.0.1:4299","control_plane_public_key":"bad-key"}`))
	require.NoError(t, m.TriggerSyncNow(netID))

	// Push rev 2 with a structural MTU change on phone-1 AND a new server node:
	// SyncAgent must NOT wedge with ErrRestartNotConfigured; it applies hot fields
	// and fires OnConfigSynced with restart_recommended=true.
	topo2, err := store.Load()
	require.NoError(t, err)
	for i := range topo2.Nodes {
		if topo2.Nodes[i].ID == nodeID {
			topo2.Nodes[i].MTU = 1220
		}
	}
	topo2.Nodes = append(topo2.Nodes, controlplane.NodeSpec{
		ID:    "edge-api",
		Name:  "edge-api",
		Role:  "server",
		VPNIP: "10.100.0.77",
	})
	_, err = store.Save(topo2)
	require.NoError(t, err)

	prevCount := cb.syncedCount()
	require.NoError(t, m.TriggerSyncNow(netID))
	require.Eventually(t, func() bool { return cb.syncedCount() >= prevCount+1 }, 3*time.Second, 10*time.Millisecond)

	cb.mu.Lock()
	lastEvt := cb.syncedCalls[len(cb.syncedCalls)-1]
	cb.mu.Unlock()
	var summary syncBundleSummaryJSON
	require.NoError(t, json.Unmarshal([]byte(lastEvt.summary), &summary))
	assert.Equal(t, uint64(2), summary.Rev)
	assert.True(t, summary.RestartRecommended)

	var status mobileSyncStatusJSON
	require.NoError(t, json.Unmarshal([]byte(m.GetSyncStatusJSON(netID)), &status))
	assert.Equal(t, uint64(2), status.CurrentRev)
	assert.Equal(t, uint64(2), status.LastGoodRev)
	assert.Empty(t, status.LastError)

	// Verify comma-separated multi-IP dns_hosts splitting in applyBundleToMobileNetwork.
	r, err := sb.runnerFor(netID)
	require.NoError(t, err)
	require.NoError(t, r.applyBundleToMobileNetwork(t.Context(), &controlplane.SignedConfigBundle{
		Rev:       3,
		NetworkID: cpNetID,
		NodeID:    nodeID,
		Hot: controlplane.HotConfigPatch{
			DNSHosts: map[string]string{
				"multi.mesh": "10.100.0.80, 10.100.0.81",
			},
			ExitGroups: map[string]controlplane.ExitGroup{
				"eu": {Label: "Europe", Exits: []string{"10.100.0.20"}},
			},
			DefaultExitGroup: "eu",
			DomainRoutes: []controlplane.DomainRoute{
				{Pattern: "service.example.test", ExitGroup: "eu"},
			},
		},
	}, false))
	var dnsCfg struct {
		Hosts map[string][]string `json:"hosts"`
	}
	require.NoError(t, json.Unmarshal([]byte(m.GetMeshDNSConfigJSON(netID)), &dnsCfg))
	assert.Equal(t, []string{"10.100.0.80", "10.100.0.81"}, dnsCfg.Hosts["multi.mesh"])

	// Invalid domain_routes reference must fail atomically without wiping existing hosts.
	err = r.applyBundleToMobileNetwork(t.Context(), &controlplane.SignedConfigBundle{
		Rev:       4,
		NetworkID: cpNetID,
		NodeID:    nodeID,
		Hot: controlplane.HotConfigPatch{
			DNSHosts: map[string]string{"other.mesh": "10.100.0.88"},
			DomainRoutes: []controlplane.DomainRoute{
				{Pattern: "bad.example.test", ExitGroup: "missing-group"},
			},
		},
	}, false)
	require.Error(t, err)
	require.NoError(t, json.Unmarshal([]byte(m.GetMeshDNSConfigJSON(netID)), &dnsCfg))
	assert.Equal(t, []string{"10.100.0.80", "10.100.0.81"}, dnsCfg.Hosts["multi.mesh"])
	assert.NotContains(t, dnsCfg.Hosts, "other.mesh")
}
