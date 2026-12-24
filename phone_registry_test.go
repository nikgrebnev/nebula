package nebula

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/slackhq/nebula/cert"
	"github.com/slackhq/nebula/config"
	"github.com/slackhq/nebula/header"
	"github.com/slackhq/nebula/test"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type phoneSyncSentMsg struct {
	dstVpn netip.Addr
	dstHI  *HostInfo
	raw    []byte
}

type phoneSyncRecordingWriter struct {
	hosts map[netip.Addr]*HostInfo
	sent  []phoneSyncSentMsg
}

func (w *phoneSyncRecordingWriter) SendVia(*HostInfo, *Relay, []byte, []byte, []byte, bool, int) {}
func (w *phoneSyncRecordingWriter) SendMessageToVpnAddr(_ header.MessageType, _ header.MessageSubType, vpnAddr netip.Addr, p, _, _ []byte) {
	w.sent = append(w.sent, phoneSyncSentMsg{dstVpn: vpnAddr, raw: append([]byte(nil), p...)})
}
func (w *phoneSyncRecordingWriter) SendMessageToHostInfo(_ header.MessageType, _ header.MessageSubType, hi *HostInfo, p, _, _ []byte) {
	var dst netip.Addr
	if hi != nil && len(hi.vpnAddrs) > 0 {
		dst = hi.vpnAddrs[0]
	}
	w.sent = append(w.sent, phoneSyncSentMsg{dstVpn: dst, dstHI: hi, raw: append([]byte(nil), p...)})
}
func (w *phoneSyncRecordingWriter) Handshake(netip.Addr) {}
func (w *phoneSyncRecordingWriter) GetHostInfo(vpnAddr netip.Addr) *HostInfo {
	return w.hosts[vpnAddr]
}
func (w *phoneSyncRecordingWriter) GetCertState() *CertState { return nil }
func (w *phoneSyncRecordingWriter) SendMessageToRemote(header.MessageType, header.MessageSubType, *HostInfo, netip.AddrPort, uint8, []byte, []byte, []byte) {
}

func makeSubCATestChain(t *testing.T, now time.Time) (root cert.Certificate, rootPriv []byte, subCA cert.Certificate, subPriv []byte, pool *cert.CAPool) {
	t.Helper()
	rootPub, rPriv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	tbsRoot := &cert.TBSCertificate{
		Version:   cert.Version2,
		Name:      "test-root",
		Networks:  []netip.Prefix{netip.MustParsePrefix("10.99.0.0/16")},
		NotBefore: now.Add(-24 * time.Hour),
		NotAfter:  now.Add(365 * 24 * time.Hour),
		PublicKey: rootPub,
		IsCA:      true,
		Curve:     cert.Curve_CURVE25519,
	}
	root, err = tbsRoot.Sign(nil, cert.Curve_CURVE25519, rPriv)
	require.NoError(t, err)

	subPub, sPriv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	tbsSub := &cert.TBSCertificate{
		Version:   cert.Version2,
		Name:      "issuer-node-a",
		Groups:    []string{"phones"},
		Networks:  []netip.Prefix{netip.MustParsePrefix("10.99.0.160/27")},
		NotBefore: now.Add(-12 * time.Hour),
		NotAfter:  now.Add(180 * 24 * time.Hour),
		PublicKey: subPub,
		IsCA:      true,
		Curve:     cert.Curve_CURVE25519,
	}
	subCA, err = tbsSub.Sign(root, cert.Curve_CURVE25519, rPriv)
	require.NoError(t, err)

	pool = cert.NewCAPool()
	require.NoError(t, pool.AddCA(root))
	return root, rPriv, subCA, sPriv, pool
}

func signPhoneLeafCert(t *testing.T, subCA cert.Certificate, subPriv []byte, name string, ip netip.Addr, notBefore, notAfter time.Time) (cert.Certificate, string) {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	tbs := &cert.TBSCertificate{
		Version:   cert.Version2,
		Name:      name,
		Groups:    []string{"phones"},
		Networks:  []netip.Prefix{netip.PrefixFrom(ip, 24)},
		NotBefore: notBefore,
		NotAfter:  notAfter,
		PublicKey: pub,
		IsCA:      false,
		Curve:     cert.Curve_CURVE25519,
	}
	leaf, err := tbs.Sign(subCA, cert.Curve_CURVE25519, subPriv)
	require.NoError(t, err)
	fp, err := leaf.Fingerprint()
	require.NoError(t, err)
	return leaf, fp
}

func signRootLeafCert(t *testing.T, root cert.Certificate, rootPriv []byte, name string, ip netip.Addr, groups []string, now time.Time) cert.Certificate {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	tbs := &cert.TBSCertificate{
		Version:   cert.Version2,
		Name:      name,
		Groups:    groups,
		Networks:  []netip.Prefix{netip.PrefixFrom(ip, 16)},
		NotBefore: now.Add(-1 * time.Hour),
		NotAfter:  now.Add(30 * 24 * time.Hour),
		PublicKey: pub,
		IsCA:      false,
		Curve:     cert.Curve_CURVE25519,
	}
	leaf, err := tbs.Sign(root, cert.Curve_CURVE25519, rootPriv)
	require.NoError(t, err)
	return leaf
}

func TestPhoneVpnConfigParseAndReload(t *testing.T) {
	l := test.NewLogger()

	// Omitted phone_vpn block returns safe disabled defaults.
	c := config.NewC(l)
	require.NoError(t, c.LoadString("listen:\n  port: 0\n"))
	cfg, err := parsePhoneVpnConfig(c)
	require.NoError(t, err)
	assert.False(t, cfg.Enabled)
	assert.Equal(t, 8760*time.Hour, cfg.DefaultTTL)
	assert.False(t, cfg.PoolCIDR.IsValid())

	// Full valid configuration.
	validYAML := `
phone_vpn:
  enabled: true
  state_file: /tmp/phone-state.json
  admin_groups:
    - phone_admins
    - ops
    - phone_admins
  issuer_cert: /etc/nebula/subca.crt
  issuer_key: /etc/nebula/subca.key
  root_ca_cert: /etc/nebula/ca.crt
  pool_cidr: 10.99.0.165/27
  default_ttl: 720h
  exits:
    - 10.99.0.10
    - 10.99.0.11
    - 10.99.0.10
`
	c2 := config.NewC(l)
	require.NoError(t, c2.LoadString(validYAML))
	cfg, err = parsePhoneVpnConfig(c2)
	require.NoError(t, err)
	assert.True(t, cfg.Enabled)
	assert.Equal(t, "/tmp/phone-state.json", cfg.StateFile)
	assert.Equal(t, []string{"phone_admins", "ops"}, cfg.AdminGroups)
	assert.Equal(t, netip.MustParsePrefix("10.99.0.160/27"), cfg.PoolCIDR)
	assert.Equal(t, 720*time.Hour, cfg.DefaultTTL)
	assert.Equal(t, []netip.Addr{netip.MustParseAddr("10.99.0.10"), netip.MustParseAddr("10.99.0.11")}, cfg.Exits)

	// Invalid configs must fail strictly.
	badCases := []struct {
		name string
		yaml string
	}{
		{"not a map", "phone_vpn: true\n"},
		{"bad enabled", "phone_vpn:\n  enabled: maybe\n"},
		{"empty state_file", "phone_vpn:\n  state_file: \"  \"\n"},
		{"admin_groups not list", "phone_vpn:\n  admin_groups: phone_admins\n"},
		{"empty admin group", "phone_vpn:\n  admin_groups: [\"\"]\n"},
		{"bad pool_cidr", "phone_vpn:\n  pool_cidr: not-a-cidr\n"},
		{"pool_cidr too small", "phone_vpn:\n  pool_cidr: 10.99.0.0/31\n"},
		{"pool_cidr zero", "phone_vpn:\n  pool_cidr: 0.0.0.0/0\n"},
		{"pool_cidr v4in6", "phone_vpn:\n  pool_cidr: ::ffff:10.99.0.0/120\n"},
		{"bad default_ttl", "phone_vpn:\n  default_ttl: forever\n"},
		{"negative default_ttl", "phone_vpn:\n  default_ttl: -10h\n"},
		{"bad exits", "phone_vpn:\n  exits: [999.999.999.999]\n"},
		{"unspecified exit", "phone_vpn:\n  exits: [0.0.0.0]\n"},
		{"exits not list", "phone_vpn:\n  exits: 10.99.0.10\n"},
	}
	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			cc := config.NewC(l)
			require.NoError(t, cc.LoadString(tc.yaml))
			_, err := parsePhoneVpnConfig(cc)
			assert.Error(t, err)
		})
	}

	// Safe reload updates reloadable fields and preserves startup-only fields.
	reg, err := newPhoneRegistry(l, cfg, nil, nil)
	require.NoError(t, err)
	cReload := config.NewC(l)
	require.NoError(t, cReload.LoadString(validYAML))
	cReload.RegisterReloadCallback(reg.reloadConfig)
	res := cReload.ReloadConfigString(`
phone_vpn:
  enabled: false
  state_file: /tmp/other.json
  admin_groups: [new_admins]
  default_ttl: 168h
  exits: [10.99.0.20]
`)
	assert.False(t, res.Failed)
	updated := reg.Config()
	assert.True(t, updated.Enabled)
	assert.Equal(t, "/tmp/phone-state.json", updated.StateFile)
	assert.Equal(t, []string{"new_admins"}, updated.AdminGroups)
	assert.Equal(t, 168*time.Hour, updated.DefaultTTL)
	assert.Equal(t, []netip.Addr{netip.MustParseAddr("10.99.0.20")}, updated.Exits)

	// Invalid reload fails cleanly and keeps previous values.
	badRes := cReload.ReloadConfigString(`
phone_vpn:
  admin_groups: not-a-list
`)
	assert.True(t, badRes.Failed)
	assert.Equal(t, []string{"new_admins"}, reg.Config().AdminGroups)
}

func TestPhoneRegistryPersistenceAndBlocklistRestore(t *testing.T) {
	l := test.NewLogger()
	dir := t.TempDir()
	stateFile := filepath.Join(dir, "phones.json")

	pki1 := &PKI{l: l, dynamicBlocklist: cert.NewDynamicBlocklist()}
	ifce1 := &Interface{pki: pki1, l: l}
	reg1, err := newPhoneRegistry(l, PhoneVpnConfig{Enabled: true, StateFile: stateFile}, ifce1, nil)
	require.NoError(t, err)

	now := time.Unix(1_700_000_000, 0)
	reg1.nowFn = func() time.Time { return now }

	fpActive := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	fpRevoked := "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	issuerRev := "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"

	require.True(t, reg1.MergeRecord(PhoneRecord{
		Fingerprint:       fpActive,
		Name:              "phone-active",
		IP:                "10.99.0.161",
		IssuerFingerprint: "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd",
		CreatedAt:         now.Unix() - 10,
		ExpiresAt:         now.Unix() + 3600,
	}))
	require.True(t, reg1.MergeRecord(PhoneRecord{
		Fingerprint: fpRevoked,
		Name:        "phone-revoked",
		IP:          "10.99.0.162",
		CreatedAt:   now.Unix() - 100,
		ExpiresAt:   now.Unix() + 3600,
		RevokedAt:   now.Unix() - 50,
		RevokedBy:   "admin-1",
	}))
	require.True(t, reg1.MergeRevokeIssuer(issuerRev, now.Unix()-40))
	require.True(t, reg1.MergeRevokeAll(now.Unix()-200))
	require.NoError(t, reg1.Save())

	info, err := os.Stat(stateFile)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0600), info.Mode().Perm())
	_, err = os.Stat(stateFile + ".tmp")
	assert.True(t, os.IsNotExist(err))

	// Restart with fresh PKI & DynamicBlocklist: revocations must be restored automatically.
	pki2 := &PKI{l: l, dynamicBlocklist: cert.NewDynamicBlocklist()}
	ifce2 := &Interface{pki: pki2, l: l}
	reg2, err := newPhoneRegistry(l, PhoneVpnConfig{Enabled: true, StateFile: stateFile}, ifce2, nil)
	require.NoError(t, err)
	reg2.nowFn = func() time.Time { return now }

	assert.Equal(t, now.Unix()-200, reg2.RevokeAllBefore())
	assert.True(t, pki2.DynamicBlocklist().Contains(fpRevoked))
	assert.True(t, pki2.DynamicBlocklist().Contains(issuerRev))
	assert.False(t, pki2.DynamicBlocklist().Contains(fpActive))

	views := reg2.ListPhones()
	require.Len(t, views, 2)
	assert.Equal(t, "phone-active", views[0].Name)
	assert.True(t, views[0].Active)
	assert.Equal(t, "phone-revoked", views[1].Name)
	assert.True(t, views[1].Revoked)
	assert.False(t, views[1].Active)
}

func TestPhoneRegistryCRDTMergeAndBoundedPruning(t *testing.T) {
	l := test.NewLogger()
	reg, err := newPhoneRegistry(l, PhoneVpnConfig{Enabled: true}, nil, nil)
	require.NoError(t, err)

	fp := "1111111111111111111111111111111111111111111111111111111111111111"
	// Out-of-order tombstone arrives before reg.
	require.True(t, reg.MergeRevokePhone(fp, 2000, "admin-a"))
	// Stale reg with RevokedAt=0 backfills metadata but NEVER clears RevokedAt.
	require.True(t, reg.MergeRecord(PhoneRecord{
		Fingerprint: fp,
		Name:        "pixel-phone",
		IP:          "10.99.0.165",
		CreatedAt:   1000,
		ExpiresAt:   9000,
		RevokedAt:   0,
	}))
	views := reg.ListPhones()
	require.Len(t, views, 1)
	assert.Equal(t, "pixel-phone", views[0].Name)
	assert.Equal(t, int64(2000), views[0].RevokedAt)
	assert.Equal(t, "admin-a", views[0].RevokedBy)
	assert.True(t, views[0].Revoked)

	// Lower RevokedAt cannot overwrite higher RevokedAt.
	assert.False(t, reg.MergeRevokePhone(fp, 1500, "admin-b"))
	// Higher RevokedAt wins.
	assert.True(t, reg.MergeRevokePhone(fp, 2500, "admin-b"))
	assert.Equal(t, int64(2500), reg.ListPhones()[0].RevokedAt)

	// RevokeAllBefore is monotonic.
	assert.True(t, reg.MergeRevokeAll(500))
	assert.False(t, reg.MergeRevokeAll(400))
	assert.True(t, reg.MergeRevokeAll(600))
	assert.Equal(t, int64(600), reg.RevokeAllBefore())

	// Bounded cap: insert 520 records (some revoked, some active) -> capped at 512,
	// oldest revoked entries pruned first, RevokeAllBefore & RevokedIssuers preserved.
	issuerFp := "2222222222222222222222222222222222222222222222222222222222222222"
	require.True(t, reg.MergeRevokeIssuer(issuerFp, 700))
	for i := 0; i < 520; i++ {
		rec := PhoneRecord{
			Fingerprint: fmt.Sprintf("%064x", i+100),
			Name:        fmt.Sprintf("phone-%d", i),
			IP:          fmt.Sprintf("10.100.%d.%d", (i/200)+1, (i%200)+1),
			CreatedAt:   int64(1000 + i),
			ExpiresAt:   int64(9999999999),
		}
		if i < 20 {
			rec.RevokedAt = int64(2000 + i)
		}
		reg.MergeRecord(rec)
	}
	assert.Len(t, reg.ListPhones(), phoneRegistryMaxRecords)
	assert.Equal(t, int64(600), reg.RevokeAllBefore())
	reg.mu.RLock()
	assert.Equal(t, int64(700), reg.state.RevokedIssuers[issuerFp])
	reg.mu.RUnlock()
}

func TestPhoneRegistryPickNextFreeIP(t *testing.T) {
	l := test.NewLogger()
	reg, err := newPhoneRegistry(l, PhoneVpnConfig{Enabled: true}, nil, nil)
	require.NoError(t, err)
	now := time.Unix(1_800_000_000, 0)
	reg.nowFn = func() time.Time { return now }

	pool := netip.MustParsePrefix("10.99.0.160/27")
	minUsable := netip.MustParseAddr("10.99.0.161")
	maxUsable := netip.MustParseAddr("10.99.0.190")

	// Deterministic starting offset differs across distinct seeds.
	ipA, err := reg.PickNextFreeIP(pool, "issuer-node-a")
	require.NoError(t, err)
	ipA2, err := reg.PickNextFreeIP(pool, "issuer-node-a")
	require.NoError(t, err)
	assert.Equal(t, ipA, ipA2)

	ipB, err := reg.PickNextFreeIP(pool, "issuer-node-b")
	require.NoError(t, err)
	assert.NotEqual(t, ipA, ipB)

	// Allocate all 30 usable slots (.161-.190).
	seen := make(map[netip.Addr]struct{}, 30)
	var fps []string
	for i := 0; i < 30; i++ {
		ip, err := reg.PickNextFreeIP(pool, "issuer-node-a")
		require.NoError(t, err)
		assert.True(t, ip.Compare(minUsable) >= 0 && ip.Compare(maxUsable) <= 0, "ip %s out of usable /27 range", ip)
		assert.NotContains(t, seen, ip)
		seen[ip] = struct{}{}

		fp := fmt.Sprintf("%064x", i+1)
		fps = append(fps, fp)
		require.True(t, reg.MergeRecord(PhoneRecord{
			Fingerprint: fp,
			Name:        fmt.Sprintf("p-%d", i),
			IP:          ip.String(),
			CreatedAt:   now.Unix() - 10,
			ExpiresAt:   now.Unix() + 3600,
		}))
	}
	assert.Len(t, seen, 30)

	// Pool is now full.
	_, err = reg.PickNextFreeIP(pool, "issuer-node-a")
	assert.ErrorIs(t, err, ErrPhonePoolExhausted)

	// Revoking one phone makes its slot immediately reusable.
	var revokedIP string
	for _, v := range reg.ListPhones() {
		if v.Fingerprint == fps[0] {
			revokedIP = v.IP
		}
	}
	require.True(t, reg.MergeRevokePhone(fps[0], now.Unix(), "admin"))
	reused, err := reg.PickNextFreeIP(pool, "issuer-node-a")
	require.NoError(t, err)
	assert.Equal(t, revokedIP, reused.String())

	// Re-occupy that slot and expire another record -> expired slot is immediately reusable.
	require.True(t, reg.MergeRecord(PhoneRecord{
		Fingerprint: fmt.Sprintf("%064x", 999),
		Name:        "replacement",
		IP:          reused.String(),
		CreatedAt:   now.Unix(),
		ExpiresAt:   now.Unix() + 3600,
	}))
	reg.mu.Lock()
	expiredIP := reg.state.Records[fps[5]].IP
	reg.state.Records[fps[5]].ExpiresAt = now.Unix() - 1
	reg.mu.Unlock()

	reusedExp, err := reg.PickNextFreeIP(pool, "issuer-node-b")
	require.NoError(t, err)
	assert.Equal(t, expiredIP, reusedExp.String())
}

func TestPhoneSyncWireChunkingAndResetMeta(t *testing.T) {
	l := test.NewLogger()
	src, err := newPhoneRegistry(l, PhoneVpnConfig{Enabled: true}, nil, nil)
	require.NoError(t, err)
	now := time.Unix(1_800_000_000, 0)
	src.nowFn = func() time.Time { return now }

	require.True(t, src.MergeRevokeAll(now.Unix()-500))
	for i := 0; i < 4; i++ {
		require.True(t, src.MergeRevokeIssuer(fmt.Sprintf("a%063x", i+1), now.Unix()-100+int64(i)))
	}
	for i := 0; i < 40; i++ {
		fp := fmt.Sprintf("f%063x", i+1)
		require.True(t, src.MergeRecord(PhoneRecord{
			Fingerprint:       fp,
			Name:              fmt.Sprintf("phone-device-%02d", i),
			IP:                fmt.Sprintf("10.99.1.%d", i+1),
			IssuerFingerprint: fmt.Sprintf("b%063x", (i%3)+1),
			IssuerName:        fmt.Sprintf("issuer-%d", i%3),
			CreatedAt:         now.Unix() - int64(40-i),
			ExpiresAt:         now.Unix() + 86400,
			LastSeen:          now.Unix() - 10,
		}))
	}

	chunks, err := src.encodeSyncChunks()
	require.NoError(t, err)
	assert.Greater(t, len(chunks), 5, "40 phones should span multiple MTU-safe chunks")

	dst, err := newPhoneRegistry(l, PhoneVpnConfig{Enabled: true}, nil, nil)
	require.NoError(t, err)
	dst.nowFn = func() time.Time { return now }

	for idx, raw := range chunks {
		assert.LessOrEqual(t, len(raw), phoneSyncMaxPacketBytes, "chunk %d exceeded 1000-byte packet limit", idx)
		var meta NebulaMeta
		require.NoError(t, meta.Unmarshal(raw))
		assert.Equal(t, NebulaMeta_PhoneSync, meta.Type)
		assert.LessOrEqual(t, len(meta.Details.PhonePayload), phoneSyncMaxPayloadBytes)

		var msg phoneSyncMsg
		require.NoError(t, json.Unmarshal(meta.Details.PhonePayload, &msg))
		assert.Equal(t, phoneSyncOpSync, msg.Op)
		dst.applySyncPayload(msg)
	}

	assert.Equal(t, src.RevokeAllBefore(), dst.RevokeAllBefore())
	assert.Len(t, dst.ListPhones(), 40)
	assert.True(t, dst.ListPhones()[0].Online)

	// Verify resetMeta clears PhonePayload between packets.
	lh := &LightHouse{l: l}
	lhh := lh.NewRequestHandler()
	require.NoError(t, lhh.resetMeta().Unmarshal(chunks[0]))
	require.NotEmpty(t, lhh.meta.Details.PhonePayload)
	lhh.resetMeta()
	assert.Nil(t, lhh.meta.Details.PhonePayload)
}

func TestPhoneSyncLighthouseAuthorization(t *testing.T) {
	l := test.NewLogger()
	now := time.Unix(1_800_000_000, 0)

	lhAddr := netip.MustParseAddr("10.99.0.1")
	adminAddr := netip.MustParseAddr("10.99.0.20")
	unauthAddr := netip.MustParseAddr("10.99.0.21")
	exitAddr := netip.MustParseAddr("10.99.0.10")
	isolatedAdminAddr := netip.MustParseAddr("10.99.0.165")

	pol := mustIsolatedPolicy(t, "isolated_exit_cidrs:\n  - 10.99.0.160/27\nisolated_exit_allowed_targets:\n  - 10.99.0.10\n")
	lh := &LightHouse{
		amLighthouse: true,
		isolatedExit: pol,
		linkMap:      newLinkMap(),
		l:            l,
	}
	syncWith := []netip.Addr{}
	lh.syncWith.Store(&syncWith)
	lhList := []netip.Addr{lhAddr}
	lh.lighthouses.Store(&lhList)

	reg, err := newPhoneRegistry(l, PhoneVpnConfig{
		Enabled:     true,
		AdminGroups: []string{"phone_admins"},
	}, nil, lh)
	require.NoError(t, err)
	reg.nowFn = func() time.Time { return now }
	lh.phoneRegistry = reg

	w := &phoneSyncRecordingWriter{
		hosts: map[netip.Addr]*HostInfo{
			adminAddr:         newTestPeerHostInfo("admin-laptop", []netip.Addr{adminAddr}, []string{"phone_admins"}),
			unauthAddr:        newTestPeerHostInfo("random-host", []netip.Addr{unauthAddr}, []string{"users"}),
			exitAddr:          newTestPeerHostInfo("exit-1", []netip.Addr{exitAddr}, []string{"exits"}),
			isolatedAdminAddr: newTestPeerHostInfo("rogue-phone", []netip.Addr{isolatedAdminAddr}, []string{"phone_admins"}),
		},
	}
	lhh := lh.NewRequestHandler()

	rec1 := PhoneRecord{
		Fingerprint: "aaaa000000000000000000000000000000000000000000000000000000000001",
		Name:        "phone-1",
		IP:          "10.99.0.161",
		CreatedAt:   now.Unix(),
		ExpiresAt:   now.Unix() + 3600,
	}
	regPkt, err := marshalPhoneSyncPacket(phoneSyncMsg{Op: phoneSyncOpReg, Rec: &rec1})
	require.NoError(t, err)
	lreqPkt, err := marshalPhoneSyncPacket(phoneSyncMsg{Op: phoneSyncOpLReq})
	require.NoError(t, err)
	revPkt, err := marshalPhoneSyncPacket(phoneSyncMsg{
		Op:     phoneSyncOpRev,
		Scope:  phoneRevScopePhone,
		Target: rec1.Fingerprint,
		RevAt:  now.Unix() + 1,
	})
	require.NoError(t, err)

	// 1. Unauthorized group rejected for reg, rev, lreq.
	lhh.HandleRequest(netip.AddrPort{}, []netip.Addr{unauthAddr}, regPkt, w)
	lhh.HandleRequest(netip.AddrPort{}, []netip.Addr{unauthAddr}, lreqPkt, w)
	assert.Empty(t, reg.ListPhones())
	assert.Empty(t, w.sent)
	assert.Equal(t, uint64(2), reg.rejectedCount.Load())

	// 2. Isolated phone MUST be rejected even when carrying admin group!
	lhh.HandleRequest(netip.AddrPort{}, []netip.Addr{isolatedAdminAddr}, regPkt, w)
	lhh.HandleRequest(netip.AddrPort{}, []netip.Addr{isolatedAdminAddr}, lreqPkt, w)
	lhh.HandleRequest(netip.AddrPort{}, []netip.Addr{isolatedAdminAddr}, revPkt, w)
	assert.Empty(t, reg.ListPhones())
	assert.Empty(t, w.sent)
	assert.Equal(t, uint64(5), reg.rejectedCount.Load())

	// 3. Authorized admin succeeds for reg, lreq, rev.
	lhh.HandleRequest(netip.AddrPort{}, []netip.Addr{adminAddr}, regPkt, w)
	require.Len(t, reg.ListPhones(), 1)
	assert.True(t, reg.ListPhones()[0].Active)

	lhh.HandleRequest(netip.AddrPort{}, []netip.Addr{adminAddr}, lreqPkt, w)
	require.Len(t, w.sent, 1)
	assert.Equal(t, adminAddr, w.sent[0].dstVpn)

	// 4. Exit node is allowed to lreq, but rejected for reg/rev.
	w.sent = nil
	lhh.HandleRequest(netip.AddrPort{}, []netip.Addr{exitAddr}, lreqPkt, w)
	require.Len(t, w.sent, 1)
	assert.Equal(t, exitAddr, w.sent[0].dstVpn)

	beforeRej := reg.rejectedCount.Load()
	lhh.HandleRequest(netip.AddrPort{}, []netip.Addr{exitAddr}, revPkt, w)
	assert.Equal(t, beforeRej+1, reg.rejectedCount.Load())
	assert.True(t, reg.ListPhones()[0].Active)

	// 5. Authorized admin revokes phone.
	lhh.HandleRequest(netip.AddrPort{}, []netip.Addr{adminAddr}, revPkt, w)
	assert.True(t, reg.ListPhones()[0].Revoked)
	assert.Equal(t, "admin-laptop", reg.ListPhones()[0].RevokedBy)
}

func TestPhoneRegistryInstantTeardownAndCertVerifier(t *testing.T) {
	l := test.NewLogger()
	now := time.Now().Truncate(time.Second)

	root, rootPriv, subCA, subPriv, pool := makeSubCATestChain(t, now)
	subFp, err := subCA.Fingerprint()
	require.NoError(t, err)

	db := cert.NewDynamicBlocklist()
	pool.SetDynamicBlocklist(db)
	pki := &PKI{l: l, dynamicBlocklist: db}
	pki.caPool.Store(pool)

	hm := newHostMap(l)
	lh := &LightHouse{
		addrMap: make(map[netip.Addr]*RemoteList),
		l:       l,
	}
	emptyLHs := []netip.Addr{}
	lh.lighthouses.Store(&emptyLHs)
	lh.syncWith.Store(&emptyLHs)
	emptyStatic := map[netip.Addr]struct{}{}
	lh.staticList.Store(&emptyStatic)

	hsm := NewHandshakeManager(l, hm, lh, nil, defaultHandshakeConfig)
	ifce := &Interface{
		pki:              pki,
		hostMap:          hm,
		lightHouse:       lh,
		handshakeManager: hsm,
		l:                l,
	}
	hsm.f = ifce

	reg, err := newPhoneRegistry(l, PhoneVpnConfig{Enabled: true}, ifce, lh)
	require.NoError(t, err)
	reg.nowFn = func() time.Time { return now }
	ifce.phoneRegistry = reg
	lh.phoneRegistry = reg

	addPeer := func(ip netip.Addr, idx uint32, leaf cert.Certificate, issuer cert.Certificate) *cert.CachedCertificate {
		cc, err := pool.VerifyCertificateChain(now, leaf, issuer)
		require.NoError(t, err)
		hi := &HostInfo{
			localIndexId:  idx,
			remoteIndexId: idx + 1000,
			vpnAddrs:      []netip.Addr{ip},
			ConnectionState: &ConnectionState{
				peerCert: cc,
				epoch:    uint64(idx),
			},
			relayState: RelayState{
				relayForByAddr: map[netip.Addr]*Relay{},
				relayForByIdx:  map[uint32]*Relay{},
			},
		}
		hm.Lock()
		hm.Hosts[ip] = hi
		hm.Indexes[idx] = hi
		hm.RemoteIndexes[idx+1000] = hi
		hm.Unlock()
		return cc
	}

	// Regular 1-level root-signed server tunnel must NEVER be torn down by phone revocations.
	serverIP := netip.MustParseAddr("10.99.0.5")
	serverCert := signRootLeafCert(t, root, rootPriv, "app-server", serverIP, []string{"servers"}, now)
	addPeer(serverIP, 1, serverCert, nil)

	// Phone 1 -> revoked individually via RevokePhone.
	p1IP := netip.MustParseAddr("10.99.0.161")
	p1Cert, p1Fp := signPhoneLeafCert(t, subCA, subPriv, "phone-1", p1IP, now.Add(-10*time.Minute), now.Add(24*time.Hour))
	addPeer(p1IP, 2, p1Cert, subCA)

	require.NoError(t, reg.RevokePhone(p1Fp, "admin"))
	assert.Nil(t, hm.QueryVpnAddr(p1IP))
	assert.True(t, db.Contains(p1Fp))
	assert.NotNil(t, hm.QueryVpnAddr(serverIP))

	// Phone 2 -> revoked via RevokeAll (watermark covers NotBefore <= revokeTime).
	revokeTime := now.Add(-1 * time.Minute)
	reg.nowFn = func() time.Time { return revokeTime }
	p2IP := netip.MustParseAddr("10.99.0.162")
	p2Cert, _ := signPhoneLeafCert(t, subCA, subPriv, "phone-2", p2IP, now.Add(-5*time.Minute), now.Add(24*time.Hour))
	addPeer(p2IP, 3, p2Cert, subCA)

	require.NoError(t, reg.RevokeAll("admin"))
	assert.Nil(t, hm.QueryVpnAddr(p2IP))
	assert.NotNil(t, hm.QueryVpnAddr(serverIP))

	// Previously-unseen phone cert issued at or before RevokeAllBefore must be rejected by certVerifier!
	unseenOldIP := netip.MustParseAddr("10.99.0.163")
	unseenOldCert, _ := signPhoneLeafCert(t, subCA, subPriv, "phone-unseen-old", unseenOldIP, now.Add(-2*time.Minute), now.Add(24*time.Hour))
	verifier := hsm.certVerifier()
	_, err = verifier(unseenOldCert, subCA)
	assert.ErrorIs(t, err, cert.ErrBlockListed)

	// A brand-new phone cert issued AFTER RevokeAllBefore is accepted by certVerifier!
	freshIP := netip.MustParseAddr("10.99.0.164")
	freshCert, _ := signPhoneLeafCert(t, subCA, subPriv, "phone-fresh", freshIP, now.Add(-30*time.Second), now.Add(24*time.Hour))
	verifiedFresh, err := verifier(freshCert, subCA)
	require.NoError(t, err)
	assert.False(t, reg.IsRevokedCert(verifiedFresh))

	// Phone 3 (issued after RevokeAll) -> revoked via RevokeIssuer!
	reg.nowFn = func() time.Time { return now }
	addPeer(freshIP, 4, freshCert, subCA)
	require.NoError(t, reg.RevokeIssuer(subFp, "admin"))
	assert.Nil(t, hm.QueryVpnAddr(freshIP))
	assert.True(t, db.Contains(subFp))
	assert.NotNil(t, hm.QueryVpnAddr(serverIP))

	// Future handshakes under revoked issuer are rejected by CAPool DynamicBlocklist.
	_, err = verifier(freshCert, subCA)
	assert.ErrorIs(t, err, cert.ErrBlockListed)
}

func TestPhoneSyncLighthouseForwardingAndInstantExitPush(t *testing.T) {
	l := test.NewLogger()
	now := time.Now().Truncate(time.Second)

	root, _, subCA, subPriv, pool := makeSubCATestChain(t, now)
	_ = root

	lh1Addr := netip.MustParseAddr("10.99.0.1")
	lh2Addr := netip.MustParseAddr("10.99.0.2")
	exitAddr := netip.MustParseAddr("10.99.0.10")
	adminAddr := netip.MustParseAddr("10.99.0.20")
	phoneIP := netip.MustParseAddr("10.99.0.161")

	pol := mustIsolatedPolicy(t, "isolated_exit_cidrs:\n  - 10.99.0.160/27\nisolated_exit_allowed_targets:\n  - 10.99.0.10\n")

	// Set up LH1 with sync_with=[LH2] and an active HostMap tunnel to exitAddr.
	hmLH1 := newHostMap(l)
	exitHIOnLH1 := newTestPeerHostInfo("exit-1", []netip.Addr{exitAddr}, []string{"exits"})
	adminHIOnLH1 := newTestPeerHostInfo("admin-1", []netip.Addr{adminAddr}, []string{"phone_admins"})
	lh2HIOnLH1 := newTestPeerHostInfo("lh-2", []netip.Addr{lh2Addr}, []string{"lighthouses"})
	hmLH1.Lock()
	hmLH1.Hosts[exitAddr] = exitHIOnLH1
	hmLH1.Hosts[adminAddr] = adminHIOnLH1
	hmLH1.Hosts[lh2Addr] = lh2HIOnLH1
	hmLH1.Unlock()

	lh1 := &LightHouse{
		amLighthouse: true,
		isolatedExit: pol,
		linkMap:      newLinkMap(),
		l:            l,
	}
	sw1 := []netip.Addr{lh2Addr}
	lh1.syncWith.Store(&sw1)
	lh1Self := []netip.Addr{lh1Addr}
	lh1.lighthouses.Store(&lh1Self)

	ifceLH1 := &Interface{hostMap: hmLH1, lightHouse: lh1, isolatedExit: pol, l: l}
	regLH1, err := newPhoneRegistry(l, PhoneVpnConfig{Enabled: true, AdminGroups: []string{"phone_admins"}}, ifceLH1, lh1)
	require.NoError(t, err)
	regLH1.nowFn = func() time.Time { return now }
	ifceLH1.phoneRegistry = regLH1
	lh1.phoneRegistry = regLH1

	// Set up LH2 with sync_with=[LH1].
	lh2 := &LightHouse{
		amLighthouse: true,
		isolatedExit: pol,
		linkMap:      newLinkMap(),
		l:            l,
	}
	sw2 := []netip.Addr{lh1Addr}
	lh2.syncWith.Store(&sw2)
	lh2Self := []netip.Addr{lh2Addr}
	lh2.lighthouses.Store(&lh2Self)
	regLH2, err := newPhoneRegistry(l, PhoneVpnConfig{Enabled: true, AdminGroups: []string{"phone_admins"}}, nil, lh2)
	require.NoError(t, err)
	regLH2.nowFn = func() time.Time { return now }
	lh2.phoneRegistry = regLH2

	// Set up Exit node holding an active tunnel for phoneIP.
	dbExit := cert.NewDynamicBlocklist()
	pool.SetDynamicBlocklist(dbExit)
	pkiExit := &PKI{l: l, dynamicBlocklist: dbExit}
	pkiExit.caPool.Store(pool)
	hmExit := newHostMap(l)
	lhExit := &LightHouse{
		amLighthouse: false,
		isolatedExit: pol,
		addrMap:      make(map[netip.Addr]*RemoteList),
		l:            l,
	}
	exitLHs := []netip.Addr{lh1Addr, lh2Addr}
	lhExit.lighthouses.Store(&exitLHs)
	emptyExitStatic := map[netip.Addr]struct{}{}
	lhExit.staticList.Store(&emptyExitStatic)
	ifceExit := &Interface{pki: pkiExit, hostMap: hmExit, lightHouse: lhExit, isolatedExit: pol, l: l}
	regExit, err := newPhoneRegistry(l, PhoneVpnConfig{Enabled: true}, ifceExit, lhExit)
	require.NoError(t, err)
	regExit.nowFn = func() time.Time { return now }
	ifceExit.phoneRegistry = regExit
	lhExit.phoneRegistry = regExit

	phoneCert, phoneFp := signPhoneLeafCert(t, subCA, subPriv, "phone-live", phoneIP, now.Add(-10*time.Minute), now.Add(24*time.Hour))
	phoneCC, err := pool.VerifyCertificateChain(now, phoneCert, subCA)
	require.NoError(t, err)
	hmExit.Lock()
	hmExit.Hosts[phoneIP] = &HostInfo{
		localIndexId:  42,
		remoteIndexId: 1042,
		vpnAddrs:      []netip.Addr{phoneIP},
		ConnectionState: &ConnectionState{
			peerCert: phoneCC,
			epoch:    42,
		},
		relayState: RelayState{
			relayForByAddr: map[netip.Addr]*Relay{},
			relayForByIdx:  map[uint32]*Relay{},
		},
	}
	hmExit.Indexes[42] = hmExit.Hosts[phoneIP]
	hmExit.Unlock()

	wLH1 := &phoneSyncRecordingWriter{
		hosts: map[netip.Addr]*HostInfo{
			adminAddr: adminHIOnLH1,
			exitAddr:  exitHIOnLH1,
			lh2Addr:   lh2HIOnLH1,
		},
	}
	lhh1 := lh1.NewRequestHandler()

	// Admin registers phone on LH1 -> forwarded to LH2.
	regPkt, err := marshalPhoneSyncPacket(phoneSyncMsg{
		Op: phoneSyncOpReg,
		Rec: &PhoneRecord{
			Fingerprint: phoneFp,
			Name:        "phone-live",
			IP:          phoneIP.String(),
			CreatedAt:   now.Unix() - 600,
			ExpiresAt:   now.Unix() + 86400,
		},
	})
	require.NoError(t, err)
	lhh1.HandleRequest(netip.AddrPort{}, []netip.Addr{adminAddr}, regPkt, wLH1)
	require.Len(t, wLH1.sent, 1)
	assert.Equal(t, lh2Addr, wLH1.sent[0].dstVpn)

	// Touch LastSeen via LinkReport on LH1 -> Online becomes true.
	lrRaw, err := (&NebulaMeta{
		Type:    NebulaMeta_LinkReport,
		Details: &NebulaMetaDetails{Seq: 1},
	}).Marshal()
	require.NoError(t, err)
	lhh1.HandleRequest(netip.AddrPort{}, []netip.Addr{phoneIP}, lrRaw, wLH1)
	require.Len(t, regLH1.ListPhones(), 1)
	assert.True(t, regLH1.ListPhones()[0].Online)

	// Deliver forwarded reg to LH2 -> LH2 merges and does NOT re-forward back to LH1 (no loop).
	wLH2 := &phoneSyncRecordingWriter{hosts: map[netip.Addr]*HostInfo{lh1Addr: newTestPeerHostInfo("lh-1", []netip.Addr{lh1Addr}, nil)}}
	lhh2 := lh2.NewRequestHandler()
	lhh2.HandleRequest(netip.AddrPort{}, []netip.Addr{lh1Addr}, wLH1.sent[0].raw, wLH2)
	assert.Len(t, regLH2.ListPhones(), 1)
	assert.Empty(t, wLH2.sent, "LH2 must not loop forwarded reg back to LH1")

	// Admin revokes phone on LH1 -> LH1 IMMEDIATELY forwards rev to LH2 AND pushes rev to connected exitAddr!
	wLH1.sent = nil
	revPkt, err := marshalPhoneSyncPacket(phoneSyncMsg{
		Op:     phoneSyncOpRev,
		Scope:  phoneRevScopePhone,
		Target: phoneFp,
		RevAt:  now.Unix(),
		By:     "admin-1",
	})
	require.NoError(t, err)
	lhh1.HandleRequest(netip.AddrPort{}, []netip.Addr{adminAddr}, revPkt, wLH1)
	require.Len(t, wLH1.sent, 2)

	var sentToLH2, sentToExit []byte
	for _, s := range wLH1.sent {
		switch s.dstVpn {
		case lh2Addr:
			sentToLH2 = s.raw
		case exitAddr:
			sentToExit = s.raw
		}
	}
	require.NotNil(t, sentToLH2, "rev must be forwarded to sync_with peer LH2")
	require.NotNil(t, sentToExit, "rev must be pushed immediately to connected exit node")

	// Deliver pushed rev to Exit -> Exit IMMEDIATELY tears down the active phone tunnel and blocklists it!
	wExit := &phoneSyncRecordingWriter{}
	lhhExit := lhExit.NewRequestHandler()
	lhhExit.HandleRequest(netip.AddrPort{}, []netip.Addr{lh1Addr}, sentToExit, wExit)
	assert.Nil(t, hmExit.QueryVpnAddr(phoneIP), "exit node must immediately close revoked phone tunnel")
	assert.True(t, dbExit.Contains(phoneFp), "exit node must add revoked phone to DynamicBlocklist")

	// Deliver forwarded rev to LH2 -> LH2 merges and does not loop back to LH1.
	wLH2.sent = nil
	lhh2.HandleRequest(netip.AddrPort{}, []netip.Addr{lh1Addr}, sentToLH2, wLH2)
	assert.True(t, regLH2.ListPhones()[0].Revoked)
	assert.Empty(t, wLH2.sent)
}

func TestPhoneRegistry_PrunePreservesUnexpiredRevocations(t *testing.T) {
	l := test.NewLogger()
	reg, err := newPhoneRegistry(l, PhoneVpnConfig{Enabled: true}, nil, nil)
	require.NoError(t, err)
	now := time.Unix(1_700_000_000, 0)
	reg.nowFn = func() time.Time { return now }

	// Seed 20 unexpired revoked records (10 with future ExpiresAt, 10 with ExpiresAt==0 tombstones).
	revokedFPs := make([]string, 0, 20)
	for i := 0; i < 20; i++ {
		fp := fmt.Sprintf("aa%062x", i+1)
		revokedFPs = append(revokedFPs, fp)
		if i < 10 {
			require.True(t, reg.MergeRecord(PhoneRecord{
				Fingerprint: fp,
				Name:        fmt.Sprintf("revoked-future-%d", i),
				IP:          fmt.Sprintf("10.99.10.%d", i+1),
				CreatedAt:   now.Unix() - 1000 + int64(i),
				ExpiresAt:   now.Unix() + 86400,
				RevokedAt:   now.Unix() - 500 + int64(i),
			}))
		} else {
			require.True(t, reg.MergeRevokePhone(fp, now.Unix()-400+int64(i), "admin"))
		}
	}

	// Seed 5 expired records (should be evicted first).
	expiredFPs := make([]string, 0, 5)
	for i := 0; i < 5; i++ {
		fp := fmt.Sprintf("ee%062x", i+1)
		expiredFPs = append(expiredFPs, fp)
		require.True(t, reg.MergeRecord(PhoneRecord{
			Fingerprint: fp,
			Name:        fmt.Sprintf("expired-%d", i),
			IP:          fmt.Sprintf("10.99.11.%d", i+1),
			CreatedAt:   now.Unix() - 2000,
			ExpiresAt:   now.Unix() - 100 + int64(i),
		}))
	}

	// Flood >512 dummy active regs to attempt evicting legitimate revocations.
	for i := 0; i < 600; i++ {
		fp := fmt.Sprintf("bb%062x", i+1)
		reg.MergeRecord(PhoneRecord{
			Fingerprint: fp,
			Name:        fmt.Sprintf("dummy-%d", i),
			IP:          fmt.Sprintf("10.101.%d.%d", (i/200)+1, (i%200)+1),
			CreatedAt:   now.Unix() - 50 + int64(i),
			ExpiresAt:   now.Unix() + 86400,
		})
	}

	assert.Len(t, reg.ListPhones(), phoneRegistryMaxRecords)
	reg.mu.RLock()
	for _, fp := range revokedFPs {
		rec := reg.state.Records[fp]
		assert.NotNil(t, rec, "unexpired revoked tombstone %s must never be evicted by dummy regs", fp)
		if rec != nil {
			assert.Greater(t, rec.RevokedAt, int64(0))
		}
	}
	for _, fp := range expiredFPs {
		assert.Nil(t, reg.state.Records[fp], "expired record %s should be evicted first", fp)
	}
	reg.mu.RUnlock()

	// Extreme DoS ceiling: >2048 unexpired revoked tombstones capped at 2048 (oldest RevokedAt pruned).
	reg2, err := newPhoneRegistry(l, PhoneVpnConfig{Enabled: true}, nil, nil)
	require.NoError(t, err)
	reg2.nowFn = func() time.Time { return now }
	for i := 0; i < phoneRegistryMaxRevokedTombstones+20; i++ {
		fp := fmt.Sprintf("cc%062x", i+1)
		require.True(t, reg2.MergeRevokePhone(fp, now.Unix()-10000+int64(i), "admin"))
	}
	assert.Len(t, reg2.ListPhones(), phoneRegistryMaxRevokedTombstones)
	reg2.mu.RLock()
	// Oldest 20 evicted, newest preserved.
	assert.Nil(t, reg2.state.Records[fmt.Sprintf("cc%062x", 1)])
	assert.NotNil(t, reg2.state.Records[fmt.Sprintf("cc%062x", phoneRegistryMaxRevokedTombstones+20)])
	reg2.mu.RUnlock()
}

func TestPhoneRegistry_IsExitNodeIgnoresSpoofedExitNatFlag(t *testing.T) {
	l := test.NewLogger()
	now := time.Unix(1_700_000_000, 0)

	lhAddr := netip.MustParseAddr("10.99.0.1")
	realExit := netip.MustParseAddr("10.99.0.10")
	spoofer := netip.MustParseAddr("10.99.0.99")

	// With explicit isolated_exit_allowed_targets, spoofed linkFlagExitNat MUST be ignored.
	pol := mustIsolatedPolicy(t, "isolated_exit_cidrs:\n  - 10.99.0.160/27\nisolated_exit_allowed_targets:\n  - 10.99.0.10\n")
	lh := &LightHouse{
		amLighthouse: true,
		isolatedExit: pol,
		linkMap:      newLinkMap(),
		l:            l,
	}
	lhList := []netip.Addr{lhAddr}
	lh.lighthouses.Store(&lhList)
	emptySW := []netip.Addr{}
	lh.syncWith.Store(&emptySW)
	lh.linkMap.apply(spoofer, 1, linkFlagExitNat, nil, now)

	assert.True(t, lh.isExitNodeAddrAt(realExit, now))
	assert.False(t, lh.isExitNodeAddrAt(spoofer, now), "forged linkFlagExitNat must not grant exit privilege when isolated_exit_allowed_targets is configured")

	// Also verify lreq from spoofer is rejected by handlePhoneSync.
	reg, err := newPhoneRegistry(l, PhoneVpnConfig{Enabled: true, AdminGroups: []string{"phone_admins"}}, nil, lh)
	require.NoError(t, err)
	reg.nowFn = func() time.Time { return now }
	lh.phoneRegistry = reg

	w := &phoneSyncRecordingWriter{
		hosts: map[netip.Addr]*HostInfo{
			spoofer: newTestPeerHostInfo("spoofer-node", []netip.Addr{spoofer}, []string{"users"}),
		},
	}
	lreqPkt, err := marshalPhoneSyncPacket(phoneSyncMsg{Op: phoneSyncOpLReq})
	require.NoError(t, err)
	lhh := lh.NewRequestHandler()
	lhh.HandleRequest(netip.AddrPort{}, []netip.Addr{spoofer}, lreqPkt, w)
	assert.Empty(t, w.sent)
	assert.Equal(t, uint64(1), reg.rejectedCount.Load())

	// Without isolated_exit_allowed_targets, linkFlagExitNat fallback is used.
	polNoTargets := mustIsolatedPolicy(t, "isolated_exit_cidrs:\n  - 10.99.0.160/27\n")
	lhFallback := &LightHouse{
		amLighthouse: true,
		isolatedExit: polNoTargets,
		linkMap:      newLinkMap(),
		l:            l,
	}
	lhFallback.lighthouses.Store(&lhList)
	lhFallback.syncWith.Store(&emptySW)
	lhFallback.linkMap.apply(spoofer, 1, linkFlagExitNat, nil, now)
	assert.True(t, lhFallback.isExitNodeAddrAt(spoofer, now))
}

func TestPhoneRegistry_RevokedIssuersCapAndFingerprintValidation(t *testing.T) {
	l := test.NewLogger()
	now := time.Unix(1_700_000_000, 0)
	reg, err := newPhoneRegistry(l, PhoneVpnConfig{Enabled: true}, nil, nil)
	require.NoError(t, err)
	reg.nowFn = func() time.Time { return now }

	badFPs := []string{
		"",
		"short-fp",
		strings.Repeat("z", 64),
		strings.Repeat("a", 63),
		strings.Repeat("a", 65),
		strings.Repeat("a", 127),
		strings.Repeat("a", 129),
		strings.Repeat("a", 60) + "----",
	}
	for _, bad := range badFPs {
		assert.False(t, reg.MergeRecord(PhoneRecord{Fingerprint: bad, IP: "10.99.0.161"}), "MergeRecord should reject %q", bad)
		assert.False(t, reg.MergeRevokePhone(bad, now.Unix(), "admin"), "MergeRevokePhone should reject %q", bad)
		assert.False(t, reg.MergeRevokeIssuer(bad, now.Unix()), "MergeRevokeIssuer should reject %q", bad)
		_, _, okPhone := reg.applyRevPayload(phoneSyncMsg{Op: phoneSyncOpRev, Scope: phoneRevScopePhone, Target: bad, RevAt: now.Unix()}, "admin", false, now.Unix())
		assert.False(t, okPhone)
		_, _, okIssuer := reg.applyRevPayload(phoneSyncMsg{Op: phoneSyncOpRev, Scope: phoneRevScopeIssuer, Target: bad, RevAt: now.Unix()}, "admin", false, now.Unix())
		assert.False(t, okIssuer)
	}

	// Valid 64-char SHA-256 and 128-char SHA-512 hex fingerprints (including uppercase normalized to lower).
	fp64 := strings.Repeat("AB", 32)
	fp128 := strings.Repeat("CD", 64)
	assert.True(t, reg.MergeRevokePhone(fp64, now.Unix(), "admin"))
	assert.True(t, reg.MergeRevokeIssuer(fp128, now.Unix()))

	// Cap RevokedIssuers at maxRevokedIssuers (128), pruning oldest RevokedAt.
	regCap, err := newPhoneRegistry(l, PhoneVpnConfig{Enabled: true}, nil, nil)
	require.NoError(t, err)
	regCap.nowFn = func() time.Time { return now }
	for i := 0; i < maxRevokedIssuers+20; i++ {
		fp := fmt.Sprintf("11%062x", i+1)
		require.True(t, regCap.MergeRevokeIssuer(fp, now.Unix()-500+int64(i)))
	}
	regCap.mu.RLock()
	assert.Len(t, regCap.state.RevokedIssuers, maxRevokedIssuers)
	assert.Zero(t, regCap.state.RevokedIssuers[fmt.Sprintf("11%062x", 1)], "oldest revoked issuer should be pruned")
	assert.NotZero(t, regCap.state.RevokedIssuers[fmt.Sprintf("11%062x", maxRevokedIssuers+20)], "newest revoked issuer should be kept")
	regCap.mu.RUnlock()

	// Load() also rejects malformed fingerprints and enforces maxRevokedIssuers cap.
	dir := t.TempDir()
	stateFile := filepath.Join(dir, "state.json")
	rawState := phoneRegistryState{
		Records: map[string]*PhoneRecord{
			"bad-fp": {Fingerprint: "bad-fp", IP: "10.99.0.161"},
		},
		RevokedIssuers: make(map[string]int64),
	}
	rawState.RevokedIssuers["not-hex"] = now.Unix()
	for i := 0; i < maxRevokedIssuers+15; i++ {
		rawState.RevokedIssuers[fmt.Sprintf("22%062x", i+1)] = now.Unix() - 400 + int64(i)
	}
	b, err := json.Marshal(rawState)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(stateFile, b, 0600))

	regLoaded, err := newPhoneRegistry(l, PhoneVpnConfig{Enabled: true, StateFile: stateFile}, nil, nil)
	require.NoError(t, err)
	regLoaded.mu.RLock()
	assert.Empty(t, regLoaded.state.Records)
	assert.Len(t, regLoaded.state.RevokedIssuers, maxRevokedIssuers)
	assert.Zero(t, regLoaded.state.RevokedIssuers["not-hex"])
	regLoaded.mu.RUnlock()

	// applySyncPayload rejects bad fingerprints and enforces cap.
	syncIssuers := map[string]int64{"invalid": now.Unix()}
	for i := 0; i < maxRevokedIssuers+10; i++ {
		syncIssuers[fmt.Sprintf("33%062x", i+1)] = now.Unix() - 200 + int64(i)
	}
	regSync, err := newPhoneRegistry(l, PhoneVpnConfig{Enabled: true}, nil, nil)
	require.NoError(t, err)
	regSync.nowFn = func() time.Time { return now }
	regSync.applySyncPayload(phoneSyncMsg{Op: phoneSyncOpSync, RevIssuers: syncIssuers})
	regSync.mu.RLock()
	assert.Len(t, regSync.state.RevokedIssuers, maxRevokedIssuers)
	assert.Zero(t, regSync.state.RevokedIssuers["invalid"])
	regSync.mu.RUnlock()
}

func TestPhoneRegistry_ClampFutureTimestamps(t *testing.T) {
	l := test.NewLogger()
	now := time.Unix(1_700_000_000, 0)
	maxAllowed := now.Unix() + phoneSyncMaxFutureSkew
	farFuture := now.Unix() + 10*365*86400

	reg, err := newPhoneRegistry(l, PhoneVpnConfig{Enabled: true}, nil, nil)
	require.NoError(t, err)
	reg.nowFn = func() time.Time { return now }

	fp1 := fmt.Sprintf("a1%062x", 1)
	fp2 := fmt.Sprintf("a2%062x", 2)
	iss1 := fmt.Sprintf("b1%062x", 1)

	require.True(t, reg.MergeRecord(PhoneRecord{
		Fingerprint: fp1,
		IP:          "10.99.0.161",
		CreatedAt:   now.Unix() - 10,
		RevokedAt:   farFuture,
	}))
	require.True(t, reg.MergeRevokePhone(fp2, farFuture, "admin"))
	require.True(t, reg.MergeRevokeIssuer(iss1, farFuture))
	require.True(t, reg.MergeRevokeAll(farFuture))

	assert.Equal(t, maxAllowed, reg.RevokeAllBefore())
	reg.mu.RLock()
	assert.Equal(t, maxAllowed, reg.state.Records[fp1].RevokedAt)
	assert.Equal(t, maxAllowed, reg.state.Records[fp2].RevokedAt)
	assert.Equal(t, maxAllowed, reg.state.RevokedIssuers[iss1])
	reg.mu.RUnlock()

	// applyRevPayload returns clamped sanitized timestamp.
	fp3 := fmt.Sprintf("a3%062x", 3)
	sanitized, changed, ok := reg.applyRevPayload(phoneSyncMsg{
		Op:     phoneSyncOpRev,
		Scope:  phoneRevScopePhone,
		Target: fp3,
		RevAt:  farFuture,
	}, "admin", false, now.Unix())
	require.True(t, ok)
	require.True(t, changed)
	assert.Equal(t, maxAllowed, sanitized.RevAt)

	// Load() clamps far-future persisted values.
	dir := t.TempDir()
	stateFile := filepath.Join(dir, "future.json")
	fp4 := fmt.Sprintf("a4%062x", 4)
	iss2 := fmt.Sprintf("b2%062x", 2)
	b, err := json.Marshal(phoneRegistryState{
		RevokeAllBefore: farFuture,
		RevokedIssuers:  map[string]int64{iss2: farFuture},
		Records: map[string]*PhoneRecord{
			fp4: {Fingerprint: fp4, IP: "10.99.0.164", RevokedAt: farFuture},
		},
	})
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(stateFile, b, 0600))

	regLoad, err := newPhoneRegistry(l, PhoneVpnConfig{Enabled: true, StateFile: stateFile}, nil, nil)
	require.NoError(t, err)
	assert.LessOrEqual(t, regLoad.RevokeAllBefore(), time.Now().Unix()+phoneSyncMaxFutureSkew+5)
	regLoad.mu.RLock()
	assert.LessOrEqual(t, regLoad.state.Records[fp4].RevokedAt, time.Now().Unix()+phoneSyncMaxFutureSkew+5)
	assert.LessOrEqual(t, regLoad.state.RevokedIssuers[iss2], time.Now().Unix()+phoneSyncMaxFutureSkew+5)
	regLoad.mu.RUnlock()
}

func TestPhoneRegistry_IsRecordRevokedZeroCreatedAt(t *testing.T) {
	l := test.NewLogger()
	now := time.Unix(1_700_000_000, 0)
	reg, err := newPhoneRegistry(l, PhoneVpnConfig{Enabled: true}, nil, nil)
	require.NoError(t, err)
	reg.nowFn = func() time.Time { return now }

	fp := fmt.Sprintf("d1%062x", 1)
	require.True(t, reg.MergeRecord(PhoneRecord{
		Fingerprint: fp,
		Name:        "zero-created",
		IP:          "10.99.0.165",
		CreatedAt:   0,
		ExpiresAt:   now.Unix() + 3600,
	}))
	require.True(t, reg.MergeRevokeAll(now.Unix()))
	views := reg.ListPhones()
	require.Len(t, views, 1)
	assert.True(t, views[0].Revoked, "record with CreatedAt==0 must be treated as revoked when RevokeAllBefore > 0")
	assert.False(t, views[0].Active)
}

func TestPhoneRegistry_LoadSizeBoundAndAtomicSave(t *testing.T) {
	l := test.NewLogger()
	dir := t.TempDir()
	stateFile := filepath.Join(dir, "phones.json")

	// Save writes 0600 and leaves no temp files behind.
	reg, err := newPhoneRegistry(l, PhoneVpnConfig{Enabled: true, StateFile: stateFile}, nil, nil)
	require.NoError(t, err)
	require.True(t, reg.MergeRevokePhone(fmt.Sprintf("e1%062x", 1), time.Now().Unix()-10, "admin"))
	require.NoError(t, reg.Save())

	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	require.Len(t, entries, 1)
	assert.Equal(t, "phones.json", entries[0].Name())
	info, err := os.Stat(stateFile)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0600), info.Mode().Perm())

	// Oversized state file (>4 MiB) rejected by Load().
	bigFile := filepath.Join(dir, "oversized.json")
	require.NoError(t, os.WriteFile(bigFile, make([]byte, maxPhoneRegistryFileBytes+16), 0600))
	_, err = newPhoneRegistry(l, PhoneVpnConfig{Enabled: true, StateFile: bigFile}, nil, nil)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "exceeds max size")
}

func TestPhoneSync_LReqCooldownAndHardening(t *testing.T) {
	l := test.NewLogger()
	curNow := time.Unix(1_700_000_000, 0)

	lhAddr := netip.MustParseAddr("10.99.0.1")
	adminAddr := netip.MustParseAddr("10.99.0.20")
	exitAddr := netip.MustParseAddr("10.99.0.10")

	pol := mustIsolatedPolicy(t, "isolated_exit_cidrs:\n  - 10.99.0.160/27\nisolated_exit_allowed_targets:\n  - 10.99.0.10\n")
	hm := newHostMap(l)
	exitHI := newTestPeerHostInfo("exit-1", []netip.Addr{exitAddr}, []string{"exits"})
	adminHI := newTestPeerHostInfo("real-admin", []netip.Addr{adminAddr}, []string{"phone_admins"})
	hm.Lock()
	hm.Hosts[exitAddr] = exitHI
	hm.Hosts[adminAddr] = adminHI
	hm.Unlock()

	lh := &LightHouse{
		amLighthouse: true,
		isolatedExit: pol,
		linkMap:      newLinkMap(),
		l:            l,
	}
	lhList := []netip.Addr{lhAddr}
	lh.lighthouses.Store(&lhList)
	emptySW := []netip.Addr{}
	lh.syncWith.Store(&emptySW)

	ifce := &Interface{hostMap: hm, lightHouse: lh, isolatedExit: pol, l: l}
	reg, err := newPhoneRegistry(l, PhoneVpnConfig{Enabled: true, AdminGroups: []string{"phone_admins"}}, ifce, lh)
	require.NoError(t, err)
	reg.nowFn = func() time.Time { return curNow }
	lh.phoneRegistry = reg

	w := &phoneSyncRecordingWriter{
		hosts: map[netip.Addr]*HostInfo{
			adminAddr: adminHI,
			exitAddr:  exitHI,
		},
	}
	lhh := lh.NewRequestHandler()

	// 1. lreq cooldown drops rapid bursts from the same peer within 5s.
	lreqPkt, err := marshalPhoneSyncPacket(phoneSyncMsg{Op: phoneSyncOpLReq})
	require.NoError(t, err)
	lhh.HandleRequest(netip.AddrPort{}, []netip.Addr{exitAddr}, lreqPkt, w)
	require.Len(t, w.sent, 1)

	curNow = curNow.Add(2 * time.Second)
	lhh.HandleRequest(netip.AddrPort{}, []netip.Addr{exitAddr}, lreqPkt, w)
	assert.Len(t, w.sent, 1, "rapid lreq within cooldown must be dropped")
	assert.Equal(t, uint64(1), reg.rejectedCount.Load())

	curNow = curNow.Add(3 * time.Second) // 5s total elapsed
	lhh.HandleRequest(netip.AddrPort{}, []netip.Addr{exitAddr}, lreqPkt, w)
	assert.Len(t, w.sent, 2, "lreq after cooldown must succeed")

	// 2. Oversized payload (> phoneSyncMaxPayloadBytes = 900) rejected on receive.
	oversizedMeta := NebulaMeta{
		Type: NebulaMeta_PhoneSync,
		Details: &NebulaMetaDetails{
			PhonePayload: make([]byte, phoneSyncMaxPayloadBytes+1),
		},
	}
	oversizedRaw, err := oversizedMeta.Marshal()
	require.NoError(t, err)
	beforeRej := reg.rejectedCount.Load()
	lhh.HandleRequest(netip.AddrPort{}, []netip.Addr{adminAddr}, oversizedRaw, w)
	assert.Equal(t, beforeRej+1, reg.rejectedCount.Load())

	// 3. Admin-supplied LastSeen on reg is zeroed, and reg with RevokedAt > 0 pushes to connected exits with authenticated By.
	fp := fmt.Sprintf("f1%062x", 1)
	regWithRevAndLS, err := marshalPhoneSyncPacket(phoneSyncMsg{
		Op: phoneSyncOpReg,
		Rec: &PhoneRecord{
			Fingerprint: fp,
			Name:        "phone-rev-reg",
			IP:          "10.99.0.166",
			CreatedAt:   curNow.Unix() - 10,
			ExpiresAt:   curNow.Unix() + 3600,
			LastSeen:    curNow.Unix(),
			RevokedAt:   curNow.Unix(),
			RevokedBy:   "spoofed-other-admin",
		},
	})
	require.NoError(t, err)
	w.sent = nil
	lhh.HandleRequest(netip.AddrPort{}, []netip.Addr{adminAddr}, regWithRevAndLS, w)
	require.Len(t, w.sent, 1, "reg with RevokedAt > 0 must push to connected exit")
	assert.Equal(t, exitAddr, w.sent[0].dstVpn)

	views := reg.ListPhones()
	require.Len(t, views, 1)
	assert.Zero(t, views[0].LastSeen, "admin-supplied LastSeen on reg must be ignored")
	assert.Equal(t, "real-admin", views[0].RevokedBy, "lighthouse must set RevokedBy from authenticated sender cert Name()")

	// 4. Spoofed By on op=rev is overwritten with authenticated sender cert Name().
	fp2 := fmt.Sprintf("f2%062x", 2)
	revSpoofBy, err := marshalPhoneSyncPacket(phoneSyncMsg{
		Op:     phoneSyncOpRev,
		Scope:  phoneRevScopePhone,
		Target: fp2,
		RevAt:  curNow.Unix(),
		By:     "someone-else",
	})
	require.NoError(t, err)
	lhh.HandleRequest(netip.AddrPort{}, []netip.Addr{adminAddr}, revSpoofBy, w)
	reg.mu.RLock()
	require.NotNil(t, reg.state.Records[fp2])
	assert.Equal(t, "real-admin", reg.state.Records[fp2].RevokedBy)
	reg.mu.RUnlock()
}

func TestPhoneRegistry_EvictsInFlightPendingHandshakesAndUnconditionalCertCheck(t *testing.T) {
	l := test.NewLogger()
	now := time.Now().Truncate(time.Second)

	root, rootPriv, subCA, subPriv, pool := makeSubCATestChain(t, now)
	db := cert.NewDynamicBlocklist()
	pool.SetDynamicBlocklist(db)
	pki := &PKI{l: l, dynamicBlocklist: db}
	pki.caPool.Store(pool)

	hm := newHostMap(l)
	lh := &LightHouse{
		addrMap: make(map[netip.Addr]*RemoteList),
		l:       l,
	}
	emptyLHs := []netip.Addr{}
	lh.lighthouses.Store(&emptyLHs)
	lh.syncWith.Store(&emptyLHs)
	emptyStatic := map[netip.Addr]struct{}{}
	lh.staticList.Store(&emptyStatic)

	hsm := NewHandshakeManager(l, hm, lh, nil, defaultHandshakeConfig)
	ifce := &Interface{
		pki:              pki,
		hostMap:          hm,
		lightHouse:       lh,
		handshakeManager: hsm,
		l:                l,
	}
	hsm.f = ifce

	reg, err := newPhoneRegistry(l, PhoneVpnConfig{Enabled: true}, ifce, lh)
	require.NoError(t, err)
	reg.nowFn = func() time.Time { return now }
	ifce.phoneRegistry = reg
	lh.phoneRegistry = reg

	// Insert two pending handshakes:
	// (a) IX outbound handshake for phone1 (with peerCert attached)
	// (b) KEM pending responder for phone2 (registered by IP in phone registry)
	// (c) IX outbound handshake for unrelated server (must NOT be evicted)
	p1IP := netip.MustParseAddr("10.99.0.171")
	p1Cert, p1Fp := signPhoneLeafCert(t, subCA, subPriv, "pending-phone-1", p1IP, now.Add(-5*time.Minute), now.Add(24*time.Hour))
	p1CC, err := pool.VerifyCertificateChain(now, p1Cert, subCA)
	require.NoError(t, err)

	p2IP := netip.MustParseAddr("10.99.0.172")
	_, p2Fp := signPhoneLeafCert(t, subCA, subPriv, "pending-phone-2", p2IP, now.Add(-5*time.Minute), now.Add(24*time.Hour))
	require.True(t, reg.MergeRecord(PhoneRecord{
		Fingerprint: p2Fp,
		Name:        "pending-phone-2",
		IP:          p2IP.String(),
		CreatedAt:   now.Unix() - 10,
		ExpiresAt:   now.Unix() + 3600,
	}))

	srvIP := netip.MustParseAddr("10.99.0.55")
	srvCert := signRootLeafCert(t, root, rootPriv, "pending-server", srvIP, []string{"servers"}, now)
	srvCC, err := pool.VerifyCertificateChain(now, srvCert, nil)
	require.NoError(t, err)

	ixP1 := &ixOutbound{
		HandshakeHostInfo: HandshakeHostInfo{
			hostinfo: &HostInfo{
				localIndexId:    101,
				vpnAddrs:        []netip.Addr{p1IP},
				ConnectionState: &ConnectionState{peerCert: p1CC},
			},
		},
	}
	ixSrv := &ixOutbound{
		HandshakeHostInfo: HandshakeHostInfo{
			hostinfo: &HostInfo{
				localIndexId:    102,
				vpnAddrs:        []netip.Addr{srvIP},
				ConnectionState: &ConnectionState{peerCert: srvCC},
			},
		},
	}
	hsm.ix.Lock()
	hsm.ix.vpnIps[p1IP] = ixP1
	hsm.ix.indexes[101] = ixP1
	hsm.ix.vpnIps[srvIP] = ixSrv
	hsm.ix.indexes[102] = ixSrv
	hsm.ix.Unlock()
	hsm.pendingIndexes.Store(uint32(101), ixP1)
	hsm.pendingIndexes.Store(uint32(102), ixSrv)

	kemP2 := &kemResponder{
		created:     now,
		localIndex:  201,
		remoteIndex: 301,
		vpnAddrs:    []netip.Addr{p2IP},
	}
	kemP2.state.Store(kemResponderPending)
	hsm.kem.mu.Lock()
	hsm.kem.responders.add(kemP2)
	hsm.kem.mu.Unlock()
	hsm.pendingIndexes.Store(uint32(201), kemP2)

	// Revoke phone 1 -> evicts ixP1, keeps ixSrv and kemP2.
	require.NoError(t, reg.RevokePhone(p1Fp, "admin"))
	assert.Nil(t, hsm.ix.queryVpnIp(p1IP), "revoked pending IX handshake must be evicted")
	assert.NotNil(t, hsm.ix.queryVpnIp(srvIP), "unrelated pending server handshake must remain")
	assert.Equal(t, int32(1), hsm.kem.responders.n.Load())

	// Revoke phone 2 -> evicts kemP2 responder and frees its pending index.
	require.NoError(t, reg.RevokePhone(p2Fp, "admin"))
	assert.Equal(t, int32(0), hsm.kem.responders.n.Load(), "revoked pending KEM responder must be evicted")
	_, stillPending := hsm.pendingIndexes.Load(uint32(201))
	assert.False(t, stillPending)

	// Unconditional phoneRegistry.IsRevokedCert check in certVerifier rejects a revoked cert in Records
	// even if DynamicBlocklist hasn't been populated yet.
	srvFp, err := srvCert.Fingerprint()
	require.NoError(t, err)
	require.True(t, reg.MergeRevokePhone(srvFp, now.Unix(), "admin"))
	verifier := hsm.certVerifier()
	_, err = verifier(srvCert, nil)
	assert.ErrorIs(t, err, cert.ErrBlockListed)
}

func TestPhoneRegistry_RenamePhone_CRDT_Sync_And_DisplayNameForIP(t *testing.T) {
	l := test.NewLogger()
	now := time.Now().UTC().Truncate(time.Second)
	stateFile := filepath.Join(t.TempDir(), "phones.json")

	root, rootPriv, _, _, pool := makeSubCATestChain(t, now)
	adminIP := netip.MustParseAddr("10.99.0.10")
	lh1IP := netip.MustParseAddr("10.99.0.100")
	lh2IP := netip.MustParseAddr("10.99.0.101")

	adminCert := signRootLeafCert(t, root, rootPriv, "admin-panel", adminIP, []string{"admins"}, now)
	adminCC, err := pool.VerifyCertificateChain(now, adminCert, nil)
	require.NoError(t, err)

	// Setup admin node with writer to lighthouse 1.
	adminWriter := &phoneSyncRecordingWriter{hosts: map[netip.Addr]*HostInfo{}}
	adminLH := &LightHouse{
		l:    l,
		ifce: adminWriter,
	}
	adminLHs := []netip.Addr{lh1IP}
	adminLH.lighthouses.Store(&adminLHs)
	adminReg, err := newPhoneRegistry(l, PhoneVpnConfig{
		Enabled:   true,
		StateFile: stateFile,
	}, nil, adminLH)
	require.NoError(t, err)
	adminReg.nowFn = func() time.Time { return now }

	phoneIP := netip.MustParseAddr("10.99.0.174")
	fp := strings.Repeat("a", 64)
	require.NoError(t, adminReg.RegisterPhone(PhoneRecord{
		Fingerprint: fp,
		Name:        "phone-174",
		IP:          phoneIP.String(),
		CreatedAt:   now.Unix() - 10,
		ExpiresAt:   now.Unix() + 365*86400,
	}))
	adminReg.TouchLastSeen([]netip.Addr{phoneIP}, now)
	assert.Equal(t, "phone-174", adminReg.DisplayNameForIP(phoneIP))
	assert.Equal(t, "", adminReg.DisplayNameForIP(netip.MustParseAddr("10.99.0.250")))

	// Validation errors on RenamePhone
	_, err = adminReg.RenamePhone("bad-fp", "Pixel")
	assert.ErrorIs(t, err, ErrInvalidPhoneRecord)
	_, err = adminReg.RenamePhone(fp, "   \t\n  ")
	assert.ErrorIs(t, err, ErrInvalidPhoneRecord)
	_, err = adminReg.RenamePhone(strings.Repeat("b", 64), "Pixel")
	assert.ErrorIs(t, err, ErrPhoneNotFound)

	// RenamePhone sanitizes control chars / unsafe chars and enforces 48-rune limit (survives Save/Load).
	adminWriter.sent = nil
	renamed, err := adminReg.RenamePhone(fp, "  Pixel<9>&\u2028\u2029\nPro  ")
	require.NoError(t, err)
	assert.Equal(t, "Pixel-9-----Pro", renamed.Name)
	assert.Equal(t, now.Unix(), renamed.NameUpdatedAt)
	assert.Equal(t, int64(0), renamed.LastSeen)
	assert.Equal(t, "Pixel-9-----Pro", adminReg.DisplayNameForIP(phoneIP))
	require.Len(t, adminWriter.sent, 1)

	// Reload from disk preserves Name + NameUpdatedAt, including 48 Cyrillic runes.
	longCyr := strings.Repeat("я", 60)
	renamedCyr, err := adminReg.RenamePhone(fp, longCyr)
	require.NoError(t, err)
	assert.Len(t, []rune(renamedCyr.Name), phoneMaxDisplayNameRunes)
	assert.Equal(t, now.Unix()+1, renamedCyr.NameUpdatedAt)

	reloaded, err := newPhoneRegistry(l, PhoneVpnConfig{
		Enabled:   true,
		StateFile: stateFile,
	}, nil, nil)
	require.NoError(t, err)
	reloaded.nowFn = func() time.Time { return now }
	require.NoError(t, reloaded.Load())
	assert.Equal(t, renamedCyr.Name, reloaded.DisplayNameForIP(phoneIP))
	views := reloaded.ListPhones()
	require.Len(t, views, 1)
	assert.Equal(t, renamedCyr.NameUpdatedAt, views[0].NameUpdatedAt)

	// Older 1.12.0-dabula6 peer broadcasting nu == 0 NEVER overwrites renamed phone.
	changed := adminReg.MergeRecord(PhoneRecord{
		Fingerprint:   fp,
		Name:          "phone-174",
		NameUpdatedAt: 0,
		IP:            phoneIP.String(),
		CreatedAt:     now.Unix() - 10,
		ExpiresAt:     now.Unix() + 365*86400,
	})
	assert.False(t, changed)
	assert.Equal(t, renamedCyr.Name, adminReg.DisplayNameForIP(phoneIP))

	// Negative NameUpdatedAt is normalized to 0; future NameUpdatedAt is clamped.
	futureReg := adminReg.MergeRecord(PhoneRecord{
		Fingerprint:   fp,
		Name:          "Future Phone",
		NameUpdatedAt: now.Unix() + phoneSyncMaxFutureSkew + 9999,
		IP:            phoneIP.String(),
		CreatedAt:     now.Unix() - 10,
		ExpiresAt:     now.Unix() + 365*86400,
	})
	assert.True(t, futureReg)
	assert.Equal(t, now.Unix()+phoneSyncMaxFutureSkew, adminReg.ListPhones()[0].NameUpdatedAt)

	// Deterministic CRDT tie-breaker when NameUpdatedAt > 0 and equal.
	tieTs := now.Unix() + 100
	fpTie := strings.Repeat("d", 64)
	regA, err := newPhoneRegistry(l, PhoneVpnConfig{Enabled: true}, nil, nil)
	require.NoError(t, err)
	regA.nowFn = func() time.Time { return now.Add(200 * time.Second) }
	regB, err := newPhoneRegistry(l, PhoneVpnConfig{Enabled: true}, nil, nil)
	require.NoError(t, err)
	regB.nowFn = regA.nowFn

	recAlpha := PhoneRecord{Fingerprint: fpTie, Name: "Alpha", NameUpdatedAt: tieTs, IP: "10.99.0.175", CreatedAt: now.Unix(), ExpiresAt: now.Unix() + 3600}
	recZeta := PhoneRecord{Fingerprint: fpTie, Name: "Zeta", NameUpdatedAt: tieTs, IP: "10.99.0.175", CreatedAt: now.Unix(), ExpiresAt: now.Unix() + 3600}
	require.True(t, regA.MergeRecord(recAlpha))
	require.True(t, regA.MergeRecord(recZeta))
	require.True(t, regB.MergeRecord(recZeta))
	require.False(t, regB.MergeRecord(recAlpha))
	assert.Equal(t, "Zeta", regA.ListPhones()[0].Name)
	assert.Equal(t, "Zeta", regB.ListPhones()[0].Name)

	// Lighthouse handlePhoneSync forwards renamed reg from admin to sync_with peer lighthouse.
	lh1 := &LightHouse{amLighthouse: true, l: l}
	emptyLHs := []netip.Addr{}
	lh1.lighthouses.Store(&emptyLHs)
	lh1Static := map[netip.Addr]struct{}{}
	lh1.staticList.Store(&lh1Static)
	lh1SyncWith := []netip.Addr{lh2IP}
	lh1.syncWith.Store(&lh1SyncWith)
	lh1Reg, err := newPhoneRegistry(l, PhoneVpnConfig{Enabled: true, AdminGroups: []string{"admins"}}, nil, lh1)
	require.NoError(t, err)
	lh1Reg.nowFn = func() time.Time { return now }
	lh1.phoneRegistry = lh1Reg
	require.NoError(t, lh1Reg.RegisterPhone(PhoneRecord{
		Fingerprint: fp,
		Name:        "phone-174",
		IP:          phoneIP.String(),
		CreatedAt:   now.Unix() - 10,
		ExpiresAt:   now.Unix() + 365*86400,
	}))

	// Send admin's RenamePhone packet into lh1.NewRequestHandler().HandleRequest.
	_, err = adminReg.RenamePhone(fp, "Work Phone")
	require.NoError(t, err)
	lastMsg := adminWriter.sent[len(adminWriter.sent)-1]
	fwdWriter := &phoneSyncRecordingWriter{
		hosts: map[netip.Addr]*HostInfo{
			adminIP: {vpnAddrs: []netip.Addr{adminIP}, ConnectionState: &ConnectionState{peerCert: adminCC}},
		},
	}
	lh1.NewRequestHandler().HandleRequest(netip.AddrPort{}, []netip.Addr{adminIP}, lastMsg.raw, fwdWriter)

	assert.Equal(t, "Work Phone", lh1Reg.DisplayNameForIP(phoneIP))
	require.Len(t, fwdWriter.sent, 1)
	assert.Equal(t, lh2IP, fwdWriter.sent[0].dstVpn)

	// Revoked or expired phone returns "" from DisplayNameForIP; reusing IP for active phone works.
	require.NoError(t, lh1Reg.RevokePhone(fp, "admin"))
	assert.Equal(t, "", lh1Reg.DisplayNameForIP(phoneIP))
	fpNew := strings.Repeat("e", 64)
	require.NoError(t, lh1Reg.RegisterPhone(PhoneRecord{
		Fingerprint: fpNew,
		Name:        "Replacement Phone",
		IP:          phoneIP.String(),
		CreatedAt:   now.Unix() + 5,
		ExpiresAt:   now.Unix() + 365*86400,
	}))
	assert.Equal(t, "Replacement Phone", lh1Reg.DisplayNameForIP(phoneIP))

	// RenamePhone rejects revoked phone with ErrPhoneRevoked and leaves name untouched.
	_, err = lh1Reg.RenamePhone(fp, "Cannot Rename")
	assert.ErrorIs(t, err, ErrPhoneRevoked)
	var oldPhoneName string
	for _, ph := range lh1Reg.ListPhones() {
		if ph.Fingerprint == fp {
			oldPhoneName = ph.Name
		}
	}
	assert.Equal(t, "Work Phone", oldPhoneName)
}

func TestPhoneRegistry_Sanitization_SyncChunks_And_RenameRollback(t *testing.T) {
	l := test.NewLogger()
	now := time.Now().UTC().Truncate(time.Second)

	root, rootPriv, _, _, pool := makeSubCATestChain(t, now)
	adminIP := netip.MustParseAddr("10.99.0.10")
	adminCert := signRootLeafCert(t, root, rootPriv, "admin-panel", adminIP, []string{"admins"}, now)
	adminCC, err := pool.VerifyCertificateChain(now, adminCert, nil)
	require.NoError(t, err)

	// 1. normalizePhoneRecord + handlePhoneSync + encodeSyncChunks enforce 48-rune + &-safe sanitization.
	rawMixed := strings.Repeat("д", 40) + "&<>\"'\u2028\u2029xyz123"
	wantMixed := strings.Repeat("д", 40) + "-------x"
	fp := strings.Repeat("a", 64)
	norm, _, err := normalizePhoneRecord(PhoneRecord{
		Fingerprint: fp,
		Name:        rawMixed,
		IP:          "10.99.0.175",
		CreatedAt:   now.Unix(),
		ExpiresAt:   now.Unix() + 3600,
	}, false)
	require.NoError(t, err)
	assert.Equal(t, wantMixed, norm.Name)
	assert.Len(t, []rune(norm.Name), phoneMaxDisplayNameRunes)

	srcReg, err := newPhoneRegistry(l, PhoneVpnConfig{Enabled: true}, nil, nil)
	require.NoError(t, err)
	srcReg.nowFn = func() time.Time { return now }
	require.NoError(t, srcReg.RegisterPhone(PhoneRecord{
		Fingerprint:   fp,
		Name:          rawMixed,
		NameUpdatedAt: now.Unix(),
		IP:            "10.99.0.175",
		CreatedAt:     now.Unix(),
		ExpiresAt:     now.Unix() + 3600,
	}))
	chunks, err := srcReg.encodeSyncChunks()
	require.NoError(t, err)
	require.Len(t, chunks, 1)
	assert.LessOrEqual(t, len(chunks[0]), phoneSyncMaxPacketBytes)

	dstLH := &LightHouse{amLighthouse: true, l: l}
	emptyLHs := []netip.Addr{}
	dstLH.lighthouses.Store(&emptyLHs)
	dstStatic := map[netip.Addr]struct{}{}
	dstLH.staticList.Store(&dstStatic)
	dstReg, err := newPhoneRegistry(l, PhoneVpnConfig{Enabled: true, AdminGroups: []string{"admins"}}, nil, dstLH)
	require.NoError(t, err)
	dstReg.nowFn = func() time.Time { return now }
	dstLH.phoneRegistry = dstReg

	w := &phoneSyncRecordingWriter{
		hosts: map[netip.Addr]*HostInfo{
			adminIP: {vpnAddrs: []netip.Addr{adminIP}, ConnectionState: &ConnectionState{peerCert: adminCC}},
		},
	}
	// Inject a direct reg packet carrying raw unsanitized name to verify handlePhoneSync normalizes it.
	rawRegPkt, err := marshalPhoneSyncPacket(phoneSyncMsg{
		Op: phoneSyncOpReg,
		Rec: &PhoneRecord{
			Fingerprint:   fp,
			Name:          rawMixed,
			NameUpdatedAt: now.Unix(),
			IP:            "10.99.0.175",
			CreatedAt:     now.Unix(),
			ExpiresAt:     now.Unix() + 3600,
		},
	})
	require.NoError(t, err)
	dstLH.NewRequestHandler().HandleRequest(netip.AddrPort{}, []netip.Addr{adminIP}, rawRegPkt, w)
	assert.Equal(t, wantMixed, dstReg.DisplayNameForIP(netip.MustParseAddr("10.99.0.175")))

	// Also verify snapshot chunk roundtrips cleanly from a sync_with peer lighthouse into a fresh registry.
	lhPeerIP := netip.MustParseAddr("10.99.0.101")
	syncPeers := []netip.Addr{lhPeerIP}
	dstLH.syncWith.Store(&syncPeers)
	snapReg, err := newPhoneRegistry(l, PhoneVpnConfig{Enabled: true, AdminGroups: []string{"admins"}}, nil, dstLH)
	require.NoError(t, err)
	snapReg.nowFn = func() time.Time { return now }
	dstLH.phoneRegistry = snapReg
	dstLH.NewRequestHandler().HandleRequest(netip.AddrPort{}, []netip.Addr{lhPeerIP}, chunks[0], w)
	assert.Equal(t, wantMixed, snapReg.DisplayNameForIP(netip.MustParseAddr("10.99.0.175")))

	// 2. encodeSyncChunks defensively trims/clears Name if an oversized in-memory record exceeds packet budget.
	oversizedReg, err := newPhoneRegistry(l, PhoneVpnConfig{Enabled: true}, nil, nil)
	require.NoError(t, err)
	oversizedReg.nowFn = func() time.Time { return now }
	oversizedFP := strings.Repeat("c", 128)
	oversizedReg.mu.Lock()
	oversizedReg.state.Records[oversizedFP] = &PhoneRecord{
		Fingerprint:       oversizedFP,
		IssuerFingerprint: strings.Repeat("d", 128),
		IssuerName:        strings.Repeat("i", 64),
		RevokedBy:         strings.Repeat("r", 64),
		Name:              strings.Repeat("п", 300),
		NameUpdatedAt:     now.Unix(),
		IP:                "10.99.0.176",
		CreatedAt:         now.Unix(),
		ExpiresAt:         now.Unix() + 3600,
		RevokedAt:         now.Unix(),
	}
	oversizedReg.mu.Unlock()
	oversizedChunks, err := oversizedReg.encodeSyncChunks()
	require.NoError(t, err)
	require.Len(t, oversizedChunks, 1)
	assert.LessOrEqual(t, len(oversizedChunks[0]), phoneSyncMaxPacketBytes)
	var meta NebulaMeta
	require.NoError(t, meta.Unmarshal(oversizedChunks[0]))
	var decoded phoneSyncMsg
	require.NoError(t, json.Unmarshal(meta.Details.PhonePayload, &decoded))
	require.Len(t, decoded.Recs, 1)
	assert.Empty(t, decoded.Recs[0].IssuerName)
	assert.Empty(t, decoded.Recs[0].RevokedBy)
	assert.Less(t, len([]rune(decoded.Recs[0].Name)), 300)

	// 3. RenamePhone rolls back in-memory Name & NameUpdatedAt when Save() fails.
	tmpDir := t.TempDir()
	stateFile := filepath.Join(tmpDir, "phones.json")
	rbWriter := &phoneSyncRecordingWriter{hosts: map[netip.Addr]*HostInfo{}}
	rbLH := &LightHouse{l: l, ifce: rbWriter}
	rbLHs := []netip.Addr{netip.MustParseAddr("10.99.0.100")}
	rbLH.lighthouses.Store(&rbLHs)
	rbReg, err := newPhoneRegistry(l, PhoneVpnConfig{
		Enabled:   true,
		StateFile: stateFile,
	}, nil, rbLH)
	require.NoError(t, err)
	rbReg.nowFn = func() time.Time { return now }

	rbFP := strings.Repeat("b", 64)
	rbIP := netip.MustParseAddr("10.99.0.177")
	require.NoError(t, rbReg.RegisterPhone(PhoneRecord{
		Fingerprint:   rbFP,
		Name:          "Original Name",
		NameUpdatedAt: now.Unix() - 5,
		IP:            rbIP.String(),
		CreatedAt:     now.Unix() - 10,
		ExpiresAt:     now.Unix() + 3600,
	}))
	rbWriter.sent = nil

	blockingFile := filepath.Join(tmpDir, "not-a-dir")
	require.NoError(t, os.WriteFile(blockingFile, []byte("x"), 0600))
	rbReg.cfgMu.Lock()
	rbReg.cfg.StateFile = filepath.Join(blockingFile, "phones.json")
	rbReg.cfgMu.Unlock()

	_, err = rbReg.RenamePhone(rbFP, "New Name")
	require.Error(t, err)
	assert.Empty(t, rbWriter.sent, "failed Save must not broadcast rename")
	assert.Equal(t, "Original Name", rbReg.DisplayNameForIP(rbIP))
	rbViews := rbReg.ListPhones()
	require.Len(t, rbViews, 1)
	assert.Equal(t, "Original Name", rbViews[0].Name)
	assert.Equal(t, now.Unix()-5, rbViews[0].NameUpdatedAt)
}
