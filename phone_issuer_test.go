package nebula

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"image/png"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/slackhq/nebula/cert"
	"github.com/slackhq/nebula/config"
	"github.com/slackhq/nebula/test"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func makePhoneIssuerTestMaterials(t *testing.T, curve cert.Curve, now time.Time) (
	root cert.Certificate, rootPriv []byte,
	subCA cert.Certificate, subPriv []byte,
	nodeCert cert.Certificate, nodePriv []byte,
	pool *cert.CAPool,
) {
	t.Helper()
	rootPub, rPriv, err := cert.GenerateSigningKeypair(curve)
	require.NoError(t, err)
	rootTBS := &cert.TBSCertificate{
		Version:   cert.Version2,
		Name:      "test-root-ca",
		Networks:  []netip.Prefix{netip.MustParsePrefix("10.99.0.0/16")},
		NotBefore: now.Add(-24 * time.Hour),
		NotAfter:  now.Add(3650 * 24 * time.Hour),
		PublicKey: rootPub,
		IsCA:      true,
		Curve:     curve,
	}
	root, err = rootTBS.Sign(nil, curve, rPriv)
	require.NoError(t, err)

	subPub, sPriv, err := cert.GenerateSigningKeypair(curve)
	require.NoError(t, err)
	subTBS := &cert.TBSCertificate{
		Version:   cert.Version2,
		Name:      "issuer-node-a",
		Groups:    []string{"phones"},
		Networks:  []netip.Prefix{netip.MustParsePrefix("10.99.0.160/27")},
		NotBefore: now.Add(-1 * time.Hour),
		NotAfter:  now.Add(180 * 24 * time.Hour),
		PublicKey: subPub,
		IsCA:      true,
		Curve:     curve,
	}
	subCA, err = subTBS.Sign(root, curve, rPriv)
	require.NoError(t, err)

	nodePub, nPriv, err := cert.GenerateKeypair(curve)
	require.NoError(t, err)
	nodeTBS := &cert.TBSCertificate{
		Version:   cert.Version2,
		Name:      "gateway-node-a",
		Groups:    []string{"servers", "phones"},
		Networks:  []netip.Prefix{netip.MustParsePrefix("10.99.0.10/16")},
		NotBefore: now.Add(-1 * time.Hour),
		NotAfter:  now.Add(90 * 24 * time.Hour),
		PublicKey: nodePub,
		IsCA:      false,
		Curve:     curve,
	}
	nodeCert, err = nodeTBS.Sign(root, curve, rPriv)
	require.NoError(t, err)

	pool = cert.NewCAPool()
	require.NoError(t, pool.AddCA(root))

	return root, rPriv, subCA, sPriv, nodeCert, nPriv, pool
}

func TestPhoneIssuer_ConfigValidation(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	root, rootPriv, subCA, subPriv, _, _, _ := makePhoneIssuerTestMaterials(t, cert.Curve_CURVE25519, now)

	rootPEM, err := root.MarshalPEM()
	require.NoError(t, err)
	subPEM, err := subCA.MarshalPEM()
	require.NoError(t, err)
	subKeyPEM := cert.MarshalSigningPrivateKeyToPEM(subCA.Curve(), subPriv)
	require.NotEmpty(t, subKeyPEM)

	// 1. All empty -> (nil, nil)
	issuer, err := newPhoneIssuerFromConfig(PhoneVpnConfig{Enabled: true})
	require.NoError(t, err)
	assert.Nil(t, issuer)
	assert.Equal(t, "", issuer.IssuerFingerprint())
	assert.Equal(t, "", issuer.IssuerName())

	// 2. Partial configurations -> clear validation errors
	for _, tc := range []struct {
		name string
		cfg  PhoneVpnConfig
	}{
		{
			name: "only issuer_cert",
			cfg:  PhoneVpnConfig{IssuerCert: string(subPEM)},
		},
		{
			name: "missing root_ca_cert",
			cfg:  PhoneVpnConfig{IssuerCert: string(subPEM), IssuerKey: string(subKeyPEM)},
		},
		{
			name: "missing issuer_key",
			cfg:  PhoneVpnConfig{IssuerCert: string(subPEM), RootCACert: string(rootPEM)},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := newPhoneIssuerFromConfig(tc.cfg)
			require.Error(t, err)
			assert.Nil(t, got)
			assert.Contains(t, err.Error(), "incomplete phone_vpn issuer configuration")
		})
	}

	// 3. Mismatched private key -> error
	_, otherPriv, err := cert.GenerateSigningKeypair(cert.Curve_CURVE25519)
	require.NoError(t, err)
	otherKeyPEM := cert.MarshalSigningPrivateKeyToPEM(cert.Curve_CURVE25519, otherPriv)
	_, err = newPhoneIssuerFromConfig(PhoneVpnConfig{
		IssuerCert: string(subPEM),
		IssuerKey:  string(otherKeyPEM),
		RootCACert: string(rootPEM),
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "does not match phone_vpn.issuer_cert")

	// 4. Non-SubCA root (Root passed as IssuerCert) -> error
	rootKeyPEM := cert.MarshalSigningPrivateKeyToPEM(root.Curve(), rootPriv)
	_, err = newPhoneIssuerFromConfig(PhoneVpnConfig{
		IssuerCert: string(rootPEM),
		IssuerKey:  string(rootKeyPEM),
		RootCACert: string(rootPEM),
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "subordinate CA")

	// 5. SubCA passed as RootCACert -> error
	_, err = newPhoneIssuerFromConfig(PhoneVpnConfig{
		IssuerCert: string(subPEM),
		IssuerKey:  string(subKeyPEM),
		RootCACert: string(subPEM),
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "self-signed root CA")

	// 6. Signature mismatch between SubCA and another RootCA -> error
	otherRootPub, otherRootPriv, err := cert.GenerateSigningKeypair(cert.Curve_CURVE25519)
	require.NoError(t, err)
	otherRootTBS := &cert.TBSCertificate{
		Version:   cert.Version2,
		Name:      "other-root",
		Networks:  []netip.Prefix{netip.MustParsePrefix("10.99.0.0/16")},
		NotBefore: now.Add(-24 * time.Hour),
		NotAfter:  now.Add(365 * 24 * time.Hour),
		PublicKey: otherRootPub,
		IsCA:      true,
		Curve:     cert.Curve_CURVE25519,
	}
	otherRoot, err := otherRootTBS.Sign(nil, cert.Curve_CURVE25519, otherRootPriv)
	require.NoError(t, err)
	otherRootPEM, err := otherRoot.MarshalPEM()
	require.NoError(t, err)

	_, err = newPhoneIssuerFromConfig(PhoneVpnConfig{
		IssuerCert: string(subPEM),
		IssuerKey:  string(subKeyPEM),
		RootCACert: string(otherRootPEM),
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "signature does not match")

	// 7. Expired issuer cert -> error
	expSubPub, expSubPriv, err := cert.GenerateSigningKeypair(cert.Curve_CURVE25519)
	require.NoError(t, err)
	expSubTBS := &cert.TBSCertificate{
		Version:   cert.Version2,
		Name:      "expired-subca",
		Networks:  []netip.Prefix{netip.MustParsePrefix("10.99.0.160/27")},
		NotBefore: now.Add(-12 * time.Hour),
		NotAfter:  now.Add(-1 * time.Hour),
		PublicKey: expSubPub,
		IsCA:      true,
		Curve:     cert.Curve_CURVE25519,
	}
	expSub, err := expSubTBS.Sign(root, cert.Curve_CURVE25519, rootPriv)
	require.NoError(t, err)
	expSubPEM, err := expSub.MarshalPEM()
	require.NoError(t, err)
	expKeyPEM := cert.MarshalSigningPrivateKeyToPEM(cert.Curve_CURVE25519, expSubPriv)
	_, err = newPhoneIssuerFromConfig(PhoneVpnConfig{
		IssuerCert: string(expSubPEM),
		IssuerKey:  string(expKeyPEM),
		RootCACert: string(rootPEM),
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "expired")

	// 8. Valid inline PEM -> ok
	inlineIssuer, err := newPhoneIssuerFromConfig(PhoneVpnConfig{
		IssuerCert: string(subPEM),
		IssuerKey:  string(subKeyPEM),
		RootCACert: string(rootPEM),
	})
	require.NoError(t, err)
	require.NotNil(t, inlineIssuer)

	expectedFP, err := subCA.Fingerprint()
	require.NoError(t, err)
	assert.Equal(t, strings.ToLower(expectedFP), inlineIssuer.IssuerFingerprint())
	assert.Equal(t, "issuer-node-a", inlineIssuer.IssuerName())

	poolFromCert, err := inlineIssuer.PoolCIDR(PhoneVpnConfig{})
	require.NoError(t, err)
	assert.Equal(t, netip.MustParsePrefix("10.99.0.160/27"), poolFromCert)

	explicitPool := netip.MustParsePrefix("10.99.0.176/28")
	poolFromCfg, err := inlineIssuer.PoolCIDR(PhoneVpnConfig{PoolCIDR: explicitPool})
	require.NoError(t, err)
	assert.Equal(t, explicitPool, poolFromCfg)

	// 9. Valid file paths -> ok
	dir := t.TempDir()
	rootPath := filepath.Join(dir, "root.crt")
	subPath := filepath.Join(dir, "sub.crt")
	keyPath := filepath.Join(dir, "sub.key")
	require.NoError(t, os.WriteFile(rootPath, rootPEM, 0600))
	require.NoError(t, os.WriteFile(subPath, subPEM, 0600))
	require.NoError(t, os.WriteFile(keyPath, subKeyPEM, 0600))

	fileIssuer, err := newPhoneIssuerFromConfig(PhoneVpnConfig{
		IssuerCert: subPath,
		IssuerKey:  keyPath,
		RootCACert: rootPath,
	})
	require.NoError(t, err)
	require.NotNil(t, fileIssuer)
	assert.Equal(t, inlineIssuer.IssuerFingerprint(), fileIssuer.IssuerFingerprint())
	assert.Equal(t, inlineIssuer.IssuerName(), fileIssuer.IssuerName())
}

func TestPhoneIssuer_IssuePhoneEndToEnd(t *testing.T) {
	l := test.NewLogger()
	now := time.Now().UTC().Truncate(time.Second)

	root, rootPriv, subCA, subPriv, nodeCert, nodePriv, pool := makePhoneIssuerTestMaterials(t, cert.Curve_CURVE25519, now)

	rootPEM, err := root.MarshalPEM()
	require.NoError(t, err)
	subPEM, err := subCA.MarshalPEM()
	require.NoError(t, err)
	subKeyPEM := cert.MarshalSigningPrivateKeyToPEM(subCA.Curve(), subPriv)

	cs, err := newCertState(cert.Version2, nil, nodeCert, false, nodeCert.Curve(), nodePriv, "aes")
	require.NoError(t, err)
	pki := &PKI{l: l, dynamicBlocklist: cert.NewDynamicBlocklist()}
	pki.cs.Store(cs)
	pki.caPool.Store(pool)

	hm := newHostMap(l)
	lh := &LightHouse{
		addrMap: make(map[netip.Addr]*RemoteList),
		nodeMap: newNodeLinkMap(),
		l:       l,
	}

	// Build 12 lighthouses to verify the 10-lighthouse cap, endpoints, and cert name resolution.
	lhAddrs := make([]netip.Addr, 0, 12)
	staticList := make(map[netip.Addr]struct{}, 12)
	for i := 0; i < 12; i++ {
		vpnIP := netip.AddrFrom4([4]byte{10, 99, 0, byte(100 + i)})
		lhAddrs = append(lhAddrs, vpnIP)
		staticList[vpnIP] = struct{}{}

		rl := NewRemoteList([]netip.Addr{vpnIP}, nil)
		ep1 := netip.AddrPortFrom(netip.AddrFrom4([4]byte{198, 51, 100, byte(10 + i)}), 4242)
		ep2 := netip.AddrPortFrom(netip.MustParseAddr(fmt.Sprintf("2001:db8::%x", 10+i)), 4243)
		rl.LearnRemote(vpnIP, ep1)
		rl.LearnRemote(vpnIP, ep2)
		lh.addrMap[vpnIP] = rl

		if i < 5 {
			// Give first 5 lighthouses a HostMap peerCert name
			lhLeaf := signRootLeafCert(t, root, rootPriv, fmt.Sprintf("lh-%02d", i+1), vpnIP, []string{"lighthouses"}, now)
			cc, err := pool.VerifyCertificateChain(now, lhLeaf, nil)
			require.NoError(t, err)
			hm.Lock()
			hm.Hosts[vpnIP] = &HostInfo{
				vpnAddrs: []netip.Addr{vpnIP},
				ConnectionState: &ConnectionState{
					peerCert: cc,
				},
			}
			hm.Unlock()
		} else {
			// Give remaining lighthouses a nodeMap name
			lh.nodeMap.apply(vpnIP, 1, 0, nil, now)
			lh.nodeMap.setOriginName(vpnIP, fmt.Sprintf("lh-map-%02d", i+1))
		}
	}
	lh.lighthouses.Store(&lhAddrs)
	lh.staticList.Store(&staticList)

	// Populate exits across all 3 sources with overlaps:
	// 1. cfg.Exits: 10.99.2.20, 10.99.2.10
	// 2. nodeMap exit_nat: 10.99.2.10 ("exit-tokyo"), 10.99.2.5 ("exit-amsterdam")
	// 3. exitClient snapshot: 10.99.2.30, 10.99.2.20 (with hostMap name "exit-frankfurt")
	exitCfg1 := netip.MustParseAddr("10.99.2.20")
	exitCfg2 := netip.MustParseAddr("10.99.2.10")
	exitMap2 := netip.MustParseAddr("10.99.2.5")
	exitSnap1 := netip.MustParseAddr("10.99.2.30")

	lh.nodeMap.apply(exitCfg2, 1, linkFlagExitNat, nil, now)
	lh.nodeMap.setOriginName(exitCfg2, "exit-tokyo")
	lh.nodeMap.apply(exitMap2, 1, linkFlagExitNat, nil, now)
	lh.nodeMap.setOriginName(exitMap2, "exit-amsterdam")

	// Give 10.99.2.20 a name via HostMap
	ex20Cert := signRootLeafCert(t, root, rootPriv, "exit-frankfurt", exitCfg1, []string{"exits"}, now)
	ex20CC, err := pool.VerifyCertificateChain(now, ex20Cert, nil)
	require.NoError(t, err)
	hm.Lock()
	hm.Hosts[exitCfg1] = &HostInfo{
		vpnAddrs: []netip.Addr{exitCfg1},
		ConnectionState: &ConnectionState{
			peerCert: ex20CC,
		},
	}
	hm.Unlock()

	ec, err := newExitClient(exitClientOptions{
		Config: ExitClientConfig{
			DefaultEnabled: true,
			Exits:          []netip.Addr{exitSnap1, exitCfg1},
		},
		Logger:   l,
		Now:      func() time.Time { return now },
		MapNodes: lh.exitNatMapNodes,
	})
	require.NoError(t, err)

	statePath := filepath.Join(t.TempDir(), "phone_state.json")
	cfg := PhoneVpnConfig{
		Enabled:    true,
		StateFile:  statePath,
		IssuerCert: string(subPEM),
		IssuerKey:  string(subKeyPEM),
		RootCACert: string(rootPEM),
		DefaultTTL: 48 * time.Hour,
		Exits:      []netip.Addr{exitCfg1, exitCfg2},
	}

	issuer, err := newPhoneIssuerFromConfig(cfg)
	require.NoError(t, err)
	require.NotNil(t, issuer)

	ifce := &Interface{
		pki:           pki,
		hostMap:       hm,
		lightHouse:    lh,
		exitClient:    ec,
		myVpnNetworks: cs.myVpnNetworks,
		myVpnAddrs:    cs.myVpnAddrs,
		l:             l,
	}

	reg, err := newPhoneRegistry(l, cfg, ifce, lh)
	require.NoError(t, err)
	reg.nowFn = func() time.Time { return now }
	ifce.phoneRegistry = reg
	ifce.phoneIssuer = issuer
	lh.phoneRegistry = reg

	// Issue #1 with unsafe characters and custom TTL
	issued1, err := issuer.IssuePhone(ifce, "  alice<phone>\n01  ", 72*time.Hour)
	require.NoError(t, err)
	require.NotNil(t, issued1)

	assert.Equal(t, "alice-phone--01", issued1.Record.Name)
	assert.Equal(t, issuer.IssuerFingerprint(), issued1.Record.IssuerFingerprint)
	assert.Equal(t, "gateway-node-a", issued1.Record.IssuerName)
	assert.Equal(t, now.Unix(), issued1.Record.CreatedAt)
	assert.Equal(t, now.Add(72*time.Hour).Unix(), issued1.Record.ExpiresAt)
	assert.True(t, strings.HasPrefix(issued1.QRText, phoneProfileQRPrefix))

	// Verify PNG data URL
	const pngPrefix = "data:image/png;base64,"
	require.True(t, strings.HasPrefix(issued1.QRPngDataURL, pngPrefix))
	pngRaw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(issued1.QRPngDataURL, pngPrefix))
	require.NoError(t, err)
	require.True(t, len(pngRaw) > 8)
	assert.Equal(t, []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n'}, pngRaw[:8])
	pngCfg, err := png.DecodeConfig(bytes.NewReader(pngRaw))
	require.NoError(t, err)
	assert.Equal(t, pngCfg.Width, pngCfg.Height)
	assert.GreaterOrEqual(t, pngCfg.Width, 500)
	assert.Zero(t, pngCfg.Width%6, "issued QR PNG dimensions should be an exact 6x module multiple")

	// Decode QR and inspect profile
	decoded1, err := DecodePhoneProfileQR(issued1.QRText)
	require.NoError(t, err)
	assert.Equal(t, "alice-phone--01", decoded1.Name)
	assert.Equal(t, 16, decoded1.VpnPrefix.Bits())
	assert.Equal(t, issued1.Record.IP, decoded1.VpnPrefix.Addr().String())
	assert.Equal(t, subCA.Curve(), decoded1.Curve)

	// Verify 2-level phone cert against CAPool
	phoneCert1, err := cert.UnmarshalCertificate(decoded1.PhoneCertVersion, decoded1.PhoneCert)
	require.NoError(t, err)
	parsedIssuer1, err := cert.UnmarshalCertificate(decoded1.IssuerCertVersion, decoded1.IssuerCert)
	require.NoError(t, err)
	cc1, err := pool.VerifyCertificateChain(now, phoneCert1, parsedIssuer1)
	require.NoError(t, err)
	assert.Equal(t, issued1.Record.Fingerprint, cc1.Fingerprint)
	assert.Equal(t, subCA.Groups(), phoneCert1.Groups())

	// Verify 10-lighthouse cap, endpoints, names, and relays
	require.Len(t, decoded1.Lighthouses, 10)
	require.Len(t, decoded1.Relays, 10)
	for i, gotLH := range decoded1.Lighthouses {
		expectedIP := netip.AddrFrom4([4]byte{10, 99, 0, byte(100 + i)})
		assert.Equal(t, expectedIP, gotLH.VpnIP)
		assert.Equal(t, expectedIP, decoded1.Relays[i])
		assert.Len(t, gotLH.Endpoints, 2)
		if i < 5 {
			assert.Equal(t, fmt.Sprintf("lh-%02d", i+1), gotLH.Name)
		} else {
			assert.Equal(t, fmt.Sprintf("lh-map-%02d", i+1), gotLH.Name)
		}
	}

	// Verify deduplicated and sorted exits with names
	require.Equal(t, []PhoneProfileExit{
		{VpnIP: exitMap2, Name: "exit-amsterdam"},
		{VpnIP: exitCfg2, Name: "exit-tokyo"},
		{VpnIP: exitCfg1, Name: "exit-frankfurt"},
		{VpnIP: exitSnap1, Name: ""},
	}, decoded1.Exits)

	// Verify PhoneRegistry persisted the record
	views := reg.ListPhones()
	require.Len(t, views, 1)
	assert.Equal(t, issued1.Record.Fingerprint, views[0].Fingerprint)
	assert.Equal(t, issued1.Record.IP, views[0].IP)
	assert.True(t, views[0].Active)

	// Render YAML config and verify it parses cleanly with Nebula config/PKI parsers
	yamlStr, err := RenderPhoneProfileConfigYAML(decoded1, PhoneConfigOptions{
		StateDir:    t.TempDir(),
		TunDisabled: true,
	})
	require.NoError(t, err)
	c := config.NewC(l)
	require.NoError(t, c.LoadString(yamlStr))
	phonePKI, err := NewPKIFromConfig(l, c)
	require.NoError(t, err)
	assert.Equal(t, "alice-phone--01", phonePKI.getCertState().GetDefaultCertificate().Name())
	ecCfg, err := parseExitClientConfig(c)
	require.NoError(t, err)
	assert.Len(t, ecCfg.Exits, 4)

	// Issue #2 with empty name & TTL exceeding issuer NotAfter -> distinct IP, default name, clamped NotAfter
	issued2, err := issuer.IssuePhone(ifce, "   ", 1000*24*time.Hour)
	require.NoError(t, err)
	assert.NotEqual(t, issued1.Record.IP, issued2.Record.IP)
	ip2 := netip.MustParseAddr(issued2.Record.IP)
	ip2Bytes := ip2.As4()
	assert.Equal(t, fmt.Sprintf("phone-%d", ip2Bytes[3]), issued2.Record.Name)
	assert.Equal(t, subCA.NotAfter().Unix(), issued2.Record.ExpiresAt)
	assert.Len(t, reg.ListPhones(), 2)

	// Issue #3 with >48 rune name and default TTL (ttl == 0)
	longName := strings.Repeat("я", 60)
	issued3, err := issuer.IssuePhone(ifce, longName, 0)
	require.NoError(t, err)
	assert.Len(t, []rune(issued3.Record.Name), phoneMaxDisplayNameRunes)
	assert.Equal(t, now.Add(cfg.DefaultTTL).Unix(), issued3.Record.ExpiresAt)
	assert.NotEqual(t, issued1.Record.IP, issued3.Record.IP)
	assert.NotEqual(t, issued2.Record.IP, issued3.Record.IP)

	// Issue #4 with 48-rune Cyrillic + unsafe chars (&<>"') + QR roundtrip
	mixedRaw := strings.Repeat("б", 40) + "&<>\"'abcde"
	issued4, err := issuer.IssuePhone(ifce, mixedRaw, 0)
	require.NoError(t, err)
	wantMixed := strings.Repeat("б", 40) + "-----abc"
	assert.Equal(t, wantMixed, issued4.Record.Name)
	assert.Len(t, []rune(issued4.Record.Name), phoneMaxDisplayNameRunes)
	prof4, err := DecodePhoneProfileQR(issued4.QRText)
	require.NoError(t, err)
	assert.Equal(t, wantMixed, prof4.Name)
}

func TestPhoneIssuer_IssuePhoneErrorsAndMainConfigTest(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	root, _, subCA, subPriv, _, _, _ := makePhoneIssuerTestMaterials(t, cert.Curve_CURVE25519, now)
	rootPEM, err := root.MarshalPEM()
	require.NoError(t, err)
	subPEM, err := subCA.MarshalPEM()
	require.NoError(t, err)
	subKeyPEM := cert.MarshalSigningPrivateKeyToPEM(subCA.Curve(), subPriv)

	issuer, err := newPhoneIssuerFromConfig(PhoneVpnConfig{
		IssuerCert: string(subPEM),
		IssuerKey:  string(subKeyPEM),
		RootCACert: string(rootPEM),
	})
	require.NoError(t, err)

	// Nil receiver / nil interface / nil registry errors
	var nilIssuer *PhoneIssuer
	_, err = nilIssuer.IssuePhone(&Interface{}, "a", time.Hour)
	require.Error(t, err)
	_, err = issuer.IssuePhone(nil, "a", time.Hour)
	require.Error(t, err)
	_, err = issuer.IssuePhone(&Interface{}, "a", time.Hour)
	require.Error(t, err)

	// Expired at issue time
	l := test.NewLogger()
	reg, err := newPhoneRegistry(l, PhoneVpnConfig{Enabled: true}, &Interface{}, nil)
	require.NoError(t, err)
	reg.nowFn = func() time.Time { return subCA.NotAfter().Add(time.Minute) }
	_, err = issuer.IssuePhone(&Interface{phoneRegistry: reg, l: l}, "expired-now", time.Hour)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "expired")

	// Main configTest validates phone_vpn issuer config before returning
	caCertPEM, err := root.MarshalPEM()
	require.NoError(t, err)
	_, _, _, _, nodeCert, nodePriv, _ := makePhoneIssuerTestMaterials(t, cert.Curve_CURVE25519, now)
	nodeCertPEM, err := nodeCert.MarshalPEM()
	require.NoError(t, err)
	nodeKeyPEM := cert.MarshalPrivateKeyToPEM(nodeCert.Curve(), nodePriv)

	c := config.NewC(l)
	require.NoError(t, c.LoadString(fmt.Sprintf(`
pki:
  ca: %q
  cert: %q
  key: %q
listen:
  host: 127.0.0.1
  port: 0
tun:
  disabled: true
phone_vpn:
  enabled: true
  issuer_cert: %q
`, string(caCertPEM), string(nodeCertPEM), string(nodeKeyPEM), string(subPEM))))

	_, err = Main(c, true, "test", l, nil)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "phone_vpn issuer")
}

func TestPhoneIssuer_RevokeAllThenImmediateReissue(t *testing.T) {
	l := test.NewLogger()
	now := time.Now().UTC().Truncate(time.Second)

	root, _, subCA, subPriv, nodeCert, nodePriv, pool := makePhoneIssuerTestMaterials(t, cert.Curve_CURVE25519, now)
	db := cert.NewDynamicBlocklist()
	pool.SetDynamicBlocklist(db)

	cs, err := newCertState(cert.Version2, nil, nodeCert, false, nodeCert.Curve(), nodePriv, "aes")
	require.NoError(t, err)
	pki := &PKI{l: l, dynamicBlocklist: db}
	pki.cs.Store(cs)
	pki.caPool.Store(pool)

	rootPEM, err := root.MarshalPEM()
	require.NoError(t, err)
	subPEM, err := subCA.MarshalPEM()
	require.NoError(t, err)
	subKeyPEM := cert.MarshalSigningPrivateKeyToPEM(subCA.Curve(), subPriv)

	cfg := PhoneVpnConfig{
		Enabled:    true,
		IssuerCert: string(subPEM),
		IssuerKey:  string(subKeyPEM),
		RootCACert: string(rootPEM),
		PoolCIDR:   netip.MustParsePrefix("10.99.0.160/27"),
		DefaultTTL: 24 * time.Hour,
	}
	issuer, err := newPhoneIssuerFromConfig(cfg)
	require.NoError(t, err)

	ifce := &Interface{
		pki:           pki,
		myVpnAddrs:    []netip.Addr{netip.MustParseAddr("10.99.0.10")},
		myVpnNetworks: []netip.Prefix{netip.MustParsePrefix("10.99.0.0/16")},
		l:             l,
	}
	reg, err := newPhoneRegistry(l, cfg, ifce, nil)
	require.NoError(t, err)
	reg.nowFn = func() time.Time { return now }
	ifce.phoneRegistry = reg

	// Revoke all phones at T=now, then IMMEDIATELY re-issue a new phone at T=now.
	require.NoError(t, reg.RevokeAll("admin"))
	revokeAll := reg.RevokeAllBefore()
	require.Equal(t, now.Unix(), revokeAll)

	issued, err := issuer.IssuePhone(ifce, "post-kill-phone", 24*time.Hour)
	require.NoError(t, err)
	require.NotNil(t, issued)

	prof, err := DecodePhoneProfileQR(issued.QRText)
	require.NoError(t, err)
	phoneCert, err := cert.UnmarshalCertificate(prof.PhoneCertVersion, prof.PhoneCert)
	require.NoError(t, err)

	// NotBefore must be strictly greater than RevokeAllBefore (RevokeAllBefore+1).
	assert.Equal(t, revokeAll+1, phoneCert.NotBefore().Unix())
	assert.Greater(t, issued.Record.CreatedAt, revokeAll)

	// ListPhones must report the newly issued phone as Active (not Revoked).
	views := reg.ListPhones()
	require.Len(t, views, 1)
	assert.True(t, views[0].Active)
	assert.False(t, views[0].Revoked)

	// VerifyCertificateChain at NotBefore (1s after RevokeAll) and IsRevokedCert both accept it.
	verified, err := pool.VerifyCertificateChain(phoneCert.NotBefore(), phoneCert, subCA)
	require.NoError(t, err)
	assert.False(t, reg.IsRevokedCert(verified))

	// Also verify issuing 5 seconds after RevokeAll produces a cert already valid at now.
	now5 := now.Add(5 * time.Second)
	reg.nowFn = func() time.Time { return now5 }
	issued2, err := issuer.IssuePhone(ifce, "post-kill-phone-5s", 24*time.Hour)
	require.NoError(t, err)
	prof2, err := DecodePhoneProfileQR(issued2.QRText)
	require.NoError(t, err)
	phoneCert2, err := cert.UnmarshalCertificate(prof2.PhoneCertVersion, prof2.PhoneCert)
	require.NoError(t, err)
	verified2, err := pool.VerifyCertificateChain(now5, phoneCert2, subCA)
	require.NoError(t, err)
	assert.False(t, reg.IsRevokedCert(verified2))
}

func TestPhoneIssuer_ConcurrentIssueDistinctIPs(t *testing.T) {
	l := test.NewLogger()
	now := time.Now().UTC().Truncate(time.Second)

	root, _, subCA, subPriv, nodeCert, nodePriv, pool := makePhoneIssuerTestMaterials(t, cert.Curve_CURVE25519, now)
	cs, err := newCertState(cert.Version2, nil, nodeCert, false, nodeCert.Curve(), nodePriv, "aes")
	require.NoError(t, err)
	pki := &PKI{l: l, dynamicBlocklist: cert.NewDynamicBlocklist()}
	pki.cs.Store(cs)
	pki.caPool.Store(pool)

	rootPEM, err := root.MarshalPEM()
	require.NoError(t, err)
	subPEM, err := subCA.MarshalPEM()
	require.NoError(t, err)
	subKeyPEM := cert.MarshalSigningPrivateKeyToPEM(subCA.Curve(), subPriv)

	cfg := PhoneVpnConfig{
		Enabled:    true,
		IssuerCert: string(subPEM),
		IssuerKey:  string(subKeyPEM),
		RootCACert: string(rootPEM),
		PoolCIDR:   netip.MustParsePrefix("10.99.0.160/27"),
		DefaultTTL: 24 * time.Hour,
	}
	issuer, err := newPhoneIssuerFromConfig(cfg)
	require.NoError(t, err)

	ifce := &Interface{
		pki:           pki,
		myVpnAddrs:    []netip.Addr{netip.MustParseAddr("10.99.0.10")},
		myVpnNetworks: []netip.Prefix{netip.MustParsePrefix("10.99.0.0/16")},
		l:             l,
	}
	reg, err := newPhoneRegistry(l, cfg, ifce, nil)
	require.NoError(t, err)
	reg.nowFn = func() time.Time { return now }
	ifce.phoneRegistry = reg

	const n = 16
	results := make([]*IssuedPhone, n)
	errs := make([]error, n)
	var wg sync.WaitGroup
	wg.Add(n)
	for i := 0; i < n; i++ {
		go func(idx int) {
			defer wg.Done()
			results[idx], errs[idx] = issuer.IssuePhone(ifce, fmt.Sprintf("concurrent-%02d", idx), 24*time.Hour)
		}(i)
	}
	wg.Wait()

	ips := make(map[string]struct{}, n)
	fps := make(map[string]struct{}, n)
	for i := 0; i < n; i++ {
		require.NoError(t, errs[i], "goroutine %d failed", i)
		require.NotNil(t, results[i])
		ips[results[i].Record.IP] = struct{}{}
		fps[results[i].Record.Fingerprint] = struct{}{}
	}
	assert.Len(t, ips, n, "concurrent IssuePhone must allocate distinct IPs")
	assert.Len(t, fps, n, "concurrent IssuePhone must produce distinct fingerprints")
}

func TestPhoneIssuer_RejectsPoolOutsideIssuerNetworks(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	root, _, subCA, subPriv, _, _, _ := makePhoneIssuerTestMaterials(t, cert.Curve_CURVE25519, now)

	rootPEM, err := root.MarshalPEM()
	require.NoError(t, err)
	subPEM, err := subCA.MarshalPEM()
	require.NoError(t, err)
	subKeyPEM := cert.MarshalSigningPrivateKeyToPEM(subCA.Curve(), subPriv)

	// subCA networks = 10.99.0.160/27; pool 10.99.0.128/27 is outside it.
	_, err = newPhoneIssuerFromConfig(PhoneVpnConfig{
		IssuerCert: string(subPEM),
		IssuerKey:  string(subKeyPEM),
		RootCACert: string(rootPEM),
		PoolCIDR:   netip.MustParsePrefix("10.99.0.128/27"),
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "outside issuer certificate networks")

	// Wider pool 10.99.0.0/24 is also rejected.
	issuer, err := newPhoneIssuerFromConfig(PhoneVpnConfig{
		IssuerCert: string(subPEM),
		IssuerKey:  string(subKeyPEM),
		RootCACert: string(rootPEM),
	})
	require.NoError(t, err)
	_, err = issuer.PoolCIDR(PhoneVpnConfig{PoolCIDR: netip.MustParsePrefix("10.99.0.0/24")})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "outside issuer certificate networks")
}

func TestPhoneIssuer_PeerCACertConfigAndIssueWiring(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	root, _, subCA, subPriv, _, _, _ := makePhoneIssuerTestMaterials(t, cert.Curve_CURVE25519, now)

	rootPEM, err := root.MarshalPEM()
	require.NoError(t, err)
	subPEM, err := subCA.MarshalPEM()
	require.NoError(t, err)
	subKeyPEM := cert.MarshalSigningPrivateKeyToPEM(subCA.Curve(), subPriv)

	mainPub, mainPriv, err := cert.GenerateSigningKeypair(cert.Curve_CURVE25519)
	require.NoError(t, err)
	mainCA, err := (&cert.TBSCertificate{
		Version: cert.Version2, Name: "fleet-main-ca",
		Networks:  []netip.Prefix{netip.MustParsePrefix("10.99.0.0/16")},
		NotBefore: now.Add(-24 * time.Hour), NotAfter: now.Add(3650 * 24 * time.Hour),
		PublicKey: mainPub, IsCA: true, Curve: cert.Curve_CURVE25519,
	}).Sign(nil, cert.Curve_CURVE25519, mainPriv)
	require.NoError(t, err)
	mainCAPEM, err := mainCA.MarshalPEM()
	require.NoError(t, err)

	peerPath := filepath.Join(t.TempDir(), "peer_ca.crt")
	require.NoError(t, os.WriteFile(peerPath, mainCAPEM, 0600))

	yamlCfg := fmt.Sprintf(`
phone_vpn:
  enabled: true
  issuer_cert: %q
  issuer_key: %q
  root_ca_cert: %q
  peer_ca_cert: %q
`, string(subPEM), string(subKeyPEM), string(rootPEM), peerPath)

	c := config.NewC(test.NewLogger())
	require.NoError(t, c.LoadString(yamlCfg))
	parsedCfg, err := parsePhoneVpnConfig(c)
	require.NoError(t, err)
	assert.Equal(t, peerPath, parsedCfg.PeerCACertPEM)

	issuer, err := newPhoneIssuerFromConfig(parsedCfg)
	require.NoError(t, err)
	require.NotNil(t, issuer)
	assert.Equal(t, string(mainCAPEM), issuer.peerCACertPEM)

	l := test.NewLogger()
	ifce := &Interface{l: l}
	reg, err := newPhoneRegistry(l, parsedCfg, ifce, nil)
	require.NoError(t, err)
	reg.nowFn = func() time.Time { return now }
	ifce.phoneRegistry = reg

	issued, err := issuer.IssuePhone(ifce, "pixel-9", 24*time.Hour)
	require.NoError(t, err)
	prof, err := DecodePhoneProfileQR(issued.QRText)
	require.NoError(t, err)
	assert.Equal(t, string(mainCAPEM), prof.PeerCACertPEM)

	// Invalid peer_ca_cert rejected
	badCfg := parsedCfg
	badCfg.PeerCACertPEM = "not-a-valid-pem"
	_, err = newPhoneIssuerFromConfig(badCfg)
	require.Error(t, err)
}

func TestPhoneIssuer_ReissuePhone(t *testing.T) {
	l := test.NewLogger()
	curTime := time.Now().UTC().Truncate(time.Second)

	root, _, subCA, subPriv, nodeCert, nodePriv, pool := makePhoneIssuerTestMaterials(t, cert.Curve_CURVE25519, curTime)
	rootPEM, err := root.MarshalPEM()
	require.NoError(t, err)
	subPEM, err := subCA.MarshalPEM()
	require.NoError(t, err)
	subKeyPEM := cert.MarshalSigningPrivateKeyToPEM(subCA.Curve(), subPriv)

	cs, err := newCertState(cert.Version2, nil, nodeCert, false, nodeCert.Curve(), nodePriv, "aes")
	require.NoError(t, err)
	pki := &PKI{l: l, dynamicBlocklist: cert.NewDynamicBlocklist()}
	pki.cs.Store(cs)
	pki.caPool.Store(pool)

	cfg := PhoneVpnConfig{
		Enabled:    true,
		StateFile:  filepath.Join(t.TempDir(), "phone_state.json"),
		PoolCIDR:   netip.MustParsePrefix("10.99.0.160/27"),
		IssuerCert: string(subPEM),
		IssuerKey:  string(subKeyPEM),
		RootCACert: string(rootPEM),
		DefaultTTL: 24 * time.Hour,
	}
	issuer, err := newPhoneIssuerFromConfig(cfg)
	require.NoError(t, err)

	ifce := &Interface{
		pki:           pki,
		myVpnNetworks: cs.myVpnNetworks,
		myVpnAddrs:    cs.myVpnAddrs,
		l:             l,
	}
	reg, err := newPhoneRegistry(l, cfg, ifce, nil)
	require.NoError(t, err)
	reg.nowFn = func() time.Time { return curTime }
	ifce.phoneRegistry = reg
	ifce.phoneIssuer = issuer

	// 1. Issue initial phone
	orig, err := issuer.IssuePhone(ifce, "Pixel 9", 24*time.Hour)
	require.NoError(t, err)
	origProf, err := DecodePhoneProfileQR(orig.QRText)
	require.NoError(t, err)
	origCert, err := cert.UnmarshalCertificate(origProf.PhoneCertVersion, origProf.PhoneCert)
	require.NoError(t, err)
	origIssuerCert, err := cert.UnmarshalCertificate(origProf.IssuerCertVersion, origProf.IssuerCert)
	require.NoError(t, err)
	origCC, err := pool.VerifyCertificateChain(curTime, origCert, origIssuerCert)
	require.NoError(t, err)
	assert.False(t, reg.IsRevokedCert(origCC))

	// 2. Reissue active phone -> preserves exact IP & Name, revokes old cert, issues valid new cert & PNG
	curTime = curTime.Add(time.Hour)
	reissued, err := issuer.ReissuePhone(ifce, strings.ToUpper(orig.Record.Fingerprint), 48*time.Hour, "panel-admin")
	require.NoError(t, err)
	assert.Equal(t, orig.Record.IP, reissued.Record.IP)
	assert.Equal(t, orig.Record.Name, reissued.Record.Name)
	assert.NotEqual(t, orig.Record.Fingerprint, reissued.Record.Fingerprint)
	assert.Equal(t, curTime.Add(48*time.Hour).Unix(), reissued.Record.ExpiresAt)

	const pngPrefix = "data:image/png;base64,"
	require.True(t, strings.HasPrefix(reissued.QRPngDataURL, pngPrefix))
	pngRaw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(reissued.QRPngDataURL, pngPrefix))
	require.NoError(t, err)
	pngCfg, err := png.DecodeConfig(bytes.NewReader(pngRaw))
	require.NoError(t, err)
	assert.Equal(t, pngCfg.Width, pngCfg.Height)
	assert.Zero(t, pngCfg.Width%6)

	newProf, err := DecodePhoneProfileQR(reissued.QRText)
	require.NoError(t, err)
	assert.Equal(t, orig.Record.Name, newProf.Name)
	assert.Equal(t, orig.Record.IP, newProf.VpnPrefix.Addr().String())
	assert.NotEqual(t, origProf.PhoneKey, newProf.PhoneKey)

	newCert, err := cert.UnmarshalCertificate(newProf.PhoneCertVersion, newProf.PhoneCert)
	require.NoError(t, err)
	newCC, err := pool.VerifyCertificateChain(curTime, newCert, origIssuerCert)
	require.NoError(t, err)
	assert.True(t, reg.IsRevokedCert(origCC), "old certificate must be revoked after reissue")
	assert.False(t, reg.IsRevokedCert(newCC), "new certificate must not be revoked")
	assert.Equal(t, orig.Record.Name, reg.DisplayNameForIP(netip.MustParseAddr(reissued.Record.IP)))

	// 3. Reissuing the already-revoked old fingerprint fails with ErrPhoneRevoked
	_, err = issuer.ReissuePhone(ifce, orig.Record.Fingerprint, 0, "panel-admin")
	require.ErrorIs(t, err, ErrPhoneRevoked)

	// 4. Unknown fingerprint fails with ErrPhoneNotFound
	_, err = issuer.ReissuePhone(ifce, strings.Repeat("a", 64), 0, "panel-admin")
	require.ErrorIs(t, err, ErrPhoneNotFound)

	// 5. Expired phone fails with ErrPhoneExpired
	curTime = curTime.Add(48 * time.Hour)
	_, err = issuer.ReissuePhone(ifce, reissued.Record.Fingerprint, 0, "panel-admin")
	require.ErrorIs(t, err, ErrPhoneExpired)
}
