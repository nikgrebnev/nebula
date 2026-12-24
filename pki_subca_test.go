package nebula

import (
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/slackhq/nebula/cert"
	"github.com/slackhq/nebula/config"
	"github.com/slackhq/nebula/handshake"
	"github.com/slackhq/nebula/header"
	"github.com/slackhq/nebula/overlay"
	"github.com/slackhq/nebula/test"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func makePKISubCAChain(t *testing.T, v cert.Version) (rootPEM, subCAPEM, leafPEM, leafKeyPEM []byte, subCA, leaf cert.Certificate) {
	t.Helper()
	now := time.Now().Round(time.Second)

	rootPub, rootPriv, err := cert.GenerateSigningKeypair(cert.Curve_CURVE25519)
	require.NoError(t, err)
	root, err := (&cert.TBSCertificate{
		Version:   v,
		Name:      "root-ca",
		Networks:  []netip.Prefix{netip.MustParsePrefix("192.168.100.0/24")},
		Groups:    []string{"phones"},
		NotBefore: now.Add(-time.Hour),
		NotAfter:  now.Add(24 * time.Hour),
		PublicKey: rootPub,
		IsCA:      true,
		Curve:     cert.Curve_CURVE25519,
	}).Sign(nil, cert.Curve_CURVE25519, rootPriv)
	require.NoError(t, err)

	subPub, subPriv, err := cert.GenerateSigningKeypair(cert.Curve_CURVE25519)
	require.NoError(t, err)
	subCA, err = (&cert.TBSCertificate{
		Version:   v,
		Name:      "phone-subca",
		Networks:  []netip.Prefix{netip.MustParsePrefix("192.168.100.160/27")},
		Groups:    []string{"phones"},
		NotBefore: now.Add(-30 * time.Minute),
		NotAfter:  now.Add(12 * time.Hour),
		PublicKey: subPub,
		IsCA:      true,
		Curve:     cert.Curve_CURVE25519,
	}).Sign(root, cert.Curve_CURVE25519, rootPriv)
	require.NoError(t, err)

	leafPub, leafPriv, err := cert.GenerateKeypair(cert.Curve_CURVE25519)
	require.NoError(t, err)
	leaf, err = (&cert.TBSCertificate{
		Version:   v,
		Name:      "phone-1",
		Networks:  []netip.Prefix{netip.MustParsePrefix("192.168.100.165/24")},
		Groups:    []string{"phones"},
		NotBefore: now.Add(-10 * time.Minute),
		NotAfter:  now.Add(6 * time.Hour),
		PublicKey: leafPub,
		IsCA:      false,
		Curve:     cert.Curve_CURVE25519,
	}).Sign(subCA, cert.Curve_CURVE25519, subPriv)
	require.NoError(t, err)

	rootPEM, err = root.MarshalPEM()
	require.NoError(t, err)
	subCAPEM, err = subCA.MarshalPEM()
	require.NoError(t, err)
	leafPEM, err = leaf.MarshalPEM()
	require.NoError(t, err)
	leafKeyPEM = cert.MarshalPrivateKeyToPEM(cert.Curve_CURVE25519, leafPriv)
	return rootPEM, subCAPEM, leafPEM, leafKeyPEM, subCA, leaf
}

func TestPKI_DynamicBlocklistSurvivesReload(t *testing.T) {
	rootPEM, _, leafPEM, leafKeyPEM, subCA, leaf := makePKISubCAChain(t, cert.Version2)
	leafFp, err := leaf.Fingerprint()
	require.NoError(t, err)

	subCAPEM, err := subCA.MarshalPEM()
	require.NoError(t, err)
	bundlePEM := append(append([]byte{}, leafPEM...), subCAPEM...)

	cfg := fmt.Sprintf("pki:\n  ca: %q\n  cert: %q\n  key: %q\n", rootPEM, bundlePEM, leafKeyPEM)
	c := config.NewC(test.NewLogger())
	require.NoError(t, c.LoadString(cfg))

	p, err := NewPKIFromConfig(test.NewLogger(), c)
	require.NoError(t, err)
	require.NotNil(t, p.DynamicBlocklist())

	// Add dynamic revocation
	p.DynamicBlocklist().Add(leafFp)
	assert.True(t, p.GetCAPool().IsBlocklisted(leafFp))
	_, err = p.GetCAPool().VerifyCertificateChain(time.Now(), leaf, subCA)
	require.ErrorIs(t, err, cert.ErrBlockListed)

	// SIGHUP-style config reload swaps CAPool; dynamic revocation MUST survive
	res := c.ReloadConfigString(cfg)
	require.NoError(t, res.Err)
	assert.False(t, res.Failed)
	assert.True(t, p.GetCAPool().IsBlocklisted(leafFp))
	_, err = p.GetCAPool().VerifyCertificateChain(time.Now(), leaf, subCA)
	require.ErrorIs(t, err, cert.ErrBlockListed)
}

func TestPKI_LoadIssuerCertAndTwoPEMBundle(t *testing.T) {
	for _, v := range []cert.Version{cert.Version1, cert.Version2} {
		t.Run(fmt.Sprintf("v%d", v), func(t *testing.T) {
			rootPEM, subCAPEM, leafPEM, leafKeyPEM, subCA, leaf := makePKISubCAChain(t, v)
			subCAFp, err := subCA.Fingerprint()
			require.NoError(t, err)

			// (a) Separate pki.issuer_cert (inline PEM)
			cfgInline := fmt.Sprintf("pki:\n  ca: %q\n  cert: %q\n  issuer_cert: %q\n  key: %q\n", rootPEM, leafPEM, subCAPEM, leafKeyPEM)
			c1 := config.NewC(test.NewLogger())
			require.NoError(t, c1.LoadString(cfgInline))
			p1, err := NewPKIFromConfig(test.NewLogger(), c1)
			require.NoError(t, err)
			cred1 := p1.getCertState().GetCredential(v)
			require.NotNil(t, cred1)
			require.NotNil(t, cred1.IssuerCert)
			gotFp, err := cred1.IssuerCert.Fingerprint()
			require.NoError(t, err)
			assert.Equal(t, subCAFp, gotFp)
			assert.NotEmpty(t, cred1.IssuerBytes)

			// (a2) Separate pki.issuer_cert (file path)
			dir := t.TempDir()
			issuerPath := filepath.Join(dir, "subca.crt")
			require.NoError(t, os.WriteFile(issuerPath, subCAPEM, 0600))
			cfgFile := fmt.Sprintf("pki:\n  ca: %q\n  cert: %q\n  issuer_cert: %q\n  key: %q\n", rootPEM, leafPEM, issuerPath, leafKeyPEM)
			c2 := config.NewC(test.NewLogger())
			require.NoError(t, c2.LoadString(cfgFile))
			p2, err := NewPKIFromConfig(test.NewLogger(), c2)
			require.NoError(t, err)
			cred2 := p2.getCertState().GetCredential(v)
			require.NotNil(t, cred2)
			require.NotNil(t, cred2.IssuerCert)

			// (b) 2-PEM bundle inside pki.cert ([leaf, subCA])
			bundlePEM := append(append([]byte{}, leafPEM...), subCAPEM...)
			cfgBundle := fmt.Sprintf("pki:\n  ca: %q\n  cert: %q\n  key: %q\n", rootPEM, bundlePEM, leafKeyPEM)
			c3 := config.NewC(test.NewLogger())
			require.NoError(t, c3.LoadString(cfgBundle))
			p3, err := NewPKIFromConfig(test.NewLogger(), c3)
			require.NoError(t, err)
			cred3 := p3.getCertState().GetCredential(v)
			require.NotNil(t, cred3)
			require.NotNil(t, cred3.IssuerCert)
			assert.Equal(t, leaf.Name(), cred3.Cert.Name())

			// Mismatched issuer_cert must be rejected
			_, otherSubCAPEM, _, _, _, _ := makePKISubCAChain(t, v)
			cfgBad := fmt.Sprintf("pki:\n  ca: %q\n  cert: %q\n  issuer_cert: %q\n  key: %q\n", rootPEM, leafPEM, otherSubCAPEM, leafKeyPEM)
			cBad := config.NewC(test.NewLogger())
			require.NoError(t, cBad.LoadString(cfgBad))
			_, err = NewPKIFromConfig(test.NewLogger(), cBad)
			require.Error(t, err)
			assert.Contains(t, err.Error(), "issuer certificate fingerprint does not match")

			// Root CA placed in pki.issuer_cert must be rejected
			cfgRootAsIssuer := fmt.Sprintf("pki:\n  ca: %q\n  cert: %q\n  issuer_cert: %q\n  key: %q\n", rootPEM, leafPEM, rootPEM, leafKeyPEM)
			cRoot := config.NewC(test.NewLogger())
			require.NoError(t, cRoot.LoadString(cfgRootAsIssuer))
			_, err = NewPKIFromConfig(test.NewLogger(), cRoot)
			require.Error(t, err)
		})
	}
}

func pkiToCredential(t *testing.T, p *PKI) func(cert.Version) *handshake.Credential {
	t.Helper()
	cs := p.getCertState()
	return func(v cert.Version) *handshake.Credential {
		return cs.GetCredential(v)
	}
}

func pkiToVerifier(p *PKI) handshake.CertVerifier {
	pool := p.GetCAPool()
	return func(c cert.Certificate, issuer cert.Certificate) (*cert.CachedCertificate, error) {
		return pool.VerifyCertificateChain(time.Now(), c, issuer)
	}
}

func runTwoPeerIXHandshake(
	t *testing.T,
	initPKI *PKI,
	respPKI *PKI,
) (*handshake.Result, *handshake.Result, error) {
	t.Helper()
	initM, err := handshake.NewMachine(
		cert.Version2, pkiToCredential(t, initPKI), pkiToVerifier(initPKI),
		func() (uint32, error) { return 101, nil }, true, header.HandshakeIXPSK0,
	)
	require.NoError(t, err)
	respM, err := handshake.NewMachine(
		cert.Version2, pkiToCredential(t, respPKI), pkiToVerifier(respPKI),
		func() (uint32, error) { return 202, nil }, false, header.HandshakeIXPSK0,
	)
	require.NoError(t, err)

	msg1, err := initM.Initiate(nil)
	require.NoError(t, err)

	msg2, respRes, err := respM.ProcessPacket(nil, msg1)
	if err != nil {
		return nil, nil, err
	}
	require.NotNil(t, respRes)

	_, initRes, err := initM.ProcessPacket(nil, msg2)
	if err != nil {
		return nil, nil, err
	}
	require.NotNil(t, initRes)

	return initRes, respRes, nil
}

func TestPKI_TwoCAHandshakeAndRejection(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)

	// 1. MainCA signs ExitCert and InternalCert.
	mainPub, mainPriv, err := cert.GenerateSigningKeypair(cert.Curve_CURVE25519)
	require.NoError(t, err)
	mainCA, err := (&cert.TBSCertificate{
		Version: cert.Version2, Name: "main-ca",
		Networks:  []netip.Prefix{netip.MustParsePrefix("10.99.0.0/24")},
		Groups:    []string{"servers", "exit", "internal"},
		NotBefore: now.Add(-24 * time.Hour), NotAfter: now.Add(3650 * 24 * time.Hour),
		PublicKey: mainPub, IsCA: true, Curve: cert.Curve_CURVE25519,
	}).Sign(nil, cert.Curve_CURVE25519, mainPriv)
	require.NoError(t, err)
	mainCAPEM, err := mainCA.MarshalPEM()
	require.NoError(t, err)

	exitPub, exitPriv, err := cert.GenerateKeypair(cert.Curve_CURVE25519)
	require.NoError(t, err)
	exitCert, err := (&cert.TBSCertificate{
		Version: cert.Version2, Name: "exit-node-1",
		Networks:  []netip.Prefix{netip.MustParsePrefix("10.99.0.10/24")},
		Groups:    []string{"exit"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(90 * 24 * time.Hour),
		PublicKey: exitPub, IsCA: false, Curve: cert.Curve_CURVE25519,
	}).Sign(mainCA, cert.Curve_CURVE25519, mainPriv)
	require.NoError(t, err)
	exitCertPEM, err := exitCert.MarshalPEM()
	require.NoError(t, err)
	exitKeyPEM := cert.MarshalPrivateKeyToPEM(cert.Curve_CURVE25519, exitPriv)

	intPub, intPriv, err := cert.GenerateKeypair(cert.Curve_CURVE25519)
	require.NoError(t, err)
	internalCert, err := (&cert.TBSCertificate{
		Version: cert.Version2, Name: "internal-node-1",
		Networks:  []netip.Prefix{netip.MustParsePrefix("10.99.0.20/24")},
		Groups:    []string{"internal"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(90 * 24 * time.Hour),
		PublicKey: intPub, IsCA: false, Curve: cert.Curve_CURVE25519,
	}).Sign(mainCA, cert.Curve_CURVE25519, mainPriv)
	require.NoError(t, err)
	intCertPEM, err := internalCert.MarshalPEM()
	require.NoError(t, err)
	intKeyPEM := cert.MarshalPrivateKeyToPEM(cert.Curve_CURVE25519, intPriv)

	// 2. PhoneRootCA (scoped to 10.99.0.160/27, groups: ["vpn-phone"]) -> SubCA -> PhoneLeafCert.
	phoneRootPub, phoneRootPriv, err := cert.GenerateSigningKeypair(cert.Curve_CURVE25519)
	require.NoError(t, err)
	phoneRootCA, err := (&cert.TBSCertificate{
		Version: cert.Version2, Name: "vpn-ca-root",
		Networks:  []netip.Prefix{netip.MustParsePrefix("10.99.0.160/27")},
		Groups:    []string{"vpn-phone"},
		NotBefore: now.Add(-24 * time.Hour), NotAfter: now.Add(3650 * 24 * time.Hour),
		PublicKey: phoneRootPub, IsCA: true, Curve: cert.Curve_CURVE25519,
	}).Sign(nil, cert.Curve_CURVE25519, phoneRootPriv)
	require.NoError(t, err)
	phoneRootCAPEM, err := phoneRootCA.MarshalPEM()
	require.NoError(t, err)

	subPub, subPriv, err := cert.GenerateSigningKeypair(cert.Curve_CURVE25519)
	require.NoError(t, err)
	subCA, err := (&cert.TBSCertificate{
		Version: cert.Version2, Name: "phone-issuer-01",
		Networks:  []netip.Prefix{netip.MustParsePrefix("10.99.0.160/27")},
		Groups:    []string{"vpn-phone"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(365 * 24 * time.Hour),
		PublicKey: subPub, IsCA: true, Curve: cert.Curve_CURVE25519,
	}).Sign(phoneRootCA, cert.Curve_CURVE25519, phoneRootPriv)
	require.NoError(t, err)

	phonePub, phonePriv, err := cert.GenerateKeypair(cert.Curve_CURVE25519)
	require.NoError(t, err)
	phonePfx := netip.MustParsePrefix("10.99.0.165/24")
	phoneLeaf, err := (&cert.TBSCertificate{
		Version: cert.Version2, Name: "phone-1",
		Networks:  []netip.Prefix{phonePfx},
		Groups:    []string{"vpn-phone"},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(30 * 24 * time.Hour),
		PublicKey: phonePub, IsCA: false, Curve: cert.Curve_CURVE25519,
	}).Sign(subCA, cert.Curve_CURVE25519, subPriv)
	require.NoError(t, err)

	// 3. Encode PhoneProfile QR with PeerCACertPEM = MainCA, decode, render YAML, load PKI & run Main configTest.
	phoneRootRaw, err := phoneRootCA.Marshal()
	require.NoError(t, err)
	subRaw, err := subCA.Marshal()
	require.NoError(t, err)
	phoneRaw, err := phoneLeaf.Marshal()
	require.NoError(t, err)

	prof := &PhoneProfile{
		Version:           phoneProfileVersion1,
		Name:              "phone-1",
		VpnPrefix:         phonePfx,
		RootCACert:        phoneRootRaw,
		RootCACertVersion: phoneRootCA.Version(),
		IssuerCert:        subRaw,
		IssuerCertVersion: subCA.Version(),
		PhoneCert:         phoneRaw,
		PhoneCertVersion:  phoneLeaf.Version(),
		PhoneKey:          phonePriv,
		Curve:             cert.Curve_CURVE25519,
		Lighthouses: []PhoneProfileLighthouse{{
			VpnIP:     netip.MustParseAddr("10.99.0.1"),
			Endpoints: []netip.AddrPort{netip.MustParseAddrPort("198.51.100.1:4242")},
			Name:      "lh-1",
		}},
		Exits:         []PhoneProfileExit{{VpnIP: netip.MustParseAddr("10.99.0.10"), Name: "exit-node-1"}},
		PeerCACertPEM: string(mainCAPEM),
	}
	qrText, err := EncodePhoneProfileQR(prof)
	require.NoError(t, err)
	decoded, err := DecodePhoneProfileQR(qrText)
	require.NoError(t, err)

	phoneYAML, err := RenderPhoneProfileConfigYAML(decoded, PhoneConfigOptions{
		StateDir:    t.TempDir(),
		TunDisabled: true,
	})
	require.NoError(t, err)

	l := test.NewLogger()
	phoneCfg := config.NewC(l)
	require.NoError(t, phoneCfg.LoadString(phoneYAML))
	_, err = Main(phoneCfg, true, "test", l, overlay.NewDeviceFromConfig)
	require.NoError(t, err)
	phonePKI, err := NewPKIFromConfig(l, phoneCfg)
	require.NoError(t, err)

	// 4. Exit PKI trusts MainCA + PhoneRootCA; InternalNode PKI trusts MainCA only.
	exitCfg := config.NewC(l)
	require.NoError(t, exitCfg.LoadString(fmt.Sprintf(
		"pki:\n  ca: %q\n  cert: %q\n  key: %q\n",
		append(append([]byte{}, mainCAPEM...), phoneRootCAPEM...), exitCertPEM, exitKeyPEM,
	)))
	exitPKI, err := NewPKIFromConfig(l, exitCfg)
	require.NoError(t, err)

	intCfg := config.NewC(l)
	require.NoError(t, intCfg.LoadString(fmt.Sprintf(
		"pki:\n  ca: %q\n  cert: %q\n  key: %q\n",
		mainCAPEM, intCertPEM, intKeyPEM,
	)))
	intPKI, err := NewPKIFromConfig(l, intCfg)
	require.NoError(t, err)

	// 5. VerifyCertificateChain assertions.
	_, err = exitPKI.GetCAPool().VerifyCertificateChain(now, phoneLeaf, subCA)
	require.NoError(t, err, "Exit trusting MainCA + PhoneRootCA must accept Phone chain")

	_, err = phonePKI.GetCAPool().VerifyCertificateChain(now, exitCert, nil)
	require.NoError(t, err, "Phone trusting rendered QR PeerCA (MainCA) must accept ExitCert")

	_, err = intPKI.GetCAPool().VerifyCertificateChain(now, phoneLeaf, subCA)
	require.Error(t, err, "InternalNode trusting MainCA only must reject Phone chain")

	// 6. Full Noise IX handshake assertions (Phone <-> Exit PASS; Phone -> InternalNode REJECTED).
	initRes, respRes, err := runTwoPeerIXHandshake(t, phonePKI, exitPKI)
	require.NoError(t, err)
	assert.Equal(t, "exit-node-1", initRes.RemoteCert.Certificate.Name())
	assert.Equal(t, "phone-1", respRes.RemoteCert.Certificate.Name())

	ct, err := initRes.EKey.Encrypt(nil, nil, []byte("two-ca-ping"))
	require.NoError(t, err)
	pt, err := respRes.DKey.Decrypt(nil, nil, ct)
	require.NoError(t, err)
	assert.Equal(t, []byte("two-ca-ping"), pt)

	initResRev, respResRev, err := runTwoPeerIXHandshake(t, exitPKI, phonePKI)
	require.NoError(t, err)
	assert.Equal(t, "phone-1", initResRev.RemoteCert.Certificate.Name())
	assert.Equal(t, "exit-node-1", respResRev.RemoteCert.Certificate.Name())

	_, _, err = runTwoPeerIXHandshake(t, phonePKI, intPKI)
	require.Error(t, err, "InternalNode trusting MainCA only must reject Phone handshake")
}
