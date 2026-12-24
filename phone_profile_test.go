package nebula

import (
	"bytes"
	"compress/flate"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"image/png"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/skip2/go-qrcode"
	"github.com/slackhq/nebula/cert"
	"github.com/slackhq/nebula/config"
	"github.com/slackhq/nebula/overlay"
	"github.com/slackhq/nebula/test"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func buildTestPhoneProfile(t *testing.T, curve cert.Curve, numLHs, numExits int) *PhoneProfile {
	t.Helper()
	now := time.Now().UTC().Truncate(time.Second)

	caPub, caPriv, err := cert.GenerateSigningKeypair(curve)
	require.NoError(t, err)
	rootTBS := &cert.TBSCertificate{
		Version:   cert.Version2,
		Name:      "test-root-ca",
		Networks:  []netip.Prefix{netip.MustParsePrefix("10.99.0.0/16")},
		NotBefore: now.Add(-24 * time.Hour),
		NotAfter:  now.Add(3650 * 24 * time.Hour),
		PublicKey: caPub,
		IsCA:      true,
		Curve:     curve,
	}
	rootCA, err := rootTBS.Sign(nil, curve, caPriv)
	require.NoError(t, err)

	subPub, subPriv, err := cert.GenerateSigningKeypair(curve)
	require.NoError(t, err)
	subTBS := &cert.TBSCertificate{
		Version:   cert.Version2,
		Name:      "issuer-node-01",
		Groups:    []string{"phones"},
		Networks:  []netip.Prefix{netip.MustParsePrefix("10.99.100.0/24")},
		NotBefore: now.Add(-1 * time.Hour),
		NotAfter:  now.Add(365 * 24 * time.Hour),
		PublicKey: subPub,
		IsCA:      true,
		Curve:     curve,
	}
	issuerCert, err := subTBS.Sign(rootCA, curve, caPriv)
	require.NoError(t, err)

	phonePub, phonePriv, err := cert.GenerateKeypair(curve)
	require.NoError(t, err)
	phonePfx := netip.MustParsePrefix("10.99.100.42/16")
	phoneTBS := &cert.TBSCertificate{
		Version:   cert.Version2,
		Name:      "phone-alice",
		Groups:    []string{"phones"},
		Networks:  []netip.Prefix{phonePfx},
		NotBefore: now.Add(-1 * time.Minute),
		NotAfter:  now.Add(180 * 24 * time.Hour),
		PublicKey: phonePub,
		IsCA:      false,
		Curve:     curve,
	}
	phoneCert, err := phoneTBS.Sign(issuerCert, curve, subPriv)
	require.NoError(t, err)

	rootRaw, err := rootCA.Marshal()
	require.NoError(t, err)
	issuerRaw, err := issuerCert.Marshal()
	require.NoError(t, err)
	phoneRaw, err := phoneCert.Marshal()
	require.NoError(t, err)

	lhs := make([]PhoneProfileLighthouse, 0, numLHs)
	relays := make([]netip.Addr, 0, numLHs)
	for i := 0; i < numLHs; i++ {
		vpn := netip.AddrFrom4([4]byte{10, 99, 0, byte(1 + i)})
		ep1 := netip.AddrPortFrom(netip.AddrFrom4([4]byte{198, 51, 100, byte(10 + i)}), uint16(4242+i))
		ep2 := netip.AddrPortFrom(netip.AddrFrom4([4]byte{203, 0, 113, byte(10 + i)}), 4242)
		lhs = append(lhs, PhoneProfileLighthouse{
			VpnIP:     vpn,
			Endpoints: []netip.AddrPort{ep1, ep2},
			Name:      fmt.Sprintf("lh-%02d", i+1),
		})
		if i < 4 {
			relays = append(relays, vpn)
		}
	}

	exits := make([]PhoneProfileExit, 0, numExits)
	for i := 0; i < numExits; i++ {
		exits = append(exits, PhoneProfileExit{
			VpnIP: netip.AddrFrom4([4]byte{10, 99, 1, byte(10 + i)}),
			Name:  fmt.Sprintf("exit-%02d", i+1),
		})
	}

	return &PhoneProfile{
		Version:           1,
		Name:              "phone-alice",
		VpnPrefix:         phonePfx,
		RootCACert:        rootRaw,
		RootCACertVersion: rootCA.Version(),
		IssuerCert:        issuerRaw,
		IssuerCertVersion: issuerCert.Version(),
		PhoneCert:         phoneRaw,
		PhoneCertVersion:  phoneCert.Version(),
		PhoneKey:          phonePriv,
		Curve:             curve,
		Lighthouses:       lhs,
		Exits:             exits,
		Relays:            relays,
	}
}

func TestPhoneProfile_RoundTripAndSize10LHs6Exits(t *testing.T) {
	prof := buildTestPhoneProfile(t, cert.Curve_CURVE25519, 10, 6)

	qrText, err := EncodePhoneProfileQR(prof)
	require.NoError(t, err)
	assert.True(t, len(qrText) > len(phoneProfileQRPrefix))
	assert.Less(t, len(qrText), 1800, "QR payload length for 10 lighthouses + 6 exits must be < 1800 chars, got %d", len(qrText))
	t.Logf("measured QR payload length (10 lighthouses + 6 exits): %d chars", len(qrText))

	decoded, err := DecodePhoneProfileQR(qrText)
	require.NoError(t, err)
	assert.Equal(t, prof, decoded)

	pngBytes, err := EncodePhoneProfileQRPNG(qrText, 320)
	require.NoError(t, err)
	require.True(t, len(pngBytes) > 8)
	assert.Equal(t, []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n'}, pngBytes[:8])
}

func TestPhoneProfile_P256RoundTrip(t *testing.T) {
	prof := buildTestPhoneProfile(t, cert.Curve_P256, 2, 2)
	qrText, err := EncodePhoneProfileQR(prof)
	require.NoError(t, err)
	decoded, err := DecodePhoneProfileQR(qrText)
	require.NoError(t, err)
	assert.Equal(t, prof, decoded)
}

func TestPhoneProfile_RejectsInvalidTamperedAndZipBomb(t *testing.T) {
	prof := buildTestPhoneProfile(t, cert.Curve_CURVE25519, 2, 1)
	qrText, err := EncodePhoneProfileQR(prof)
	require.NoError(t, err)

	// Missing prefix
	_, err = DecodePhoneProfileQR("bad:" + qrText[len(phoneProfileQRPrefix):])
	require.Error(t, err)

	// Corrupt base64
	_, err = DecodePhoneProfileQR("dabula1:%%%invalid%%%")
	require.Error(t, err)

	// Tampered compressed payload
	rawB64 := []byte(qrText[len(phoneProfileQRPrefix):])
	rawB64[len(rawB64)/2] ^= 0x01
	_, err = DecodePhoneProfileQR(phoneProfileQRPrefix + string(rawB64))
	require.Error(t, err)

	// Zip-bomb exceeding 64 KiB decompressed limit
	var bombBuf bytes.Buffer
	fw, err := flate.NewWriter(&bombBuf, flate.BestCompression)
	require.NoError(t, err)
	zeros := make([]byte, phoneProfileMaxDecompressed+256)
	_, err = fw.Write(zeros)
	require.NoError(t, err)
	require.NoError(t, fw.Close())
	bombQR := phoneProfileQRPrefix + base64.RawURLEncoding.EncodeToString(bombBuf.Bytes())
	_, err = DecodePhoneProfileQR(bombQR)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "exceeds max decompressed size")

	// Mismatched private key rejected on encode and decode
	badKeyProf := *prof
	badKeyProf.PhoneKey = append([]byte(nil), prof.PhoneKey...)
	badKeyProf.PhoneKey[0] ^= 0xff
	_, err = EncodePhoneProfileQR(&badKeyProf)
	require.Error(t, err)

	// Trailing garbage / unknown TLV rejected
	var badTLV bytes.Buffer
	appendTLV(&badTLV, 0xFE, []byte{1, 2, 3})
	var badComp bytes.Buffer
	fw2, err := flate.NewWriter(&badComp, flate.BestCompression)
	require.NoError(t, err)
	_, err = fw2.Write(badTLV.Bytes())
	require.NoError(t, err)
	require.NoError(t, fw2.Close())
	_, err = DecodePhoneProfileQR(phoneProfileQRPrefix + base64.RawURLEncoding.EncodeToString(badComp.Bytes()))
	require.Error(t, err)
}

func TestPhoneProfile_RenderConfigYAMLValidatesWithNebulaParsers(t *testing.T) {
	prof := buildTestPhoneProfile(t, cert.Curve_CURVE25519, 3, 2)
	qrText, err := EncodePhoneProfileQR(prof)
	require.NoError(t, err)
	decoded, err := DecodePhoneProfileQR(qrText)
	require.NoError(t, err)

	yamlStr, err := RenderPhoneProfileConfigYAML(decoded, PhoneConfigOptions{
		VpnPanelListen: "127.0.0.1:4288",
		StatusListen:   "127.0.0.1:4280",
		StateDir:       t.TempDir(),
		MTU:            1280,
		TunDisabled:    true,
	})
	require.NoError(t, err)

	l := test.NewLogger()
	c := config.NewC(l)
	require.NoError(t, c.LoadString(yamlStr))

	pki, err := NewPKIFromConfig(l, c)
	require.NoError(t, err)
	require.NotNil(t, pki)
	cs := pki.getCertState()
	require.NotNil(t, cs)
	require.NotNil(t, cs.v2Cert)
	assert.Equal(t, "phone-alice", cs.v2Cert.Name())
	assert.Equal(t, []netip.Prefix{netip.MustParsePrefix("10.99.100.42/16")}, cs.myVpnNetworks)
	require.NotNil(t, cs.v2Credential)

	ecCfg, err := parseExitClientConfig(c)
	require.NoError(t, err)
	assert.True(t, ecCfg.DefaultEnabled)
	assert.True(t, ecCfg.PinManualExit)
	assert.True(t, ecCfg.AutoFailover)
	assert.False(t, ecCfg.AutoFailback)
	assert.Len(t, ecCfg.Exits, 2)
	assert.Equal(t, 20*time.Second, c.GetDuration("timers.path_probe_interval", 0))
	assert.True(t, c.IsSet("timers.bulk_probe_interval"))
	assert.Equal(t, time.Duration(0), c.GetDuration("timers.bulk_probe_interval", -1))
	assert.Equal(t, 30*time.Second, c.GetDuration("lighthouse.link_report_interval", 0))
	assert.True(t, c.GetBool("relay.use_map", false))

	vpCfg, err := parseVpnPanelConfig(c)
	require.NoError(t, err)
	assert.True(t, vpCfg.Enabled)
	assert.Equal(t, "127.0.0.1:4288", vpCfg.Listen)

	require.NoError(t, validateStatusListen(c))
	assert.True(t, c.GetBool("tun.disabled", false))
	assert.Equal(t, 1280, c.GetInt("tun.mtu", 0))
	assert.Empty(t, c.Get("firewall.inbound"))
}

func TestPhoneProfile_StrictChainBindingAndCurveBounds(t *testing.T) {
	prof := buildTestPhoneProfile(t, cert.Curve_CURVE25519, 1, 1)

	// 1. Mismatched profile name vs phoneCert.Name() -> rejected
	badName := *prof
	badName.Name = "spoofed-name"
	_, err := EncodePhoneProfileQR(&badName)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "does not match phone certificate name")

	// 2. Mismatched profile VpnPrefix vs phoneCert.Networks()[0] -> rejected
	badPfx := *prof
	badPfx.VpnPrefix = netip.MustParsePrefix("10.99.100.99/16")
	_, err = EncodePhoneProfileQR(&badPfx)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "does not match phone certificate network")

	// 3. Non-root CA (SubCA placed in RootCACert) -> rejected
	nonRoot := *prof
	nonRoot.RootCACert = prof.IssuerCert
	nonRoot.RootCACertVersion = prof.IssuerCertVersion
	_, err = EncodePhoneProfileQR(&nonRoot)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "self-signed root CA")

	// 4. Mismatched rootCA / issuerCert curve -> rejected
	p256Prof := buildTestPhoneProfile(t, cert.Curve_P256, 1, 1)
	mixedCurve := *prof
	mixedCurve.RootCACert = p256Prof.RootCACert
	mixedCurve.RootCACertVersion = p256Prof.RootCACertVersion
	_, err = EncodePhoneProfileQR(&mixedCurve)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "does not match root CA curve")

	// 5. Out-of-range uvarint curve (1<<32 wraps to 0 == Curve_CURVE25519 if unchecked) -> rejected
	var tlv bytes.Buffer
	appendTLV(&tlv, ppTagVersion, []byte{phoneProfileVersion1})
	appendTLV(&tlv, ppTagName, []byte(prof.Name))
	var pfxBuf [18]byte
	appendTLV(&tlv, ppTagVpnPrefix, encodePrefixBinary(pfxBuf[:0], prof.VpnPrefix))
	appendTLV(&tlv, ppTagRootCACert, append([]byte{uint8(prof.RootCACertVersion)}, prof.RootCACert...))
	appendTLV(&tlv, ppTagIssuerCert, append([]byte{uint8(prof.IssuerCertVersion)}, prof.IssuerCert...))
	appendTLV(&tlv, ppTagPhoneCert, append([]byte{uint8(prof.PhoneCertVersion)}, prof.PhoneCert...))
	var keyBuf bytes.Buffer
	var curveTmp [binary.MaxVarintLen64]byte
	cn := binary.PutUvarint(curveTmp[:], uint64(1)<<32)
	keyBuf.Write(curveTmp[:cn])
	keyBuf.Write(prof.PhoneKey)
	appendTLV(&tlv, ppTagPhoneKey, keyBuf.Bytes())

	var comp bytes.Buffer
	fw, err := flate.NewWriter(&comp, flate.BestCompression)
	require.NoError(t, err)
	_, err = fw.Write(tlv.Bytes())
	require.NoError(t, err)
	require.NoError(t, fw.Close())
	_, err = DecodePhoneProfileQR(phoneProfileQRPrefix + base64.RawURLEncoding.EncodeToString(comp.Bytes()))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "unknown curve")
}

func makeTestRootCA(t *testing.T, curve cert.Curve, name string, nets []netip.Prefix, groups []string, notBefore, notAfter time.Time) (cert.Certificate, []byte, []byte) {
	t.Helper()
	pub, priv, err := cert.GenerateSigningKeypair(curve)
	require.NoError(t, err)
	ca, err := (&cert.TBSCertificate{
		Version:   cert.Version2,
		Name:      name,
		Networks:  nets,
		Groups:    groups,
		NotBefore: notBefore,
		NotAfter:  notAfter,
		PublicKey: pub,
		IsCA:      true,
		Curve:     curve,
	}).Sign(nil, curve, priv)
	require.NoError(t, err)
	pemBytes, err := ca.MarshalPEM()
	require.NoError(t, err)
	return ca, priv, pemBytes
}

func TestPhoneProfile_TwoCARoundTripSizeAndValidation(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)

	mainCA, _, mainCAPEM := makeTestRootCA(
		t, cert.Curve_CURVE25519, "main-fleet-ca",
		[]netip.Prefix{netip.MustParsePrefix("10.99.0.0/24")},
		[]string{"servers", "exit", "internal"},
		now.Add(-24*time.Hour), now.Add(3650*24*time.Hour),
	)
	mainCA2, _, mainCA2PEM := makeTestRootCA(
		t, cert.Curve_CURVE25519, "main-fleet-ca-next",
		[]netip.Prefix{netip.MustParsePrefix("10.99.0.0/24")},
		[]string{"servers", "exit", "internal"},
		now.Add(-24*time.Hour), now.Add(3650*24*time.Hour),
	)

	// Build a 10-LH, 6-exit PhoneProfile signed by PhoneRootCA with PeerCACertPEM = MainCA.
	prof := buildTestPhoneProfile(t, cert.Curve_CURVE25519, 10, 6)
	prof.PeerCACertPEM = string(mainCAPEM)

	qrText, err := EncodePhoneProfileQR(prof)
	require.NoError(t, err)
	t.Logf("measured QR payload length (10 lighthouses + 6 exits + 1 peer CA): %d chars", len(qrText))
	assert.Less(t, len(qrText), 2200, "two-CA QR payload should stay compact")

	decoded, err := DecodePhoneProfileQR(qrText)
	require.NoError(t, err)
	assert.Equal(t, prof, decoded)

	// RenderPhoneProfileConfigYAML must pass nebula.Main(c, true, ...) even though
	// pki.ca contains only MainCA while pki.cert is signed by PhoneRootCA.
	yamlStr, err := RenderPhoneProfileConfigYAML(decoded, PhoneConfigOptions{
		VpnPanelListen: "127.0.0.1:4288",
		StatusListen:   "127.0.0.1:4280",
		StateDir:       t.TempDir(),
		MTU:            1280,
		TunDisabled:    true,
	})
	require.NoError(t, err)

	l := test.NewLogger()
	c := config.NewC(l)
	require.NoError(t, c.LoadString(yamlStr))
	ctrl, err := Main(c, true, "test", l, overlay.NewDeviceFromConfig)
	require.NoError(t, err)
	assert.Nil(t, ctrl)

	// Rendered pki.ca trusts MainCA, not PhoneRootCA.
	pki, err := NewPKIFromConfig(l, c)
	require.NoError(t, err)
	mainFp, err := mainCA.Fingerprint()
	require.NoError(t, err)
	assert.Contains(t, pki.GetCAPool().CAs, mainFp)
	assert.Len(t, pki.GetCAPool().CAs, 1)

	// Rotation: 2 peer CAs (+ duplicate stripped in rendered YAML) round-trips cleanly.
	prof2 := *prof
	prof2.PeerCACertPEM = string(mainCAPEM) + string(mainCA2PEM)
	qr2, err := EncodePhoneProfileQR(&prof2)
	require.NoError(t, err)
	dec2, err := DecodePhoneProfileQR(qr2)
	require.NoError(t, err)
	assert.Equal(t, prof2.PeerCACertPEM, dec2.PeerCACertPEM)

	profDup := *prof
	profDup.PeerCACertPEM = string(mainCAPEM) + string(mainCAPEM)
	yamlDup, err := RenderPhoneProfileConfigYAML(&profDup, PhoneConfigOptions{StateDir: t.TempDir(), TunDisabled: true})
	require.NoError(t, err)
	cDup := config.NewC(l)
	require.NoError(t, cDup.LoadString(yamlDup))
	pkiDup, err := NewPKIFromConfig(l, cDup)
	require.NoError(t, err)
	assert.Len(t, pkiDup.GetCAPool().CAs, 1)
	_ = mainCA2

	// Single-CA mode: PeerCACertPEM == "" must NOT emit ppTagPeerCA and must emit RootCACert in pki.ca.
	single := buildTestPhoneProfile(t, cert.Curve_CURVE25519, 1, 1)
	singleQR, err := EncodePhoneProfileQR(single)
	require.NoError(t, err)
	singleDec, err := DecodePhoneProfileQR(singleQR)
	require.NoError(t, err)
	assert.Empty(t, singleDec.PeerCACertPEM)

	// Reject invalid PeerCACertPEM cases:
	// 1) Non-CA leaf cert
	leafPub, _, err := cert.GenerateKeypair(cert.Curve_CURVE25519)
	require.NoError(t, err)
	_, rootPriv, _ := makeTestRootCA(t, cert.Curve_CURVE25519, "tmp-root", nil, nil, now.Add(-time.Hour), now.Add(time.Hour))
	tmpRoot, _, _ := makeTestRootCA(t, cert.Curve_CURVE25519, "tmp-root2", nil, nil, now.Add(-time.Hour), now.Add(time.Hour))
	_ = rootPriv
	rootCA2Pub, rootCA2Priv, err := cert.GenerateSigningKeypair(cert.Curve_CURVE25519)
	require.NoError(t, err)
	rootCA2, err := (&cert.TBSCertificate{
		Version: cert.Version2, Name: "r2", NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour),
		PublicKey: rootCA2Pub, IsCA: true, Curve: cert.Curve_CURVE25519,
	}).Sign(nil, cert.Curve_CURVE25519, rootCA2Priv)
	require.NoError(t, err)
	_ = tmpRoot
	nonCACert, err := (&cert.TBSCertificate{
		Version: cert.Version2, Name: "leaf-not-ca", Networks: []netip.Prefix{netip.MustParsePrefix("10.99.0.5/24")},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour), PublicKey: leafPub, IsCA: false, Curve: cert.Curve_CURVE25519,
	}).Sign(rootCA2, cert.Curve_CURVE25519, rootCA2Priv)
	require.NoError(t, err)
	nonCAPEM, err := nonCACert.MarshalPEM()
	require.NoError(t, err)

	badProf := *prof
	badProf.PeerCACertPEM = string(nonCAPEM)
	_, err = EncodePhoneProfileQR(&badProf)
	require.Error(t, err)

	// 2) Subordinate CA (Issuer != "") rejected
	subPub, _, err := cert.GenerateSigningKeypair(cert.Curve_CURVE25519)
	require.NoError(t, err)
	subCA, err := (&cert.TBSCertificate{
		Version: cert.Version2, Name: "subca-not-root", NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
		PublicKey: subPub, IsCA: true, Curve: cert.Curve_CURVE25519,
	}).Sign(rootCA2, cert.Curve_CURVE25519, rootCA2Priv)
	require.NoError(t, err)
	subCAPEM, err := subCA.MarshalPEM()
	require.NoError(t, err)
	badProf.PeerCACertPEM = string(subCAPEM)
	_, err = EncodePhoneProfileQR(&badProf)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "self-signed root CA")

	// 3) Expired CA rejected
	_, _, expCAPEM := makeTestRootCA(t, cert.Curve_CURVE25519, "expired-ca", nil, nil, now.Add(-48*time.Hour), now.Add(-24*time.Hour))
	badProf.PeerCACertPEM = string(expCAPEM)
	_, err = EncodePhoneProfileQR(&badProf)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "expired")

	// 4) Malformed / garbage PEM rejected
	badProf.PeerCACertPEM = "not-a-pem"
	_, err = EncodePhoneProfileQR(&badProf)
	require.Error(t, err)

	// 5) > 4 peer CAs rejected
	badProf.PeerCACertPEM = strings.Repeat(string(mainCAPEM), 5)
	_, err = EncodePhoneProfileQR(&badProf)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "too many peer CA")
}

func TestPhoneProfile_QRPNG_LowECAndExactIntegerScale(t *testing.T) {
	prof := buildTestPhoneProfile(t, cert.Curve_CURVE25519, 10, 6)
	qrText, err := EncodePhoneProfileQR(prof)
	require.NoError(t, err)

	qMed, err := qrcode.New(qrText, qrcode.Medium)
	require.NoError(t, err)
	qMed.DisableBorder = false
	medGrid := len(qMed.Bitmap())

	qLow, err := qrcode.New(qrText, qrcode.Low)
	require.NoError(t, err)
	qLow.DisableBorder = false
	lowBM := qLow.Bitmap()
	lowGrid := len(lowBM)

	assert.Less(t, qLow.VersionNumber, qMed.VersionNumber, "Low EC should reduce QR version")
	assert.Less(t, lowGrid, medGrid, "Low EC should reduce module grid size")

	// Default size=0 uses -6 (6 exact pixels per module).
	pngBytes, err := EncodePhoneProfileQRPNG(qrText, 0)
	require.NoError(t, err)
	img, err := png.Decode(bytes.NewReader(pngBytes))
	require.NoError(t, err)

	b := img.Bounds()
	assert.Equal(t, b.Dx(), b.Dy(), "QR PNG must be square")
	assert.GreaterOrEqual(t, b.Dx(), 500, "6px/module PNG for 10-LH 6-exit profile should be >= 500px")
	assert.Equal(t, lowGrid*6, b.Dx(), "PNG width must equal exact 6x integer multiple of module grid")
	t.Logf("QR metrics: Medium=v%d (%dx%d modules), Low=v%d (%dx%d modules), default PNG=%dx%d px",
		qMed.VersionNumber, medGrid, medGrid, qLow.VersionNumber, lowGrid, lowGrid, b.Dx(), b.Dy())

	// Verify every pixel inside every 6x6 module block is uniform and matches bitmap polarity.
	for my := 0; my < lowGrid; my++ {
		for mx := 0; mx < lowGrid; mx++ {
			wantDark := lowBM[my][mx]
			for dy := 0; dy < 6; dy++ {
				for dx := 0; dx < 6; dx++ {
					r, g, bl, _ := img.At(b.Min.X+mx*6+dx, b.Min.Y+my*6+dy).RGBA()
					isDark := r < 0x8000 && g < 0x8000 && bl < 0x8000
					if isDark != wantDark {
						t.Fatalf("module (%d,%d) pixel (%d,%d) dark=%v want=%v", mx, my, dx, dy, isDark, wantDark)
					}
				}
			}
		}
	}

	// Explicit negative size selects exact integer px/module.
	pngNeg, err := EncodePhoneProfileQRPNG(qrText, -5)
	require.NoError(t, err)
	cfgNeg, err := png.DecodeConfig(bytes.NewReader(pngNeg))
	require.NoError(t, err)
	assert.Equal(t, lowGrid*5, cfgNeg.Width)
	assert.Equal(t, lowGrid*5, cfgNeg.Height)

	// Explicit positive size rounds down to an exact integer scale >= 1.
	pngPos, err := EncodePhoneProfileQRPNG(qrText, 640)
	require.NoError(t, err)
	cfgPos, err := png.DecodeConfig(bytes.NewReader(pngPos))
	require.NoError(t, err)
	wantScale := 640 / lowGrid
	assert.Equal(t, lowGrid*wantScale, cfgPos.Width)
	assert.Equal(t, lowGrid*wantScale, cfgPos.Height)

	// Small positive size clamps to min scale 1 px/module.
	pngMin, err := EncodePhoneProfileQRPNG(qrText, 100)
	require.NoError(t, err)
	cfgMin, err := png.DecodeConfig(bytes.NewReader(pngMin))
	require.NoError(t, err)
	assert.Equal(t, lowGrid, cfgMin.Width)
	assert.Equal(t, lowGrid, cfgMin.Height)

	// Validation errors.
	_, err = EncodePhoneProfileQRPNG("", 0)
	require.Error(t, err)
	_, err = EncodePhoneProfileQRPNG(qrText, phoneProfileMaxQRSize+1)
	require.Error(t, err)
	_, err = EncodePhoneProfileQRPNG(qrText, -100)
	require.Error(t, err)
}
