package nebula

import (
	"bytes"
	"compress/flate"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"net/netip"
	"testing"
	"time"

	"github.com/slackhq/nebula/cert"
	"github.com/slackhq/nebula/config"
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
	assert.Len(t, ecCfg.Exits, 2)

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
