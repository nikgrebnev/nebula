package handshake

import (
	"fmt"
	"net/netip"
	"testing"
	"time"

	"github.com/flynn/noise"
	"github.com/slackhq/nebula/cert"
	"github.com/slackhq/nebula/header"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/encoding/protowire"
)

func TestPayloadIssuerCertWireCompat(t *testing.T) {
	// When IssuerCert is empty, tags 11 and 12 are omitted even if IssuerCertVersion is non-zero
	p1 := Payload{
		Cert:           []byte("leaf-bytes"),
		CertVersion:    2,
		InitiatorIndex: 11,
	}
	p2 := p1
	p2.IssuerCertVersion = 2
	assert.Equal(t, MarshalPayload(nil, p1), MarshalPayload(nil, p2))

	// Round-trip with IssuerCert + IssuerCertVersion populated
	pWithIssuer := Payload{
		Cert:              []byte("leaf-bytes"),
		CertVersion:       2,
		InitiatorIndex:    42,
		ResponderIndex:    99,
		Time:              123456,
		IssuerCert:        []byte("subca-bytes"),
		IssuerCertVersion: 2,
	}
	raw := MarshalPayload(nil, pWithIssuer)
	got, err := UnmarshalPayload(raw)
	require.NoError(t, err)
	assert.Equal(t, pWithIssuer, got)

	// Wire-type mismatch on fieldIssuerCert / fieldIssuerCertVersion is rejected
	bad := protowire.AppendTag(nil, fieldIssuerCert, protowire.VarintType)
	bad = protowire.AppendVarint(bad, 1)
	wrapped := protowire.AppendTag(nil, 1, protowire.BytesType)
	wrapped = protowire.AppendBytes(wrapped, bad)
	_, err = UnmarshalPayload(wrapped)
	require.ErrorIs(t, err, errInvalidHandshakeDetails)

	// Oversized IssuerCert is rejected during UnmarshalPayload before copying
	oversized := protowire.AppendTag(nil, fieldIssuerCert, protowire.BytesType)
	oversized = protowire.AppendBytes(oversized, make([]byte, maxIssuerCertSize+1))
	wrappedOversized := protowire.AppendTag(nil, 1, protowire.BytesType)
	wrappedOversized = protowire.AppendBytes(wrappedOversized, oversized)
	_, err = UnmarshalPayload(wrappedOversized)
	require.ErrorIs(t, err, errIssuerCertTooLarge)
}

func makeSubCAHandshakePeers(t *testing.T, v cert.Version) (
	root cert.Certificate,
	subCA cert.Certificate,
	pool *cert.CAPool,
	dbl *cert.DynamicBlocklist,
	phoneCS *testCertState,
	serverCS *testCertState,
) {
	t.Helper()
	now := time.Now().Round(time.Second)

	rootPub, rootPriv, err := cert.GenerateSigningKeypair(cert.Curve_CURVE25519)
	require.NoError(t, err)
	root, err = (&cert.TBSCertificate{
		Version:   v,
		Name:      "root-ca",
		Networks:  []netip.Prefix{netip.MustParsePrefix("192.168.100.0/24")},
		Groups:    []string{"phones", "servers"},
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

	phonePub, phonePriv, err := cert.GenerateKeypair(cert.Curve_CURVE25519)
	require.NoError(t, err)
	phoneLeaf, err := (&cert.TBSCertificate{
		Version:   v,
		Name:      "phone-1",
		Networks:  []netip.Prefix{netip.MustParsePrefix("192.168.100.165/24")},
		Groups:    []string{"phones"},
		NotBefore: now.Add(-10 * time.Minute),
		NotAfter:  now.Add(6 * time.Hour),
		PublicKey: phonePub,
		IsCA:      false,
		Curve:     cert.Curve_CURVE25519,
	}).Sign(subCA, cert.Curve_CURVE25519, subPriv)
	require.NoError(t, err)

	srvPub, srvPriv, err := cert.GenerateKeypair(cert.Curve_CURVE25519)
	require.NoError(t, err)
	srvLeaf, err := (&cert.TBSCertificate{
		Version:   v,
		Name:      "server-1",
		Networks:  []netip.Prefix{netip.MustParsePrefix("192.168.100.10/24")},
		Groups:    []string{"servers"},
		NotBefore: now.Add(-10 * time.Minute),
		NotAfter:  now.Add(6 * time.Hour),
		PublicKey: srvPub,
		IsCA:      false,
		Curve:     cert.Curve_CURVE25519,
	}).Sign(root, cert.Curve_CURVE25519, rootPriv)
	require.NoError(t, err)

	phoneCred, err := NewCredentialWithIssuer(phoneLeaf, subCA, phonePriv, noise.CipherChaChaPoly)
	require.NoError(t, err)
	srvCred, err := NewCredential(srvLeaf, srvPriv, noise.CipherChaChaPoly)
	require.NoError(t, err)

	pool = cert.NewCAPool()
	require.NoError(t, pool.AddCA(root))
	dbl = cert.NewDynamicBlocklist()
	pool.SetDynamicBlocklist(dbl)

	phoneCS = &testCertState{version: v, creds: map[cert.Version]*Credential{v: phoneCred}}
	serverCS = &testCertState{version: v, creds: map[cert.Version]*Credential{v: srvCred}}
	return root, subCA, pool, dbl, phoneCS, serverCS
}

func TestMachineIX_SubCAHandshakeAndBackwardCompat(t *testing.T) {
	for _, v := range []cert.Version{cert.Version1, cert.Version2} {
		t.Run(fmt.Sprintf("v%d", v), func(t *testing.T) {
			_, subCA, pool, dbl, phoneCS, serverCS := makeSubCAHandshakePeers(t, v)
			subCAFp, err := subCA.Fingerprint()
			require.NoError(t, err)

			// 2-level phone client initiates -> 1-level server responds
			initR, respR := doFullHandshake(t, phoneCS, serverCS, pool)
			assert.Equal(t, "server-1", initR.RemoteCert.Certificate.Name())
			assert.Empty(t, initR.RemoteCert.IssuerFingerprint)
			assert.Equal(t, "phone-1", respR.RemoteCert.Certificate.Name())
			assert.Equal(t, subCAFp, respR.RemoteCert.IssuerFingerprint)

			// Verify encrypted data exchange
			ct, err := initR.EKey.Encrypt(nil, nil, []byte("ping-from-phone"))
			require.NoError(t, err)
			pt, err := respR.DKey.Decrypt(nil, nil, ct)
			require.NoError(t, err)
			assert.Equal(t, []byte("ping-from-phone"), pt)

			// 1-level server initiates -> 2-level phone responds (reverse direction)
			initR2, respR2 := doFullHandshake(t, serverCS, phoneCS, pool)
			assert.Equal(t, "phone-1", initR2.RemoteCert.Certificate.Name())
			assert.Equal(t, subCAFp, initR2.RemoteCert.IssuerFingerprint)
			assert.Equal(t, "server-1", respR2.RemoteCert.Certificate.Name())

			// Dynamically revoking Sub-CA blocks both new handshakes and cached cert re-verification
			dbl.Add(subCAFp)
			require.ErrorIs(t, pool.VerifyCachedCertificate(time.Now(), respR.RemoteCert), cert.ErrBlockListed)

			_, respM, _, _, err := initiateHandshake(t, phoneCS, testVerifier(pool), serverCS, testVerifier(pool))
			require.ErrorIs(t, err, cert.ErrBlockListed)
			assert.True(t, respM.Failed())
		})
	}
}

func TestMachineIX_RejectsOversizedIssuerCert(t *testing.T) {
	_, _, pool, _, phoneCS, serverCS := makeSubCAHandshakePeers(t, cert.Version2)
	phoneCS.creds[cert.Version2].IssuerBytes = make([]byte, maxIssuerCertSize+1)

	initM, err := NewMachine(
		cert.Version2, phoneCS.getCredential, testVerifier(pool),
		func() (uint32, error) { return 1, nil }, true, header.HandshakeIXPSK0,
	)
	require.NoError(t, err)
	msg1, err := initM.Initiate(nil)
	require.NoError(t, err)

	respM, err := NewMachine(
		cert.Version2, serverCS.getCredential, testVerifier(pool),
		func() (uint32, error) { return 2, nil }, false, header.HandshakeIXPSK0,
	)
	require.NoError(t, err)
	_, _, err = respM.ProcessPacket(nil, msg1)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "issuer cert exceeds maximum size")
	assert.True(t, respM.Failed())
}

func TestMachine_RejectsNonZeroIssuerCertVersionWithoutIssuerCert(t *testing.T) {
	_, _, pool, _, _, serverCS := makeSubCAHandshakePeers(t, cert.Version2)

	respM, err := NewMachine(
		cert.Version2, serverCS.getCredential, testVerifier(pool),
		func() (uint32, error) { return 2, nil }, false, header.HandshakeIXPSK0,
	)
	require.NoError(t, err)

	// Hand-craft a payload carrying Cert + InitiatorIndex + non-zero IssuerCertVersion
	// with empty IssuerCert (MarshalPayload strips IssuerCertVersion when IssuerCert is empty).
	var details []byte
	details = protowire.AppendTag(details, fieldCert, protowire.BytesType)
	details = protowire.AppendBytes(details, []byte("dummy-cert"))
	details = protowire.AppendTag(details, fieldInitiatorIndex, protowire.VarintType)
	details = protowire.AppendVarint(details, 42)
	details = protowire.AppendTag(details, fieldIssuerCertVersion, protowire.VarintType)
	details = protowire.AppendVarint(details, uint64(cert.Version2))
	raw := protowire.AppendTag(nil, 1, protowire.BytesType)
	raw = protowire.AppendBytes(raw, details)

	err = respM.processPayload(raw, msgFlags{expectsPayload: true, expectsCert: true})
	require.ErrorIs(t, err, ErrUnexpectedContent)
	assert.True(t, respM.Failed())
}
