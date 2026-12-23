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
