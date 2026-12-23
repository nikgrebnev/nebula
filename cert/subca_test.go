package cert

import (
	"fmt"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func makeTestRootCA(t *testing.T, v Version, curve Curve, notBefore, notAfter time.Time, networks, unsafeNetworks []netip.Prefix, groups []string) (Certificate, []byte) {
	t.Helper()
	pub, priv, err := GenerateSigningKeypair(curve)
	require.NoError(t, err)

	tbs := &TBSCertificate{
		Version:        v,
		Name:           "test-root-ca",
		Networks:       networks,
		UnsafeNetworks: unsafeNetworks,
		Groups:         groups,
		NotBefore:      notBefore,
		NotAfter:       notAfter,
		PublicKey:      pub,
		IsCA:           true,
		Curve:          curve,
	}
	c, err := tbs.Sign(nil, curve, priv)
	require.NoError(t, err)
	return c, priv
}

func makeTestSubCA(t *testing.T, v Version, curve Curve, root Certificate, rootKey []byte, name string, notBefore, notAfter time.Time, networks, unsafeNetworks []netip.Prefix, groups []string) (Certificate, []byte, error) {
	t.Helper()
	pub, priv, err := GenerateSigningKeypair(curve)
	require.NoError(t, err)

	tbs := &TBSCertificate{
		Version:        v,
		Name:           name,
		Networks:       networks,
		UnsafeNetworks: unsafeNetworks,
		Groups:         groups,
		NotBefore:      notBefore,
		NotAfter:       notAfter,
		PublicKey:      pub,
		IsCA:           true,
		Curve:          curve,
	}
	c, err := tbs.Sign(root, curve, rootKey)
	return c, priv, err
}

func makeTestLeaf(t *testing.T, v Version, curve Curve, signer Certificate, signerKey []byte, name string, notBefore, notAfter time.Time, networks, unsafeNetworks []netip.Prefix, groups []string) (Certificate, []byte, error) {
	t.Helper()
	pub, priv, err := GenerateKeypair(curve)
	require.NoError(t, err)

	tbs := &TBSCertificate{
		Version:        v,
		Name:           name,
		Networks:       networks,
		UnsafeNetworks: unsafeNetworks,
		Groups:         groups,
		NotBefore:      notBefore,
		NotAfter:       notAfter,
		PublicKey:      pub,
		IsCA:           false,
		Curve:          curve,
	}
	c, err := tbs.Sign(signer, curve, signerKey)
	return c, priv, err
}

func TestSubCA_ValidTwoLevelChain(t *testing.T) {
	now := time.Now().Round(time.Second)
	for _, v := range []Version{Version1, Version2} {
		t.Run(fmt.Sprintf("v%d", v), func(t *testing.T) {
			rootNet := netip.MustParsePrefix("192.168.100.0/24")
			subCANet := netip.MustParsePrefix("192.168.100.160/27")
			leafNet := netip.MustParsePrefix("192.168.100.165/24")

			root, rootKey := makeTestRootCA(t, v, Curve_CURVE25519,
				now.Add(-time.Hour), now.Add(24*time.Hour),
				[]netip.Prefix{rootNet}, nil, []string{"phones", "laptops"},
			)

			subCA, subCAKey, err := makeTestSubCA(t, v, Curve_CURVE25519, root, rootKey,
				"phone-subca",
				now.Add(-30*time.Minute), now.Add(12*time.Hour),
				[]netip.Prefix{subCANet}, nil, []string{"phones"},
			)
			require.NoError(t, err)
			assert.True(t, subCA.IsCA())
			rootFp, err := root.Fingerprint()
			require.NoError(t, err)
			assert.Equal(t, rootFp, subCA.Issuer())

			// /27 Sub-CA signs a /24 mesh leaf whose host IP lies inside /27
			leaf, _, err := makeTestLeaf(t, v, Curve_CURVE25519, subCA, subCAKey,
				"phone-1",
				now.Add(-10*time.Minute), now.Add(6*time.Hour),
				[]netip.Prefix{leafNet}, nil, []string{"phones"},
			)
			require.NoError(t, err)
			subCAFp, err := subCA.Fingerprint()
			require.NoError(t, err)
			assert.Equal(t, subCAFp, leaf.Issuer())

			pool := NewCAPool()
			require.NoError(t, pool.AddCA(root))

			// 1-level verification without issuer fails (root doesn't match leaf.Issuer())
			_, err = pool.VerifyCertificate(now, leaf)
			require.ErrorIs(t, err, ErrCaNotFound)

			// 2-level chain verification succeeds
			cc, err := pool.VerifyCertificateChain(now, leaf, subCA)
			require.NoError(t, err)
			require.NotNil(t, cc)
			assert.Equal(t, subCAFp, cc.IssuerFingerprint)
			assert.Equal(t, subCAFp, cc.signerFingerprint)
			assert.Equal(t, rootFp, cc.rootFingerprint)
			assert.Contains(t, cc.InvertedGroups, "phones")

			// VerifyCachedCertificate succeeds while valid
			require.NoError(t, pool.VerifyCachedCertificate(now, cc))

			// Wire marshal/unmarshal round-trip of Sub-CA preserves public key & verifies
			rawSubCA, err := subCA.Marshal()
			require.NoError(t, err)
			parsedSubCA, err := UnmarshalCertificate(subCA.Version(), rawSubCA)
			require.NoError(t, err)
			_, err = pool.VerifyCertificateChain(now, leaf, parsedSubCA)
			require.NoError(t, err)
		})
	}
}

func TestSubCA_RejectThirdLevelCA(t *testing.T) {
	now := time.Now().Round(time.Second)
	root, rootKey := makeTestRootCA(t, Version2, Curve_CURVE25519,
		now.Add(-time.Hour), now.Add(24*time.Hour),
		[]netip.Prefix{netip.MustParsePrefix("192.168.100.0/24")}, nil, []string{"phones"},
	)

	subCA, subCAKey, err := makeTestSubCA(t, Version2, Curve_CURVE25519, root, rootKey,
		"level-2-subca",
		now.Add(-30*time.Minute), now.Add(12*time.Hour),
		[]netip.Prefix{netip.MustParsePrefix("192.168.100.160/27")}, nil, []string{"phones"},
	)
	require.NoError(t, err)

	// Attempting to sign a 3rd-level CA with a Sub-CA must fail
	_, _, err = makeTestSubCA(t, Version2, Curve_CURVE25519, subCA, subCAKey,
		"level-3-subca",
		now.Add(-15*time.Minute), now.Add(6*time.Hour),
		[]netip.Prefix{netip.MustParsePrefix("192.168.100.160/28")}, nil, []string{"phones"},
	)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "subordinate CA")
}

func TestSubCA_ConstraintsAndRejections(t *testing.T) {
	now := time.Now().Round(time.Second)
	root, rootKey := makeTestRootCA(t, Version2, Curve_CURVE25519,
		now.Add(-time.Hour), now.Add(24*time.Hour),
		[]netip.Prefix{netip.MustParsePrefix("192.168.100.0/24")}, nil, []string{"phones", "tablets"},
	)

	// Root -> Sub-CA must not omit groups/networks when root restricts them
	_, _, err := makeTestSubCA(t, Version2, Curve_CURVE25519, root, rootKey,
		"no-groups", now.Add(-30*time.Minute), now.Add(12*time.Hour),
		[]netip.Prefix{netip.MustParsePrefix("192.168.100.160/27")}, nil, nil,
	)
	require.Error(t, err)

	_, _, err = makeTestSubCA(t, Version2, Curve_CURVE25519, root, rootKey,
		"no-nets", now.Add(-30*time.Minute), now.Add(12*time.Hour),
		nil, nil, []string{"phones"},
	)
	require.Error(t, err)

	subCA, subCAKey, err := makeTestSubCA(t, Version2, Curve_CURVE25519, root, rootKey,
		"phone-subca", now.Add(-30*time.Minute), now.Add(12*time.Hour),
		[]netip.Prefix{netip.MustParsePrefix("192.168.100.160/27")}, nil, []string{"phones"},
	)
	require.NoError(t, err)

	// Out-of-range leaf IP (192.168.100.50/24 outside 192.168.100.160/27)
	_, _, err = makeTestLeaf(t, Version2, Curve_CURVE25519, subCA, subCAKey,
		"out-of-range", now.Add(-10*time.Minute), now.Add(time.Hour),
		[]netip.Prefix{netip.MustParsePrefix("192.168.100.50/24")}, nil, []string{"phones"},
	)
	require.Error(t, err)

	// Bogus /0 or /7 mask on IPv4 leaf
	for _, bogus := range []string{"192.168.100.165/0", "192.168.100.165/7"} {
		_, _, err = makeTestLeaf(t, Version2, Curve_CURVE25519, subCA, subCAKey,
			"bogus-mask", now.Add(-10*time.Minute), now.Add(time.Hour),
			[]netip.Prefix{netip.MustParsePrefix(bogus)}, nil, []string{"phones"},
		)
		require.Error(t, err, "expected mask %s to be rejected", bogus)
	}

	// Group escalation (trying to mint "tablets" or "admin")
	_, _, err = makeTestLeaf(t, Version2, Curve_CURVE25519, subCA, subCAKey,
		"group-escalation", now.Add(-10*time.Minute), now.Add(time.Hour),
		[]netip.Prefix{netip.MustParsePrefix("192.168.100.165/24")}, nil, []string{"phones", "tablets"},
	)
	require.Error(t, err)

	// Empty groups when Sub-CA has groups
	_, _, err = makeTestLeaf(t, Version2, Curve_CURVE25519, subCA, subCAKey,
		"empty-groups", now.Add(-10*time.Minute), now.Add(time.Hour),
		[]netip.Prefix{netip.MustParsePrefix("192.168.100.165/24")}, nil, nil,
	)
	require.Error(t, err)

	// Non-empty unsafe_networks when Sub-CA has no unsafe_networks
	_, _, err = makeTestLeaf(t, Version2, Curve_CURVE25519, subCA, subCAKey,
		"unsafe-net-leaf", now.Add(-10*time.Minute), now.Add(time.Hour),
		[]netip.Prefix{netip.MustParsePrefix("192.168.100.165/24")},
		[]netip.Prefix{netip.MustParsePrefix("10.20.0.0/16")},
		[]string{"phones"},
	)
	require.Error(t, err)

	// Leaf expiring after Sub-CA
	_, _, err = makeTestLeaf(t, Version2, Curve_CURVE25519, subCA, subCAKey,
		"after-subca", now.Add(-10*time.Minute), now.Add(18*time.Hour),
		[]netip.Prefix{netip.MustParsePrefix("192.168.100.165/24")}, nil, []string{"phones"},
	)
	require.Error(t, err)

	// Reject passing self-signed root as issuer in VerifyCertificateChain
	leafDirect, _, err := makeTestLeaf(t, Version2, Curve_CURVE25519, root, rootKey,
		"direct-leaf", now.Add(-10*time.Minute), now.Add(time.Hour),
		[]netip.Prefix{netip.MustParsePrefix("192.168.100.10/24")}, nil, []string{"phones"},
	)
	require.NoError(t, err)
	pool := NewCAPool()
	require.NoError(t, pool.AddCA(root))
	_, err = pool.VerifyCertificateChain(now, leafDirect, root)
	require.Error(t, err)
	// Passing issuer == nil works for 1-level direct leaf
	_, err = pool.VerifyCertificateChain(now, leafDirect, nil)
	require.NoError(t, err)
}

func TestSubCA_RootVsSubCAPrefixBound(t *testing.T) {
	now := time.Now().Round(time.Second)

	t.Run("rejects leaf wider than root when root is broader than Sub-CA (root /16 -> sub /27 -> leaf /8)", func(t *testing.T) {
		root, rootKey := makeTestRootCA(t, Version2, Curve_CURVE25519,
			now.Add(-time.Hour), now.Add(24*time.Hour),
			[]netip.Prefix{netip.MustParsePrefix("10.42.0.0/16")}, nil, []string{"phones"},
		)
		subCA, subCAKey, err := makeTestSubCA(t, Version2, Curve_CURVE25519, root, rootKey,
			"phone-subca", now.Add(-30*time.Minute), now.Add(12*time.Hour),
			[]netip.Prefix{netip.MustParsePrefix("10.42.100.160/27")}, nil, []string{"phones"},
		)
		require.NoError(t, err)

		// Compromised Sub-CA signs a leaf with /8 (valid against Sub-CA /27 alone,
		// but widens past root CA's /16 supernet).
		leafWide, _, err := makeTestLeaf(t, Version2, Curve_CURVE25519, subCA, subCAKey,
			"wide-leaf", now.Add(-10*time.Minute), now.Add(time.Hour),
			[]netip.Prefix{netip.MustParsePrefix("10.42.100.165/8")}, nil, []string{"phones"},
		)
		require.NoError(t, err)

		pool := NewCAPool()
		require.NoError(t, pool.AddCA(root))

		_, err = pool.VerifyCertificateChain(now, leafWide, subCA)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "root ca")

		// A /24 or /16 leaf within root /16 still passes.
		leafOK, _, err := makeTestLeaf(t, Version2, Curve_CURVE25519, subCA, subCAKey,
			"ok-leaf", now.Add(-10*time.Minute), now.Add(time.Hour),
			[]netip.Prefix{netip.MustParsePrefix("10.42.100.165/16")}, nil, []string{"phones"},
		)
		require.NoError(t, err)
		_, err = pool.VerifyCertificateChain(now, leafOK, subCA)
		require.NoError(t, err)
	})

	t.Run("allows mesh leaf wider than equal root and Sub-CA (root /27 -> sub /27 -> leaf /24)", func(t *testing.T) {
		root, rootKey := makeTestRootCA(t, Version2, Curve_CURVE25519,
			now.Add(-time.Hour), now.Add(24*time.Hour),
			[]netip.Prefix{netip.MustParsePrefix("192.168.100.160/27")}, nil, []string{"phones"},
		)
		subCA, subCAKey, err := makeTestSubCA(t, Version2, Curve_CURVE25519, root, rootKey,
			"phone-subca", now.Add(-30*time.Minute), now.Add(12*time.Hour),
			[]netip.Prefix{netip.MustParsePrefix("192.168.100.160/27")}, nil, []string{"phones"},
		)
		require.NoError(t, err)

		leafMesh, _, err := makeTestLeaf(t, Version2, Curve_CURVE25519, subCA, subCAKey,
			"mesh-phone", now.Add(-10*time.Minute), now.Add(time.Hour),
			[]netip.Prefix{netip.MustParsePrefix("192.168.100.165/24")}, nil, []string{"phones"},
		)
		require.NoError(t, err)

		pool := NewCAPool()
		require.NoError(t, pool.AddCA(root))

		cc, err := pool.VerifyCertificateChain(now, leafMesh, subCA)
		require.NoError(t, err)
		require.NotNil(t, cc)
		rootFp, err := root.Fingerprint()
		require.NoError(t, err)
		assert.Equal(t, rootFp, cc.RootFingerprint())
	})
}

func TestSubCA_ExpiryAndRevocationIncludingCachedAndDynamicBlocklist(t *testing.T) {
	now := time.Now().Round(time.Second)
	root, rootKey := makeTestRootCA(t, Version2, Curve_CURVE25519,
		now.Add(-time.Hour), now.Add(24*time.Hour),
		[]netip.Prefix{netip.MustParsePrefix("192.168.100.0/24")}, nil, []string{"phones"},
	)
	subCA, subCAKey, err := makeTestSubCA(t, Version2, Curve_CURVE25519, root, rootKey,
		"phone-subca", now.Add(-30*time.Minute), now.Add(2*time.Hour),
		[]netip.Prefix{netip.MustParsePrefix("192.168.100.160/27")}, nil, []string{"phones"},
	)
	require.NoError(t, err)

	leaf, _, err := makeTestLeaf(t, Version2, Curve_CURVE25519, subCA, subCAKey,
		"phone-1", now.Add(-10*time.Minute), now.Add(90*time.Minute),
		[]netip.Prefix{netip.MustParsePrefix("192.168.100.165/24")}, nil, []string{"phones"},
	)
	require.NoError(t, err)

	leafFp, err := leaf.Fingerprint()
	require.NoError(t, err)
	subCAFp, err := subCA.Fingerprint()
	require.NoError(t, err)

	pool := NewCAPool()
	require.NoError(t, pool.AddCA(root))
	dbl := NewDynamicBlocklist()
	pool.SetDynamicBlocklist(dbl)

	cc, err := pool.VerifyCertificateChain(now, leaf, subCA)
	require.NoError(t, err)
	require.NoError(t, pool.VerifyCachedCertificate(now, cc))

	// Expired leaf (after 90m, before Sub-CA 2h)
	require.ErrorIs(t, pool.VerifyCachedCertificate(now.Add(100*time.Minute), cc), ErrExpired)
	_, err = pool.VerifyCertificateChain(now.Add(100*time.Minute), leaf, subCA)
	require.ErrorIs(t, err, ErrExpired)

	// Expired Sub-CA (after 2h, before root 24h)
	require.ErrorIs(t, pool.VerifyCachedCertificate(now.Add(3*time.Hour), cc), ErrExpired)
	_, err = pool.VerifyCertificateChain(now.Add(3*time.Hour), leaf, subCA)
	require.ErrorIs(t, err, ErrExpired)

	// Expired root (after 25h)
	require.ErrorIs(t, pool.VerifyCachedCertificate(now.Add(25*time.Hour), cc), ErrRootExpired)

	// Revoke leaf dynamically (with uppercase input to verify normalization)
	dbl.Add(strings.ToUpper(leafFp))
	assert.True(t, pool.IsBlocklisted(leafFp))
	_, err = pool.VerifyCertificateChain(now, leaf, subCA)
	require.ErrorIs(t, err, ErrBlockListed)
	require.ErrorIs(t, pool.VerifyCachedCertificate(now, cc), ErrBlockListed)

	// Un-revoke leaf, then revoke Sub-CA dynamically
	dbl.Remove(leafFp)
	require.NoError(t, pool.VerifyCachedCertificate(now, cc))

	dbl.Add(subCAFp)
	_, err = pool.VerifyCertificateChain(now, leaf, subCA)
	require.ErrorIs(t, err, ErrBlockListed)
	require.ErrorIs(t, pool.VerifyCachedCertificate(now, cc), ErrBlockListed)

	// Replace clears old entries and sets new ones
	dbl.Replace([]string{leafFp})
	assert.Equal(t, []string{leafFp}, dbl.List())
	assert.False(t, dbl.Contains(subCAFp))
	assert.True(t, dbl.Contains(leafFp))
}

func TestDynamicBlocklist_Concurrency(t *testing.T) {
	dbl := NewDynamicBlocklist()
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for j := range 100 {
				fp := "deadbeef" + string(rune('a'+id))
				if j%3 == 0 {
					dbl.Add(fp)
				} else if j%3 == 1 {
					_ = dbl.Contains(fp)
					_ = dbl.List()
				} else {
					dbl.Remove(fp)
				}
			}
		}(i)
	}
	wg.Wait()
}
