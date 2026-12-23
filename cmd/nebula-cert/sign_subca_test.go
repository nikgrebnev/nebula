package main

import (
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/slackhq/nebula/cert"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func Test_signSubCA_AndVerifyEndToEnd(t *testing.T) {
	for _, ver := range []string{"1", "2"} {
		t.Run("v"+ver, func(t *testing.T) {
			dir := t.TempDir()
			rootCrt := filepath.Join(dir, "ca.crt")
			rootKey := filepath.Join(dir, "ca.key")
			subCrt := filepath.Join(dir, "phone-subca.crt")
			subKey := filepath.Join(dir, "phone-subca.key")
			subQR := filepath.Join(dir, "phone-subca.png")
			leafCrt := filepath.Join(dir, "phone-1.crt")
			leafKey := filepath.Join(dir, "phone-1.key")
			bundleCrt := filepath.Join(dir, "phone-1-bundle.crt")

			ob, eb := &bytes.Buffer{}, &bytes.Buffer{}
			require.NoError(t, ca([]string{
				"-version", ver,
				"-name", "test-root",
				"-networks", "192.168.100.0/24",
				"-groups", "phones,servers",
				"-duration", "24h",
				"-out-crt", rootCrt,
				"-out-key", rootKey,
			}, ob, eb, nil))

			// Create Sub-CA constrained to /27 and group "phones"
			ob.Reset()
			eb.Reset()
			require.NoError(t, signSubCA([]string{
				"-ca-crt", rootCrt,
				"-ca-key", rootKey,
				"-name", "phone-subca",
				"-networks", "192.168.100.160/27",
				"-groups", "phones",
				"-duration", "12h",
				"-out-crt", subCrt,
				"-out-key", subKey,
				"-out-qr", subQR,
			}, ob, eb, nil))

			if runtime.GOOS != "windows" {
				info, err := os.Stat(subKey)
				require.NoError(t, err)
				assert.Equal(t, os.FileMode(0600), info.Mode().Perm())
			}

			rawSub, err := os.ReadFile(subCrt)
			require.NoError(t, err)
			subCert, _, err := cert.UnmarshalCertificateFromPEM(rawSub)
			require.NoError(t, err)
			assert.True(t, subCert.IsCA())
			assert.NotEmpty(t, subCert.Issuer())

			_, err = os.Stat(subQR)
			require.NoError(t, err)

			// 3rd-level Sub-CA signing must be refused
			err = signSubCA([]string{
				"-ca-crt", subCrt,
				"-ca-key", subKey,
				"-name", "level3",
				"-networks", "192.168.100.160/28",
				"-groups", "phones",
				"-duration", "6h",
				"-out-crt", filepath.Join(dir, "l3.crt"),
				"-out-key", filepath.Join(dir, "l3.key"),
			}, ob, eb, nil)
			require.Error(t, err)

			// Sign /24 mesh leaf under /27 Sub-CA using standard `sign`
			require.NoError(t, signCert([]string{
				"-ca-crt", subCrt,
				"-ca-key", subKey,
				"-name", "phone-1",
				"-networks", "192.168.100.165/24",
				"-groups", "phones",
				"-duration", "6h",
				"-out-crt", leafCrt,
				"-out-key", leafKey,
			}, ob, eb, nil))

			// Verify without -issuer fails (only leaf present)
			err = verify([]string{"-ca", rootCrt, "-crt", leafCrt}, ob, eb)
			require.ErrorIs(t, err, cert.ErrCaNotFound)

			// Verify with -issuer succeeds
			require.NoError(t, verify([]string{"-ca", rootCrt, "-crt", leafCrt, "-issuer", subCrt}, ob, eb))

			// Verify 2-PEM bundle in -crt without -issuer succeeds
			rawLeaf, err := os.ReadFile(leafCrt)
			require.NoError(t, err)
			require.NoError(t, os.WriteFile(bundleCrt, append(rawLeaf, rawSub...), 0600))
			require.NoError(t, verify([]string{"-ca", rootCrt, "-crt", bundleCrt}, ob, eb))
		})
	}
}

func Test_signSubCA_RejectsRootExpiringUnderOneSecond(t *testing.T) {
	dir := t.TempDir()
	rootCrt := filepath.Join(dir, "ca.crt")
	rootKey := filepath.Join(dir, "ca.key")

	pub, priv, err := cert.GenerateSigningKeypair(cert.Curve_CURVE25519)
	require.NoError(t, err)
	// Nebula certificates store Unix-second timestamps. Align to just after a whole
	// second so NotAfter (the next whole second) is deterministically in (0, 1s).
	var now, notAfter time.Time
	for {
		now = time.Now()
		notAfter = now.Truncate(time.Second).Add(time.Second)
		if time.Until(notAfter) >= 700*time.Millisecond {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	root, err := (&cert.TBSCertificate{
		Version:   cert.Version2,
		Name:      "expiring-root",
		NotBefore: now.Add(-time.Minute),
		NotAfter:  notAfter,
		PublicKey: pub,
		IsCA:      true,
		Curve:     cert.Curve_CURVE25519,
	}).Sign(nil, cert.Curve_CURVE25519, priv)
	require.NoError(t, err)

	rootPEM, err := root.MarshalPEM()
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(rootCrt, rootPEM, 0600))
	require.NoError(t, os.WriteFile(rootKey, cert.MarshalSigningPrivateKeyToPEM(cert.Curve_CURVE25519, priv), 0600))

	ob, eb := &bytes.Buffer{}, &bytes.Buffer{}
	err = signSubCA([]string{
		"-ca-crt", rootCrt,
		"-ca-key", rootKey,
		"-name", "too-late-subca",
		"-out-crt", filepath.Join(dir, "sub.crt"),
		"-out-key", filepath.Join(dir, "sub.key"),
	}, ob, eb, nil)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "expires too soon")
}
