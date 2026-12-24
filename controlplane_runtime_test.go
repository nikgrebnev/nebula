package nebula

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/slackhq/nebula/cert"
	"github.com/slackhq/nebula/config"
	"github.com/slackhq/nebula/controlplane"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func generateTestCA(t *testing.T, name string) (cert.Certificate, []byte, []byte, string, string) {
	t.Helper()
	now := time.Now().UTC().Round(time.Second)
	pub, priv, err := cert.GenerateSigningKeypair(cert.Curve_CURVE25519)
	require.NoError(t, err)

	caCert, err := (&cert.TBSCertificate{
		Version:   cert.Version2,
		Name:      name,
		NotBefore: now.Add(-time.Hour),
		NotAfter:  now.Add(48 * time.Hour),
		PublicKey: pub,
		IsCA:      true,
		Curve:     cert.Curve_CURVE25519,
	}).Sign(nil, cert.Curve_CURVE25519, priv)
	require.NoError(t, err)

	caPEM, err := caCert.MarshalPEM()
	require.NoError(t, err)
	caKeyPEM := cert.MarshalSigningPrivateKeyToPEM(cert.Curve_CURVE25519, priv)
	return caCert, caPEM, caKeyPEM, string(caPEM), string(caKeyPEM)
}

func generateTestLeafMaterial(t *testing.T, caCert cert.Certificate, caKey []byte, name, cidr string) (string, string) {
	t.Helper()
	now := time.Now().UTC().Round(time.Second)
	pub, priv, err := cert.GenerateKeypair(cert.Curve_CURVE25519)
	require.NoError(t, err)

	leaf, err := (&cert.TBSCertificate{
		Version:   cert.Version2,
		Name:      name,
		Networks:  []netip.Prefix{netip.MustParsePrefix(cidr)},
		NotBefore: now.Add(-time.Minute),
		NotAfter:  now.Add(24 * time.Hour),
		PublicKey: pub,
		IsCA:      false,
		Curve:     cert.Curve_CURVE25519,
	}).Sign(caCert, cert.Curve_CURVE25519, caKey)
	require.NoError(t, err)

	cPEM, err := leaf.MarshalPEM()
	require.NoError(t, err)
	kPEM := cert.MarshalPrivateKeyToPEM(cert.Curve_CURVE25519, priv)
	return string(cPEM), string(kPEM)
}

func TestControlPlaneRuntimeConfigValidation(t *testing.T) {
	dir := t.TempDir()
	caCert, caPEM, caKeyPEM, caPEMStr, caKeyPEMStr := generateTestCA(t, "test-root-ca")
	_ = caCert
	var _, caPriv, _ = cert.GenerateSigningKeypair(cert.Curve_CURVE25519)
	_ = caPriv

	caCertPath := filepath.Join(dir, "ca.crt")
	caKeyPath := filepath.Join(dir, "ca.key")
	require.NoError(t, os.WriteFile(caCertPath, caPEM, 0o644))
	require.NoError(t, os.WriteFile(caKeyPath, caKeyPEM, 0o600))

	// Sign a real leaf cert matching the CA for Main(configTest=true).
	rawCAKey, _, _, err := cert.UnmarshalSigningPrivateKeyFromPEM(caKeyPEM)
	require.NoError(t, err)
	parsedCA, _, err := cert.UnmarshalCertificateFromPEM(caPEM)
	require.NoError(t, err)
	leafCertPEM, leafKeyPEM := generateTestLeafMaterial(t, parsedCA, rawCAKey, "node-1", "10.100.0.10/24")

	cpPub, _, err := controlplane.GenerateSigningKeyPair()
	require.NoError(t, err)
	cpPubB64 := controlplane.EncodePublicKey(cpPub)

	discard := slog.New(slog.NewTextHandler(io.Discard, nil))

	t.Run("valid mesh_dns control_plane and sync_agent stanzas pass configTest", func(t *testing.T) {
		yamlCfg := `
pki:
  ca: |
` + indentBlock(caPEMStr, 4) + `
  cert: |
` + indentBlock(leafCertPEM, 4) + `
  key: |
` + indentBlock(leafKeyPEM, 4) + `
tun:
  disabled: true
listen:
  host: 127.0.0.1
  port: 0
mesh_dns:
  enabled: true
  listen: 127.0.0.1:0
  domain: mesh.example.org
  hosts:
    api: 10.100.0.10
  exit_groups:
    eu:
      - 10.100.0.20
  domain_routes:
    - pattern: "*.internal.example.org"
      exit_group: eu
control_plane:
  enabled: true
  listen: 127.0.0.1:4299
  bootstrap_listen: 127.0.0.1:4298
  public_base_url: https://cp.example.org:4298
  topology_path: ` + filepath.Join(dir, "topology.yaml") + `
  signing_key_path: ` + filepath.Join(dir, "cp.key") + `
  ca_cert: ` + caCertPath + `
  ca_key: ` + caKeyPath + `
sync_agent:
  enabled: true
  control_plane_url: http://10.100.0.1:4299
  network_id: fleet-example
  node_id: node-1
  control_plane_public_key: ` + cpPubB64 + `
  config_path: ` + filepath.Join(dir, "config.yaml") + `
  state_dir: ` + dir + `
  poll_interval: 30s
  rollback_timeout: 45s
  auto_apply: true
  auto_renew: true
  renew_before: 336h
  renew_check_interval: 6h
`
		c := config.NewC(discard)
		require.NoError(t, c.LoadString(yamlCfg))

		cpCfg, err := parseControlPlaneRuntimeConfig(c)
		require.NoError(t, err)
		assert.True(t, cpCfg.Enabled)
		assert.Equal(t, "https://cp.example.org:4298", cpCfg.PublicBaseURL)
		assert.Equal(t, caCertPath, cpCfg.CACert)

		syncCfg, err := parseSyncAgentRuntimeConfig(c)
		require.NoError(t, err)
		assert.True(t, syncCfg.Enabled)
		assert.Equal(t, 45*time.Second, syncCfg.RollbackTimeout)
		assert.Equal(t, 336*time.Hour, syncCfg.RenewBefore)

		_, err = Main(c, true, "test", discard, nil)
		require.NoError(t, err)
	})

	t.Run("invalid control_plane and sync_agent configs fail configTest", func(t *testing.T) {
		badCP := config.NewC(discard)
		require.NoError(t, badCP.LoadString(`
control_plane:
  enabled: true
  listen: not-a-host-port
`))
		_, err := parseControlPlaneRuntimeConfig(badCP)
		require.Error(t, err)

		mismatchedCA := config.NewC(discard)
		require.NoError(t, mismatchedCA.LoadString(`
control_plane:
  enabled: true
  ca_cert: ` + caCertPath + `
`))
		_, err = parseControlPlaneRuntimeConfig(mismatchedCA)
		require.Error(t, err)

		badSync := config.NewC(discard)
		require.NoError(t, badSync.LoadString(`
sync_agent:
  enabled: true
  control_plane_url: ftp://10.100.0.1:4299
  network_id: fleet
  node_id: node-1
  control_plane_public_key: ` + cpPubB64 + `
  state_dir: ` + dir + `
`))
		_, err = parseSyncAgentRuntimeConfig(badSync)
		require.Error(t, err)

		badPub := config.NewC(discard)
		require.NoError(t, badPub.LoadString(`
sync_agent:
  enabled: true
  control_plane_url: http://10.100.0.1:4299
  network_id: fleet
  node_id: node-1
  control_plane_public_key: invalid-base64
  state_dir: ` + dir + `
`))
		_, err = parseSyncAgentRuntimeConfig(badPub)
		require.Error(t, err)

		// Inline CA PEM strings also validate cleanly.
		inlineCA := config.NewC(discard)
		require.NoError(t, inlineCA.LoadString(`
control_plane:
  enabled: true
  ca_cert: |
` + indentBlock(caPEMStr, 4) + `
  ca_key: |
` + indentBlock(caKeyPEMStr, 4)))
		_, err = parseControlPlaneRuntimeConfig(inlineCA)
		require.NoError(t, err)

		// Reject empty signing_key_path, non-loopback admin without flag, and public_base_url without bootstrap_listen.
		emptySignKey := config.NewC(discard)
		require.NoError(t, emptySignKey.LoadString(`
control_plane:
  enabled: true
  signing_key_path: ""
`))
		_, err = parseControlPlaneRuntimeConfig(emptySignKey)
		require.Error(t, err)

		nonLoopback := config.NewC(discard)
		require.NoError(t, nonLoopback.LoadString(`
control_plane:
  enabled: true
  listen: 0.0.0.0:4299
`))
		_, err = parseControlPlaneRuntimeConfig(nonLoopback)
		require.Error(t, err)

		pubWithoutBoot := config.NewC(discard)
		require.NoError(t, pubWithoutBoot.LoadString(`
control_plane:
  enabled: true
  public_base_url: https://cp.example.org:4298
`))
		_, err = parseControlPlaneRuntimeConfig(pubWithoutBoot)
		require.Error(t, err)
	})
}

func TestControlPlaneRuntimeRealCACertSignerAndRenewer(t *testing.T) {
	caCert, caPEM, caKeyPEM, _, _ := generateTestCA(t, "fleet-example-ca")

	dir := t.TempDir()
	caCertPath := filepath.Join(dir, "ca.crt")
	caKeyPath := filepath.Join(dir, "ca.key")
	require.NoError(t, os.WriteFile(caCertPath, caPEM, 0o644))
	require.NoError(t, os.WriteFile(caKeyPath, caKeyPEM, 0o600))

	signer, renewer, verifierFactory, err := newNebulaCACertSignerAndRenewer(caCertPath, caKeyPath, "")
	require.NoError(t, err)

	topo := &controlplane.Topology{
		Version: controlplane.SchemaVersion,
		Rev:     1,
		Network: controlplane.NetworkConfig{
			Name:         "fleet-example",
			CIDR:         "10.100.0.0/24",
			CertDuration: "12h",
		},
		Profiles: map[string]controlplane.NodeProfile{
			"exit": {
				Role:        "exit",
				Groups:      []string{"servers", "exits"},
				CertSubnets: []string{"198.51.100.0/24"},
			},
		},
		Nodes: []controlplane.NodeSpec{
			{
				ID:          "exit-1",
				Name:        "exit-1",
				VPNIP:       "10.100.0.20",
				Profile:     "exit",
				Groups:      []string{"eu"},
				CertSubnets: []string{"0.0.0.0/0"},
			},
		},
	}

	leafPub, leafPriv, err := cert.GenerateKeypair(cert.Curve_CURVE25519)
	require.NoError(t, err)
	leafPubPEM := cert.MarshalPublicKeyToPEM(cert.Curve_CURVE25519, leafPub)

	certPEM, outCAPEM, rootIssuerPEM, err := signer(context.Background(), topo, &topo.Nodes[0], leafPubPEM)
	require.NoError(t, err)
	assert.NotEmpty(t, outCAPEM)
	assert.Empty(t, rootIssuerPEM)

	minted, _, err := cert.UnmarshalCertificateFromPEM([]byte(certPEM))
	require.NoError(t, err)
	assert.True(t, minted.CheckSignature(caCert.PublicKey()))
	assert.Equal(t, "exit-1", minted.Name())
	assert.Equal(t, []netip.Prefix{netip.MustParsePrefix("10.100.0.20/24")}, minted.Networks())
	assert.ElementsMatch(t, []string{"servers", "exits", "eu"}, minted.Groups())
	assert.ElementsMatch(t, []netip.Prefix{
		netip.MustParsePrefix("198.51.100.0/24"),
		netip.MustParsePrefix("0.0.0.0/0"),
	}, minted.UnsafeNetworks())

	// Verify real constant-time X25519 Proof-of-Possession with server DH key.
	cpPub, cpPriv, err := controlplane.GenerateSigningKeyPair()
	require.NoError(t, err)
	cpDHPriv, err := controlplane.DeriveRenewalDHKey(cpPriv)
	require.NoError(t, err)
	dhSig, err := controlplane.SignDHPublicKey(cpPriv, cpDHPriv.PublicKey().Bytes())
	require.NoError(t, err)
	require.NoError(t, controlplane.VerifySignedDHPublicKey(cpPub, cpDHPriv.PublicKey().Bytes(), dhSig))

	verifier := verifierFactory(cpDHPriv)

	renewPub, _, err := cert.GenerateKeypair(cert.Curve_CURVE25519)
	require.NoError(t, err)
	renewPubPEM := string(cert.MarshalPublicKeyToPEM(cert.Curve_CURVE25519, renewPub))

	ts := time.Now().UTC()
	nonce := "nonce-1"
	payload := controlplane.CanonicalRenewPayload("exit-1", renewPubPEM, ts, nonce)
	realProof, err := controlplane.ComputeX25519RenewalProof(leafPriv, cpDHPriv.PublicKey().Bytes(), payload)
	require.NoError(t, err)

	req := controlplane.RenewRequest{
		NodeID:          "exit-1",
		CurrentCertPEM:  certPEM,
		NewPublicKeyPEM: renewPubPEM,
		Timestamp:       ts,
		Nonce:           nonce,
		Signature:       realProof,
	}
	require.NoError(t, verifier(context.Background(), &topo.Nodes[0], req, payload))

	// Tampered proof, wrong private key, and missing current_cert_pem MUST fail.
	badSigReq := req
	badSigReq.Signature = append([]byte(nil), realProof...)
	badSigReq.Signature[0] ^= 0xff
	require.Error(t, verifier(context.Background(), &topo.Nodes[0], badSigReq, payload))

	_, attackerPriv, err := cert.GenerateKeypair(cert.Curve_CURVE25519)
	require.NoError(t, err)
	wrongKeyProof, err := controlplane.ComputeX25519RenewalProof(attackerPriv, cpDHPriv.PublicKey().Bytes(), payload)
	require.NoError(t, err)
	wrongKeyReq := req
	wrongKeyReq.Signature = wrongKeyProof
	require.Error(t, verifier(context.Background(), &topo.Nodes[0], wrongKeyReq, payload))

	noCertReq := req
	noCertReq.CurrentCertPEM = ""
	require.Error(t, verifier(context.Background(), &topo.Nodes[0], noCertReq, payload))

	renewCertPEM, _, _, notAfter, err := renewer(context.Background(), topo, &topo.Nodes[0], renewPubPEM)
	require.NoError(t, err)
	assert.True(t, notAfter.After(time.Now().UTC()))
	renewed, _, err := cert.UnmarshalCertificateFromPEM([]byte(renewCertPEM))
	require.NoError(t, err)
	assert.True(t, renewed.CheckSignature(caCert.PublicKey()))
	assert.Equal(t, renewPub, renewed.PublicKey())

	// Sub-CA without a self-signed Root CA MUST be rejected, while Sub-CA + root_ca_cert
	// (or multi-cert PEM bundle) returns caPEM=RootCA, issuerPEM=SubCA and verifies via CAPool.
	rawRootPriv, _, _, err := cert.UnmarshalSigningPrivateKeyFromPEM(caKeyPEM)
	require.NoError(t, err)
	subPub, subPriv, err := cert.GenerateSigningKeypair(cert.Curve_CURVE25519)
	require.NoError(t, err)
	subCA, err := (&cert.TBSCertificate{
		Version:   cert.Version2,
		Name:      "fleet-sub-ca",
		Networks:  []netip.Prefix{netip.MustParsePrefix("10.100.0.0/24")},
		NotBefore: time.Now().UTC().Add(-30 * time.Minute),
		NotAfter:  time.Now().UTC().Add(24 * time.Hour),
		PublicKey: subPub,
		IsCA:      true,
		Curve:     cert.Curve_CURVE25519,
	}).Sign(caCert, cert.Curve_CURVE25519, rawRootPriv)
	require.NoError(t, err)
	subCAPEM, err := subCA.MarshalPEM()
	require.NoError(t, err)
	subCAKeyPEM := cert.MarshalSigningPrivateKeyToPEM(cert.Curve_CURVE25519, subPriv)

	_, _, _, err = newNebulaCACertSignerAndRenewer(string(subCAPEM), string(subCAKeyPEM), "")
	require.Error(t, err)

	subSigner, _, _, err := newNebulaCACertSignerAndRenewer(string(subCAPEM), string(subCAKeyPEM), string(caPEM))
	require.NoError(t, err)
	subLeafCertPEM, gotCAPEM, gotIssuerPEM, err := subSigner(context.Background(), topo, &controlplane.NodeSpec{
		ID:    "client-1",
		Name:  "client-1",
		VPNIP: "10.100.0.21",
	}, leafPubPEM)
	require.NoError(t, err)
	assert.Equal(t, string(caPEM), gotCAPEM)
	assert.Equal(t, string(subCAPEM), gotIssuerPEM)

	caPool := cert.NewCAPool()
	parsedRootCA, _, err := cert.UnmarshalCertificateFromPEM([]byte(gotCAPEM))
	require.NoError(t, err)
	require.NoError(t, caPool.AddCA(parsedRootCA))
	parsedLeaf, _, err := cert.UnmarshalCertificateFromPEM([]byte(subLeafCertPEM))
	require.NoError(t, err)
	parsedIssuer, _, err := cert.UnmarshalCertificateFromPEM([]byte(gotIssuerPEM))
	require.NoError(t, err)
	_, err = caPool.VerifyCertificateChain(time.Now().UTC(), parsedLeaf, parsedIssuer)
	require.NoError(t, err)

	// Multi-cert bundle in ca_cert (Sub-CA followed by Root CA) also works without root_ca_cert.
	bundleSigner, _, _, err := newNebulaCACertSignerAndRenewer(string(subCAPEM)+"\n"+string(caPEM), string(subCAKeyPEM), "")
	require.NoError(t, err)
	_, bundleCAPEM, bundleIssuerPEM, err := bundleSigner(context.Background(), topo, &controlplane.NodeSpec{
		ID:    "client-1",
		Name:  "client-1",
		VPNIP: "10.100.0.21",
	}, leafPubPEM)
	require.NoError(t, err)
	assert.Equal(t, string(caPEM), bundleCAPEM)
	assert.Equal(t, string(subCAPEM), bundleIssuerPEM)

	// parseControlPlaneRuntimeConfig accepts control_plane.root_ca_cert alongside Sub-CA.
	subCertPath := filepath.Join(dir, "sub-ca.crt")
	subKeyPath := filepath.Join(dir, "sub-ca.key")
	require.NoError(t, os.WriteFile(subCertPath, subCAPEM, 0o644))
	require.NoError(t, os.WriteFile(subKeyPath, subCAKeyPEM, 0o600))
	subCPCfg := config.NewC(slog.New(slog.NewTextHandler(io.Discard, nil)))
	require.NoError(t, subCPCfg.LoadString(`
control_plane:
  enabled: true
  ca_cert: `+subCertPath+`
  ca_key: `+subKeyPath+`
  root_ca_cert: `+caCertPath+`
`))
	parsedSubCP, err := parseControlPlaneRuntimeConfig(subCPCfg)
	require.NoError(t, err)
	assert.Equal(t, caCertPath, parsedSubCP.RootCACert)
}

func TestControlPlaneRuntimeConfigValidatorRemoteNodes(t *testing.T) {
	validator := newControlPlaneConfigValidator("test-build")
	localValidator := newNebulaConfigValidator("test-build")

	topo := &controlplane.Topology{
		Version: controlplane.SchemaVersion,
		Rev:     1,
		Network: controlplane.NetworkConfig{
			Name:      "fleet-remote-validation",
			CIDR:      "10.100.0.0/24",
			DNSDomain: "mesh.example.org",
		},
		Defaults: controlplane.DefaultsConfig{
			PKIDir: "/nonexistent/etc/nebula",
			MeshDNS: &controlplane.MeshDNSSpec{
				Enabled: boolPtr(true),
				Listen:  "127.0.0.1:5353",
			},
		},
		Nodes: []controlplane.NodeSpec{
			{
				ID:           "lh-1",
				Name:         "lh-1",
				VPNIP:        "10.100.0.1",
				AmLighthouse: boolPtr(true),
				BindHost:     "192.0.2.10",
				Port:         intPtr(4242),
			},
			{
				ID:          "exit-remote",
				Name:        "exit-remote",
				VPNIP:       "10.100.0.20",
				CertSubnets: []string{"0.0.0.0/0"},
				StatusPort:  intPtr(9090),
				ExitNAT: &controlplane.ExitNATSpec{
					Mode: "internet",
				},
				EgressProxy: &controlplane.EgressProxySpec{
					Enabled: boolPtr(true),
					Port:    1080,
				},
				PhoneVPN: &controlplane.PhoneVPNNodeOverride{
					Enabled:    boolPtr(true),
					StateFile:  "/nonexistent/var/lib/nebula/phones.json",
					PoolCIDR:   "10.100.0.128/25",
					RootCACert: "/nonexistent/etc/nebula/phone-root.crt",
					IssuerCert: "/nonexistent/etc/nebula/phone-issuer.crt",
					IssuerKey:  "/nonexistent/etc/nebula/phone-issuer.key",
				},
			},
		},
	}

	compiled, err := controlplane.CompileNode(topo, "exit-remote", controlplane.CompileOptions{})
	require.NoError(t, err)

	// Local SyncAgent validator MUST fail because /nonexistent/etc/nebula/* does not exist on CP host.
	require.Error(t, localValidator(compiled.NebulaYAML))

	// Server-side ControlPlane validator MUST validate remote node YAML cleanly.
	require.NoError(t, validator(compiled.NebulaYAML))

	// Genuinely invalid Nebula configs MUST still be rejected by newControlPlaneConfigValidator.
	baseRemoteYAML := `
pki:
  ca: /nonexistent/etc/nebula/ca.crt
  cert: /nonexistent/etc/nebula/node.crt
  key: /nonexistent/etc/nebula/node.key
tun:
  disabled: true
listen:
  host: 0.0.0.0
  port: 4242
`
	require.NoError(t, validator(baseRemoteYAML))

	badExitNat := baseRemoteYAML + `
exit_nat:
  enabled: true
  allow_cidrs:
    - not-a-cidr
`
	require.Error(t, validator(badExitNat))

	badFirewall := baseRemoteYAML + `
firewall:
  inbound:
    - port: not-a-port
      proto: tcp
      host: any
`
	require.Error(t, validator(badFirewall))

	badUplinks := `
pki:
  ca: /nonexistent/etc/nebula/ca.crt
  cert: /nonexistent/etc/nebula/node.crt
  key: /nonexistent/etc/nebula/node.key
tun:
  disabled: true
listen:
  uplinks:
    - host: 127.0.0.1
      port: -1
`
	require.Error(t, validator(badUplinks))
}

func TestControlPlaneRuntimeLiveServerSyncAndMeshDNS(t *testing.T) {
	dir := t.TempDir()
	topoPath := filepath.Join(dir, "topology.yaml")
	signingKeyPath := filepath.Join(dir, "cp-ed25519.key")
	stateDir := filepath.Join(dir, "state")
	caCert, caPEM, caKeyPEM, _, _ := generateTestCA(t, "live-ca")
	rawCAKey, _, _, err := cert.UnmarshalSigningPrivateKeyFromPEM(caKeyPEM)
	require.NoError(t, err)

	pkiDir := filepath.Join(dir, "pki")
	require.NoError(t, os.MkdirAll(pkiDir, 0o700))
	nodeACert, nodeAKey := generateTestLeafMaterial(t, caCert, rawCAKey, "node-a", "10.100.0.10/24")
	require.NoError(t, os.WriteFile(filepath.Join(pkiDir, "ca.crt"), caPEM, 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(pkiDir, "node.crt"), []byte(nodeACert), 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(pkiDir, "node.key"), []byte(nodeAKey), 0o600))

	// Build initial topology rev 1.
	topo1 := &controlplane.Topology{
		Version: controlplane.SchemaVersion,
		Rev:     1,
		Network: controlplane.NetworkConfig{
			Name:      "fleet-live",
			CIDR:      "10.100.0.0/24",
			DNSDomain: "mesh.example.org",
		},
		Defaults: controlplane.DefaultsConfig{
			PKIDir: pkiDir,
		},
		ExitGroups: map[string]controlplane.ExitGroup{
			"eu": {Exits: []string{"10.100.0.20"}},
		},
		DomainRoutes: []controlplane.DomainRoute{
			{Pattern: "*.internal.example.org", ExitGroup: "eu"},
		},
		Nodes: []controlplane.NodeSpec{
			{
				ID:           "lh-1",
				Name:         "lh-1",
				VPNIP:        "10.100.0.1",
				AmLighthouse: boolPtr(true),
				BindHost:     "192.0.2.10",
				Port:         intPtr(4242),
			},
			{
				ID:    "node-a",
				Name:  "node-a",
				VPNIP: "10.100.0.10",
			},
			{
				ID:          "exit-eu",
				Name:        "exit-eu",
				VPNIP:       "10.100.0.20",
				CertSubnets: []string{"0.0.0.0/0"},
				ExitNAT: &controlplane.ExitNATSpec{
					Mode: "internet",
				},
			},
		},
	}
	store := controlplane.NewStore(topoPath)
	_, err = store.Save(topo1)
	require.NoError(t, err)

	srv, err := buildControlPlaneServer(ControlPlaneRuntimeConfig{
		Enabled:        true,
		Listen:         "127.0.0.1:0",
		TopologyPath:   topoPath,
		SigningKeyPath: signingKeyPath,
		AdminToken:     "test-admin-token",
	}, "test-build")
	require.NoError(t, err)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	srvErrCh := make(chan error, 1)
	go func() {
		srvErrCh <- srv.Start(ctx)
	}()
	defer func() {
		require.NoError(t, srv.Close())
	}()

	var adminAddr string
	require.Eventually(t, func() bool {
		adminAddr = srv.AdminBoundAddr()
		return adminAddr != ""
	}, 3*time.Second, 10*time.Millisecond)
	cpURL := "http://" + adminAddr

	// Start a live MeshDNS server on loopback :0.
	meshDNS, err := NewMeshDNS(MeshDNSConfig{
		Enabled: true,
		Listen:  "127.0.0.1:0",
		Domain:  "mesh.example.org",
	}, MeshDNSOptions{
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	require.NoError(t, err)
	require.NoError(t, meshDNS.Start(ctx))
	defer func() {
		require.NoError(t, meshDNS.Close())
	}()
	dnsAddr := meshDNS.BoundAddr()
	require.NotEmpty(t, dnsAddr)

	// Compile node-a's rev 1 YAML on disk so SyncAgent treats rev 1 as hot-reloadable.
	compiled1, err := controlplane.CompileNode(topo1, "node-a", controlplane.CompileOptions{})
	require.NoError(t, err)
	nodeCfgPath := filepath.Join(dir, "node-a.yaml")
	require.NoError(t, os.WriteFile(nodeCfgPath, []byte(compiled1.NebulaYAML), 0o600))

	testHTTPClient := &http.Client{
		Timeout:   2 * time.Second,
		Transport: &http.Transport{DisableKeepAlives: true},
	}
	defer testHTTPClient.CloseIdleConnections()

	agentCfg := controlplane.DefaultSyncAgentConfig()
	agentCfg.ControlPlaneURL = cpURL
	agentCfg.NetworkID = "fleet-live"
	agentCfg.NodeID = "node-a"
	agentCfg.ControlPlanePubKey = srv.PublicKey()
	agentCfg.ConfigPath = nodeCfgPath
	agentCfg.StateDir = stateDir
	agentCfg.PollInterval = 50 * time.Millisecond
	agentCfg.RollbackTimeout = 500 * time.Millisecond
	agentCfg.HTTPClient = testHTTPClient
	agentCfg.Validator = newNebulaConfigValidator("test-build")
	agentCfg.HotApply = buildSyncHotApply(slog.New(slog.NewTextHandler(io.Discard, nil)), nil, nil, meshDNS)
	agentCfg.ConnectivityProbe = buildSyncConnectivityProbe(testHTTPClient, cpURL, "node-a")

	agent, err := controlplane.NewSyncAgent(agentCfg)
	require.NoError(t, err)
	require.NoError(t, agent.Start(ctx))
	defer func() {
		require.NoError(t, agent.Close())
	}()

	// Wait for rev 1 hot-apply into live MeshDNS.
	require.Eventually(t, func() bool {
		return agent.Status().CurrentRev == 1
	}, 3*time.Second, 20*time.Millisecond, "last error: %s", agent.Status().LastError)

	// Verify live UDP DNS query against MeshDNS resolves node-a.mesh.example.org -> 10.100.0.10.
	dnsClient := &dns.Client{Net: "udp", Timeout: 2 * time.Second}
	q := new(dns.Msg)
	q.SetQuestion("node-a.mesh.example.org.", dns.TypeA)
	resp, _, err := dnsClient.Exchange(q, dnsAddr)
	require.NoError(t, err)
	require.Equal(t, dns.RcodeSuccess, resp.Rcode)
	require.Len(t, resp.Answer, 1)
	assert.Equal(t, net.ParseIP("10.100.0.10").To4(), resp.Answer[0].(*dns.A).A.To4())

	matchedRoute, ok := meshDNS.MatchDomainRoute("api.internal.example.org")
	require.True(t, ok)
	assert.Equal(t, "eu", matchedRoute.ExitGroup)

	// Update topology to rev 2 via Store (or PUT /api/cp/topology) adding node-b and new domain_route.
	topo2 := *topo1
	topo2.Nodes = append(append([]controlplane.NodeSpec(nil), topo1.Nodes...), controlplane.NodeSpec{
		ID:    "node-b",
		Name:  "node-b",
		VPNIP: "10.100.0.11",
	})
	topo2.DomainRoutes = append(append([]controlplane.DomainRoute(nil), topo1.DomainRoutes...), controlplane.DomainRoute{
		Pattern: "direct.example.org",
		Action:  "direct",
	})
	_, err = store.Save(&topo2)
	require.NoError(t, err)
	agent.TriggerSync()

	require.Eventually(t, func() bool {
		return agent.Status().CurrentRev == 2
	}, 3*time.Second, 20*time.Millisecond)

	q2 := new(dns.Msg)
	q2.SetQuestion("node-b.mesh.example.org.", dns.TypeA)
	resp2, _, err := dnsClient.Exchange(q2, dnsAddr)
	require.NoError(t, err)
	require.Equal(t, dns.RcodeSuccess, resp2.Rcode)
	require.Len(t, resp2.Answer, 1)
	assert.Equal(t, net.ParseIP("10.100.0.11").To4(), resp2.Answer[0].(*dns.A).A.To4())

	directRoute, ok := meshDNS.MatchDomainRoute("direct.example.org")
	require.True(t, ok)
	assert.Equal(t, "direct", directRoute.Action)

	// Check fleet endpoint sees node-a online at rev 2.
	req, err := http.NewRequest(http.MethodGet, cpURL+"/api/cp/fleet", nil)
	require.NoError(t, err)
	req.Header.Set("X-Dabula-Admin-Token", "test-admin-token")
	httpResp, err := testHTTPClient.Do(req)
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, httpResp.StatusCode)
	var fleet struct {
		Nodes []controlplane.FleetNodeStatus `json:"nodes"`
	}
	require.NoError(t, json.NewDecoder(httpResp.Body).Decode(&fleet))
	_, _ = io.Copy(io.Discard, httpResp.Body)
	_ = httpResp.Body.Close()
	var foundNodeA bool
	for _, fn := range fleet.Nodes {
		if fn.NodeID == "node-a" {
			foundNodeA = true
			assert.Equal(t, uint64(2), fn.Rev)
			assert.True(t, fn.Online)
		}
	}
	assert.True(t, foundNodeA)

	// Verify /api/cp/renew/key serves signed X25519 DH public key verifiable with srv.PublicKey().
	keyResp, err := testHTTPClient.Get(cpURL + "/api/cp/renew/key")
	require.NoError(t, err)
	_ = keyResp.Body.Close()
	assert.Equal(t, http.StatusServiceUnavailable, keyResp.StatusCode) // no CA configured on this test server

	// Now verify /api/cp/renew/key on a CA-enabled server returns valid signed DH key.
	caCertPath2 := filepath.Join(dir, "ca2.crt")
	caKeyPath2 := filepath.Join(dir, "ca2.key")
	require.NoError(t, os.WriteFile(caCertPath2, caPEM, 0o644))
	require.NoError(t, os.WriteFile(caKeyPath2, caKeyPEM, 0o600))
	srv2, err := buildControlPlaneServer(ControlPlaneRuntimeConfig{
		Enabled:        true,
		Listen:         "127.0.0.1:0",
		TopologyPath:   topoPath,
		SigningKeyPath: signingKeyPath,
		CACert:         caCertPath2,
		CAKey:          caKeyPath2,
	}, "test-build")
	require.NoError(t, err)
	ctx2, cancel2 := context.WithCancel(context.Background())
	defer cancel2()
	go func() { _ = srv2.Start(ctx2) }()
	defer func() { _ = srv2.Close() }()
	var addr2 string
	require.Eventually(t, func() bool {
		addr2 = srv2.AdminBoundAddr()
		return addr2 != ""
	}, 3*time.Second, 10*time.Millisecond)
	kr, err := testHTTPClient.Get("http://" + addr2 + "/api/cp/renew/key")
	require.NoError(t, err)
	defer kr.Body.Close()
	require.Equal(t, http.StatusOK, kr.StatusCode)
	var keyBody struct {
		DHPublicKey string `json:"dh_public_key"`
		Signature   string `json:"signature"`
	}
	require.NoError(t, json.NewDecoder(kr.Body).Decode(&keyBody))
	dhPubBytes, err := base64.StdEncoding.DecodeString(keyBody.DHPublicKey)
	require.NoError(t, err)
	sigBytes, err := base64.StdEncoding.DecodeString(keyBody.Signature)
	require.NoError(t, err)
	require.NoError(t, controlplane.VerifySignedDHPublicKey(srv2.PublicKey(), dhPubBytes, sigBytes))
	_, err = ecdh.X25519().NewPublicKey(dhPubBytes)
	require.NoError(t, err)
	_ = rand.Reader
}

func indentBlock(s string, spaces int) string {
	pad := ""
	for range spaces {
		pad += " "
	}
	lines := splitLinesTrimTrailing(s)
	out := ""
	for i, line := range lines {
		if i > 0 {
			out += "\n"
		}
		out += pad + line
	}
	return out
}

func splitLinesTrimTrailing(s string) []string {
	var out []string
	start := 0
	for i := 0; i < len(s); i++ {
		if s[i] == '\n' {
			out = append(out, s[start:i])
			start = i + 1
		}
	}
	if start < len(s) {
		out = append(out, s[start:])
	}
	return out
}

func boolPtr(b bool) *bool { return &b }
func intPtr(i int) *int    { return &i }
