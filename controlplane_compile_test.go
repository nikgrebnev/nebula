package nebula

import (
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/slackhq/nebula/cert"
	"github.com/slackhq/nebula/config"
	"github.com/slackhq/nebula/controlplane"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func cpBool(b bool) *bool { return &b }
func cpInt(i int) *int    { return &i }

func TestControlPlaneCompileMultiRoleFleetWithRealNebulaMain(t *testing.T) {
	now := time.Now().Round(time.Second)

	// 1. Generate real in-memory Nebula Root CA + Phone Root CA + Phone Sub-CA.
	rootPub, rootPriv, err := cert.GenerateSigningKeypair(cert.Curve_CURVE25519)
	require.NoError(t, err)
	rootCA, err := (&cert.TBSCertificate{
		Version:   cert.Version2,
		Name:      "example-root-ca",
		NotBefore: now.Add(-time.Hour),
		NotAfter:  now.Add(48 * time.Hour),
		PublicKey: rootPub,
		IsCA:      true,
		Curve:     cert.Curve_CURVE25519,
	}).Sign(nil, cert.Curve_CURVE25519, rootPriv)
	require.NoError(t, err)
	rootCAPEM, err := rootCA.MarshalPEM()
	require.NoError(t, err)

	phoneRootPub, phoneRootPriv, err := cert.GenerateSigningKeypair(cert.Curve_CURVE25519)
	require.NoError(t, err)
	phoneRootCA, err := (&cert.TBSCertificate{
		Version:   cert.Version2,
		Name:      "example-phone-root-ca",
		Networks:  []netip.Prefix{netip.MustParsePrefix("10.100.0.0/24")},
		Groups:    []string{"phones"},
		NotBefore: now.Add(-time.Hour),
		NotAfter:  now.Add(48 * time.Hour),
		PublicKey: phoneRootPub,
		IsCA:      true,
		Curve:     cert.Curve_CURVE25519,
	}).Sign(nil, cert.Curve_CURVE25519, phoneRootPriv)
	require.NoError(t, err)
	phoneRootPEM, err := phoneRootCA.MarshalPEM()
	require.NoError(t, err)

	phoneSubPub, phoneSubPriv, err := cert.GenerateSigningKeypair(cert.Curve_CURVE25519)
	require.NoError(t, err)
	phoneSubCA, err := (&cert.TBSCertificate{
		Version:   cert.Version2,
		Name:      "example-phone-issuer-subca",
		Networks:  []netip.Prefix{netip.MustParsePrefix("10.100.0.224/27")},
		Groups:    []string{"phones"},
		NotBefore: now.Add(-30 * time.Minute),
		NotAfter:  now.Add(24 * time.Hour),
		PublicKey: phoneSubPub,
		IsCA:      true,
		Curve:     cert.Curve_CURVE25519,
	}).Sign(phoneRootCA, cert.Curve_CURVE25519, phoneRootPriv)
	require.NoError(t, err)
	phoneSubPEM, err := phoneSubCA.MarshalPEM()
	require.NoError(t, err)
	phoneSubKeyPEM := cert.MarshalSigningPrivateKeyToPEM(cert.Curve_CURVE25519, phoneSubPriv)

	// Combined CA bundle (root CA + phone root CA) for peer trust.
	combinedCAPEM := string(rootCAPEM) + "\n" + string(phoneRootPEM)

	// Helper to sign a real leaf cert for a node.
	signLeaf := func(name, ip string, groups, unsafeCIDRs []string) (certPEM, keyPEM, fp string) {
		pub, priv, err := cert.GenerateKeypair(cert.Curve_CURVE25519)
		require.NoError(t, err)
		unsafe := make([]netip.Prefix, 0, len(unsafeCIDRs))
		for _, s := range unsafeCIDRs {
			unsafe = append(unsafe, netip.MustParsePrefix(s))
		}
		leaf, err := (&cert.TBSCertificate{
			Version:        cert.Version2,
			Name:           name,
			Networks:       []netip.Prefix{netip.MustParsePrefix(ip + "/24")},
			UnsafeNetworks: unsafe,
			Groups:         groups,
			NotBefore:      now.Add(-10 * time.Minute),
			NotAfter:       now.Add(12 * time.Hour),
			PublicKey:      pub,
			IsCA:           false,
			Curve:          cert.Curve_CURVE25519,
		}).Sign(rootCA, cert.Curve_CURVE25519, rootPriv)
		require.NoError(t, err)

		cPEM, err := leaf.MarshalPEM()
		require.NoError(t, err)
		kPEM := cert.MarshalPrivateKeyToPEM(cert.Curve_CURVE25519, priv)
		fingerprint, err := leaf.Fingerprint()
		require.NoError(t, err)
		return string(cPEM), string(kPEM), strings.ToLower(fingerprint)
	}

	// Sign an offline/revoked node cert to test real pki.blocklist propagation.
	_, _, revokedFP := signLeaf("old-node-1", "10.100.0.99", []string{"servers"}, nil)

	// 2. Build a comprehensive multi-role topology using RFC 5737 / RFC 1918 addresses only.
	topo := &controlplane.Topology{
		Version: controlplane.SchemaVersion,
		Rev:     1,
		Network: controlplane.NetworkConfig{
			Name:                  "fleet-example",
			CIDR:                  "10.100.0.0/24",
			DNSDomain:             "mesh.example.org",
			DefaultMTU:            1400,
			LowMTU:                1180,
			MobileMTU:             1280,
			Cipher:                "chachapoly",
			CertDuration:          "26280h",
			IPv6Disabled:          cpBool(true),
			PreferredRanges:       []string{"192.0.2.0/24", "198.51.100.0/24"},
			ServeDenyCIDRs:        []string{"172.31.0.0/16"},
			IsolatedExitCIDRs:     []string{"10.100.0.224/27"},
			IsolatedExitDenyCIDRs: []string{"192.168.50.0/24"},
			PhoneVPN: &controlplane.PhoneVPNNetworkConfig{
				PoolCIDR:    "10.100.0.224/27",
				AdminGroups: []string{"admins"},
				DefaultTTL:  "8760h",
				StateFile:   "/tmp/example-phones-state.json",
				ExitGroup:   "eu-exits",
			},
		},
		Defaults: controlplane.DefaultsConfig{
			PKILayout:          "linux",
			TunDev:             "nebula1",
			TxQueue:            cpInt(500),
			DropLocalBroadcast: cpBool(true),
			DropMulticast:      cpBool(true),
			Listen:             &controlplane.ListenConfig{ReadBuffer: 4194304, WriteBuffer: 4194304, Routines: 2},
			Lighthouse: &controlplane.LighthouseConfig{
				Interval:           60,
				RosterGroup:        "core-lh",
				RosterCache:        "/tmp/example-roster.json",
				LinkReportInterval: "15s",
				MapPushInterval:    "30s",
			},
			Relay:      &controlplane.RelayDefaultsConfig{UseRelays: cpBool(true), UseMap: cpBool(true), UseChains: cpBool(true)},
			Punchy:     &controlplane.PunchyConfig{Punch: cpBool(true), Respond: cpBool(true), Delay: "1s", RespondDelay: "5s"},
			Handshakes: &controlplane.HandshakesConfig{TryInterval: "100ms", Retries: cpInt(20), CachedPackets: cpInt(64)},
			Timers: &controlplane.TimersConfig{
				PathProbeInterval:        "5s",
				PathProbeMargin:          "10ms",
				PathProbeSpread:          cpInt(2),
				BulkProbeGate:            cpBool(true),
				BulkProbeInterval:        "60s",
				RelayDirectRetryInterval: "30s",
				RehandshakeInterval:      "24h",
			},
			FirewallConntrack: &controlplane.FirewallConntrackConfig{
				TCPTimeout:     "12m",
				UDPTimeout:     "3m",
				DefaultTimeout: "10m",
			},
			StatusPort: cpInt(4280),
			Stats: &controlplane.StatsSpec{
				Enabled:   cpBool(true),
				Port:      9100,
				Path:      "/metrics",
				Namespace: "nebula",
				Subsystem: "mesh",
				Interval:  "10s",
			},
			Logging: &controlplane.LoggingSpec{Level: "info", Format: "text"},
		},
		Profiles: map[string]controlplane.NodeProfile{
			"lighthouse": {
				Role:             "lighthouse",
				PKILayout:        "docker",
				AmLighthouse:     cpBool(true),
				AmRelay:          cpBool(true),
				FirewallPolicies: []string{"base-mesh"},
			},
			"server": {
				Role:             "server",
				PKILayout:        "linux",
				Port:             cpInt(0),
				FirewallPolicies: []string{"base-mesh"},
			},
			"desktop": {
				Role:             "desktop",
				PKILayout:        "macos",
				Port:             cpInt(0),
				FirewallPolicies: []string{"base-mesh"},
			},
		},
		ExitGroups: map[string]controlplane.ExitGroup{
			"eu-exits": {
				Label: "EU Internet Exits",
				Exits: []string{"gw-eu-1"},
			},
		},
		DomainRoutes: []controlplane.DomainRoute{
			{Pattern: "direct.example.org", Action: "direct"},
			{Pattern: "routed.example.org", ExitGroup: "eu-exits"},
		},
		FirewallPolicies: map[string]controlplane.FirewallPolicy{
			"base-mesh": {
				InboundAction:  "drop",
				OutboundAction: "drop",
				Outbound: []controlplane.FirewallRule{
					{Port: "any", Proto: "any", Host: "any"},
				},
				Inbound: []controlplane.FirewallRule{
					{Port: "any", Proto: "icmp", Host: "any"},
					{Port: "4280", Proto: "tcp", Group: "admins"},
				},
			},
			"exit-nat-access": {
				ExitNatOnlyDefault: cpBool(true),
				Inbound: []controlplane.FirewallRule{
					{Port: "any", Proto: "any", Group: "clients"},
					{Port: "any", Proto: "any", Group: "phones"},
				},
			},
		},
		ProxyRouters: map[string]controlplane.ProxyRouterProfile{
			"dc1-router": {
				Mark:            "0x22",
				MaxConns:        2048,
				DialTimeout:     "10s",
				IdleTimeout:     "5m",
				FailureCooldown: "15s",
				Pools: map[string]controlplane.ProxyPoolSpec{
					"eu-pool": {
						DC:          "eu1",
						NodeGroups:  []string{"egress"},
						Strategy:    "lowest_rtt",
						WarmStandby: cpBool(true),
					},
				},
				Listeners: []controlplane.ProxyListenerSpec{
					{
						Listen:      "127.0.0.1:1080",
						DefaultPool: "eu-pool",
						Rules: []controlplane.ProxyDomainRule{
							{Action: "direct", Domains: []string{"local.example.org"}},
							{Action: "deny", Domains: []string{"blocked.example.org"}},
						},
					},
				},
			},
		},
		PairMTU: []controlplane.PairMTUSpec{
			{Nodes: [2]string{"srv-dc1-1", "gw-eu-1"}, MTU: 1260},
		},
		RelayChains: [][]string{
			{"gw-eu-1", "front-eu-1"},
		},
		Nodes: []controlplane.NodeSpec{
			// 1. Lighthouse with dual uplinks + chain_peers + exit_nat internet + egress_proxy
			{
				ID:              "gw-eu-1",
				Name:            "gw-eu-1",
				VPNIP:           "10.100.0.1",
				Profile:         "lighthouse",
				Platform:        "linux/amd64",
				DC:              "eu1",
				Groups:          []string{"admins", "egress"},
				CertSubnets:     []string{"0.0.0.0/0"},
				LANEndpoints:    []string{"192.0.2.1:4242"},
				PublicEndpoints: []string{"203.0.113.1:4242"},
				Uplinks: []controlplane.UplinkSpec{
					{Name: "wan-a", Host: "0.0.0.0", Port: 4242, Mark: "0x5b"},
					{Name: "wan-b", Host: "0.0.0.0", Port: 4243, Mark: "92"},
				},
				ExitNAT: &controlplane.ExitNATSpec{
					Mode:        "internet",
					Mark:        "0x5b",
					MaxTCPConns: 8192,
				},
				EgressProxy: &controlplane.EgressProxySpec{
					Enabled: cpBool(true),
					Port:    4289,
					Mark:    "0x5b",
				},
				FirewallPolicies: []string{"exit-nat-access"},
			},
			// 2. Front lighthouse with low_mtu + bind_host + chain_peers
			{
				ID:              "front-eu-1",
				Name:            "front-eu-1",
				VPNIP:           "10.100.0.2",
				Profile:         "lighthouse",
				Role:            "front",
				Platform:        "linux/amd64",
				DC:              "eu1",
				Groups:          []string{"admins", "fronts"},
				LowMTU:          cpBool(true),
				BindHost:        "198.51.100.2",
				Port:            cpInt(4242),
				PublicEndpoints: []string{"198.51.100.2:4242"},
				HidePrivate:     cpBool(true),
			},
			// 3. Dual-uplink SO_MARK server with pair_mtu + proxy_router
			{
				ID:       "srv-dc1-1",
				Name:     "srv-dc1-1",
				VPNIP:    "10.100.0.10",
				Profile:  "server",
				Platform: "linux/amd64",
				DC:       "dc1",
				Groups:   []string{"servers", "clients"},
				Uplinks: []controlplane.UplinkSpec{
					{Name: "isp1", Host: "0.0.0.0", Port: 4251, Mark: "0x21"},
					{Name: "isp2", Host: "0.0.0.0", Port: 4252, Mark: "0x22"},
				},
				ProxyRouter: "dc1-router",
			},
			// 4. LAN exit_nat server
			{
				ID:               "lan-gw-1",
				Name:             "lan-gw-1",
				VPNIP:            "10.100.0.20",
				Profile:          "server",
				Role:             "exit",
				Platform:         "linux/amd64",
				DC:               "dc1",
				Groups:           []string{"servers", "lan-exits"},
				CertSubnets:      []string{"192.168.50.0/24"},
				FirewallPolicies: []string{"exit-nat-access"},
				ExitNAT: &controlplane.ExitNATSpec{
					Mode:       "lan",
					AllowCIDRs: []string{"192.168.50.0/24"},
				},
			},
			// 5. Restricted worker with outbound allowlist + nodirect_cidrs
			{
				ID:                      "worker-1",
				Name:                    "worker-1",
				VPNIP:                   "10.100.0.30",
				Profile:                 "server",
				Role:                    "worker",
				Platform:                "linux/amd64",
				DC:                      "dc2",
				Groups:                  []string{"workers"},
				NoDirectCIDRs:           []string{"192.0.2.0/24"},
				NoDirectHideLocal:       cpBool(true),
				FirewallReplaceOutbound: cpBool(true),
				FirewallOutbound: []controlplane.FirewallRule{
					{Port: "443", Proto: "tcp", Group: "servers"},
					{Port: "any", Proto: "icmp", Host: "any"},
				},
			},
			// 6. Desktop phone_issuer with vpn_panel + exit_client + mesh_dns
			{
				ID:          "desk-admin-1",
				Name:        "desk-admin-1",
				VPNIP:       "10.100.0.50",
				Profile:     "desktop",
				Platform:    "darwin/arm64",
				Groups:      []string{"admins", "clients"},
				PhoneIssuer: cpBool(true),
				VPNPanel: &controlplane.VPNPanelSpec{
					Enabled:     cpBool(true),
					Listen:      "127.0.0.1:4288",
					StateDir:    "/tmp/example-vpn-panel",
					AlwaysOn:    cpBool(false),
					DNS:         []string{"1.1.1.1", "8.8.8.8"},
					BypassCIDRs: []string{"192.168.50.0/24"},
				},
				ExitClient: &controlplane.ExitClientSpec{
					DefaultEnabled:        cpBool(false),
					ExitGroup:             "eu-exits",
					AutoFailover:          cpBool(true),
					AutoFailback:          cpBool(true),
					FailoverInterval:      "3s",
					FailoverThreshold:     3,
					StandbyWarmupInterval: "20s",
					StandbyWarmupCount:    2,
					SplitRoutes: []controlplane.SplitRouteSpec{
						{CIDR: "192.168.50.0/24", Via: "lan-gw-1", Comment: "LAN via lan-gw-1"},
						{CIDR: "198.51.100.0/24", Direct: true, Comment: "direct range"},
					},
				},
				MeshDNS: &controlplane.MeshDNSSpec{
					Enabled:   cpBool(true),
					Listen:    "127.0.0.1:5353",
					Upstreams: []string{"1.1.1.1:53"},
					MinTTL:    "30s",
					MaxTTL:    "5m",
					HostTTL:   "60s",
				},
			},
			// 7. Offline + revoked node whose fingerprint must enter pki.blocklist
			{
				ID:             "old-node-1",
				Name:           "old-node-1",
				VPNIP:          "10.100.0.99",
				Profile:        "server",
				Offline:        true,
				Revoked:        true,
				RevokedCertSHA: []string{revokedFP},
			},
		},
	}

	// Build real inline PKI material for every active node.
	pkiByNode := make(map[string]*controlplane.InlinePKIMaterial)
	for _, n := range topo.ActiveNodes() {
		cPEM, kPEM, _ := signLeaf(n.Name, n.VPNIP, n.Groups, n.CertSubnets)
		mat := &controlplane.InlinePKIMaterial{
			CA:   combinedCAPEM,
			Cert: cPEM,
			Key:  kPEM,
		}
		if n.PhoneIssuer != nil && *n.PhoneIssuer {
			mat.PhoneRootCACert = string(phoneRootPEM)
			mat.PhoneIssuerCert = string(phoneSubPEM)
			mat.PhoneIssuerKey = string(phoneSubKeyPEM)
			mat.PhonePeerCACert = string(rootCAPEM)
		}
		pkiByNode[n.ID] = mat
	}

	discardLogger := slog.New(slog.NewTextHandler(io.Discard, nil))
	nebulaValidator := func(rawYAML string) error {
		c := config.NewC(discardLogger)
		if err := c.LoadString(rawYAML); err != nil {
			return fmt.Errorf("config.LoadString: %w", err)
		}
		ctrl, err := Main(c, true, "test", discardLogger, nil)
		if err != nil {
			return fmt.Errorf("nebula.Main(configTest=true): %w", err)
		}
		if ctrl != nil {
			return fmt.Errorf("expected nil Control when configTest=true")
		}
		return nil
	}

	pub, priv, err := controlplane.GenerateSigningKeyPair()
	require.NoError(t, err)

	compiled, err := controlplane.CompileAll(topo, controlplane.CompileOptions{
		InlinePKIByNode: pkiByNode,
		Validator:       nebulaValidator,
		SigningKey:      priv,
	})
	require.NoError(t, err)

	// Verify exact active node set and exclusion of offline/revoked node.
	expectedActive := []string{"desk-admin-1", "front-eu-1", "gw-eu-1", "lan-gw-1", "srv-dc1-1", "worker-1"}
	gotActive := make([]string, 0, len(compiled))
	for id := range compiled {
		gotActive = append(gotActive, id)
	}
	slices.Sort(gotActive)
	assert.Equal(t, expectedActive, gotActive)
	assert.NotContains(t, compiled, "old-node-1")

	// Assert key compiled invariants and bundle signatures for every active node.
	for _, id := range expectedActive {
		cn := compiled[id]
		t.Run(id, func(t *testing.T) {
			require.NotEmpty(t, cn.NebulaYAML)
			require.NotNil(t, cn.Bundle)
			require.NoError(t, cn.Bundle.VerifyForNode(pub, topo.Network.Name, id, 0))
			assert.Contains(t, cn.Bundle.Hot.PKIBlocklist, revokedFP)
			assert.Contains(t, cn.NebulaYAML, revokedFP)
			// Re-run real nebula.Main(configTest=true) explicitly per subtest.
			require.NoError(t, nebulaValidator(cn.NebulaYAML))
		})
	}

	// Verify desk-admin-1 compiled mesh_dns YAML parses cleanly through real parseMeshDNSConfig!
	deskCfg := config.NewC(discardLogger)
	require.NoError(t, deskCfg.LoadString(compiled["desk-admin-1"].NebulaYAML))
	mdCfg, err := parseMeshDNSConfig(deskCfg)
	require.NoError(t, err)
	assert.True(t, mdCfg.Enabled)
	assert.Equal(t, "mesh.example.org", mdCfg.Domain)
	assert.Contains(t, mdCfg.Hosts, "gw-eu-1")
	assert.Contains(t, mdCfg.ExitGroups, "eu-exits")
	assert.Len(t, mdCfg.DomainRoutes, 2)

	assert.True(t, compiled["gw-eu-1"].Meta.HasExitNAT)
	assert.True(t, compiled["gw-eu-1"].Meta.HasEgressProxy)
	assert.Equal(t, []string{"10.100.0.2"}, compiled["gw-eu-1"].Meta.ChainPeers)
	assert.True(t, compiled["front-eu-1"].Meta.LowMTU)
	assert.Equal(t, 1180, compiled["front-eu-1"].Meta.MTU)
	assert.True(t, compiled["srv-dc1-1"].Meta.HasProxyRouter)
	assert.True(t, compiled["lan-gw-1"].Meta.HasExitNAT)
	assert.True(t, compiled["desk-admin-1"].Meta.HasPhoneVPN)
	assert.True(t, compiled["desk-admin-1"].Meta.HasVPNPanel)
	assert.True(t, compiled["desk-admin-1"].Meta.HasMeshDNS)
}
