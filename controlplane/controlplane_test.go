package controlplane

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"go.yaml.in/yaml/v3"
)

func boolPtr(b bool) *bool { return &b }
func intPtr(i int) *int    { return &i }
func strSlicePtr(s ...string) *[]string {
	cp := append([]string(nil), s...)
	return &cp
}

func makeRealisticTopology() *Topology {
	return &Topology{
		Version: SchemaVersion,
		Rev:     0,
		Network: NetworkConfig{
			Name:                  "example-mesh",
			CIDR:                  "10.100.0.0/24",
			DNSDomain:             "mesh.example.org",
			DefaultMTU:            1400,
			LowMTU:                1180,
			MobileMTU:             1280,
			Cipher:                "chachapoly",
			CertDuration:          "26280h",
			CACert:                "ca.crt",
			ExtraCACerts:          []string{"phone-ca.crt"},
			RevokedFingerprints:   []string{"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},
			IPv6Disabled:          boolPtr(true),
			PreferredRanges:       []string{"192.0.2.0/24", "198.51.100.0/24"},
			ServeDenyCIDRs:        []string{"172.31.0.0/16"},
			IsolatedExitCIDRs:     []string{"10.100.0.224/27"},
			IsolatedExitDenyCIDRs: []string{"192.168.50.0/24"},
			PhoneVPN: &PhoneVPNNetworkConfig{
				PoolCIDR:    "10.100.0.224/27",
				AdminGroups: []string{"admins"},
				DefaultTTL:  "8760h",
				StateFile:   "/var/lib/nebula/phones.json",
				ExitGroup:   "eu-exits",
			},
			ControlPlane: &ControlPlaneEndpoints{
				MeshURL:      "https://10.100.0.1:8443",
				BootstrapURL: "https://cp.example.org:8443",
			},
		},
		Defaults: DefaultsConfig{
			PKILayout:          "linux",
			TunDev:             "nebula1",
			TxQueue:            intPtr(500),
			DropLocalBroadcast: boolPtr(true),
			DropMulticast:      boolPtr(true),
			Listen:             &ListenConfig{ReadBuffer: 4194304, WriteBuffer: 4194304, Routines: 2},
			Lighthouse: &LighthouseConfig{
				Interval:           60,
				RosterGroup:        "core-lh",
				RosterCache:        "/var/lib/nebula/roster.json",
				LinkReportInterval: "15s",
				MapPushInterval:    "30s",
			},
			Relay:      &RelayDefaultsConfig{UseRelays: boolPtr(true), UseMap: boolPtr(true), UseChains: boolPtr(true)},
			Punchy:     &PunchyConfig{Punch: boolPtr(true), Respond: boolPtr(true), Delay: "1s", RespondDelay: "5s"},
			Handshakes: &HandshakesConfig{TryInterval: "100ms", Retries: intPtr(20), CachedPackets: intPtr(64)},
			Timers: &TimersConfig{
				PathProbeInterval:        "5s",
				PathProbeMargin:          "10ms",
				PathProbeSpread:          intPtr(2),
				BulkProbeGate:            boolPtr(true),
				BulkProbeInterval:        "60s",
				RelayDirectRetryInterval: "30s",
				RehandshakeInterval:      "24h",
			},
			FirewallConntrack: &FirewallConntrackConfig{
				TCPTimeout:     "12m",
				UDPTimeout:     "3m",
				DefaultTimeout: "10m",
			},
			StatusPort: intPtr(4280),
			Stats: &StatsSpec{
				Enabled:   boolPtr(true),
				Port:      9100,
				Path:      "/metrics",
				Namespace: "nebula",
				Subsystem: "mesh",
				Interval:  "10s",
			},
			Logging: &LoggingSpec{Level: "info", Format: "text"},
			MeshDNS: &MeshDNSSpec{
				Enabled:   boolPtr(false),
				Listen:    "127.0.0.1:5353",
				Upstreams: []string{"1.1.1.1:53"},
				MinTTL:    "30s",
				MaxTTL:    "5m",
				HostTTL:   "60s",
			},
			RawOverrides: map[string]any{
				"tunnels": map[string]any{
					"drop_inactive":      true,
					"inactivity_timeout": "10m",
				},
			},
		},
		Profiles: map[string]NodeProfile{
			"lighthouse": {
				Role:             "lighthouse",
				PKILayout:        "docker",
				CertFilePrefix:   "lh",
				AmLighthouse:     boolPtr(true),
				AmRelay:          boolPtr(true),
				Port:             intPtr(4242),
				FirewallPolicies: []string{"base-mesh"},
			},
			"server": {
				Role:             "server",
				PKILayout:        "linux",
				AmRelay:          boolPtr(false),
				Port:             intPtr(0),
				FirewallPolicies: []string{"base-mesh"},
				RawOverrides: map[string]any{
					"tunnels": map[string]any{
						"inactivity_timeout": "15m",
					},
				},
			},
			"desktop": {
				Role:             "desktop",
				PKILayout:        "macos",
				CertFilePrefix:   "client",
				Port:             intPtr(0),
				FirewallPolicies: []string{"base-mesh"},
			},
		},
		ExitGroups: map[string]ExitGroup{
			"eu-exits": {
				Label: "EU Gateways",
				Exits: []string{"gw-eu-1", "gw-eu-2"},
			},
		},
		DomainRoutes: []DomainRoute{
			{Pattern: "local.example.org", Action: "direct"},
			{Pattern: "app.example.org", ExitGroup: "eu-exits"},
			{Pattern: "pin.example.org", ExitIP: "gw-eu-1"},
		},
		FirewallPolicies: map[string]FirewallPolicy{
			"base-mesh": {
				InboundAction:  "drop",
				OutboundAction: "drop",
				Outbound: []FirewallRule{
					{Port: "any", Proto: "any", Host: "any"},
				},
				Inbound: []FirewallRule{
					{Port: "any", Proto: "icmp", Host: "any"},
					{Port: "4280", Proto: "tcp", Group: "admins"},
				},
			},
			"exit-nat-in": {
				ExitNatOnlyDefault: boolPtr(true),
				Inbound: []FirewallRule{
					{Port: "any", Proto: "any", Group: "clients"},
				},
			},
		},
		ProxyRouters: map[string]ProxyRouterProfile{
			"dc-egress": {
				Mark:            "0x10",
				MaxConns:        2048,
				DialTimeout:     "8s",
				IdleTimeout:     "4m",
				FailureCooldown: "15s",
				Pools: map[string]ProxyPoolSpec{
					"eu-dynamic": {
						DC:          "eu1",
						NodeGroups:  []string{"egress"},
						Strategy:    "lowest_rtt",
						WarmStandby: boolPtr(true),
					},
					"pinned": {
						Upstreams: []string{"gw-eu-1:4289"},
						Strategy:  "ordered",
					},
				},
				Listeners: []ProxyListenerSpec{
					{
						Listen:      "127.0.0.1:1080",
						DefaultPool: "eu-dynamic",
						Rules: []ProxyDomainRule{
							{Action: "direct", Domains: []string{"internal.example.org"}},
							{Pool: "pinned", Domains: []string{"api.example.org"}},
						},
					},
				},
			},
		},
		PairMTU: []PairMTUSpec{
			{Nodes: [2]string{"srv-dc1-1", "gw-eu-1"}, MTU: 1260},
		},
		RelayChains: [][]string{
			{"gw-eu-1", "gw-eu-2"},
		},
		Nodes: []NodeSpec{
			{
				ID:              "gw-eu-1",
				Name:            "gw-eu-1",
				VPNIP:           "10.100.0.1",
				Profile:         "lighthouse",
				Platform:        "linux/amd64",
				DC:              "eu1",
				Groups:          []string{"admins", "egress"},
				CertSubnets:     []string{"0.0.0.0/0"},
				LANEndpoints:    []string{"192.0.2.10:4242"},
				PublicEndpoints: []string{"203.0.113.10:4242"},
				ExitNAT: &ExitNATSpec{
					Mode: "internet",
					Mark: "0x5b",
				},
				EgressProxy: &EgressProxySpec{
					Enabled: boolPtr(true),
					Port:    4289,
				},
				FirewallPolicies: []string{"exit-nat-in"},
			},
			{
				ID:              "gw-eu-2",
				Name:            "gw-eu-2",
				VPNIP:           "10.100.0.2",
				Profile:         "lighthouse",
				Platform:        "linux/amd64",
				DC:              "eu1",
				Groups:          []string{"admins", "egress"},
				CertSubnets:     []string{"0.0.0.0/0"},
				LowMTU:          boolPtr(true),
				PublicEndpoints: []string{"203.0.113.20:4242"},
				ExitNAT: &ExitNATSpec{
					Mode: "internet",
				},
				EgressProxy: &EgressProxySpec{
					Enabled: boolPtr(true),
					Port:    4290,
				},
			},
			{
				ID:       "srv-dc1-1",
				Name:     "srv-dc1-1",
				VPNIP:    "10.100.0.10",
				Profile:  "server",
				Platform: "linux/amd64",
				DC:       "dc1",
				Groups:   []string{"servers", "clients"},
				Uplinks: []UplinkSpec{
					{Name: "isp-a", Host: "0.0.0.0", Port: 4242, Mark: "0x11"},
					{Name: "isp-b", Host: "0.0.0.0", Port: 4243, Mark: "18"},
				},
				NoDirectCIDRs:     []string{"192.0.2.0/24"},
				NoDirectHideLocal: boolPtr(true),
				ProxyRouter:       "dc-egress",
				RawOverrides: map[string]any{
					"tunnels": map[string]any{
						"custom_flag": true,
					},
				},
			},
			{
				ID:          "desk-1",
				Name:        "desk-1",
				VPNIP:       "10.100.0.50",
				Profile:     "desktop",
				Platform:    "darwin/arm64",
				Groups:      []string{"admins", "clients"},
				PhoneIssuer: boolPtr(true),
				ExitClient: &ExitClientSpec{
					DefaultEnabled: boolPtr(false),
					ExitGroup:      "eu-exits",
					AutoFailover:   boolPtr(true),
					SplitRoutes: []SplitRouteSpec{
						{CIDR: "198.51.100.0/24", Direct: true, Comment: "direct corp"},
					},
				},
				VPNPanel: &VPNPanelSpec{
					Enabled: boolPtr(true),
					Listen:  "127.0.0.1:4288",
				},
				MeshDNS: &MeshDNSSpec{
					Enabled: boolPtr(true),
				},
			},
			{
				ID:             "old-retired-1",
				Name:           "old-retired-1",
				VPNIP:          "10.100.0.99",
				Profile:        "server",
				Offline:        true,
				Revoked:        true,
				RevokedCertSHA: []string{"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"},
			},
		},
	}
}

func TestStoreRoundTripHistoryAndRollback(t *testing.T) {
	dir := t.TempDir()
	validatorCalls := 0
	store := NewStore(dir, WithValidator(func(rawYAML string) error {
		validatorCalls++
		if !strings.Contains(rawYAML, "pki:") {
			return errors.New("missing pki section")
		}
		return nil
	}))

	topo := makeRealisticTopology()
	rev1, err := store.Save(topo)
	if err != nil {
		t.Fatalf("Save rev1: %v", err)
	}
	if rev1 != 1 || topo.Rev != 1 {
		t.Fatalf("expected rev 1, got %d (topo.Rev=%d)", rev1, topo.Rev)
	}
	if validatorCalls != 4 {
		t.Fatalf("expected validator to run for 4 active nodes, got %d", validatorCalls)
	}

	// Verify history/rev-0001.yaml exists.
	if _, err := os.Stat(filepath.Join(dir, "history", "rev-0001.yaml")); err != nil {
		t.Fatalf("expected rev-0001.yaml: %v", err)
	}

	// Load back and mutate for rev 2.
	loaded1, err := store.Load()
	if err != nil {
		t.Fatalf("Load rev1: %v", err)
	}
	if loaded1.Network.DNSDomain != "mesh.example.org" {
		t.Fatalf("unexpected dns_domain: %q", loaded1.Network.DNSDomain)
	}

	loaded1.Network.DNSDomain = "v2.example.org"
	rev2, err := store.Save(loaded1)
	if err != nil {
		t.Fatalf("Save rev2: %v", err)
	}
	if rev2 != 2 {
		t.Fatalf("expected rev 2, got %d", rev2)
	}

	// Failed validator must NOT advance disk revision or corrupt topology.yaml.
	badStore := NewStore(dir, WithValidator(func(string) error {
		return errors.New("boom")
	}))
	loaded2, err := badStore.Load()
	if err != nil {
		t.Fatalf("Load rev2: %v", err)
	}
	loaded2.Network.DNSDomain = "broken.example.org"
	if _, err := badStore.Save(loaded2); err == nil {
		t.Fatal("expected Save to fail when validator fails")
	}
	still2, err := store.Load()
	if err != nil || still2.Rev != 2 || still2.Network.DNSDomain != "v2.example.org" {
		t.Fatalf("failed Save corrupted state: rev=%d domain=%q err=%v", still2.Rev, still2.Network.DNSDomain, err)
	}

	// Rollback to rev 1 must create NEW monotonic rev 3 with rev 1's content!
	rolled, err := store.Rollback(1)
	if err != nil {
		t.Fatalf("Rollback(1): %v", err)
	}
	if rolled.Rev != 3 {
		t.Fatalf("expected rollback rev 3, got %d", rolled.Rev)
	}
	if rolled.Network.DNSDomain != "mesh.example.org" {
		t.Fatalf("expected rolled-back domain mesh.example.org, got %q", rolled.Network.DNSDomain)
	}

	revs, err := store.ListRevisions()
	if err != nil {
		t.Fatalf("ListRevisions: %v", err)
	}
	if len(revs) != 3 || revs[0].Rev != 1 || revs[1].Rev != 2 || revs[2].Rev != 3 {
		t.Fatalf("unexpected revisions: %+v", revs)
	}

	rev2Snap, err := store.LoadRevision(2)
	if err != nil || rev2Snap.Network.DNSDomain != "v2.example.org" {
		t.Fatalf("LoadRevision(2) unexpected: %+v err=%v", rev2Snap, err)
	}
}

func TestCompilerDeterministicAndFeatures(t *testing.T) {
	topo := makeRealisticTopology()
	topo.Rev = 7

	fixedTime := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	pub, priv, err := GenerateSigningKeyPair()
	if err != nil {
		t.Fatalf("GenerateSigningKeyPair: %v", err)
	}

	opts := CompileOptions{
		SigningKey: priv,
		IssuedAt:   fixedTime,
	}

	all1, err := CompileAll(topo, opts)
	if err != nil {
		t.Fatalf("CompileAll pass 1: %v", err)
	}
	all2, err := CompileAll(topo, opts)
	if err != nil {
		t.Fatalf("CompileAll pass 2: %v", err)
	}

	// Offline/revoked node must be excluded from CompileAll.
	if _, exists := all1["old-retired-1"]; exists {
		t.Fatal("CompileAll must skip offline/revoked node")
	}
	if len(all1) != 4 {
		t.Fatalf("expected 4 active compiled nodes, got %d", len(all1))
	}

	// Byte-identical YAML across repeated compiles.
	for id, c1 := range all1 {
		c2 := all2[id]
		if c1.NebulaYAML != c2.NebulaYAML {
			t.Fatalf("non-deterministic YAML for node %q", id)
		}
		if err := c1.Bundle.VerifyAgainstRev(pub, 6); err != nil {
			t.Fatalf("bundle verify for %q: %v", id, err)
		}
		// DNS hosts include active nodes, exclude offline/revoked.
		if c1.Bundle.Hot.DNSHosts["gw-eu-1.mesh.example.org"] != "10.100.0.1" {
			t.Fatalf("missing DNS host in bundle for %q", id)
		}
		if _, hasOld := c1.Bundle.Hot.DNSHosts["old-retired-1.mesh.example.org"]; hasOld {
			t.Fatalf("revoked node leaked into DNSHosts for %q", id)
		}
	}

	// Parse compiled YAML for srv-dc1-1 to check nodirect_cidrs, pair_mtu, low_mtu, blocklist, proxy_router, raw_overrides.
	srvDoc := mustParseYAMLMap(t, all1["srv-dc1-1"].NebulaYAML)

	// 1. nodirect_cidrs filtered 192.0.2.10:4242 out of gw-eu-1 static_host_map, leaving 203.0.113.10:4242.
	shm := srvDoc["static_host_map"].(map[string]any)
	gw1Addrs := toStrings(t, shm["10.100.0.1"])
	if len(gw1Addrs) != 1 || gw1Addrs[0] != "203.0.113.10:4242" {
		t.Fatalf("expected nodirect_cidrs to filter 192.0.2.10:4242, got %v", gw1Addrs)
	}

	// On desk-1 (no nodirect_cidrs), LAN endpoint MUST appear BEFORE public endpoint!
	deskDoc := mustParseYAMLMap(t, all1["desk-1"].NebulaYAML)
	deskGW1 := toStrings(t, deskDoc["static_host_map"].(map[string]any)["10.100.0.1"])
	if len(deskGW1) != 2 || deskGW1[0] != "192.0.2.10:4242" || deskGW1[1] != "203.0.113.10:4242" {
		t.Fatalf("expected LAN endpoint before public endpoint, got %v", deskGW1)
	}

	// 2. preferred_ranges filtered 192.0.2.0/24 out for srv-dc1-1.
	pref := toStrings(t, srvDoc["preferred_ranges"])
	if len(pref) != 1 || pref[0] != "198.51.100.0/24" {
		t.Fatalf("expected 192.0.2.0/24 filtered from preferred_ranges, got %v", pref)
	}

	// 3. remote_allow_list has public nodirect 192.0.2.0/24: false and ::/0: false;
	// local_allow_list has ::/0: false and excludes public 192.0.2.0/24.
	lhSec := srvDoc["lighthouse"].(map[string]any)
	remAL := lhSec["remote_allow_list"].(map[string]any)
	locAL := lhSec["local_allow_list"].(map[string]any)
	if remAL["192.0.2.0/24"] != false || remAL["::/0"] != false {
		t.Fatalf("unexpected remote_allow_list: %v", remAL)
	}
	if _, leaked := locAL["192.0.2.0/24"]; leaked || locAL["::/0"] != false {
		t.Fatalf("unexpected local_allow_list: %v", locAL)
	}

	// 4. Symmetric pair_mtu (srv-dc1-1 <-> gw-eu-1: 1260) AND low_mtu route to gw-eu-2 (1180).
	srvRoutes := srvDoc["tun"].(map[string]any)["routes"].([]any)
	routeMap := make(map[string]int)
	for _, r := range srvRoutes {
		rm := r.(map[string]any)
		routeMap[rm["route"].(string)] = rm["mtu"].(int)
	}
	if routeMap["10.100.0.1/32"] != 1260 {
		t.Fatalf("expected pair_mtu 1260 to gw-eu-1 on srv-dc1-1, got %v", routeMap)
	}
	if routeMap["10.100.0.2/32"] != 1180 {
		t.Fatalf("expected low_mtu 1180 to gw-eu-2 on srv-dc1-1, got %v", routeMap)
	}

	gw1Doc := mustParseYAMLMap(t, all1["gw-eu-1"].NebulaYAML)
	gw1Routes := gw1Doc["tun"].(map[string]any)["routes"].([]any)
	gw1RouteMap := make(map[string]int)
	for _, r := range gw1Routes {
		rm := r.(map[string]any)
		gw1RouteMap[rm["route"].(string)] = rm["mtu"].(int)
	}
	if gw1RouteMap["10.100.0.10/32"] != 1260 {
		t.Fatalf("expected symmetric pair_mtu 1260 to srv-dc1-1 on gw-eu-1, got %v", gw1RouteMap)
	}
	if gw1RouteMap["10.100.0.2/32"] != 1180 {
		t.Fatalf("expected low_mtu 1180 to gw-eu-2 on gw-eu-1, got %v", gw1RouteMap)
	}

	// 5. relay.chain_peers on gw-eu-1 has gw-eu-2 and vice versa.
	gw1Chains := toStrings(t, gw1Doc["relay"].(map[string]any)["chain_peers"])
	if len(gw1Chains) != 1 || gw1Chains[0] != "10.100.0.2" {
		t.Fatalf("expected chain_peers [10.100.0.2] on gw-eu-1, got %v", gw1Chains)
	}

	// 6. pki.blocklist contains both network.revoked_fingerprints and offline/revoked node's SHA.
	bl := toStrings(t, srvDoc["pki"].(map[string]any)["blocklist"])
	if len(bl) != 2 || bl[0] != "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" || bl[1] != "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" {
		t.Fatalf("unexpected pki.blocklist: %v", bl)
	}

	// 7. proxy_router dynamic pool resolved both eu1 egress nodes with their respective ports (4289, 4290).
	prPools := srvDoc["proxy_router"].(map[string]any)["pools"].(map[string]any)
	euUps := toStrings(t, prPools["eu-dynamic"].(map[string]any)["upstreams"])
	if len(euUps) != 2 || euUps[0] != "10.100.0.1:4289" || euUps[1] != "10.100.0.2:4290" {
		t.Fatalf("unexpected dynamic proxy_router pool upstreams: %v", euUps)
	}
	pinUps := toStrings(t, prPools["pinned"].(map[string]any)["upstreams"])
	if len(pinUps) != 1 || pinUps[0] != "10.100.0.1:4289" {
		t.Fatalf("unexpected pinned proxy_router upstreams: %v", pinUps)
	}

	// 8. raw_overrides deep merge across defaults -> server profile -> srv-dc1-1 node.
	tunnels := srvDoc["tunnels"].(map[string]any)
	if tunnels["drop_inactive"] != true || tunnels["inactivity_timeout"] != "15m" || tunnels["custom_flag"] != true {
		t.Fatalf("unexpected deep-merged raw_overrides tunnels: %v", tunnels)
	}

	// 9. uplinks forces routines: 1 and omits listen.port / listen.host.
	if srvDoc["routines"] != 1 {
		t.Fatalf("expected routines=1 with uplinks, got %v", srvDoc["routines"])
	}
	srvListen := srvDoc["listen"].(map[string]any)
	if _, hasPort := srvListen["port"]; hasPort {
		t.Fatalf("listen.port should be omitted when listen.uplinks is set")
	}

	// 10. Auto-populated isolated_exit_allowed_targets + isolated_exit_deny_cidrs on internet exit.
	allowedTargets := toStrings(t, gw1Doc["isolated_exit_allowed_targets"])
	if len(allowedTargets) != 2 || allowedTargets[0] != "10.100.0.1" || allowedTargets[1] != "10.100.0.2" {
		t.Fatalf("unexpected isolated_exit_allowed_targets: %v", allowedTargets)
	}
	isoDeny := toStrings(t, gw1Doc["exit_nat"].(map[string]any)["isolated_deny_cidrs"])
	if len(isoDeny) != 1 || isoDeny[0] != "192.168.50.0/24" {
		t.Fatalf("unexpected exit_nat.isolated_deny_cidrs: %v", isoDeny)
	}
}

func TestNoDirectFallbackKeepsAtLeastOneLighthouseAddr(t *testing.T) {
	topo := makeRealisticTopology()
	// Block BOTH 192.0.2.0/24 and 203.0.113.0/24 on srv-dc1-1.
	for i := range topo.Nodes {
		if topo.Nodes[i].ID == "srv-dc1-1" {
			topo.Nodes[i].NoDirectCIDRs = []string{"192.0.2.0/24", "203.0.113.0/24"}
		}
	}
	compiled, err := CompileNode(topo, "srv-dc1-1", CompileOptions{})
	if err != nil {
		t.Fatalf("CompileNode: %v", err)
	}
	doc := mustParseYAMLMap(t, compiled.NebulaYAML)
	shm := doc["static_host_map"].(map[string]any)
	addrs := toStrings(t, shm["10.100.0.1"])
	if len(addrs) == 0 {
		t.Fatal("static_host_map entry for lighthouse must never be empty when all addrs match nodirect_cidrs")
	}
}

func TestValidatorErrors(t *testing.T) {
	cases := []struct {
		name    string
		mutate  func(topo *Topology)
		wantErr string
	}{
		{
			name:    "bad version",
			mutate:  func(tp *Topology) { tp.Version = 2 },
			wantErr: "unsupported topology version",
		},
		{
			name:    "duplicate node id",
			mutate:  func(tp *Topology) { tp.Nodes[1].ID = tp.Nodes[0].ID },
			wantErr: "duplicate node id",
		},
		{
			name:    "duplicate vpn_ip",
			mutate:  func(tp *Topology) { tp.Nodes[2].VPNIP = tp.Nodes[0].VPNIP },
			wantErr: "duplicate vpn_ip",
		},
		{
			name:    "vpn_ip outside network cidr",
			mutate:  func(tp *Topology) { tp.Nodes[2].VPNIP = "10.200.0.10" },
			wantErr: "outside network.cidr",
		},
		{
			name:    "static node ip inside phone_vpn pool_cidr",
			mutate:  func(tp *Topology) { tp.Nodes[2].VPNIP = "10.100.0.230" },
			wantErr: "overlaps network.phone_vpn.pool_cidr",
		},
		{
			name: "zero active lighthouses",
			mutate: func(tp *Topology) {
				tp.Nodes[0].AmLighthouse = boolPtr(false)
				tp.Nodes[1].AmLighthouse = boolPtr(false)
			},
			wantErr: "at least one active",
		},
		{
			name: "port and uplinks conflict",
			mutate: func(tp *Topology) {
				tp.Nodes[2].Port = intPtr(4242)
			},
			wantErr: "mutually exclusive",
		},
		{
			name: "too many uplinks",
			mutate: func(tp *Topology) {
				tp.Nodes[2].Uplinks = []UplinkSpec{
					{Name: "u1", Port: 4241},
					{Name: "u2", Port: 4242},
					{Name: "u3", Port: 4243},
					{Name: "u4", Port: 4244},
					{Name: "u5", Port: 4245},
				}
			},
			wantErr: "at most 4 allowed",
		},
		{
			name: "invalid SO_MARK",
			mutate: func(tp *Topology) {
				tp.Nodes[2].Uplinks[0].Mark = "0xZZZ"
			},
			wantErr: "invalid mark",
		},
		{
			name: "exit_nat internet without default cert subnet",
			mutate: func(tp *Topology) {
				tp.Nodes[0].CertSubnets = []string{"192.168.50.0/24"}
			},
			wantErr: "requires \"0.0.0.0/0\"",
		},
		{
			name: "exit_nat lan with 0.0.0.0/0",
			mutate: func(tp *Topology) {
				tp.Nodes[0].ExitNAT.Mode = "lan"
			},
			wantErr: "forbids \"0.0.0.0/0\"",
		},
		{
			name: "exit_nat lan without explicit cidr",
			mutate: func(tp *Topology) {
				tp.Nodes[2].ExitNAT = &ExitNATSpec{Mode: "lan"}
			},
			wantErr: "requires at least one explicit CIDR",
		},
		{
			name: "exit_nat_only on node without exit_nat",
			mutate: func(tp *Topology) {
				tp.Nodes[2].FirewallPolicies = append(tp.Nodes[2].FirewallPolicies, "exit-nat-in")
			},
			wantErr: "exit_nat_only requires exit_nat",
		},
		{
			name: "exit_nat_only on outbound rule",
			mutate: func(tp *Topology) {
				tp.Nodes[0].FirewallOutbound = append(tp.Nodes[0].FirewallOutbound, FirewallRule{
					Port: "any", Proto: "any", Host: "any", ExitNatOnly: boolPtr(true),
				})
			},
			wantErr: "exit_nat_only is only valid on inbound rules",
		},
		{
			name: "broken relay_chains non-relay member",
			mutate: func(tp *Topology) {
				tp.RelayChains = [][]string{{"gw-eu-1", "srv-dc1-1"}}
			},
			wantErr: "does not have am_relay enabled",
		},
		{
			name: "broken relay_chains offline member",
			mutate: func(tp *Topology) {
				tp.RelayChains = [][]string{{"gw-eu-1", "old-retired-1"}}
			},
			wantErr: "is offline or revoked",
		},
		{
			name: "unknown profile ref",
			mutate: func(tp *Topology) {
				tp.Nodes[2].Profile = "no-such-profile"
			},
			wantErr: "unknown profile",
		},
		{
			name: "unknown firewall_policy ref",
			mutate: func(tp *Topology) {
				tp.Nodes[2].FirewallPolicies = []string{"missing-policy"}
			},
			wantErr: "unknown firewall_policy",
		},
		{
			name: "unknown exit_group ref",
			mutate: func(tp *Topology) {
				tp.Nodes[3].ExitClient.ExitGroup = "missing-group"
			},
			wantErr: "unknown exit_group",
		},
		{
			name: "unknown proxy_router ref",
			mutate: func(tp *Topology) {
				tp.Nodes[2].ProxyRouter = "missing-router"
			},
			wantErr: "unknown proxy_router",
		},
		{
			name: "invalid domain_routes conflicting direct and exit_group",
			mutate: func(tp *Topology) {
				tp.DomainRoutes = []DomainRoute{
					{Pattern: "bad.example.org", Action: "direct", ExitGroup: "eu-exits"},
				}
			},
			wantErr: "specify exactly one of",
		},
		{
			name: "proxy_router listener default_pool and default_action conflict",
			mutate: func(tp *Topology) {
				pr := tp.ProxyRouters["dc-egress"]
				pr.Listeners[0].DefaultAction = "direct"
				tp.ProxyRouters["dc-egress"] = pr
			},
			wantErr: "default_pool and default_action are mutually exclusive",
		},
		{
			name: "proxy_router rule references unknown pool",
			mutate: func(tp *Topology) {
				pr := tp.ProxyRouters["dc-egress"]
				pr.Listeners[0].Rules[1].Pool = "ghost-pool"
				tp.ProxyRouters["dc-egress"] = pr
			},
			wantErr: "references unknown pool",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			topo := makeRealisticTopology()
			tc.mutate(topo)
			err := topo.Validate()
			if err == nil {
				t.Fatalf("expected error containing %q, got nil", tc.wantErr)
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("expected error containing %q, got %q", tc.wantErr, err.Error())
			}
		})
	}
}

func TestSignedConfigBundleEd25519AndReplayProtection(t *testing.T) {
	pub, priv, err := GenerateSigningKeyPair()
	if err != nil {
		t.Fatalf("GenerateSigningKeyPair: %v", err)
	}

	// Save & load key round-trip with strict 0600 perms.
	keyPath := filepath.Join(t.TempDir(), "signing.key")
	if err := SaveSigningKey(keyPath, priv); err != nil {
		t.Fatalf("SaveSigningKey: %v", err)
	}
	info, err := os.Stat(keyPath)
	if err != nil {
		t.Fatalf("stat key: %v", err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("expected 0600 key permissions, got %o", info.Mode().Perm())
	}
	loadedPriv, err := LoadSigningKey(keyPath)
	if err != nil {
		t.Fatalf("LoadSigningKey: %v", err)
	}

	pubB64 := EncodePublicKey(pub)
	decodedPub, err := DecodePublicKey(pubB64)
	if err != nil {
		t.Fatalf("DecodePublicKey: %v", err)
	}

	now := time.Now().UTC().Truncate(time.Second)
	b := &SignedConfigBundle{
		Rev:       5,
		NetworkID: "example-mesh",
		NodeID:    "srv-dc1-1",
		IssuedAt:  now,
		ExpiresAt: now.Add(1 * time.Hour),
		Hot: HotConfigPatch{
			Relays:   []string{"10.100.0.1"},
			DNSHosts: map[string]string{"gw-eu-1.mesh.example.org": "10.100.0.1"},
		},
		Restart: &RestartConfigPatch{
			MTU: 1400,
			TunRoutes: []TunRoute{
				{MTU: 1260, Route: "10.100.0.1/32"},
			},
		},
		BinaryTarget: &BinaryTarget{
			Version: "1.12.0",
			SHA256:  "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
			URL:     "https://cp.example.org/bin/nebula-linux-amd64",
		},
	}

	if err := b.Sign(loadedPriv); err != nil {
		t.Fatalf("Sign: %v", err)
	}

	// JSON wire round-trip must preserve verification!
	wire, err := json.Marshal(b)
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	var received SignedConfigBundle
	if err := json.Unmarshal(wire, &received); err != nil {
		t.Fatalf("json.Unmarshal: %v", err)
	}

	if err := received.Verify(decodedPub); err != nil {
		t.Fatalf("Verify after JSON round-trip failed: %v", err)
	}
	if err := received.VerifyAgainstRev(decodedPub, 4); err != nil {
		t.Fatalf("VerifyAgainstRev(4) failed: %v", err)
	}

	// Replay (==) and downgrade (<) must be rejected.
	if err := received.VerifyAgainstRev(decodedPub, 5); !errors.Is(err, ErrBundleStaleRev) {
		t.Fatalf("expected ErrBundleStaleRev for replay rev=5, got %v", err)
	}
	if err := received.VerifyAgainstRev(decodedPub, 9); !errors.Is(err, ErrBundleStaleRev) {
		t.Fatalf("expected ErrBundleStaleRev for downgrade rev=5 < 9, got %v", err)
	}

	// Expired bundle must be rejected.
	if err := received.VerifyAt(decodedPub, now.Add(2*time.Hour)); !errors.Is(err, ErrBundleExpired) {
		t.Fatalf("expected ErrBundleExpired, got %v", err)
	}

	// Tamper detection: modifying any field must invalidate signature.
	tampered := received
	tampered.Hot.Relays = []string{"10.100.0.9"}
	if err := tampered.Verify(decodedPub); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("expected ErrInvalidSignature after payload tamper, got %v", err)
	}

	// Wrong key must be rejected.
	otherPub, _, err := GenerateSigningKeyPair()
	if err != nil {
		t.Fatalf("GenerateSigningKeyPair other: %v", err)
	}
	if err := received.Verify(otherPub); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("expected ErrInvalidSignature with wrong public key, got %v", err)
	}

	// VerifyForNode enforces exact network_id + node_id + strictly monotonic rev.
	if err := received.VerifyForNode(decodedPub, "example-mesh", "srv-dc1-1", 4); err != nil {
		t.Fatalf("VerifyForNode expected pass: %v", err)
	}
	if err := received.VerifyForNode(decodedPub, "other-mesh", "srv-dc1-1", 4); !errors.Is(err, ErrBundleWrongNetwork) {
		t.Fatalf("expected ErrBundleWrongNetwork, got %v", err)
	}
	if err := received.VerifyForNode(decodedPub, "example-mesh", "gw-eu-1", 4); !errors.Is(err, ErrBundleWrongNode) {
		t.Fatalf("expected ErrBundleWrongNode, got %v", err)
	}
	if err := received.VerifyForNode(decodedPub, "example-mesh", "srv-dc1-1", 5); !errors.Is(err, ErrBundleStaleRev) {
		t.Fatalf("expected ErrBundleStaleRev, got %v", err)
	}
}

func TestAuditFixesCompilerAndValidation(t *testing.T) {
	t.Run("malformed signing key returns error instead of silent unsigned bundle", func(t *testing.T) {
		topo := makeRealisticTopology()
		_, err := CompileNode(topo, "gw-eu-1", CompileOptions{
			SigningKey: ed25519.PrivateKey([]byte("too-short")),
		})
		if err == nil || !errors.Is(err, ErrInvalidPrivateKey) {
			t.Fatalf("expected ErrInvalidPrivateKey for malformed signing key, got %v", err)
		}
	})

	t.Run("mesh_dns emits hosts, exit_groups, and domain_routes", func(t *testing.T) {
		topo := makeRealisticTopology()
		cn, err := CompileNode(topo, "desk-1", CompileOptions{})
		if err != nil {
			t.Fatalf("CompileNode(desk-1): %v", err)
		}
		doc := mustParseYAMLMap(t, cn.NebulaYAML)
		md := doc["mesh_dns"].(map[string]any)
		hosts := md["hosts"].(map[string]any)
		if hosts["gw-eu-1"] != "10.100.0.1" {
			t.Fatalf("expected mesh_dns.hosts.gw-eu-1=10.100.0.1, got %v", hosts)
		}
		if _, leaked := hosts["old-retired-1"]; leaked {
			t.Fatalf("revoked node must not appear in mesh_dns.hosts")
		}
		eg := md["exit_groups"].(map[string]any)
		euExits := toStrings(t, eg["eu-exits"])
		if len(euExits) != 2 || euExits[0] != "10.100.0.1" || euExits[1] != "10.100.0.2" {
			t.Fatalf("unexpected mesh_dns.exit_groups.eu-exits: %v", euExits)
		}
		drs := md["domain_routes"].([]any)
		if len(drs) != 3 {
			t.Fatalf("expected 3 mesh_dns.domain_routes, got %d", len(drs))
		}
		if drs[2].(map[string]any)["exit_ip"] != "10.100.0.1" {
			t.Fatalf("expected resolved exit_ip 10.100.0.1 in mesh_dns.domain_routes[2], got %v", drs[2])
		}
	})

	t.Run("partial proxy_router_override merges across profile and node", func(t *testing.T) {
		topo := makeRealisticTopology()
		prof := topo.Profiles["server"]
		prof.ProxyRouter = "dc-egress"
		prof.ProxyRouterOverride = &ProxyRouterProfile{
			MaxConns: 4096,
		}
		topo.Profiles["server"] = prof
		topo.Nodes[2].ProxyRouter = ""
		topo.Nodes[2].ProxyRouterOverride = &ProxyRouterProfile{
			DialTimeout: "5s",
		}
		cn, err := CompileNode(topo, "srv-dc1-1", CompileOptions{})
		if err != nil {
			t.Fatalf("CompileNode with partial proxy_router_override: %v", err)
		}
		doc := mustParseYAMLMap(t, cn.NebulaYAML)
		pr := doc["proxy_router"].(map[string]any)
		if pr["max_conns"] != 4096 || pr["dial_timeout"] != "5s" {
			t.Fatalf("expected merged proxy_router max_conns=4096 dial_timeout=5s, got %v", pr)
		}
	})

	t.Run("node *bool(false) overrides profile true for nobootstrap, phone_issuer, firewall_replace_outbound", func(t *testing.T) {
		topo := makeRealisticTopology()
		lhProf := topo.Profiles["lighthouse"]
		lhProf.NoBootstrap = boolPtr(true)
		topo.Profiles["lighthouse"] = lhProf
		// gw-eu-1 overrides nobootstrap back to false, so it becomes a bootstrap lighthouse.
		topo.Nodes[0].NoBootstrap = boolPtr(false)

		deskProf := topo.Profiles["desktop"]
		deskProf.PhoneIssuer = boolPtr(true)
		deskProf.FirewallReplaceOutbound = boolPtr(true)
		deskProf.FirewallOutbound = []FirewallRule{{Port: "443", Proto: "tcp", Host: "any"}}
		topo.Profiles["desktop"] = deskProf

		// desk-1 overrides both phone_issuer and firewall_replace_outbound back to false.
		topo.Nodes[3].PhoneIssuer = boolPtr(false)
		topo.Nodes[3].FirewallReplaceOutbound = boolPtr(false)

		cnDesk, err := CompileNode(topo, "desk-1", CompileOptions{})
		if err != nil {
			t.Fatalf("CompileNode(desk-1): %v", err)
		}
		if cnDesk.Meta.HasPhoneVPN {
			t.Fatal("expected node phone_issuer=false to override profile phone_issuer=true")
		}
		doc := mustParseYAMLMap(t, cnDesk.NebulaYAML)
		// desk-1's lighthouse.hosts must contain ONLY gw-eu-1 (10.100.0.1) since gw-eu-2 inherited nobootstrap=true.
		lhHosts := toStrings(t, doc["lighthouse"].(map[string]any)["hosts"])
		if len(lhHosts) != 1 || lhHosts[0] != "10.100.0.1" {
			t.Fatalf("expected only gw-eu-1 as bootstrap lighthouse, got %v", lhHosts)
		}
		// Policy outbound rule (port: any) must be retained because node reset firewall_replace_outbound=false.
		outRules := doc["firewall"].(map[string]any)["outbound"].([]any)
		if len(outRules) < 2 {
			t.Fatalf("expected policy + profile outbound rules when firewall_replace_outbound overridden to false, got %v", outRules)
		}
	})

	t.Run("exit_nat lan auto-populates allow_cidrs from cert_subnets", func(t *testing.T) {
		topo := makeRealisticTopology()
		topo.Nodes[2].CertSubnets = []string{"192.168.50.0/24"}
		topo.Nodes[2].ExitNAT = &ExitNATSpec{Mode: "lan"}
		cn, err := CompileNode(topo, "srv-dc1-1", CompileOptions{})
		if err != nil {
			t.Fatalf("CompileNode LAN exit_nat: %v", err)
		}
		doc := mustParseYAMLMap(t, cn.NebulaYAML)
		en := doc["exit_nat"].(map[string]any)
		allow := toStrings(t, en["allow_cidrs"])
		if len(allow) != 1 || allow[0] != "192.168.50.0/24" {
			t.Fatalf("expected lan exit_nat allow_cidrs auto-populated from cert_subnets, got %v", allow)
		}
		deny := toStrings(t, en["deny_cidrs"])
		if len(deny) != 0 {
			t.Fatalf("expected empty deny_cidrs on lan exit_nat, got %v", deny)
		}
	})

	t.Run("pair_mtu skips route >= selfMTU on low_mtu node", func(t *testing.T) {
		topo := makeRealisticTopology()
		// gw-eu-2 has low_mtu (1180); srv-dc1-1 has 1400. PairMTU 1260 between them:
		// srv-dc1-1 emits 1260 (<1400), gw-eu-2 must NOT emit 1260 (>=1180).
		topo.PairMTU = append(topo.PairMTU, PairMTUSpec{Nodes: [2]string{"srv-dc1-1", "gw-eu-2"}, MTU: 1260})
		cnGW2, err := CompileNode(topo, "gw-eu-2", CompileOptions{})
		if err != nil {
			t.Fatalf("CompileNode(gw-eu-2): %v", err)
		}
		for _, r := range cnGW2.Bundle.Restart.TunRoutes {
			if r.MTU >= cnGW2.Meta.MTU {
				t.Fatalf("route MTU %d must be strictly less than interface MTU %d on low_mtu node", r.MTU, cnGW2.Meta.MTU)
			}
		}
	})

	t.Run("exit_group vs exits precedence clears stale inherited value", func(t *testing.T) {
		topo := makeRealisticTopology()
		deskProf := topo.Profiles["desktop"]
		deskProf.ExitClient = &ExitClientSpec{ExitGroup: "eu-exits"}
		topo.Profiles["desktop"] = deskProf
		// Node overrides with explicit exits and no exit_group -> must clear inherited exit_group.
		topo.Nodes[3].ExitClient = &ExitClientSpec{Exits: []string{"gw-eu-2"}}
		cn, err := CompileNode(topo, "desk-1", CompileOptions{})
		if err != nil {
			t.Fatalf("CompileNode(desk-1): %v", err)
		}
		if cn.Meta.ExitGroup != "" || cn.Bundle.Hot.DefaultExitGroup != "" {
			t.Fatalf("expected cleared ExitGroup, got meta=%q bundle=%q", cn.Meta.ExitGroup, cn.Bundle.Hot.DefaultExitGroup)
		}
		if len(cn.Meta.ResolvedExits) != 1 || cn.Meta.ResolvedExits[0] != "10.100.0.2" {
			t.Fatalf("expected explicit exit [10.100.0.2], got %v", cn.Meta.ResolvedExits)
		}
	})

	t.Run("additional validator checks", func(t *testing.T) {
		cases := []struct {
			name    string
			mutate  func(*Topology)
			wantErr string
		}{
			{
				name:    "mesh_dns min_ttl > max_ttl",
				mutate:  func(tp *Topology) { tp.Defaults.MeshDNS.MinTTL = "10m"; tp.Defaults.MeshDNS.MaxTTL = "1m" },
				wantErr: "must be <= max_ttl",
			},
			{
				name:    "invalid dns_domain",
				mutate:  func(tp *Topology) { tp.Network.DNSDomain = "bad domain!" },
				wantErr: "invalid DNS character",
			},
			{
				name:    "phone_vpn pool_cidr outside network.cidr",
				mutate:  func(tp *Topology) { tp.Network.PhoneVPN.PoolCIDR = "10.200.0.0/27" },
				wantErr: "must be contained within network.cidr",
			},
			{
				name:    "offline node in exit_groups",
				mutate:  func(tp *Topology) { tp.ExitGroups["eu-exits"] = ExitGroup{Exits: []string{"old-retired-1"}} },
				wantErr: "references offline or revoked node",
			},
			{
				name:    "offline node in relays",
				mutate:  func(tp *Topology) { tp.Nodes[2].Relays = []string{"old-retired-1"} },
				wantErr: "references offline or revoked node",
			},
			{
				name: "invalid firewall port",
				mutate: func(tp *Topology) {
					tp.Nodes[2].FirewallInbound = []FirewallRule{{Port: "70000", Proto: "tcp", Host: "any"}}
				},
				wantErr: "port",
			},
			{
				name: "negative max_conns",
				mutate: func(tp *Topology) {
					pr := tp.ProxyRouters["dc-egress"]
					pr.MaxConns = -1
					tp.ProxyRouters["dc-egress"] = pr
				},
				wantErr: "max_conns must be >= 0",
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				topo := makeRealisticTopology()
				tc.mutate(topo)
				err := topo.Validate()
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("expected error containing %q, got %v", tc.wantErr, err)
				}
			})
		}
	})
}

func TestStoreConcurrencyPermissionsAndCorruptRecovery(t *testing.T) {
	dir := t.TempDir()
	store := NewStore(dir)

	initial := makeRealisticTopology()
	if _, err := store.Save(initial); err != nil {
		t.Fatalf("initial Save: %v", err)
	}

	// Verify strict permissions (0600 files, 0700 history dir).
	if info, err := os.Stat(store.TopologyPath()); err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("expected topology.yaml 0600 perms, got %v err=%v", info, err)
	}
	if info, err := os.Stat(store.HistoryDir()); err != nil || info.Mode().Perm() != 0700 {
		t.Fatalf("expected history/ 0700 perms, got %v err=%v", info, err)
	}

	// Concurrent writers and readers under -race must produce strictly monotonic revisions without races.
	const workers = 8
	var wg sync.WaitGroup
	errs := make(chan error, workers*2)
	revs := make(chan uint64, workers)

	for i := 0; i < workers; i++ {
		wg.Add(2)
		go func() {
			defer wg.Done()
			tp := makeRealisticTopology()
			rev, err := store.Save(tp)
			if err != nil {
				errs <- err
				return
			}
			revs <- rev
		}()
		go func() {
			defer wg.Done()
			if _, err := store.Load(); err != nil {
				errs <- err
			}
		}()
	}
	wg.Wait()
	close(errs)
	close(revs)

	for err := range errs {
		t.Fatalf("concurrent store op failed: %v", err)
	}
	seenRevs := make(map[uint64]struct{})
	for r := range revs {
		if _, dup := seenRevs[r]; dup {
			t.Fatalf("duplicate revision %d assigned concurrently", r)
		}
		seenRevs[r] = struct{}{}
	}
	if len(seenRevs) != workers {
		t.Fatalf("expected %d unique revisions, got %d", workers, len(seenRevs))
	}

	// Corrupt topology.yaml must fail Save instead of silently resetting rev to 1.
	if err := os.WriteFile(store.TopologyPath(), []byte(":::not valid yaml::: ["), 0600); err != nil {
		t.Fatalf("write corrupt file: %v", err)
	}
	if _, err := store.Save(makeRealisticTopology()); err == nil {
		t.Fatal("expected Save to fail on corrupt existing topology.yaml")
	}
}

func TestWave3AFleetParityCompilerFixes(t *testing.T) {
	t.Run("inbound-only firewall_policies keeps default allow-all outbound unless firewall_replace_outbound", func(t *testing.T) {
		topo := makeRealisticTopology()
		topo.FirewallPolicies["inbound-only"] = FirewallPolicy{
			InboundAction:  "drop",
			OutboundAction: "drop",
			Inbound: []FirewallRule{
				{Port: "any", Proto: "icmp", Host: "any"},
			},
		}
		srvProf := topo.Profiles["server"]
		srvProf.FirewallPolicies = []string{"inbound-only"}
		topo.Profiles["server"] = srvProf

		cnDefault, err := CompileNode(topo, "srv-dc1-1", CompileOptions{})
		if err != nil {
			t.Fatalf("CompileNode(srv-dc1-1): %v", err)
		}
		docDefault := mustParseYAMLMap(t, cnDefault.NebulaYAML)
		fwDefault := docDefault["firewall"].(map[string]any)
		outDefault := fwDefault["outbound"].([]any)
		if len(outDefault) != 1 {
			t.Fatalf("expected 1 default allow-all outbound rule, got %v", outDefault)
		}
		r0 := outDefault[0].(map[string]any)
		if r0["port"] != "any" || r0["proto"] != "any" || r0["host"] != "any" {
			t.Fatalf("unexpected default outbound rule: %v", r0)
		}

		// With firewall_replace_outbound: true and no outbound rules, outbound must be empty [].
		topo.Nodes[2].FirewallReplaceOutbound = boolPtr(true)
		cnReplaced, err := CompileNode(topo, "srv-dc1-1", CompileOptions{})
		if err != nil {
			t.Fatalf("CompileNode(srv-dc1-1 replace_outbound): %v", err)
		}
		docReplaced := mustParseYAMLMap(t, cnReplaced.NebulaYAML)
		fwReplaced := docReplaced["firewall"].(map[string]any)
		outReplaced := fwReplaced["outbound"].([]any)
		if len(outReplaced) != 0 {
			t.Fatalf("expected empty outbound when firewall_replace_outbound=true, got %v", outReplaced)
		}
	})

	t.Run("default relay.relays excludes low_mtu bootstrap lighthouse and includes same-DC low_mtu am_relay peer", func(t *testing.T) {
		topo := &Topology{
			Version: SchemaVersion,
			Network: NetworkConfig{
				Name:       "relay-test",
				CIDR:       "10.100.0.0/24",
				DefaultMTU: 1400,
				LowMTU:     1180,
			},
			Defaults: DefaultsConfig{
				PKILayout: "linux",
				Relay:     &RelayDefaultsConfig{UseRelays: boolPtr(true)},
			},
			Nodes: []NodeSpec{
				{
					ID:              "lh-normal",
					Name:            "lh-normal",
					VPNIP:           "10.100.0.1",
					DC:              "dc-a",
					AmLighthouse:    boolPtr(true),
					AmRelay:         boolPtr(true),
					Port:            intPtr(4242),
					PublicEndpoints: []string{"198.51.100.1:4242"},
				},
				{
					ID:              "lh-lowmtu",
					Name:            "lh-lowmtu",
					VPNIP:           "10.100.0.2",
					DC:              "dc-b",
					AmLighthouse:    boolPtr(true),
					AmRelay:         boolPtr(true),
					LowMTU:          boolPtr(true),
					Port:            intPtr(4242),
					PublicEndpoints: []string{"198.51.100.2:4242"},
				},
				{
					ID:              "peer-relay-lowmtu",
					Name:            "peer-relay-lowmtu",
					VPNIP:           "10.100.0.11",
					DC:              "dc-c",
					AmRelay:         boolPtr(true),
					LowMTU:          boolPtr(true),
					Port:            intPtr(4242),
					PublicEndpoints: []string{"198.51.100.11:4242"},
				},
				{
					ID:              "peer-relay-blocked",
					Name:            "peer-relay-blocked",
					VPNIP:           "10.100.0.12",
					DC:              "dc-c",
					AmRelay:         boolPtr(true),
					LowMTU:          boolPtr(true),
					Port:            intPtr(4242),
					PublicEndpoints: []string{"203.0.113.12:4242"},
				},
				{
					ID:            "worker-c",
					Name:          "worker-c",
					VPNIP:         "10.100.0.20",
					DC:            "dc-c",
					Port:          intPtr(0),
					NoDirectCIDRs: []string{"203.0.113.0/24"},
				},
				{
					ID:     "worker-explicit",
					Name:   "worker-explicit",
					VPNIP:  "10.100.0.21",
					DC:     "dc-d",
					Port:   intPtr(0),
					Relays: []string{"lh-lowmtu"},
				},
			},
		}

		cnWorker, err := CompileNode(topo, "worker-c", CompileOptions{})
		if err != nil {
			t.Fatalf("CompileNode(worker-c): %v", err)
		}
		docWorker := mustParseYAMLMap(t, cnWorker.NebulaYAML)
		relays := toStrings(t, docWorker["relay"].(map[string]any)["relays"])
		// Same-DC low_mtu am_relay (10.100.0.11) is included first, blocked peer (10.100.0.12) skipped,
		// normal bootstrap lighthouse (10.100.0.1) included, low_mtu bootstrap lighthouse (10.100.0.2) excluded.
		if len(relays) != 2 || relays[0] != "10.100.0.11" || relays[1] != "10.100.0.1" {
			t.Fatalf("expected auto relays [10.100.0.11 10.100.0.1], got %v", relays)
		}

		// Explicit node.relays can still reference a low_mtu lighthouse.
		cnExp, err := CompileNode(topo, "worker-explicit", CompileOptions{})
		if err != nil {
			t.Fatalf("CompileNode(worker-explicit): %v", err)
		}
		docExp := mustParseYAMLMap(t, cnExp.NebulaYAML)
		expRelays := toStrings(t, docExp["relay"].(map[string]any)["relays"])
		if len(expRelays) != 1 || expRelays[0] != "10.100.0.2" {
			t.Fatalf("expected explicit relay [10.100.0.2], got %v", expRelays)
		}
	})

	t.Run("bind_host local_allow_list, roster LAN-first ordering, and private-only nodirect local_allow_list", func(t *testing.T) {
		topo := makeRealisticTopology()
		// gw-eu-1 has both LANEndpoints (192.0.2.10:4242) and PublicEndpoints (203.0.113.10:4242).
		// Give it a BindHost and check both local_allow_list and roster ordering.
		topo.Nodes[0].BindHost = "203.0.113.10"
		// Give srv-dc1-1 both private (RFC1918, CGNAT, link-local, ULA) and public nodirect_cidrs.
		topo.Nodes[2].NoDirectCIDRs = []string{
			"192.168.10.0/24",
			"100.64.0.0/10",
			"169.254.1.0/24",
			"fd00:1::/48",
			"192.0.2.0/24",
			"203.0.113.0/24",
		}
		topo.Nodes[2].NoDirectHideLocal = boolPtr(true)

		cnGW1, err := CompileNode(topo, "gw-eu-1", CompileOptions{})
		if err != nil {
			t.Fatalf("CompileNode(gw-eu-1): %v", err)
		}
		docGW1 := mustParseYAMLMap(t, cnGW1.NebulaYAML)
		lhGW1 := docGW1["lighthouse"].(map[string]any)

		// 1. bind_host locks local_allow_list to <bind_host>/32: true, 0.0.0.0/0: false, ::/0: false.
		locGW1 := lhGW1["local_allow_list"].(map[string]any)
		if locGW1["203.0.113.10/32"] != true || locGW1["0.0.0.0/0"] != false || locGW1["::/0"] != false {
			t.Fatalf("unexpected bind_host local_allow_list: %v", locGW1)
		}

		// 2. lighthouse.roster lists LANEndpoints before PublicEndpoints.
		roster := lhGW1["roster"].([]any)
		if len(roster) < 1 {
			t.Fatalf("expected non-empty lighthouse.roster")
		}
		firstRoster := roster[0].(map[string]any)
		if firstRoster["vpn"] != "10.100.0.1" {
			t.Fatalf("expected first roster entry vpn=10.100.0.1, got %v", firstRoster)
		}
		rosterAddrs := toStrings(t, firstRoster["addrs"])
		if len(rosterAddrs) != 2 || rosterAddrs[0] != "192.0.2.10:4242" || rosterAddrs[1] != "203.0.113.10:4242" {
			t.Fatalf("expected LAN endpoint before public endpoint in roster, got %v", rosterAddrs)
		}

		// 3. Public nodirect_cidrs stay out of local_allow_list, private/CGNAT/ULA/link-local enter it,
		// while ALL nodirect_cidrs enter remote_allow_list.
		cnSrv, err := CompileNode(topo, "srv-dc1-1", CompileOptions{})
		if err != nil {
			t.Fatalf("CompileNode(srv-dc1-1): %v", err)
		}
		docSrv := mustParseYAMLMap(t, cnSrv.NebulaYAML)
		lhSrv := docSrv["lighthouse"].(map[string]any)
		locSrv := lhSrv["local_allow_list"].(map[string]any)
		remSrv := lhSrv["remote_allow_list"].(map[string]any)

		for _, priv := range []string{"192.168.10.0/24", "100.64.0.0/10", "169.254.1.0/24", "fd00:1::/48"} {
			if locSrv[priv] != false {
				t.Fatalf("expected private nodirect_cidr %s in local_allow_list, got %v", priv, locSrv)
			}
			if remSrv[priv] != false {
				t.Fatalf("expected private nodirect_cidr %s in remote_allow_list, got %v", priv, remSrv)
			}
		}
		for _, pub := range []string{"192.0.2.0/24", "203.0.113.0/24"} {
			if _, leaked := locSrv[pub]; leaked {
				t.Fatalf("public nodirect_cidr %s must NOT be in local_allow_list: %v", pub, locSrv)
			}
			if remSrv[pub] != false {
				t.Fatalf("expected public nodirect_cidr %s in remote_allow_list, got %v", pub, remSrv)
			}
		}

		// 4. When ipv6_disabled is false and bind_host is set, ::/0 is omitted while <bind_host>/32 and 0.0.0.0/0 are emitted.
		topo.Network.IPv6Disabled = boolPtr(false)
		cnGW1NoIPv6Flag, err := CompileNode(topo, "gw-eu-1", CompileOptions{})
		if err != nil {
			t.Fatalf("CompileNode(gw-eu-1 ipv6_disabled=false): %v", err)
		}
		locNoIPv6Flag := mustParseYAMLMap(t, cnGW1NoIPv6Flag.NebulaYAML)["lighthouse"].(map[string]any)["local_allow_list"].(map[string]any)
		if locNoIPv6Flag["203.0.113.10/32"] != true || locNoIPv6Flag["0.0.0.0/0"] != false {
			t.Fatalf("unexpected local_allow_list with ipv6_disabled=false: %v", locNoIPv6Flag)
		}
		if _, hasV6 := locNoIPv6Flag["::/0"]; hasV6 {
			t.Fatalf("did not expect ::/0 in local_allow_list when ipv6_disabled=false: %v", locNoIPv6Flag)
		}
	})
}

func TestNewStoreDirAndFilePaths(t *testing.T) {
	t.Run("dir path and explicit topology.yaml path share identical layout and state", func(t *testing.T) {
		dir := t.TempDir()
		dirStore := NewStore(dir)
		fileStore := NewStore(filepath.Join(dir, "topology.yaml"))

		if dirStore.TopologyPath() != fileStore.TopologyPath() {
			t.Fatalf("TopologyPath mismatch: dir=%q file=%q", dirStore.TopologyPath(), fileStore.TopologyPath())
		}
		if dirStore.HistoryDir() != fileStore.HistoryDir() {
			t.Fatalf("HistoryDir mismatch: dir=%q file=%q", dirStore.HistoryDir(), fileStore.HistoryDir())
		}

		topo1 := makeRealisticTopology()
		rev1, err := fileStore.Save(topo1)
		if err != nil {
			t.Fatalf("fileStore.Save(rev1): %v", err)
		}
		if rev1 != 1 {
			t.Fatalf("expected rev 1, got %d", rev1)
		}

		// Directory-initialized store reads the exact file and history written by file-initialized store.
		loaded, err := dirStore.Load()
		if err != nil {
			t.Fatalf("dirStore.Load: %v", err)
		}
		if loaded.Rev != 1 || loaded.Network.Name != topo1.Network.Name {
			t.Fatalf("unexpected loaded topology: %+v", loaded)
		}

		// Saving via dirStore continues monotonic history under dir/history/rev-NNNN.yaml.
		topo2 := makeRealisticTopology()
		topo2.Network.Name = "updated-mesh"
		rev2, err := dirStore.Save(topo2)
		if err != nil {
			t.Fatalf("dirStore.Save(rev2): %v", err)
		}
		if rev2 != 2 {
			t.Fatalf("expected rev 2, got %d", rev2)
		}

		revs, err := fileStore.ListRevisions()
		if err != nil {
			t.Fatalf("fileStore.ListRevisions: %v", err)
		}
		if len(revs) != 2 || revs[0].Rev != 1 || revs[1].Rev != 2 {
			t.Fatalf("unexpected revisions: %+v", revs)
		}
		wantRev2Path := filepath.Join(dir, "history", "rev-0002.yaml")
		if revs[1].Path != wantRev2Path {
			t.Fatalf("expected revision path %q, got %q", wantRev2Path, revs[1].Path)
		}

		// Permissions remain 0600 on files and 0700 on history/.
		for _, p := range []string{fileStore.TopologyPath(), wantRev2Path} {
			info, err := os.Stat(p)
			if err != nil || info.Mode().Perm() != 0600 {
				t.Fatalf("expected 0600 perms on %s, got %v err=%v", p, info, err)
			}
		}
		if info, err := os.Stat(fileStore.HistoryDir()); err != nil || info.Mode().Perm() != 0700 {
			t.Fatalf("expected 0700 perms on %s, got %v err=%v", fileStore.HistoryDir(), info, err)
		}
	})

	t.Run("custom .yml basename and existing regular file path keep history alongside file", func(t *testing.T) {
		dir := t.TempDir()
		customPath := filepath.Join(dir, "custom.yml")
		store := NewStore(customPath)
		if store.TopologyPath() != customPath {
			t.Fatalf("expected TopologyPath %q, got %q", customPath, store.TopologyPath())
		}
		if store.HistoryDir() != filepath.Join(dir, "history") {
			t.Fatalf("expected HistoryDir %q, got %q", filepath.Join(dir, "history"), store.HistoryDir())
		}

		if _, err := store.Save(makeRealisticTopology()); err != nil {
			t.Fatalf("custom.yml Save: %v", err)
		}
		if _, err := os.Stat(filepath.Join(dir, "history", "rev-0001.yaml")); err != nil {
			t.Fatalf("expected rev-0001.yaml next to custom.yml: %v", err)
		}
		if loaded, err := store.Load(); err != nil || loaded.Rev != 1 {
			t.Fatalf("custom.yml Load: loaded=%v err=%v", loaded, err)
		}

		// Existing regular file without .yaml/.yml extension is still treated as a file path.
		rawFile := filepath.Join(dir, "mesh-topology")
		if err := os.WriteFile(rawFile, nil, 0600); err != nil {
			t.Fatalf("WriteFile: %v", err)
		}
		rawStore := NewStore(rawFile)
		if rawStore.TopologyPath() != rawFile || rawStore.HistoryDir() != filepath.Join(dir, "history") {
			t.Fatalf("unexpected paths for existing regular file: topo=%q hist=%q", rawStore.TopologyPath(), rawStore.HistoryDir())
		}
	})

	t.Run("existing directory ending in .yaml is still treated as a directory", func(t *testing.T) {
		yamlDir := filepath.Join(t.TempDir(), "state.yaml")
		if err := os.MkdirAll(yamlDir, 0700); err != nil {
			t.Fatalf("MkdirAll: %v", err)
		}
		store := NewStore(yamlDir)
		wantTopo := filepath.Join(yamlDir, "topology.yaml")
		wantHist := filepath.Join(yamlDir, "history")
		if store.TopologyPath() != wantTopo || store.HistoryDir() != wantHist {
			t.Fatalf("expected dir layout (%q, %q), got (%q, %q)", wantTopo, wantHist, store.TopologyPath(), store.HistoryDir())
		}
	})
}

func mustParseYAMLMap(t *testing.T, raw string) map[string]any {
	t.Helper()
	var out map[string]any
	if err := yaml.Unmarshal([]byte(raw), &out); err != nil {
		t.Fatalf("yaml.Unmarshal failed: %v\nYAML:\n%s", err, raw)
	}
	return out
}

func toStrings(t *testing.T, v any) []string {
	t.Helper()
	raw, ok := v.([]any)
	if !ok {
		t.Fatalf("expected []any, got %T (%v)", v, v)
	}
	out := make([]string, len(raw))
	for i, item := range raw {
		s, ok := item.(string)
		if !ok {
			t.Fatalf("expected string at [%d], got %T", i, item)
		}
		out[i] = s
	}
	return out
}
