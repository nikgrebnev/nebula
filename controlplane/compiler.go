package controlplane

import (
	"bytes"
	"crypto/ed25519"
	"fmt"
	"net"
	"net/netip"
	"path"
	"reflect"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"
)

// InlinePKIMaterial embeds PEM strings directly in compiled Nebula YAML (used in
// tests and self-contained bundles where certs are not read from disk paths).
type InlinePKIMaterial struct {
	CA              string
	Cert            string
	Key             string
	IssuerCert      string
	PhoneRootCACert string
	PhoneIssuerCert string
	PhoneIssuerKey  string
	PhonePeerCACert string
}

// CompileOptions configures node compilation and optional validation/signing.
type CompileOptions struct {
	PKIDirOverride  string
	InlinePKI       *InlinePKIMaterial
	InlinePKIByNode map[string]*InlinePKIMaterial
	Validator       ConfigValidator
	SigningKey      ed25519.PrivateKey
	IssuedAt        time.Time
}

// CompileMeta exposes computed node properties for auditing and orchestration.
type CompileMeta struct {
	VPNIP           string
	Role            string
	AmLighthouse    bool
	AmRelay         bool
	LowMTU          bool
	MTU             int
	ResolvedRelays  []string
	ResolvedExits   []string
	ExitGroup       string
	ChainPeers      []string
	HasExitNAT      bool
	HasEgressProxy  bool
	HasProxyRouter  bool
	HasPhoneVPN     bool
	HasVPNPanel     bool
	HasMeshDNS      bool
	PKIDir          string
	BlocklistLength int
}

// CompiledNode holds the compiled deterministic Nebula YAML, wire bundle, and metadata.
type CompiledNode struct {
	NodeID     string
	Rev        uint64
	NebulaYAML string
	Bundle     *SignedConfigBundle
	Meta       CompileMeta
}

// resolvedNode holds the effective 3-layer merged configuration for one node.
type resolvedNode struct {
	Node *NodeSpec

	Role                    string
	Platform                string
	DC                      string
	Groups                  []string
	CertSubnets             []string
	PKILayout               string
	PKIDir                  string
	CertFilePrefix          string
	UseExtraCAs             bool
	IssuerCert              string
	TunDev                  string
	MTU                     int
	LowMTU                  bool
	TxQueue                 int
	DropLocalBroadcast      *bool
	DropMulticast           *bool
	Listen                  *ListenConfig
	BindHost                string
	Port                    *int
	Uplinks                 []UplinkSpec
	HidePrivate             bool
	NoDirectCIDRs           []string
	NoDirectHideLocal       bool
	AmLighthouse            bool
	NoBootstrap             bool
	Lighthouse              *LighthouseConfig
	AmRelay                 bool
	UseRelays               bool
	Relays                  []string
	UseMap                  bool
	UseChains               bool
	Timers                  *TimersConfig
	Handshakes              *HandshakesConfig
	Punchy                  *PunchyConfig
	FirewallConntrack       *FirewallConntrackConfig
	ExitNAT                 *ExitNATSpec
	EgressProxy             *EgressProxySpec
	ProxyRouter             string
	ProxyRouterOverride     *ProxyRouterProfile
	ExitClient              *ExitClientSpec
	VPNPanel                *VPNPanelSpec
	PhoneIssuer             bool
	PhoneVPN                *PhoneVPNNodeOverride
	MeshDNS                 *MeshDNSSpec
	FirewallPolicies        []string
	FirewallInbound         []FirewallRule
	FirewallOutbound        []FirewallRule
	FirewallReplaceOutbound bool
	StatusPort              int
	Stats                   *StatsSpec
	Logging                 *LoggingSpec
	RawOverrides            map[string]any
}

// CompileNode compiles a single node from topo into deterministic Nebula YAML and a SignedConfigBundle.
func CompileNode(topo *Topology, nodeID string, opts CompileOptions) (*CompiledNode, error) {
	if err := topo.Validate(); err != nil {
		return nil, fmt.Errorf("invalid topology: %w", err)
	}
	return compileNodeValidated(topo, nodeID, opts)
}

// CompileAll validates topo once and compiles every active (non-offline, non-revoked) node.
func CompileAll(topo *Topology, opts CompileOptions) (map[string]*CompiledNode, error) {
	if err := topo.Validate(); err != nil {
		return nil, fmt.Errorf("invalid topology: %w", err)
	}
	active := topo.ActiveNodes()
	out := make(map[string]*CompiledNode, len(active))
	for _, n := range active {
		compiled, err := compileNodeValidated(topo, n.ID, opts)
		if err != nil {
			return nil, fmt.Errorf("compile node %q: %w", n.ID, err)
		}
		out[n.ID] = compiled
	}
	return out, nil
}

func compileNodeValidated(topo *Topology, nodeID string, opts CompileOptions) (*CompiledNode, error) {
	node, ok := topo.NodeByID(nodeID)
	if !ok {
		return nil, fmt.Errorf("node %q not found in topology", nodeID)
	}

	resolvedAll := make(map[string]*resolvedNode, len(topo.Nodes))
	for i := range topo.Nodes {
		rn, err := resolveNode(topo, &topo.Nodes[i])
		if err != nil {
			return nil, err
		}
		resolvedAll[topo.Nodes[i].ID] = rn
	}
	rn := resolvedAll[node.ID]

	selfIP := netip.MustParseAddr(strings.TrimSpace(node.VPNIP)).Unmap()
	selfIPStr := selfIP.String()
	ipv6Disabled := topo.Network.IPv6Disabled == nil || *topo.Network.IPv6Disabled
	noDirectPrefixes := parsePrefixesUnchecked(rn.NoDirectCIDRs)

	pkiDir := resolvePKIDir(rn, opts.PKIDirOverride)
	inlinePKI := opts.InlinePKI
	if opts.InlinePKIByNode != nil {
		if perNode, ok := opts.InlinePKIByNode[node.ID]; ok && perNode != nil {
			inlinePKI = perNode
		}
	}

	blocklist := collectBlocklist(topo)

	// Determine active lighthouses and bootstrap lighthouses sorted by VPN IP.
	var activeLHs []*resolvedNode
	var bootstrapLHs []*resolvedNode
	for i := range topo.Nodes {
		other := &topo.Nodes[i]
		if !other.IsActive() {
			continue
		}
		orn := resolvedAll[other.ID]
		if orn.AmLighthouse {
			activeLHs = append(activeLHs, orn)
			if !orn.NoBootstrap {
				bootstrapLHs = append(bootstrapLHs, orn)
			}
		}
	}
	sortResolvedByIP(activeLHs)
	sortResolvedByIP(bootstrapLHs)
	if len(bootstrapLHs) == 0 {
		bootstrapLHs = activeLHs
	}

	// Build lighthouse.hosts / sync_with / static_host_map.
	staticHostMap := make(map[string][]string)
	var lhHosts []string
	var syncWith []string

	if rn.AmLighthouse {
		if len(node.SyncWith) > 0 {
			seen := make(map[string]struct{}, len(node.SyncWith))
			for _, ref := range node.SyncWith {
				ipStr, ok := topo.ResolveNodeIP(ref)
				if !ok || ipStr == selfIPStr {
					continue
				}
				if _, dup := seen[ipStr]; dup {
					continue
				}
				seen[ipStr] = struct{}{}
				syncWith = append(syncWith, ipStr)
				if target, ok := topo.ResolveNodeRef(ref); ok {
					if addrs := nodeEndpointsForPeer(target, resolvedAll[target.ID], noDirectPrefixes); len(addrs) > 0 {
						staticHostMap[ipStr] = addrs
					}
				}
			}
		} else {
			for _, lh := range activeLHs {
				if lh.Node.ID == node.ID {
					continue
				}
				lhIP := canonicalIPString(lh.Node.VPNIP)
				syncWith = append(syncWith, lhIP)
				if addrs := nodeEndpointsForPeer(lh.Node, lh, noDirectPrefixes); len(addrs) > 0 {
					staticHostMap[lhIP] = addrs
				}
			}
		}
		// Also populate static_host_map for any other active lighthouses so cross-LH communication always resolves.
		for _, lh := range activeLHs {
			if lh.Node.ID == node.ID {
				continue
			}
			lhIP := canonicalIPString(lh.Node.VPNIP)
			if _, exists := staticHostMap[lhIP]; !exists {
				if addrs := nodeEndpointsForPeer(lh.Node, lh, noDirectPrefixes); len(addrs) > 0 {
					staticHostMap[lhIP] = addrs
				}
			}
		}
	} else {
		for _, lh := range bootstrapLHs {
			if lh.Node.ID == node.ID {
				continue
			}
			lhIP := canonicalIPString(lh.Node.VPNIP)
			lhHosts = append(lhHosts, lhIP)
			if addrs := nodeEndpointsForPeer(lh.Node, lh, noDirectPrefixes); len(addrs) > 0 {
				staticHostMap[lhIP] = addrs
			}
		}
	}

	// Build top-level Nebula config map.
	cfg := make(map[string]any)

	// 1. pki
	cfg["pki"] = buildPKISection(topo, rn, pkiDir, inlinePKI, blocklist)

	// 2. static_host_map
	if len(staticHostMap) > 0 {
		shmOut := make(map[string]any, len(staticHostMap))
		for k, v := range staticHostMap {
			shmOut[k] = v
		}
		cfg["static_host_map"] = shmOut
	}

	// 3. lighthouse
	cfg["lighthouse"] = buildLighthouseSection(topo, rn, lhHosts, syncWith, bootstrapLHs, ipv6Disabled)

	// 4. listen & routines
	listenMap, routines := buildListenSection(rn)
	cfg["listen"] = listenMap
	if routines > 0 {
		cfg["routines"] = routines
	}

	// 5. cipher
	if topo.Network.Cipher != "" {
		cfg["cipher"] = topo.Network.Cipher
	}

	// 6. preferred_ranges (filtered by nodirect_cidrs)
	if pref := filterPreferredRanges(topo.Network.PreferredRanges, noDirectPrefixes); len(pref) > 0 {
		cfg["preferred_ranges"] = pref
	}

	// 7. punchy
	if p := buildPunchySection(rn.Punchy); len(p) > 0 {
		cfg["punchy"] = p
	}

	// 8. handshakes
	if h := buildHandshakesSection(rn.Handshakes); len(h) > 0 {
		cfg["handshakes"] = h
	}

	// 9. timers
	if tm := buildTimersSection(rn.Timers); len(tm) > 0 {
		cfg["timers"] = tm
	}

	// 10. relay
	resolvedRelays := resolveNodeRelays(topo, rn, resolvedAll, bootstrapLHs, noDirectPrefixes)
	chainPeers := resolveChainPeers(topo, rn)
	cfg["relay"] = buildRelaySection(rn, resolvedRelays, chainPeers)

	// 11. tun (with MTU + low_mtu & pair_mtu /32 routes)
	selfMTU := effectiveNodeMTU(topo, rn)
	tunRoutes := computeTunRoutes(topo, rn, resolvedAll, selfMTU)
	cfg["tun"] = buildTunSection(rn, selfMTU, tunRoutes)

	// 12. firewall
	inRules, outRules := collectNodeFirewallRules(topo, rn)
	if len(outRules) == 0 && !rn.FirewallReplaceOutbound {
		outRules = []FirewallRule{{Port: "any", Proto: "any", Host: "any"}}
	}
	cfg["firewall"] = buildFirewallSection(topo, rn, inRules, outRules)

	// 13. status
	if rn.StatusPort > 0 {
		cfg["status"] = map[string]any{
			"listen": net.JoinHostPort(selfIPStr, strconv.Itoa(rn.StatusPort)),
		}
	}

	// 14. stats
	if st := buildStatsSection(rn.Stats, selfIPStr); len(st) > 0 {
		cfg["stats"] = st
	}

	// 15. logging
	if lg := buildLoggingSection(rn.Logging); len(lg) > 0 {
		cfg["logging"] = lg
	}

	// 16. exit_nat
	hasExitNAT := false
	if en := buildExitNATSection(topo, rn.ExitNAT, rn.CertSubnets); len(en) > 0 {
		cfg["exit_nat"] = en
		hasExitNAT = true
	}

	// 17. isolated_exit_cidrs & isolated_exit_allowed_targets
	if len(topo.Network.IsolatedExitCIDRs) > 0 {
		cfg["isolated_exit_cidrs"] = slices.Clone(topo.Network.IsolatedExitCIDRs)
		if targets := resolveIsolatedAllowedTargets(topo, resolvedAll); len(targets) > 0 {
			cfg["isolated_exit_allowed_targets"] = targets
		}
	}

	// 18. egress_proxy
	hasEgressProxy := false
	if ep := buildEgressProxySection(rn.EgressProxy, selfIPStr); len(ep) > 0 {
		cfg["egress_proxy"] = ep
		hasEgressProxy = true
	}

	// 19. proxy_router
	hasProxyRouter := false
	if pr, err := buildProxyRouterSection(topo, rn, resolvedAll); err != nil {
		return nil, err
	} else if len(pr) > 0 {
		cfg["proxy_router"] = pr
		hasProxyRouter = true
	}

	// 20. phone_vpn
	hasPhoneVPN := false
	if pv := buildPhoneVPNSection(topo, rn, pkiDir, inlinePKI); len(pv) > 0 {
		cfg["phone_vpn"] = pv
		hasPhoneVPN = true
	}

	// 21. vpn_panel
	hasVPNPanel := false
	if vp := buildVPNPanelSection(rn.VPNPanel); len(vp) > 0 {
		cfg["vpn_panel"] = vp
		hasVPNPanel = true
	}

	// 22. exit_client
	var resolvedExits []string
	var exitGroup string
	if ec, exits, grp := buildExitClientSection(topo, rn, selfIPStr); len(ec) > 0 {
		cfg["exit_client"] = ec
		resolvedExits = exits
		exitGroup = grp
	}

	// 23. mesh_dns
	hasMeshDNS := false
	if md := buildMeshDNSSection(topo, rn.MeshDNS); len(md) > 0 {
		cfg["mesh_dns"] = md
		hasMeshDNS = true
	}

	// 24. raw_overrides deep merge
	if len(rn.RawOverrides) > 0 {
		deepMergeMap(cfg, rn.RawOverrides)
	}

	// Deterministic canonical YAML rendering.
	rawYAML, err := marshalCanonicalNebulaYAML(cfg)
	if err != nil {
		return nil, fmt.Errorf("marshal nebula YAML for node %q: %w", node.ID, err)
	}

	if opts.Validator != nil {
		if err := opts.Validator(rawYAML); err != nil {
			return nil, fmt.Errorf("config validation failed for node %q: %w", node.ID, err)
		}
	}

	// Build SignedConfigBundle.
	bundle := buildNodeBundle(topo, rn, staticHostMap, resolvedRelays, resolvedExits, exitGroup, inRules, outRules, blocklist, selfMTU, tunRoutes, rawYAML, opts)
	if len(opts.SigningKey) > 0 {
		if err := bundle.Sign(opts.SigningKey); err != nil {
			return nil, fmt.Errorf("sign bundle for node %q: %w", node.ID, err)
		}
	}

	return &CompiledNode{
		NodeID:     node.ID,
		Rev:        topo.Rev,
		NebulaYAML: rawYAML,
		Bundle:     bundle,
		Meta: CompileMeta{
			VPNIP:           selfIPStr,
			Role:            rn.Role,
			AmLighthouse:    rn.AmLighthouse,
			AmRelay:         rn.AmRelay,
			LowMTU:          rn.LowMTU,
			MTU:             selfMTU,
			ResolvedRelays:  resolvedRelays,
			ResolvedExits:   resolvedExits,
			ExitGroup:       exitGroup,
			ChainPeers:      chainPeers,
			HasExitNAT:      hasExitNAT,
			HasEgressProxy:  hasEgressProxy,
			HasProxyRouter:  hasProxyRouter,
			HasPhoneVPN:     hasPhoneVPN,
			HasVPNPanel:     hasVPNPanel,
			HasMeshDNS:      hasMeshDNS,
			PKIDir:          pkiDir,
			BlocklistLength: len(blocklist),
		},
	}, nil
}

// resolveNode applies 3-layer inheritance: defaults -> profile(s) -> node.
func resolveNode(topo *Topology, node *NodeSpec) (*resolvedNode, error) {
	rn := &resolvedNode{
		Node:           node,
		PKILayout:      topo.Defaults.PKILayout,
		PKIDir:         topo.Defaults.PKIDir,
		CertFilePrefix: "node",
		TunDev:         topo.Defaults.TunDev,
		UseRelays:      true,
	}

	if topo.Defaults.TxQueue != nil {
		rn.TxQueue = *topo.Defaults.TxQueue
	}
	rn.DropLocalBroadcast = cloneBoolPtr(topo.Defaults.DropLocalBroadcast)
	rn.DropMulticast = cloneBoolPtr(topo.Defaults.DropMulticast)
	rn.Listen = mergeListenConfig(nil, topo.Defaults.Listen)
	rn.Lighthouse = mergeLighthouseConfig(nil, topo.Defaults.Lighthouse)
	if topo.Defaults.Relay != nil {
		if topo.Defaults.Relay.UseRelays != nil {
			rn.UseRelays = *topo.Defaults.Relay.UseRelays
		}
		if topo.Defaults.Relay.UseMap != nil {
			rn.UseMap = *topo.Defaults.Relay.UseMap
		}
		if topo.Defaults.Relay.UseChains != nil {
			rn.UseChains = *topo.Defaults.Relay.UseChains
		}
	}
	rn.Punchy = mergePunchyConfig(nil, topo.Defaults.Punchy)
	rn.Handshakes = mergeHandshakesConfig(nil, topo.Defaults.Handshakes)
	rn.Timers = mergeTimersConfig(nil, topo.Defaults.Timers)
	rn.FirewallConntrack = mergeConntrackConfig(nil, topo.Defaults.FirewallConntrack)
	if topo.Defaults.StatusPort != nil {
		rn.StatusPort = *topo.Defaults.StatusPort
	}
	rn.Stats = mergeStatsSpec(nil, topo.Defaults.Stats)
	rn.Logging = mergeLoggingSpec(nil, topo.Defaults.Logging)
	rn.MeshDNS = mergeMeshDNSSpec(nil, topo.Defaults.MeshDNS)
	if len(topo.Defaults.RawOverrides) > 0 {
		rn.RawOverrides = deepCloneMap(topo.Defaults.RawOverrides)
	}

	// Apply profiles in order.
	for _, profName := range node.ProfileNames() {
		prof, ok := topo.Profiles[profName]
		if !ok {
			return nil, fmt.Errorf("node %q references unknown profile %q", node.ID, profName)
		}
		applyProfile(rn, &prof)
	}

	// Apply node-level overrides.
	applyNodeOverrides(rn, node)

	return rn, nil
}

func applyProfile(rn *resolvedNode, p *NodeProfile) {
	if p.Role != "" {
		rn.Role = p.Role
	}
	if p.Platform != "" {
		rn.Platform = p.Platform
	}
	if p.DC != "" {
		rn.DC = p.DC
	}
	rn.Groups = appendUniqueStrings(rn.Groups, p.Groups)
	rn.CertSubnets = appendUniqueStrings(rn.CertSubnets, p.CertSubnets)
	if p.PKILayout != "" {
		rn.PKILayout = p.PKILayout
	}
	if p.PKIDir != "" {
		rn.PKIDir = p.PKIDir
	}
	if p.CertFilePrefix != "" {
		rn.CertFilePrefix = p.CertFilePrefix
	}
	if p.UseExtraCAs != nil {
		rn.UseExtraCAs = *p.UseExtraCAs
	}
	if p.IssuerCert != "" {
		rn.IssuerCert = p.IssuerCert
	}
	if p.TunDev != "" {
		rn.TunDev = p.TunDev
	}
	if p.MTU > 0 {
		rn.MTU = p.MTU
	}
	if p.LowMTU != nil {
		rn.LowMTU = *p.LowMTU
	}
	if p.TxQueue != nil {
		rn.TxQueue = *p.TxQueue
	}
	if p.DropLocalBroadcast != nil {
		rn.DropLocalBroadcast = cloneBoolPtr(p.DropLocalBroadcast)
	}
	if p.DropMulticast != nil {
		rn.DropMulticast = cloneBoolPtr(p.DropMulticast)
	}
	rn.Listen = mergeListenConfig(rn.Listen, p.Listen)
	if p.BindHost != "" {
		rn.BindHost = p.BindHost
	}
	if p.Port != nil && len(p.Uplinks) > 0 {
		rn.Port = cloneIntPtr(p.Port)
		rn.Uplinks = slices.Clone(p.Uplinks)
	} else if len(p.Uplinks) > 0 {
		rn.Uplinks = slices.Clone(p.Uplinks)
		rn.Port = nil
	} else if p.Port != nil {
		rn.Port = cloneIntPtr(p.Port)
		rn.Uplinks = nil
	}
	if p.HidePrivate != nil {
		rn.HidePrivate = *p.HidePrivate
	}
	rn.NoDirectCIDRs = appendUniqueStrings(rn.NoDirectCIDRs, p.NoDirectCIDRs)
	if p.NoDirectHideLocal != nil {
		rn.NoDirectHideLocal = *p.NoDirectHideLocal
	}
	if p.AmLighthouse != nil {
		rn.AmLighthouse = *p.AmLighthouse
	}
	if p.NoBootstrap != nil {
		rn.NoBootstrap = *p.NoBootstrap
	}
	rn.Lighthouse = mergeLighthouseConfig(rn.Lighthouse, p.Lighthouse)
	if p.AmRelay != nil {
		rn.AmRelay = *p.AmRelay
	}
	if p.UseRelays != nil {
		rn.UseRelays = *p.UseRelays
	}
	if len(p.Relays) > 0 {
		rn.Relays = slices.Clone(p.Relays)
	}
	if p.UseMap != nil {
		rn.UseMap = *p.UseMap
	}
	if p.UseChains != nil {
		rn.UseChains = *p.UseChains
	}
	rn.Timers = mergeTimersConfig(rn.Timers, p.Timers)
	rn.Handshakes = mergeHandshakesConfig(rn.Handshakes, p.Handshakes)
	rn.Punchy = mergePunchyConfig(rn.Punchy, p.Punchy)
	rn.FirewallConntrack = mergeConntrackConfig(rn.FirewallConntrack, p.FirewallConntrack)
	if p.ExitNAT != nil {
		rn.ExitNAT = mergeExitNATSpec(rn.ExitNAT, p.ExitNAT)
	}
	if p.EgressProxy != nil {
		rn.EgressProxy = mergeEgressProxySpec(rn.EgressProxy, p.EgressProxy)
	}
	if p.ProxyRouter != "" {
		rn.ProxyRouter = p.ProxyRouter
	}
	if p.ProxyRouterOverride != nil {
		if rn.ProxyRouterOverride == nil {
			rn.ProxyRouterOverride = cloneProxyRouterProfile(p.ProxyRouterOverride)
		} else {
			mergeProxyRouterProfile(rn.ProxyRouterOverride, p.ProxyRouterOverride)
		}
	}
	if p.ExitClient != nil {
		rn.ExitClient = mergeExitClientSpec(rn.ExitClient, p.ExitClient)
	}
	if p.VPNPanel != nil {
		rn.VPNPanel = mergeVPNPanelSpec(rn.VPNPanel, p.VPNPanel)
	}
	if p.PhoneIssuer != nil {
		rn.PhoneIssuer = *p.PhoneIssuer
	}
	if p.PhoneVPN != nil {
		rn.PhoneVPN = mergePhoneVPNNodeOverride(rn.PhoneVPN, p.PhoneVPN)
	}
	rn.MeshDNS = mergeMeshDNSSpec(rn.MeshDNS, p.MeshDNS)
	rn.FirewallPolicies = appendUniqueStrings(rn.FirewallPolicies, p.FirewallPolicies)
	rn.FirewallInbound = append(rn.FirewallInbound, p.FirewallInbound...)
	if p.FirewallReplaceOutbound != nil {
		rn.FirewallReplaceOutbound = *p.FirewallReplaceOutbound
		if *p.FirewallReplaceOutbound {
			rn.FirewallOutbound = cloneFirewallRules(p.FirewallOutbound)
		} else {
			rn.FirewallOutbound = append(rn.FirewallOutbound, cloneFirewallRules(p.FirewallOutbound)...)
		}
	} else {
		rn.FirewallOutbound = append(rn.FirewallOutbound, cloneFirewallRules(p.FirewallOutbound)...)
	}
	if p.StatusPort != nil {
		rn.StatusPort = *p.StatusPort
	}
	rn.Stats = mergeStatsSpec(rn.Stats, p.Stats)
	rn.Logging = mergeLoggingSpec(rn.Logging, p.Logging)
	if len(p.RawOverrides) > 0 {
		if rn.RawOverrides == nil {
			rn.RawOverrides = make(map[string]any)
		}
		deepMergeMap(rn.RawOverrides, p.RawOverrides)
	}
}

func applyNodeOverrides(rn *resolvedNode, n *NodeSpec) {
	if n.Role != "" {
		rn.Role = n.Role
	}
	if n.Platform != "" {
		rn.Platform = n.Platform
	}
	if n.DC != "" {
		rn.DC = n.DC
	}
	rn.Groups = appendUniqueStrings(rn.Groups, n.Groups)
	rn.CertSubnets = appendUniqueStrings(rn.CertSubnets, n.CertSubnets)
	if n.PKILayout != "" {
		rn.PKILayout = n.PKILayout
	}
	if n.PKIDir != "" {
		rn.PKIDir = n.PKIDir
	}
	if n.CertFilePrefix != "" {
		rn.CertFilePrefix = n.CertFilePrefix
	}
	if n.UseExtraCAs != nil {
		rn.UseExtraCAs = *n.UseExtraCAs
	}
	if n.IssuerCert != "" {
		rn.IssuerCert = n.IssuerCert
	}
	if n.TunDev != "" {
		rn.TunDev = n.TunDev
	}
	if n.MTU > 0 {
		rn.MTU = n.MTU
	}
	if n.LowMTU != nil {
		rn.LowMTU = *n.LowMTU
	}
	if n.TxQueue != nil {
		rn.TxQueue = *n.TxQueue
	}
	if n.DropLocalBroadcast != nil {
		rn.DropLocalBroadcast = cloneBoolPtr(n.DropLocalBroadcast)
	}
	if n.DropMulticast != nil {
		rn.DropMulticast = cloneBoolPtr(n.DropMulticast)
	}
	rn.Listen = mergeListenConfig(rn.Listen, n.Listen)
	if n.BindHost != "" {
		rn.BindHost = n.BindHost
	}
	if n.Port != nil && len(n.Uplinks) > 0 {
		rn.Port = cloneIntPtr(n.Port)
		rn.Uplinks = slices.Clone(n.Uplinks)
	} else if len(n.Uplinks) > 0 {
		rn.Uplinks = slices.Clone(n.Uplinks)
		rn.Port = nil
	} else if n.Port != nil {
		rn.Port = cloneIntPtr(n.Port)
		rn.Uplinks = nil
	}
	if n.HidePrivate != nil {
		rn.HidePrivate = *n.HidePrivate
	}
	rn.NoDirectCIDRs = appendUniqueStrings(rn.NoDirectCIDRs, n.NoDirectCIDRs)
	if n.NoDirectHideLocal != nil {
		rn.NoDirectHideLocal = *n.NoDirectHideLocal
	}
	if n.AmLighthouse != nil {
		rn.AmLighthouse = *n.AmLighthouse
	}
	if n.NoBootstrap != nil {
		rn.NoBootstrap = *n.NoBootstrap
	}
	rn.Lighthouse = mergeLighthouseConfig(rn.Lighthouse, n.Lighthouse)
	if n.AmRelay != nil {
		rn.AmRelay = *n.AmRelay
	}
	if n.UseRelays != nil {
		rn.UseRelays = *n.UseRelays
	}
	if len(n.Relays) > 0 {
		rn.Relays = slices.Clone(n.Relays)
	}
	if n.UseMap != nil {
		rn.UseMap = *n.UseMap
	}
	if n.UseChains != nil {
		rn.UseChains = *n.UseChains
	}
	rn.Timers = mergeTimersConfig(rn.Timers, n.Timers)
	rn.Handshakes = mergeHandshakesConfig(rn.Handshakes, n.Handshakes)
	rn.Punchy = mergePunchyConfig(rn.Punchy, n.Punchy)
	rn.FirewallConntrack = mergeConntrackConfig(rn.FirewallConntrack, n.FirewallConntrack)
	if n.ExitNAT != nil {
		rn.ExitNAT = mergeExitNATSpec(rn.ExitNAT, n.ExitNAT)
	}
	if n.EgressProxy != nil {
		rn.EgressProxy = mergeEgressProxySpec(rn.EgressProxy, n.EgressProxy)
	}
	if n.ProxyRouter != "" {
		rn.ProxyRouter = n.ProxyRouter
	}
	if n.ProxyRouterOverride != nil {
		if rn.ProxyRouterOverride == nil {
			rn.ProxyRouterOverride = cloneProxyRouterProfile(n.ProxyRouterOverride)
		} else {
			mergeProxyRouterProfile(rn.ProxyRouterOverride, n.ProxyRouterOverride)
		}
	}
	if n.ExitClient != nil {
		rn.ExitClient = mergeExitClientSpec(rn.ExitClient, n.ExitClient)
	}
	if n.VPNPanel != nil {
		rn.VPNPanel = mergeVPNPanelSpec(rn.VPNPanel, n.VPNPanel)
	}
	if n.PhoneIssuer != nil {
		rn.PhoneIssuer = *n.PhoneIssuer
	}
	if n.PhoneVPN != nil {
		rn.PhoneVPN = mergePhoneVPNNodeOverride(rn.PhoneVPN, n.PhoneVPN)
	}
	rn.MeshDNS = mergeMeshDNSSpec(rn.MeshDNS, n.MeshDNS)
	rn.FirewallPolicies = appendUniqueStrings(rn.FirewallPolicies, n.FirewallPolicies)
	rn.FirewallInbound = append(rn.FirewallInbound, cloneFirewallRules(n.FirewallInbound)...)
	if n.FirewallReplaceOutbound != nil {
		rn.FirewallReplaceOutbound = *n.FirewallReplaceOutbound
		if *n.FirewallReplaceOutbound {
			rn.FirewallOutbound = cloneFirewallRules(n.FirewallOutbound)
		} else {
			rn.FirewallOutbound = append(rn.FirewallOutbound, cloneFirewallRules(n.FirewallOutbound)...)
		}
	} else {
		rn.FirewallOutbound = append(rn.FirewallOutbound, cloneFirewallRules(n.FirewallOutbound)...)
	}
	if n.StatusPort != nil {
		rn.StatusPort = *n.StatusPort
	}
	rn.Stats = mergeStatsSpec(rn.Stats, n.Stats)
	rn.Logging = mergeLoggingSpec(rn.Logging, n.Logging)
	if len(n.RawOverrides) > 0 {
		if rn.RawOverrides == nil {
			rn.RawOverrides = make(map[string]any)
		}
		deepMergeMap(rn.RawOverrides, n.RawOverrides)
	}
}

func resolvePKIDir(rn *resolvedNode, override string) string {
	if strings.TrimSpace(override) != "" {
		return strings.TrimSpace(override)
	}
	if strings.TrimSpace(rn.PKIDir) != "" {
		return strings.TrimSpace(rn.PKIDir)
	}
	switch rn.PKILayout {
	case "docker":
		return "/config"
	case "linux":
		return "/etc/nebula"
	case "macos":
		return "~/.nebula"
	case "windows":
		return "C:/Program Files/Nebula"
	default:
		return "/etc/nebula"
	}
}

func joinPKIPath(pkiDir, file string) string {
	if strings.HasPrefix(file, "/") || strings.HasPrefix(file, "~") || strings.Contains(file, ":/") || strings.HasPrefix(strings.TrimSpace(file), "-----BEGIN ") {
		return file
	}
	return path.Join(pkiDir, file)
}

func buildPKISection(topo *Topology, rn *resolvedNode, pkiDir string, inline *InlinePKIMaterial, blocklist []string) map[string]any {
	prefix := rn.CertFilePrefix
	if prefix == "" {
		prefix = "node"
	}
	caFile := "ca.crt"
	if rn.UseExtraCAs && len(topo.Network.ExtraCACerts) > 0 {
		caFile = "ca-bundle.crt"
	}
	pki := map[string]any{
		"ca":   joinPKIPath(pkiDir, caFile),
		"cert": joinPKIPath(pkiDir, prefix+".crt"),
		"key":  joinPKIPath(pkiDir, prefix+".key"),
	}
	if rn.IssuerCert != "" {
		pki["issuer_cert"] = joinPKIPath(pkiDir, rn.IssuerCert)
	}
	if inline != nil {
		if inline.CA != "" {
			pki["ca"] = inline.CA
		}
		if inline.Cert != "" {
			pki["cert"] = inline.Cert
		}
		if inline.Key != "" {
			pki["key"] = inline.Key
		}
		if inline.IssuerCert != "" {
			pki["issuer_cert"] = inline.IssuerCert
		}
	}
	if len(blocklist) > 0 {
		pki["blocklist"] = blocklist
	}
	return pki
}

func collectBlocklist(topo *Topology) []string {
	seen := make(map[string]struct{})
	add := func(s string) {
		fp := strings.ToLower(strings.TrimSpace(s))
		if fp != "" {
			seen[fp] = struct{}{}
		}
	}
	for _, fp := range topo.Network.RevokedFingerprints {
		add(fp)
	}
	for i := range topo.Nodes {
		for _, fp := range topo.Nodes[i].RevokedCertSHA {
			add(fp)
		}
	}
	if len(seen) == 0 {
		return nil
	}
	out := make([]string, 0, len(seen))
	for fp := range seen {
		out = append(out, fp)
	}
	sort.Strings(out)
	return out
}

func nodeEndpointsForPeer(target *NodeSpec, trn *resolvedNode, noDirect []netip.Prefix) []string {
	raw := make([]string, 0, len(target.LANEndpoints)+len(target.PublicEndpoints))
	// LAN endpoints are placed BEFORE public endpoints in static_host_map.
	raw = appendUniqueStrings(raw, target.LANEndpoints)
	raw = appendUniqueStrings(raw, target.PublicEndpoints)

	if len(raw) == 0 && strings.TrimSpace(trn.BindHost) != "" {
		bh := strings.TrimSpace(trn.BindHost)
		if addr, err := netip.ParseAddr(bh); err == nil && !addr.IsUnspecified() {
			port := effectiveNodePort(trn)
			if port > 0 {
				raw = append(raw, net.JoinHostPort(addr.Unmap().String(), strconv.Itoa(port)))
			}
		}
	}

	if len(raw) == 0 || len(noDirect) == 0 {
		return raw
	}

	filtered := make([]string, 0, len(raw))
	for _, ep := range raw {
		if !endpointBlockedByPrefixes(ep, noDirect) {
			filtered = append(filtered, ep)
		}
	}
	// Never return an empty endpoint list for a reachable lighthouse if all were filtered.
	if len(filtered) == 0 {
		return raw
	}
	return filtered
}

func effectiveNodePort(rn *resolvedNode) int {
	if len(rn.Uplinks) > 0 {
		return rn.Uplinks[0].Port
	}
	if rn.Port != nil {
		return *rn.Port
	}
	return 0
}

func buildLighthouseSection(topo *Topology, rn *resolvedNode, hosts, syncWith []string, bootstrapLHs []*resolvedNode, ipv6Disabled bool) map[string]any {
	lh := map[string]any{
		"am_lighthouse": rn.AmLighthouse,
	}
	interval := 60
	if rn.Lighthouse != nil && rn.Lighthouse.Interval > 0 {
		interval = rn.Lighthouse.Interval
	}
	lh["interval"] = interval

	if !rn.AmLighthouse && len(hosts) > 0 {
		lh["hosts"] = hosts
	}
	if len(rn.Node.AdvertiseAddrs) > 0 {
		lh["advertise_addrs"] = slices.Clone(rn.Node.AdvertiseAddrs)
	}

	localAllow := make(map[string]any)
	if ipv6Disabled {
		localAllow["::/0"] = false
	}
	if bh := strings.TrimSpace(rn.BindHost); bh != "" {
		if addr, err := netip.ParseAddr(bh); err == nil && !addr.IsUnspecified() {
			addr = addr.Unmap()
			localAllow["0.0.0.0/0"] = false
			if addr.Is4() {
				localAllow[netip.PrefixFrom(addr, 32).String()] = true
			} else if addr.Is6() {
				localAllow["::/0"] = false
				localAllow[netip.PrefixFrom(addr, 128).String()] = true
			}
		}
	}
	if rn.HidePrivate {
		localAllow["10.0.0.0/8"] = false
		localAllow["172.16.0.0/12"] = false
		localAllow["192.168.0.0/16"] = false
	}
	if rn.NoDirectHideLocal {
		for _, cidr := range rn.NoDirectCIDRs {
			if isLocalScopeCIDR(cidr) {
				localAllow[cidr] = false
			}
		}
	}
	if len(localAllow) > 0 {
		lh["local_allow_list"] = localAllow
	}

	remoteAllow := make(map[string]any)
	if ipv6Disabled {
		remoteAllow["::/0"] = false
	}
	for _, cidr := range rn.NoDirectCIDRs {
		remoteAllow[cidr] = false
	}
	if len(remoteAllow) > 0 {
		lh["remote_allow_list"] = remoteAllow
	}

	if rn.AmLighthouse {
		serveAllow := make(map[string]any)
		if ipv6Disabled {
			serveAllow["::/0"] = false
		}
		for _, cidr := range topo.Network.ServeDenyCIDRs {
			serveAllow[cidr] = false
		}
		if len(serveAllow) > 0 {
			lh["serve_allow_list"] = serveAllow
		}
		if len(syncWith) > 0 {
			lh["sync_with"] = syncWith
		}
		if roster := buildLighthouseRoster(bootstrapLHs); len(roster) > 0 {
			lh["roster"] = roster
		}
	}

	if rn.Lighthouse != nil {
		if rn.Lighthouse.RosterGroup != "" {
			lh["roster_group"] = rn.Lighthouse.RosterGroup
		}
		if rn.Lighthouse.RosterCache != "" && !rn.AmLighthouse {
			lh["roster_cache"] = rn.Lighthouse.RosterCache
		}
		if rn.Lighthouse.LinkReportInterval != "" {
			lh["link_report_interval"] = rn.Lighthouse.LinkReportInterval
		}
		if rn.AmLighthouse && rn.Lighthouse.MapPushInterval != "" {
			lh["map_push_interval"] = rn.Lighthouse.MapPushInterval
		}
	}

	return lh
}

var cgnatPrefix = netip.MustParsePrefix("100.64.0.0/10")

func isLocalScopeCIDR(raw string) bool {
	p, err := netip.ParsePrefix(strings.TrimSpace(raw))
	if err != nil {
		return false
	}
	p = p.Masked()
	addr := p.Addr().Unmap()
	if addr.IsPrivate() || addr.IsLinkLocalUnicast() {
		return true
	}
	return addr.Is4() && cgnatPrefix.Contains(addr) && p.Bits() >= cgnatPrefix.Bits()
}

func buildLighthouseRoster(bootstrapLHs []*resolvedNode) []map[string]any {
	out := make([]map[string]any, 0, len(bootstrapLHs))
	for _, lh := range bootstrapLHs {
		var literalAddrs []string
		for _, ep := range appendUniqueStrings(slices.Clone(lh.Node.LANEndpoints), lh.Node.PublicEndpoints) {
			if ap, err := netip.ParseAddrPort(strings.TrimSpace(ep)); err == nil {
				literalAddrs = append(literalAddrs, ap.String())
			}
		}
		if len(literalAddrs) == 0 && strings.TrimSpace(lh.BindHost) != "" {
			if addr, err := netip.ParseAddr(strings.TrimSpace(lh.BindHost)); err == nil && !addr.IsUnspecified() {
				if port := effectiveNodePort(lh); port > 0 {
					literalAddrs = append(literalAddrs, netip.AddrPortFrom(addr.Unmap(), uint16(port)).String())
				}
			}
		}
		if len(literalAddrs) == 0 {
			continue
		}
		out = append(out, map[string]any{
			"vpn":   canonicalIPString(lh.Node.VPNIP),
			"addrs": literalAddrs,
		})
	}
	return out
}

func buildListenSection(rn *resolvedNode) (map[string]any, int) {
	listen := make(map[string]any)
	routines := 0
	if rn.Listen != nil {
		if rn.Listen.ReadBuffer > 0 {
			listen["read_buffer"] = rn.Listen.ReadBuffer
		}
		if rn.Listen.WriteBuffer > 0 {
			listen["write_buffer"] = rn.Listen.WriteBuffer
		}
		if rn.Listen.Routines > 0 {
			routines = rn.Listen.Routines
		}
	}

	if len(rn.Uplinks) > 0 {
		ups := make([]map[string]any, 0, len(rn.Uplinks))
		for _, u := range rn.Uplinks {
			host := strings.TrimSpace(u.Host)
			if host == "" {
				host = "0.0.0.0"
			}
			entry := map[string]any{
				"name": u.Name,
				"host": host,
				"port": u.Port,
			}
			if strings.TrimSpace(u.Mark) != "" {
				entry["mark"] = formatMarkValue(u.Mark)
			}
			ups = append(ups, entry)
		}
		listen["uplinks"] = ups
		// Multi-uplink requires routines: 1 in Nebula.
		return listen, 1
	}

	host := strings.TrimSpace(rn.BindHost)
	if host == "" {
		host = "0.0.0.0"
	}
	port := 0
	if rn.Port != nil {
		port = *rn.Port
	}
	listen["host"] = host
	listen["port"] = port
	return listen, routines
}

func formatMarkValue(raw string) any {
	s := strings.TrimSpace(raw)
	if strings.HasPrefix(s, "0x") || strings.HasPrefix(s, "0X") {
		return s
	}
	if n, err := ParseMark(s); err == nil {
		return n
	}
	return s
}

func filterPreferredRanges(ranges []string, noDirect []netip.Prefix) []string {
	if len(ranges) == 0 {
		return nil
	}
	out := make([]string, 0, len(ranges))
	for _, raw := range ranges {
		p, err := netip.ParsePrefix(strings.TrimSpace(raw))
		if err != nil {
			continue
		}
		p = p.Masked()
		blocked := false
		for _, nd := range noDirect {
			if nd.Overlaps(p) {
				blocked = true
				break
			}
		}
		if !blocked {
			out = append(out, p.String())
		}
	}
	return out
}

func buildPunchySection(p *PunchyConfig) map[string]any {
	if p == nil {
		return nil
	}
	out := make(map[string]any)
	if p.Punch != nil {
		out["punch"] = *p.Punch
	}
	if p.Respond != nil {
		out["respond"] = *p.Respond
	}
	if p.Delay != "" {
		out["delay"] = p.Delay
	}
	if p.RespondDelay != "" {
		out["respond_delay"] = p.RespondDelay
	}
	return out
}

func buildHandshakesSection(h *HandshakesConfig) map[string]any {
	if h == nil {
		return nil
	}
	out := make(map[string]any)
	if h.TryInterval != "" {
		out["try_interval"] = h.TryInterval
	}
	if h.Retries != nil {
		out["retries"] = *h.Retries
	}
	if h.CachedPackets != nil {
		out["cached_packets"] = *h.CachedPackets
	}
	return out
}

func buildTimersSection(tm *TimersConfig) map[string]any {
	if tm == nil {
		return nil
	}
	out := make(map[string]any)
	if tm.PathProbeInterval != "" {
		out["path_probe_interval"] = tm.PathProbeInterval
	}
	if tm.PathProbeMargin != "" {
		out["path_probe_margin"] = tm.PathProbeMargin
	}
	if tm.PathProbeSpread != nil {
		out["path_probe_spread"] = *tm.PathProbeSpread
	}
	if tm.BulkProbeGate != nil {
		out["bulk_probe_gate"] = *tm.BulkProbeGate
	}
	if tm.BulkProbeInterval != "" {
		out["bulk_probe_interval"] = tm.BulkProbeInterval
	}
	if tm.RelayDirectRetryInterval != "" {
		out["relay_direct_retry_interval"] = tm.RelayDirectRetryInterval
	}
	if tm.RehandshakeInterval != "" {
		out["rehandshake_interval"] = tm.RehandshakeInterval
	}
	return out
}

func resolveNodeRelays(topo *Topology, rn *resolvedNode, resolvedAll map[string]*resolvedNode, bootstrapLHs []*resolvedNode, noDirect []netip.Prefix) []string {
	selfIP := canonicalIPString(rn.Node.VPNIP)

	if len(rn.Relays) > 0 {
		out := make([]string, 0, len(rn.Relays))
		seen := make(map[string]struct{}, len(rn.Relays))
		for _, ref := range rn.Relays {
			ipStr, ok := topo.ResolveNodeIP(ref)
			if !ok || ipStr == selfIP {
				continue
			}
			if _, dup := seen[ipStr]; dup {
				continue
			}
			seen[ipStr] = struct{}{}
			out = append(out, ipStr)
		}
		return out
	}

	if !rn.UseRelays {
		return nil
	}

	var out []string
	seen := make(map[string]struct{})
	addCandidate := func(cand *resolvedNode) {
		if cand.Node.ID == rn.Node.ID || !cand.Node.IsActive() {
			return
		}
		if len(noDirect) > 0 && peerAllEndpointsBlocked(cand.Node, cand, noDirect) {
			return
		}
		ipStr := canonicalIPString(cand.Node.VPNIP)
		if _, dup := seen[ipStr]; dup {
			return
		}
		seen[ipStr] = struct{}{}
		out = append(out, ipStr)
	}

	// 1. Same-DC am_relay peers (sorted by VPN IP), including low_mtu peers.
	if rn.DC != "" {
		var sameDC []*resolvedNode
		for i := range topo.Nodes {
			other := &topo.Nodes[i]
			if !other.IsActive() || other.ID == rn.Node.ID {
				continue
			}
			orn := resolvedAll[other.ID]
			if orn.AmRelay && orn.DC == rn.DC {
				sameDC = append(sameDC, orn)
			}
		}
		sortResolvedByIP(sameDC)
		for _, cand := range sameDC {
			addCandidate(cand)
		}
	}

	// 2. Non-low_mtu bootstrap lighthouses with am_relay not blocked by nodirect.
	for _, lh := range bootstrapLHs {
		if lh.AmRelay && !lh.LowMTU {
			addCandidate(lh)
		}
	}

	return out
}

func peerAllEndpointsBlocked(target *NodeSpec, trn *resolvedNode, noDirect []netip.Prefix) bool {
	eps := appendUniqueStrings(slices.Clone(target.LANEndpoints), target.PublicEndpoints)
	if len(eps) == 0 && strings.TrimSpace(trn.BindHost) != "" {
		if addr, err := netip.ParseAddr(strings.TrimSpace(trn.BindHost)); err == nil && !addr.IsUnspecified() {
			if port := effectiveNodePort(trn); port > 0 {
				eps = append(eps, net.JoinHostPort(addr.Unmap().String(), strconv.Itoa(port)))
			}
		}
	}
	if len(eps) == 0 {
		return false
	}
	for _, ep := range eps {
		if !endpointBlockedByPrefixes(ep, noDirect) {
			return false
		}
	}
	return true
}

func resolveChainPeers(topo *Topology, rn *resolvedNode) []string {
	if !rn.AmRelay || len(topo.RelayChains) == 0 {
		return nil
	}
	peerAddrs := make(map[netip.Addr]struct{})
	for _, chain := range topo.RelayChains {
		inChain := false
		for _, ref := range chain {
			if n, ok := topo.ResolveNodeRef(ref); ok && n.ID == rn.Node.ID {
				inChain = true
				break
			}
		}
		if !inChain {
			continue
		}
		for _, ref := range chain {
			n, ok := topo.ResolveNodeRef(ref)
			if !ok || n.ID == rn.Node.ID || !n.IsActive() {
				continue
			}
			if addr, err := netip.ParseAddr(strings.TrimSpace(n.VPNIP)); err == nil {
				peerAddrs[addr.Unmap()] = struct{}{}
			}
		}
	}
	if len(peerAddrs) == 0 {
		return nil
	}
	sorted := make([]netip.Addr, 0, len(peerAddrs))
	for a := range peerAddrs {
		sorted = append(sorted, a)
	}
	slices.SortFunc(sorted, netip.Addr.Compare)
	out := make([]string, len(sorted))
	for i, a := range sorted {
		out[i] = a.String()
	}
	return out
}

func buildRelaySection(rn *resolvedNode, relays, chainPeers []string) map[string]any {
	out := map[string]any{
		"am_relay":   rn.AmRelay,
		"use_relays": rn.UseRelays,
	}
	if len(relays) > 0 {
		out["relays"] = relays
	}
	if rn.LowMTU {
		out["low_mtu"] = true
	}
	if rn.UseMap {
		out["use_map"] = true
	}
	if rn.UseChains {
		out["use_chains"] = true
	}
	if len(chainPeers) > 0 {
		out["chain_peers"] = chainPeers
	}
	return out
}

func effectiveNodeMTU(topo *Topology, rn *resolvedNode) int {
	if rn.MTU > 0 {
		return rn.MTU
	}
	if rn.LowMTU {
		if topo.Network.LowMTU > 0 {
			return topo.Network.LowMTU
		}
		return DefaultLowMTU
	}
	plat := strings.ToLower(rn.Platform)
	if rn.Role == "phone" || strings.HasPrefix(plat, "android") || strings.HasPrefix(plat, "ios") {
		if topo.Network.MobileMTU > 0 {
			return topo.Network.MobileMTU
		}
		return DefaultMobileMTU
	}
	if topo.Network.DefaultMTU > 0 {
		return topo.Network.DefaultMTU
	}
	return DefaultMTU
}

func computeTunRoutes(topo *Topology, rn *resolvedNode, resolvedAll map[string]*resolvedNode, selfMTU int) []TunRoute {
	byPeer := make(map[netip.Addr]int)

	// 1. Add /32 low_mtu routes toward every active low_mtu peer whose MTU < selfMTU.
	for i := range topo.Nodes {
		other := &topo.Nodes[i]
		if !other.IsActive() || other.ID == rn.Node.ID {
			continue
		}
		orn := resolvedAll[other.ID]
		if !orn.LowMTU {
			continue
		}
		pMTU := effectiveNodeMTU(topo, orn)
		if pMTU < selfMTU {
			if addr, err := netip.ParseAddr(strings.TrimSpace(other.VPNIP)); err == nil {
				byPeer[addr.Unmap()] = pMTU
			}
		}
	}

	// 2. Apply explicit symmetric pair_mtu overrides on BOTH sides,
	// skipping routes whose MTU >= selfMTU so Linux netlink never rejects mtu > interface_mtu.
	for _, pm := range topo.PairMTU {
		n0, ok0 := topo.ResolveNodeRef(pm.Nodes[0])
		n1, ok1 := topo.ResolveNodeRef(pm.Nodes[1])
		if !ok0 || !ok1 {
			continue
		}
		var peer *NodeSpec
		if n0.ID == rn.Node.ID && n1.IsActive() {
			peer = n1
		} else if n1.ID == rn.Node.ID && n0.IsActive() {
			peer = n0
		}
		if peer != nil {
			if addr, err := netip.ParseAddr(strings.TrimSpace(peer.VPNIP)); err == nil {
				u := addr.Unmap()
				if pm.MTU < selfMTU {
					byPeer[u] = pm.MTU
				} else {
					delete(byPeer, u)
				}
			}
		}
	}

	if len(byPeer) == 0 {
		return nil
	}

	addrs := make([]netip.Addr, 0, len(byPeer))
	for a := range byPeer {
		addrs = append(addrs, a)
	}
	slices.SortFunc(addrs, netip.Addr.Compare)

	out := make([]TunRoute, 0, len(addrs))
	for _, a := range addrs {
		pfx := netip.PrefixFrom(a, a.BitLen())
		out = append(out, TunRoute{
			MTU:   byPeer[a],
			Route: pfx.String(),
		})
	}
	return out
}

func buildTunSection(rn *resolvedNode, mtu int, routes []TunRoute) map[string]any {
	tun := map[string]any{
		"mtu": mtu,
	}
	if rn.TunDev != "" {
		tun["dev"] = rn.TunDev
	}
	if rn.TxQueue > 0 {
		tun["tx_queue"] = rn.TxQueue
	}
	if rn.DropLocalBroadcast != nil {
		tun["drop_local_broadcast"] = *rn.DropLocalBroadcast
	}
	if rn.DropMulticast != nil {
		tun["drop_multicast"] = *rn.DropMulticast
	}
	if len(routes) > 0 {
		list := make([]map[string]any, len(routes))
		for i, r := range routes {
			list[i] = map[string]any{
				"mtu":   r.MTU,
				"route": r.Route,
			}
		}
		tun["routes"] = list
	}
	return tun
}

func collectNodeFirewallRules(topo *Topology, rn *resolvedNode) (inbound, outbound []FirewallRule) {
	for _, fpName := range rn.FirewallPolicies {
		fp, ok := topo.FirewallPolicies[fpName]
		if !ok {
			continue
		}
		for _, r := range fp.Inbound {
			rule := r
			if rule.ExitNatOnly == nil && fp.ExitNatOnlyDefault != nil && *fp.ExitNatOnlyDefault {
				v := true
				rule.ExitNatOnly = &v
			}
			inbound = append(inbound, rule)
		}
		if !rn.FirewallReplaceOutbound {
			outbound = append(outbound, fp.Outbound...)
		}
	}
	inbound = append(inbound, rn.FirewallInbound...)
	outbound = append(outbound, rn.FirewallOutbound...)
	return inbound, outbound
}

func buildFirewallSection(topo *Topology, rn *resolvedNode, inbound, outbound []FirewallRule) map[string]any {
	fw := make(map[string]any)

	var inAction, outAction string
	for _, fpName := range rn.FirewallPolicies {
		if fp, ok := topo.FirewallPolicies[fpName]; ok {
			if fp.InboundAction != "" {
				inAction = fp.InboundAction
			}
			if fp.OutboundAction != "" {
				outAction = fp.OutboundAction
			}
		}
	}
	if outAction != "" {
		fw["outbound_action"] = outAction
	}
	if inAction != "" {
		fw["inbound_action"] = inAction
	}

	if rn.FirewallConntrack != nil {
		ct := make(map[string]any)
		if rn.FirewallConntrack.TCPTimeout != "" {
			ct["tcp_timeout"] = rn.FirewallConntrack.TCPTimeout
		}
		if rn.FirewallConntrack.UDPTimeout != "" {
			ct["udp_timeout"] = rn.FirewallConntrack.UDPTimeout
		}
		if rn.FirewallConntrack.DefaultTimeout != "" {
			ct["default_timeout"] = rn.FirewallConntrack.DefaultTimeout
		}
		if len(ct) > 0 {
			fw["conntrack"] = ct
		}
	}

	fw["outbound"] = firewallRulesToYAML(outbound)
	fw["inbound"] = firewallRulesToYAML(inbound)
	return fw
}

func firewallRulesToYAML(rules []FirewallRule) []map[string]any {
	out := make([]map[string]any, 0, len(rules))
	for _, r := range rules {
		m := make(map[string]any)
		if r.Port != "" {
			m["port"] = r.Port
		} else if r.Code != "" {
			m["code"] = r.Code
		}
		m["proto"] = r.Proto
		if r.Host != "" {
			m["host"] = r.Host
		}
		if r.Group != "" {
			m["group"] = r.Group
		}
		if len(r.Groups) > 0 {
			m["groups"] = slices.Clone(r.Groups)
		}
		if r.CIDR != "" {
			m["cidr"] = r.CIDR
		}
		if r.LocalCIDR != "" {
			m["local_cidr"] = r.LocalCIDR
		}
		if r.CAName != "" {
			m["ca_name"] = r.CAName
		}
		if r.CASha != "" {
			m["ca_sha"] = r.CASha
		}
		if r.ExitNatOnly != nil && *r.ExitNatOnly {
			m["exit_nat_only"] = true
		}
		out = append(out, m)
	}
	return out
}

func buildStatsSection(st *StatsSpec, selfIP string) map[string]any {
	if st == nil || st.Enabled == nil || !*st.Enabled {
		return nil
	}
	port := st.Port
	if port == 0 {
		port = 9100
	}
	p := st.Path
	if p == "" {
		p = "/metrics"
	}
	interval := st.Interval
	if interval == "" {
		interval = "10s"
	}
	out := map[string]any{
		"type":     "prometheus",
		"listen":   net.JoinHostPort(selfIP, strconv.Itoa(port)),
		"path":     p,
		"interval": interval,
	}
	if st.Namespace != "" {
		out["namespace"] = st.Namespace
	}
	if st.Subsystem != "" {
		out["subsystem"] = st.Subsystem
	}
	return out
}

func buildLoggingSection(lg *LoggingSpec) map[string]any {
	if lg == nil {
		return nil
	}
	out := make(map[string]any)
	if lg.Level != "" {
		out["level"] = lg.Level
	}
	if lg.Format != "" {
		out["format"] = lg.Format
	}
	return out
}

func buildExitNATSection(topo *Topology, spec *ExitNATSpec, certSubnets []string) map[string]any {
	if spec == nil || spec.Mode == "" {
		return nil
	}
	out := map[string]any{
		"enabled": true,
	}
	if strings.TrimSpace(spec.Mark) != "" {
		out["mark"] = formatMarkValue(spec.Mark)
	}
	if spec.MTU > 0 {
		out["mtu"] = spec.MTU
	}
	allowCIDRs := spec.AllowCIDRs
	if spec.Mode == "lan" && len(allowCIDRs) == 0 && len(certSubnets) > 0 {
		allowCIDRs = certSubnets
	}
	if len(allowCIDRs) > 0 {
		out["allow_cidrs"] = slices.Clone(allowCIDRs)
	}
	if spec.DenyCIDRs != nil {
		out["deny_cidrs"] = slices.Clone(*spec.DenyCIDRs)
	} else if spec.Mode == "lan" {
		// LAN exits explicitly allow private LAN targets by setting empty deny_cidrs.
		out["deny_cidrs"] = []string{}
	}
	if spec.IsolatedDenyCIDRs != nil {
		out["isolated_deny_cidrs"] = slices.Clone(*spec.IsolatedDenyCIDRs)
	} else if spec.Mode == "internet" && len(topo.Network.IsolatedExitDenyCIDRs) > 0 {
		out["isolated_deny_cidrs"] = slices.Clone(topo.Network.IsolatedExitDenyCIDRs)
	}
	if spec.MaxTCPConns > 0 {
		out["max_tcp_conns"] = spec.MaxTCPConns
	}
	if spec.MaxUDPSessions > 0 {
		out["max_udp_sessions"] = spec.MaxUDPSessions
	}
	if spec.TCPDialTimeout != "" {
		out["tcp_dial_timeout"] = spec.TCPDialTimeout
	}
	if spec.TCPIdleTimeout != "" {
		out["tcp_idle_timeout"] = spec.TCPIdleTimeout
	}
	if spec.UDPIdleTimeout != "" {
		out["udp_idle_timeout"] = spec.UDPIdleTimeout
	}
	if spec.ICMPEnabled != nil {
		out["icmp_enabled"] = *spec.ICMPEnabled
	}
	return out
}

func resolveIsolatedAllowedTargets(topo *Topology, resolvedAll map[string]*resolvedNode) []string {
	if len(topo.Network.IsolatedExitAllowedTargets) > 0 {
		out := make([]string, 0, len(topo.Network.IsolatedExitAllowedTargets))
		seen := make(map[string]struct{}, len(topo.Network.IsolatedExitAllowedTargets))
		for _, entry := range topo.Network.IsolatedExitAllowedTargets {
			val := strings.TrimSpace(entry)
			if ipStr, ok := topo.ResolveNodeIP(val); ok {
				val = ipStr
			}
			if _, dup := seen[val]; !dup {
				seen[val] = struct{}{}
				out = append(out, val)
			}
		}
		sort.Strings(out)
		return out
	}

	// Auto-populate active lighthouses + fronts + internet exit_nat nodes.
	addrs := make(map[netip.Addr]struct{})
	for i := range topo.Nodes {
		n := &topo.Nodes[i]
		if !n.IsActive() {
			continue
		}
		orn := resolvedAll[n.ID]
		isInternetExit := orn.ExitNAT != nil && orn.ExitNAT.Mode == "internet"
		if orn.AmLighthouse || orn.Role == "front" || isInternetExit {
			if a, err := netip.ParseAddr(strings.TrimSpace(n.VPNIP)); err == nil {
				addrs[a.Unmap()] = struct{}{}
			}
		}
	}
	if len(addrs) == 0 {
		return nil
	}
	sorted := make([]netip.Addr, 0, len(addrs))
	for a := range addrs {
		sorted = append(sorted, a)
	}
	slices.SortFunc(sorted, netip.Addr.Compare)
	out := make([]string, len(sorted))
	for i, a := range sorted {
		out[i] = a.String()
	}
	return out
}

func buildEgressProxySection(spec *EgressProxySpec, selfIP string) map[string]any {
	if spec == nil || spec.Enabled == nil || !*spec.Enabled {
		return nil
	}
	port := spec.Port
	if port == 0 {
		port = DefaultEgressProxyPort
	}
	out := map[string]any{
		"enabled": true,
		"listen":  net.JoinHostPort(selfIP, strconv.Itoa(port)),
	}
	if spec.AllowSocks5 != nil {
		out["allow_socks5"] = *spec.AllowSocks5
	}
	if spec.AllowHTTPConnect != nil {
		out["allow_http_connect"] = *spec.AllowHTTPConnect
	}
	if strings.TrimSpace(spec.Mark) != "" {
		out["mark"] = formatMarkValue(spec.Mark)
	}
	if len(spec.AllowCIDRs) > 0 {
		out["allow_cidrs"] = slices.Clone(spec.AllowCIDRs)
	}
	if spec.DenyCIDRs != nil {
		out["deny_cidrs"] = slices.Clone(*spec.DenyCIDRs)
	}
	if spec.MaxConns > 0 {
		out["max_conns"] = spec.MaxConns
	}
	if spec.DialTimeout != "" {
		out["dial_timeout"] = spec.DialTimeout
	}
	if spec.IdleTimeout != "" {
		out["idle_timeout"] = spec.IdleTimeout
	}
	return out
}

func mergeEffectiveProxyRouter(topo *Topology, rn *resolvedNode) *ProxyRouterProfile {
	var prof ProxyRouterProfile
	if rn.ProxyRouter != "" {
		if base, ok := topo.ProxyRouters[rn.ProxyRouter]; ok {
			prof = *cloneProxyRouterProfile(&base)
		}
	}
	if rn.ProxyRouterOverride != nil {
		mergeProxyRouterProfile(&prof, rn.ProxyRouterOverride)
	}
	return &prof
}

func buildProxyRouterSection(topo *Topology, rn *resolvedNode, resolvedAll map[string]*resolvedNode) (map[string]any, error) {
	if rn.ProxyRouter == "" && rn.ProxyRouterOverride == nil {
		return nil, nil
	}
	if rn.ProxyRouter != "" {
		if _, ok := topo.ProxyRouters[rn.ProxyRouter]; !ok {
			return nil, fmt.Errorf("node %q references unknown proxy_router %q", rn.Node.ID, rn.ProxyRouter)
		}
	}
	prof := *mergeEffectiveProxyRouter(topo, rn)

	out := map[string]any{
		"enabled": true,
	}
	if strings.TrimSpace(prof.Mark) != "" {
		out["mark"] = formatMarkValue(prof.Mark)
	}
	if prof.MaxConns > 0 {
		out["max_conns"] = prof.MaxConns
	}
	if prof.DialTimeout != "" {
		out["dial_timeout"] = prof.DialTimeout
	}
	if prof.IdleTimeout != "" {
		out["idle_timeout"] = prof.IdleTimeout
	}
	if prof.FailureCooldown != "" {
		out["failure_cooldown"] = prof.FailureCooldown
	}
	if len(prof.AllowCIDRs) > 0 {
		out["allow_cidrs"] = slices.Clone(prof.AllowCIDRs)
	}
	if prof.DenyCIDRs != nil {
		out["deny_cidrs"] = slices.Clone(*prof.DenyCIDRs)
	}

	if len(prof.Pools) > 0 {
		poolsOut := make(map[string]any, len(prof.Pools))
		poolNames := make([]string, 0, len(prof.Pools))
		for name := range prof.Pools {
			poolNames = append(poolNames, name)
		}
		sort.Strings(poolNames)
		for _, name := range poolNames {
			ps := prof.Pools[name]
			upstreams, err := resolveProxyPoolUpstreams(topo, name, ps, resolvedAll)
			if err != nil {
				return nil, fmt.Errorf("node %q proxy_router pool %q: %w", rn.Node.ID, name, err)
			}
			pm := map[string]any{
				"upstreams": upstreams,
			}
			if ps.Strategy != "" {
				pm["strategy"] = ps.Strategy
			}
			if ps.WarmStandby != nil {
				pm["warm_standby"] = *ps.WarmStandby
			}
			poolsOut[name] = pm
		}
		out["pools"] = poolsOut
	}

	listenersOut := make([]map[string]any, 0, len(prof.Listeners))
	for _, l := range prof.Listeners {
		lm := map[string]any{
			"listen": l.Listen,
		}
		if l.DefaultPool != "" {
			lm["default_pool"] = l.DefaultPool
		}
		if l.DefaultAction != "" {
			lm["default_action"] = l.DefaultAction
		}
		if len(l.Rules) > 0 {
			rulesOut := make([]map[string]any, 0, len(l.Rules))
			for _, r := range l.Rules {
				rm := map[string]any{
					"domains": slices.Clone(r.Domains),
				}
				if r.Pool != "" {
					rm["pool"] = r.Pool
				}
				if r.Action != "" {
					rm["action"] = r.Action
				}
				rulesOut = append(rulesOut, rm)
			}
			lm["rules"] = rulesOut
		}
		listenersOut = append(listenersOut, lm)
	}
	out["listeners"] = listenersOut
	return out, nil
}

func resolveProxyPoolUpstreams(topo *Topology, poolName string, ps ProxyPoolSpec, resolvedAll map[string]*resolvedNode) ([]string, error) {
	var upstreams []string
	seen := make(map[string]struct{})
	add := func(ap string) {
		if _, dup := seen[ap]; !dup {
			seen[ap] = struct{}{}
			upstreams = append(upstreams, ap)
		}
	}

	// Explicit upstreams (preserve order, resolve node_id:port -> ip:port).
	for _, raw := range ps.Upstreams {
		host, portStr, err := net.SplitHostPort(strings.TrimSpace(raw))
		if err != nil {
			return nil, fmt.Errorf("invalid upstream %q", raw)
		}
		ipStr, ok := topo.ResolveNodeIP(host)
		if !ok {
			return nil, fmt.Errorf("upstream %q does not resolve to an IP", raw)
		}
		add(net.JoinHostPort(ipStr, portStr))
	}

	// Dynamic node_groups / dc resolution (sorted deterministically by VPN IP).
	if len(ps.NodeGroups) > 0 || strings.TrimSpace(ps.DC) != "" {
		var matched []*resolvedNode
		for i := range topo.Nodes {
			n := &topo.Nodes[i]
			if !n.IsActive() {
				continue
			}
			orn := resolvedAll[n.ID]
			if ps.DC != "" && orn.DC != ps.DC {
				continue
			}
			if len(ps.NodeGroups) > 0 && !hasAnyGroup(orn.Groups, ps.NodeGroups) {
				continue
			}
			if ps.Port == 0 {
				// Without an explicit port override, only pick nodes running egress_proxy.
				if orn.EgressProxy == nil || orn.EgressProxy.Enabled == nil || !*orn.EgressProxy.Enabled {
					continue
				}
			}
			matched = append(matched, orn)
		}
		sortResolvedByIP(matched)
		for _, orn := range matched {
			port := ps.Port
			if port == 0 {
				if orn.EgressProxy != nil && orn.EgressProxy.Port > 0 {
					port = orn.EgressProxy.Port
				} else {
					port = DefaultEgressProxyPort
				}
			}
			add(net.JoinHostPort(canonicalIPString(orn.Node.VPNIP), strconv.Itoa(port)))
		}
	}

	if len(upstreams) == 0 {
		return nil, fmt.Errorf("pool %q resolved to zero upstreams", poolName)
	}
	return upstreams, nil
}

func buildPhoneVPNSection(topo *Topology, rn *resolvedNode, pkiDir string, inline *InlinePKIMaterial) map[string]any {
	enabled := rn.PhoneIssuer
	if rn.PhoneVPN != nil && rn.PhoneVPN.Enabled != nil {
		enabled = *rn.PhoneVPN.Enabled
	}
	if !enabled {
		return nil
	}

	// Merge network.phone_vpn -> node.phone_vpn.
	var poolCIDR, defaultTTL, stateFile, exitGroup, issuerCert, issuerKey, rootCA, peerCA string
	var adminGroups, exits []string

	if netPV := topo.Network.PhoneVPN; netPV != nil {
		poolCIDR = netPV.PoolCIDR
		adminGroups = slices.Clone(netPV.AdminGroups)
		defaultTTL = netPV.DefaultTTL
		stateFile = netPV.StateFile
		exitGroup = netPV.ExitGroup
		exits = slices.Clone(netPV.Exits)
		issuerCert = netPV.IssuerCert
		issuerKey = netPV.IssuerKey
		rootCA = netPV.RootCACert
		peerCA = netPV.PeerCACert
	}
	if ov := rn.PhoneVPN; ov != nil {
		if ov.PoolCIDR != "" {
			poolCIDR = ov.PoolCIDR
		}
		if len(ov.AdminGroups) > 0 {
			adminGroups = slices.Clone(ov.AdminGroups)
		}
		if ov.DefaultTTL != "" {
			defaultTTL = ov.DefaultTTL
		}
		if ov.StateFile != "" {
			stateFile = ov.StateFile
		}
		if ov.ExitGroup != "" {
			exitGroup = ov.ExitGroup
			if len(ov.Exits) == 0 {
				exits = nil
			}
		}
		if len(ov.Exits) > 0 {
			exits = slices.Clone(ov.Exits)
			if ov.ExitGroup == "" {
				exitGroup = ""
			}
		}
		if ov.IssuerCert != "" {
			issuerCert = ov.IssuerCert
		}
		if ov.IssuerKey != "" {
			issuerKey = ov.IssuerKey
		}
		if ov.RootCACert != "" {
			rootCA = ov.RootCACert
		}
		if ov.PeerCACert != "" {
			peerCA = ov.PeerCACert
		}
	}

	if len(exits) == 0 && exitGroup != "" {
		if eg, ok := topo.ExitGroups[exitGroup]; ok {
			exits = slices.Clone(eg.Exits)
		}
	}
	resolvedExits := resolveExitRefs(topo, exits, "")

	out := map[string]any{
		"enabled": true,
	}
	if poolCIDR != "" {
		out["pool_cidr"] = poolCIDR
	}
	if len(adminGroups) > 0 {
		out["admin_groups"] = adminGroups
	}
	if defaultTTL != "" {
		out["default_ttl"] = defaultTTL
	}
	if stateFile != "" {
		out["state_file"] = stateFile
	}
	if len(resolvedExits) > 0 {
		out["exits"] = resolvedExits
	}

	if inline != nil && inline.PhoneRootCACert != "" {
		rootCA = inline.PhoneRootCACert
	} else if rootCA != "" {
		rootCA = joinPKIPath(pkiDir, rootCA)
	}
	if inline != nil && inline.PhoneIssuerCert != "" {
		issuerCert = inline.PhoneIssuerCert
	} else if issuerCert != "" {
		issuerCert = joinPKIPath(pkiDir, issuerCert)
	}
	if inline != nil && inline.PhoneIssuerKey != "" {
		issuerKey = inline.PhoneIssuerKey
	} else if issuerKey != "" {
		issuerKey = joinPKIPath(pkiDir, issuerKey)
	}
	if inline != nil && inline.PhonePeerCACert != "" {
		peerCA = inline.PhonePeerCACert
	} else if peerCA != "" {
		peerCA = joinPKIPath(pkiDir, peerCA)
	}

	if issuerCert != "" {
		out["issuer_cert"] = issuerCert
	}
	if issuerKey != "" {
		out["issuer_key"] = issuerKey
	}
	if rootCA != "" {
		out["root_ca_cert"] = rootCA
	}
	if peerCA != "" {
		out["peer_ca_cert"] = peerCA
	}
	return out
}

func buildVPNPanelSection(vp *VPNPanelSpec) map[string]any {
	if vp == nil || vp.Enabled == nil || !*vp.Enabled {
		return nil
	}
	out := map[string]any{
		"enabled": true,
	}
	listen := strings.TrimSpace(vp.Listen)
	if listen == "" {
		listen = DefaultVPNPanelListen
	}
	out["listen"] = listen
	if vp.StateDir != "" {
		out["state_dir"] = vp.StateDir
	}
	if vp.AlwaysOn != nil {
		out["always_on"] = *vp.AlwaysOn
	}
	if len(vp.DNS) > 0 {
		out["dns"] = slices.Clone(vp.DNS)
	}
	if len(vp.BypassCIDRs) > 0 {
		out["bypass_cidrs"] = slices.Clone(vp.BypassCIDRs)
	}
	return out
}

func buildExitClientSection(topo *Topology, rn *resolvedNode, selfIP string) (map[string]any, []string, string) {
	ec := rn.ExitClient
	if ec == nil {
		return nil, nil, ""
	}
	out := make(map[string]any)
	if ec.DefaultEnabled != nil {
		out["default_enabled"] = *ec.DefaultEnabled
	}
	rawExits := ec.Exits
	if len(rawExits) == 0 && ec.ExitGroup != "" {
		if eg, ok := topo.ExitGroups[ec.ExitGroup]; ok {
			rawExits = eg.Exits
		}
	}
	resolvedExits := resolveExitRefs(topo, rawExits, selfIP)
	if len(resolvedExits) > 0 {
		out["exits"] = resolvedExits
	}
	if ec.PinManualExit != nil {
		out["pin_manual_exit"] = *ec.PinManualExit
	}
	if ec.AutoFailover != nil {
		out["auto_failover"] = *ec.AutoFailover
	}
	if ec.AutoFailback != nil {
		out["auto_failback"] = *ec.AutoFailback
	}
	if ec.FailoverInterval != "" {
		out["failover_interval"] = ec.FailoverInterval
	}
	if ec.FailoverThreshold > 0 {
		out["failover_threshold"] = ec.FailoverThreshold
	}
	if ec.StandbyWarmupInterval != "" {
		out["standby_warmup_interval"] = ec.StandbyWarmupInterval
	}
	if ec.StandbyWarmupCount > 0 {
		out["standby_warmup_count"] = ec.StandbyWarmupCount
	}
	if len(ec.SplitRoutes) > 0 {
		srs := make([]map[string]any, 0, len(ec.SplitRoutes))
		for _, sr := range ec.SplitRoutes {
			m := map[string]any{
				"cidr": sr.CIDR,
			}
			if sr.Direct {
				m["direct"] = true
			}
			if sr.Via != "" {
				if ipStr, ok := topo.ResolveNodeIP(sr.Via); ok {
					m["via"] = ipStr
				} else {
					m["via"] = sr.Via
				}
			}
			if sr.Comment != "" {
				m["comment"] = sr.Comment
			}
			srs = append(srs, m)
		}
		out["split_routes"] = srs
	}
	return out, resolvedExits, ec.ExitGroup
}

func buildMeshDNSSection(topo *Topology, md *MeshDNSSpec) map[string]any {
	if md == nil || md.Enabled == nil || !*md.Enabled {
		return nil
	}
	domain := strings.TrimSpace(md.Domain)
	if domain == "" {
		domain = strings.TrimSpace(topo.Network.DNSDomain)
	}
	if domain == "" {
		domain = DefaultDNSDomain
	}
	out := map[string]any{
		"enabled": true,
		"domain":  domain,
	}
	if md.Listen != "" {
		out["listen"] = md.Listen
	}
	if len(md.Upstreams) > 0 {
		out["upstreams"] = slices.Clone(md.Upstreams)
	}
	if md.MinTTL != "" {
		out["min_ttl"] = md.MinTTL
	}
	if md.MaxTTL != "" {
		out["max_ttl"] = md.MaxTTL
	}
	if md.HostTTL != "" {
		out["host_ttl"] = md.HostTTL
	}

	// Emit hosts (active node name -> VPN IP) for split-DNS resolution on boot.
	hosts := make(map[string]any)
	for _, active := range topo.ActiveNodes() {
		name := strings.TrimSpace(active.Name)
		if name != "" {
			hosts[name] = canonicalIPString(active.VPNIP)
		}
	}
	if len(hosts) > 0 {
		out["hosts"] = hosts
	}

	// Emit resolved exit_groups (group name -> VPN IP list).
	if len(topo.ExitGroups) > 0 {
		exitGroups := make(map[string]any, len(topo.ExitGroups))
		for name, eg := range topo.ExitGroups {
			if resolved := resolveExitRefs(topo, eg.Exits, ""); len(resolved) > 0 {
				exitGroups[name] = resolved
			}
		}
		if len(exitGroups) > 0 {
			out["exit_groups"] = exitGroups
		}
	}

	// Emit domain_routes with resolved exit_ip.
	if len(topo.DomainRoutes) > 0 {
		routes := make([]map[string]any, 0, len(topo.DomainRoutes))
		for _, dr := range topo.DomainRoutes {
			rm := map[string]any{
				"pattern": dr.Pattern,
			}
			if dr.Action != "" {
				rm["action"] = dr.Action
			}
			if dr.ExitGroup != "" {
				rm["exit_group"] = dr.ExitGroup
			}
			if dr.ExitIP != "" {
				if ipStr, ok := topo.ResolveNodeIP(dr.ExitIP); ok {
					rm["exit_ip"] = ipStr
				} else {
					rm["exit_ip"] = dr.ExitIP
				}
			}
			routes = append(routes, rm)
		}
		out["domain_routes"] = routes
	}

	return out
}

func buildNodeBundle(
	topo *Topology,
	rn *resolvedNode,
	staticHostMap map[string][]string,
	relays []string,
	exits []string,
	defaultExitGroup string,
	inRules []FirewallRule,
	outRules []FirewallRule,
	blocklist []string,
	selfMTU int,
	tunRoutes []TunRoute,
	fullYAML string,
	opts CompileOptions,
) *SignedConfigBundle {
	issuedAt := opts.IssuedAt
	if issuedAt.IsZero() {
		issuedAt = time.Now().UTC().Truncate(time.Second)
	} else {
		issuedAt = issuedAt.UTC()
	}

	// Deterministic sorted LighthouseEndpoints.
	var lhAddrs []netip.Addr
	for k := range staticHostMap {
		if a, err := netip.ParseAddr(k); err == nil {
			lhAddrs = append(lhAddrs, a.Unmap())
		}
	}
	slices.SortFunc(lhAddrs, netip.Addr.Compare)
	lhEndpoints := make([]LighthouseEndpoint, 0, len(lhAddrs))
	for _, a := range lhAddrs {
		ipStr := a.String()
		lhEndpoints = append(lhEndpoints, LighthouseEndpoint{
			VPNIP: ipStr,
			Addrs: slices.Clone(staticHostMap[ipStr]),
		})
	}

	// Resolved exit_groups map.
	var resolvedGroups map[string]ExitGroup
	if len(topo.ExitGroups) > 0 {
		resolvedGroups = make(map[string]ExitGroup, len(topo.ExitGroups))
		for k, eg := range topo.ExitGroups {
			resolvedGroups[k] = ExitGroup{
				Label: eg.Label,
				Exits: resolveExitRefs(topo, eg.Exits, ""),
			}
		}
	}

	// Resolved domain_routes.
	var resolvedDomainRoutes []DomainRoute
	if len(topo.DomainRoutes) > 0 {
		resolvedDomainRoutes = make([]DomainRoute, len(topo.DomainRoutes))
		for i, dr := range topo.DomainRoutes {
			c := dr
			if c.ExitIP != "" {
				if ipStr, ok := topo.ResolveNodeIP(c.ExitIP); ok {
					c.ExitIP = ipStr
				}
			}
			resolvedDomainRoutes[i] = c
		}
	}

	// DNS hosts for all active nodes under network.dns_domain.
	dnsDomain := strings.TrimSpace(topo.Network.DNSDomain)
	if dnsDomain == "" {
		dnsDomain = DefaultDNSDomain
	}
	dnsHosts := make(map[string]string)
	for _, active := range topo.ActiveNodes() {
		fqdn := fmt.Sprintf("%s.%s", strings.TrimSpace(active.Name), dnsDomain)
		dnsHosts[fqdn] = canonicalIPString(active.VPNIP)
	}

	return &SignedConfigBundle{
		Rev:       topo.Rev,
		NetworkID: topo.Network.Name,
		NodeID:    rn.Node.ID,
		IssuedAt:  issuedAt,
		Hot: HotConfigPatch{
			Lighthouses:      lhEndpoints,
			Relays:           slices.Clone(relays),
			Exits:            slices.Clone(exits),
			ExitGroups:       resolvedGroups,
			DefaultExitGroup: defaultExitGroup,
			DomainRoutes:     resolvedDomainRoutes,
			FirewallInbound:  cloneFirewallRules(inRules),
			FirewallOutbound: cloneFirewallRules(outRules),
			DNSHosts:         dnsHosts,
			PKIBlocklist:     slices.Clone(blocklist),
		},
		Restart: &RestartConfigPatch{
			MTU:            selfMTU,
			TunRoutes:      slices.Clone(tunRoutes),
			Timers:         mergeTimersConfig(nil, rn.Timers),
			FullConfigYAML: fullYAML,
		},
	}
}

// canonicalTopLevelOrder keeps compiled Nebula YAML readable and 100% deterministic.
var canonicalTopLevelOrder = []string{
	"pki",
	"static_host_map",
	"lighthouse",
	"listen",
	"routines",
	"cipher",
	"preferred_ranges",
	"punchy",
	"handshakes",
	"timers",
	"relay",
	"tun",
	"firewall",
	"status",
	"stats",
	"logging",
	"exit_nat",
	"isolated_exit_cidrs",
	"isolated_exit_allowed_targets",
	"egress_proxy",
	"proxy_router",
	"phone_vpn",
	"vpn_panel",
	"exit_client",
	"mesh_dns",
}

func marshalCanonicalNebulaYAML(cfg map[string]any) (string, error) {
	root := &yaml.Node{
		Kind: yaml.MappingNode,
		Tag:  "!!map",
	}

	emitted := make(map[string]struct{}, len(cfg))
	appendKey := func(k string, v any) error {
		valNode, err := toCanonicalYAMLNode(v)
		if err != nil {
			return err
		}
		root.Content = append(root.Content,
			&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: k},
			valNode,
		)
		return nil
	}

	for _, k := range canonicalTopLevelOrder {
		if v, ok := cfg[k]; ok {
			if err := appendKey(k, v); err != nil {
				return "", err
			}
			emitted[k] = struct{}{}
		}
	}

	var extraKeys []string
	for k := range cfg {
		if _, done := emitted[k]; !done {
			extraKeys = append(extraKeys, k)
		}
	}
	sort.Strings(extraKeys)
	for _, k := range extraKeys {
		if err := appendKey(k, cfg[k]); err != nil {
			return "", err
		}
	}

	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(root); err != nil {
		_ = enc.Close()
		return "", err
	}
	if err := enc.Close(); err != nil {
		return "", err
	}
	return buf.String(), nil
}

func toCanonicalYAMLNode(v any) (*yaml.Node, error) {
	switch tv := v.(type) {
	case map[string]any:
		mNode := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
		keys := make([]string, 0, len(tv))
		for k := range tv {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			child, err := toCanonicalYAMLNode(tv[k])
			if err != nil {
				return nil, err
			}
			mNode.Content = append(mNode.Content,
				&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: k},
				child,
			)
		}
		return mNode, nil
	case []map[string]any:
		sNode := &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq"}
		for _, item := range tv {
			child, err := toCanonicalYAMLNode(item)
			if err != nil {
				return nil, err
			}
			sNode.Content = append(sNode.Content, child)
		}
		return sNode, nil
	case []any:
		sNode := &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq"}
		for _, item := range tv {
			child, err := toCanonicalYAMLNode(item)
			if err != nil {
				return nil, err
			}
			sNode.Content = append(sNode.Content, child)
		}
		return sNode, nil
	default:
		var node yaml.Node
		if err := node.Encode(v); err != nil {
			return nil, err
		}
		return &node, nil
	}
}

// --- Helper functions ---

func resolveExitRefs(topo *Topology, refs []string, excludeIP string) []string {
	if len(refs) == 0 {
		return nil
	}
	out := make([]string, 0, len(refs))
	seen := make(map[string]struct{}, len(refs))
	for _, ref := range refs {
		ipStr, ok := topo.ResolveNodeIP(ref)
		if !ok || (excludeIP != "" && ipStr == excludeIP) {
			continue
		}
		if _, dup := seen[ipStr]; dup {
			continue
		}
		seen[ipStr] = struct{}{}
		out = append(out, ipStr)
	}
	return out
}

func sortResolvedByIP(list []*resolvedNode) {
	slices.SortFunc(list, func(a, b *resolvedNode) int {
		ia, _ := netip.ParseAddr(strings.TrimSpace(a.Node.VPNIP))
		ib, _ := netip.ParseAddr(strings.TrimSpace(b.Node.VPNIP))
		if c := ia.Unmap().Compare(ib.Unmap()); c != 0 {
			return c
		}
		return strings.Compare(a.Node.ID, b.Node.ID)
	})
}

func canonicalIPString(raw string) string {
	if a, err := netip.ParseAddr(strings.TrimSpace(raw)); err == nil {
		return a.Unmap().String()
	}
	return strings.TrimSpace(raw)
}

func parsePrefixesUnchecked(raw []string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(raw))
	for _, s := range raw {
		if p, err := netip.ParsePrefix(strings.TrimSpace(s)); err == nil {
			out = append(out, p.Masked())
		}
	}
	return out
}

func endpointBlockedByPrefixes(ep string, prefixes []netip.Prefix) bool {
	host, _, err := net.SplitHostPort(strings.TrimSpace(ep))
	if err != nil {
		return false
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return false
	}
	u := addr.Unmap()
	for _, p := range prefixes {
		if p.Contains(u) {
			return true
		}
	}
	return false
}

func hasAnyGroup(nodeGroups, want []string) bool {
	for _, w := range want {
		if slices.Contains(nodeGroups, w) {
			return true
		}
	}
	return false
}

func appendUniqueStrings(dst, src []string) []string {
	for _, s := range src {
		if s == "" {
			continue
		}
		if !slices.Contains(dst, s) {
			dst = append(dst, s)
		}
	}
	return dst
}

func cloneBoolPtr(b *bool) *bool {
	if b == nil {
		return nil
	}
	v := *b
	return &v
}

func cloneIntPtr(i *int) *int {
	if i == nil {
		return nil
	}
	v := *i
	return &v
}

func cloneStringSlicePtr(s *[]string) *[]string {
	if s == nil {
		return nil
	}
	c := slices.Clone(*s)
	return &c
}

func mergeListenConfig(base, over *ListenConfig) *ListenConfig {
	if base == nil && over == nil {
		return nil
	}
	out := &ListenConfig{}
	if base != nil {
		*out = *base
	}
	if over != nil {
		if over.ReadBuffer > 0 {
			out.ReadBuffer = over.ReadBuffer
		}
		if over.WriteBuffer > 0 {
			out.WriteBuffer = over.WriteBuffer
		}
		if over.Routines > 0 {
			out.Routines = over.Routines
		}
	}
	return out
}

func mergeLighthouseConfig(base, over *LighthouseConfig) *LighthouseConfig {
	if base == nil && over == nil {
		return nil
	}
	out := &LighthouseConfig{}
	if base != nil {
		*out = *base
	}
	if over != nil {
		if over.Interval > 0 {
			out.Interval = over.Interval
		}
		if over.RosterGroup != "" {
			out.RosterGroup = over.RosterGroup
		}
		if over.RosterCache != "" {
			out.RosterCache = over.RosterCache
		}
		if over.LinkReportInterval != "" {
			out.LinkReportInterval = over.LinkReportInterval
		}
		if over.MapPushInterval != "" {
			out.MapPushInterval = over.MapPushInterval
		}
	}
	return out
}

func mergePunchyConfig(base, over *PunchyConfig) *PunchyConfig {
	if base == nil && over == nil {
		return nil
	}
	out := &PunchyConfig{}
	if base != nil {
		out.Punch = cloneBoolPtr(base.Punch)
		out.Respond = cloneBoolPtr(base.Respond)
		out.Delay = base.Delay
		out.RespondDelay = base.RespondDelay
	}
	if over != nil {
		if over.Punch != nil {
			out.Punch = cloneBoolPtr(over.Punch)
		}
		if over.Respond != nil {
			out.Respond = cloneBoolPtr(over.Respond)
		}
		if over.Delay != "" {
			out.Delay = over.Delay
		}
		if over.RespondDelay != "" {
			out.RespondDelay = over.RespondDelay
		}
	}
	return out
}

func mergeHandshakesConfig(base, over *HandshakesConfig) *HandshakesConfig {
	if base == nil && over == nil {
		return nil
	}
	out := &HandshakesConfig{}
	if base != nil {
		out.TryInterval = base.TryInterval
		out.Retries = cloneIntPtr(base.Retries)
		out.CachedPackets = cloneIntPtr(base.CachedPackets)
	}
	if over != nil {
		if over.TryInterval != "" {
			out.TryInterval = over.TryInterval
		}
		if over.Retries != nil {
			out.Retries = cloneIntPtr(over.Retries)
		}
		if over.CachedPackets != nil {
			out.CachedPackets = cloneIntPtr(over.CachedPackets)
		}
	}
	return out
}

func mergeTimersConfig(base, over *TimersConfig) *TimersConfig {
	if base == nil && over == nil {
		return nil
	}
	out := &TimersConfig{}
	if base != nil {
		out.PathProbeInterval = base.PathProbeInterval
		out.PathProbeMargin = base.PathProbeMargin
		out.PathProbeSpread = cloneIntPtr(base.PathProbeSpread)
		out.BulkProbeGate = cloneBoolPtr(base.BulkProbeGate)
		out.BulkProbeInterval = base.BulkProbeInterval
		out.RelayDirectRetryInterval = base.RelayDirectRetryInterval
		out.RehandshakeInterval = base.RehandshakeInterval
	}
	if over != nil {
		if over.PathProbeInterval != "" {
			out.PathProbeInterval = over.PathProbeInterval
		}
		if over.PathProbeMargin != "" {
			out.PathProbeMargin = over.PathProbeMargin
		}
		if over.PathProbeSpread != nil {
			out.PathProbeSpread = cloneIntPtr(over.PathProbeSpread)
		}
		if over.BulkProbeGate != nil {
			out.BulkProbeGate = cloneBoolPtr(over.BulkProbeGate)
		}
		if over.BulkProbeInterval != "" {
			out.BulkProbeInterval = over.BulkProbeInterval
		}
		if over.RelayDirectRetryInterval != "" {
			out.RelayDirectRetryInterval = over.RelayDirectRetryInterval
		}
		if over.RehandshakeInterval != "" {
			out.RehandshakeInterval = over.RehandshakeInterval
		}
	}
	return out
}

func mergeConntrackConfig(base, over *FirewallConntrackConfig) *FirewallConntrackConfig {
	if base == nil && over == nil {
		return nil
	}
	out := &FirewallConntrackConfig{}
	if base != nil {
		*out = *base
	}
	if over != nil {
		if over.TCPTimeout != "" {
			out.TCPTimeout = over.TCPTimeout
		}
		if over.UDPTimeout != "" {
			out.UDPTimeout = over.UDPTimeout
		}
		if over.DefaultTimeout != "" {
			out.DefaultTimeout = over.DefaultTimeout
		}
	}
	return out
}

func mergeStatsSpec(base, over *StatsSpec) *StatsSpec {
	if base == nil && over == nil {
		return nil
	}
	out := &StatsSpec{}
	if base != nil {
		*out = *base
		out.Enabled = cloneBoolPtr(base.Enabled)
	}
	if over != nil {
		if over.Enabled != nil {
			out.Enabled = cloneBoolPtr(over.Enabled)
		}
		if over.Port > 0 {
			out.Port = over.Port
		}
		if over.Path != "" {
			out.Path = over.Path
		}
		if over.Namespace != "" {
			out.Namespace = over.Namespace
		}
		if over.Subsystem != "" {
			out.Subsystem = over.Subsystem
		}
		if over.Interval != "" {
			out.Interval = over.Interval
		}
	}
	return out
}

func mergeLoggingSpec(base, over *LoggingSpec) *LoggingSpec {
	if base == nil && over == nil {
		return nil
	}
	out := &LoggingSpec{}
	if base != nil {
		*out = *base
	}
	if over != nil {
		if over.Level != "" {
			out.Level = over.Level
		}
		if over.Format != "" {
			out.Format = over.Format
		}
	}
	return out
}

func mergeMeshDNSSpec(base, over *MeshDNSSpec) *MeshDNSSpec {
	if base == nil && over == nil {
		return nil
	}
	out := &MeshDNSSpec{}
	if base != nil {
		*out = *base
		out.Enabled = cloneBoolPtr(base.Enabled)
		out.Upstreams = slices.Clone(base.Upstreams)
	}
	if over != nil {
		if over.Enabled != nil {
			out.Enabled = cloneBoolPtr(over.Enabled)
		}
		if over.Listen != "" {
			out.Listen = over.Listen
		}
		if over.Domain != "" {
			out.Domain = over.Domain
		}
		if len(over.Upstreams) > 0 {
			out.Upstreams = slices.Clone(over.Upstreams)
		}
		if over.MinTTL != "" {
			out.MinTTL = over.MinTTL
		}
		if over.MaxTTL != "" {
			out.MaxTTL = over.MaxTTL
		}
		if over.HostTTL != "" {
			out.HostTTL = over.HostTTL
		}
	}
	return out
}

func mergeExitNATSpec(base, over *ExitNATSpec) *ExitNATSpec {
	if base == nil && over == nil {
		return nil
	}
	out := &ExitNATSpec{}
	if base != nil {
		*out = *base
		out.AllowCIDRs = slices.Clone(base.AllowCIDRs)
		out.DenyCIDRs = cloneStringSlicePtr(base.DenyCIDRs)
		out.IsolatedDenyCIDRs = cloneStringSlicePtr(base.IsolatedDenyCIDRs)
		out.ICMPEnabled = cloneBoolPtr(base.ICMPEnabled)
	}
	if over != nil {
		if over.Mode != "" {
			out.Mode = over.Mode
		}
		if over.Mark != "" {
			out.Mark = over.Mark
		}
		if over.MTU > 0 {
			out.MTU = over.MTU
		}
		if len(over.AllowCIDRs) > 0 {
			out.AllowCIDRs = slices.Clone(over.AllowCIDRs)
		}
		if over.DenyCIDRs != nil {
			out.DenyCIDRs = cloneStringSlicePtr(over.DenyCIDRs)
		}
		if over.IsolatedDenyCIDRs != nil {
			out.IsolatedDenyCIDRs = cloneStringSlicePtr(over.IsolatedDenyCIDRs)
		}
		if over.MaxTCPConns > 0 {
			out.MaxTCPConns = over.MaxTCPConns
		}
		if over.MaxUDPSessions > 0 {
			out.MaxUDPSessions = over.MaxUDPSessions
		}
		if over.TCPDialTimeout != "" {
			out.TCPDialTimeout = over.TCPDialTimeout
		}
		if over.TCPIdleTimeout != "" {
			out.TCPIdleTimeout = over.TCPIdleTimeout
		}
		if over.UDPIdleTimeout != "" {
			out.UDPIdleTimeout = over.UDPIdleTimeout
		}
		if over.ICMPEnabled != nil {
			out.ICMPEnabled = cloneBoolPtr(over.ICMPEnabled)
		}
	}
	return out
}

func mergeEgressProxySpec(base, over *EgressProxySpec) *EgressProxySpec {
	if base == nil && over == nil {
		return nil
	}
	out := &EgressProxySpec{}
	if base != nil {
		*out = *base
		out.Enabled = cloneBoolPtr(base.Enabled)
		out.AllowSocks5 = cloneBoolPtr(base.AllowSocks5)
		out.AllowHTTPConnect = cloneBoolPtr(base.AllowHTTPConnect)
		out.AllowCIDRs = slices.Clone(base.AllowCIDRs)
		out.DenyCIDRs = cloneStringSlicePtr(base.DenyCIDRs)
	}
	if over != nil {
		if over.Enabled != nil {
			out.Enabled = cloneBoolPtr(over.Enabled)
		}
		if over.Port > 0 {
			out.Port = over.Port
		}
		if over.AllowSocks5 != nil {
			out.AllowSocks5 = cloneBoolPtr(over.AllowSocks5)
		}
		if over.AllowHTTPConnect != nil {
			out.AllowHTTPConnect = cloneBoolPtr(over.AllowHTTPConnect)
		}
		if over.Mark != "" {
			out.Mark = over.Mark
		}
		if len(over.AllowCIDRs) > 0 {
			out.AllowCIDRs = slices.Clone(over.AllowCIDRs)
		}
		if over.DenyCIDRs != nil {
			out.DenyCIDRs = cloneStringSlicePtr(over.DenyCIDRs)
		}
		if over.MaxConns > 0 {
			out.MaxConns = over.MaxConns
		}
		if over.DialTimeout != "" {
			out.DialTimeout = over.DialTimeout
		}
		if over.IdleTimeout != "" {
			out.IdleTimeout = over.IdleTimeout
		}
	}
	return out
}

func cloneProxyRouterProfile(p *ProxyRouterProfile) *ProxyRouterProfile {
	if p == nil {
		return nil
	}
	out := *p
	out.AllowCIDRs = slices.Clone(p.AllowCIDRs)
	out.DenyCIDRs = cloneStringSlicePtr(p.DenyCIDRs)
	if p.Pools != nil {
		out.Pools = make(map[string]ProxyPoolSpec, len(p.Pools))
		for k, v := range p.Pools {
			vc := v
			vc.Upstreams = slices.Clone(v.Upstreams)
			vc.NodeGroups = slices.Clone(v.NodeGroups)
			vc.WarmStandby = cloneBoolPtr(v.WarmStandby)
			out.Pools[k] = vc
		}
	}
	if len(p.Listeners) > 0 {
		out.Listeners = make([]ProxyListenerSpec, len(p.Listeners))
		for i, l := range p.Listeners {
			lc := l
			if len(l.Rules) > 0 {
				lc.Rules = make([]ProxyDomainRule, len(l.Rules))
				for j, r := range l.Rules {
					rc := r
					rc.Domains = slices.Clone(r.Domains)
					lc.Rules[j] = rc
				}
			}
			out.Listeners[i] = lc
		}
	}
	return &out
}

func mergeProxyRouterProfile(dst, over *ProxyRouterProfile) {
	if over.Mark != "" {
		dst.Mark = over.Mark
	}
	if over.MaxConns > 0 {
		dst.MaxConns = over.MaxConns
	}
	if over.DialTimeout != "" {
		dst.DialTimeout = over.DialTimeout
	}
	if over.IdleTimeout != "" {
		dst.IdleTimeout = over.IdleTimeout
	}
	if over.FailureCooldown != "" {
		dst.FailureCooldown = over.FailureCooldown
	}
	if len(over.AllowCIDRs) > 0 {
		dst.AllowCIDRs = slices.Clone(over.AllowCIDRs)
	}
	if over.DenyCIDRs != nil {
		dst.DenyCIDRs = cloneStringSlicePtr(over.DenyCIDRs)
	}
	if len(over.Pools) > 0 {
		if dst.Pools == nil {
			dst.Pools = make(map[string]ProxyPoolSpec, len(over.Pools))
		}
		for k, v := range over.Pools {
			vc := v
			vc.Upstreams = slices.Clone(v.Upstreams)
			vc.NodeGroups = slices.Clone(v.NodeGroups)
			vc.WarmStandby = cloneBoolPtr(v.WarmStandby)
			dst.Pools[k] = vc
		}
	}
	if len(over.Listeners) > 0 {
		dst.Listeners = cloneProxyRouterProfile(over).Listeners
	}
}

func mergeExitClientSpec(base, over *ExitClientSpec) *ExitClientSpec {
	if base == nil && over == nil {
		return nil
	}
	out := &ExitClientSpec{}
	if base != nil {
		*out = *base
		out.DefaultEnabled = cloneBoolPtr(base.DefaultEnabled)
		out.Exits = slices.Clone(base.Exits)
		out.PinManualExit = cloneBoolPtr(base.PinManualExit)
		out.AutoFailover = cloneBoolPtr(base.AutoFailover)
		out.AutoFailback = cloneBoolPtr(base.AutoFailback)
		out.SplitRoutes = slices.Clone(base.SplitRoutes)
	}
	if over != nil {
		if over.DefaultEnabled != nil {
			out.DefaultEnabled = cloneBoolPtr(over.DefaultEnabled)
		}
		if over.ExitGroup != "" {
			out.ExitGroup = over.ExitGroup
			if len(over.Exits) == 0 {
				out.Exits = nil
			}
		}
		if len(over.Exits) > 0 {
			out.Exits = slices.Clone(over.Exits)
			if over.ExitGroup == "" {
				out.ExitGroup = ""
			}
		}
		if over.PinManualExit != nil {
			out.PinManualExit = cloneBoolPtr(over.PinManualExit)
		}
		if over.AutoFailover != nil {
			out.AutoFailover = cloneBoolPtr(over.AutoFailover)
		}
		if over.AutoFailback != nil {
			out.AutoFailback = cloneBoolPtr(over.AutoFailback)
		}
		if over.FailoverInterval != "" {
			out.FailoverInterval = over.FailoverInterval
		}
		if over.FailoverThreshold > 0 {
			out.FailoverThreshold = over.FailoverThreshold
		}
		if over.StandbyWarmupInterval != "" {
			out.StandbyWarmupInterval = over.StandbyWarmupInterval
		}
		if over.StandbyWarmupCount > 0 {
			out.StandbyWarmupCount = over.StandbyWarmupCount
		}
		if len(over.SplitRoutes) > 0 {
			out.SplitRoutes = slices.Clone(over.SplitRoutes)
		}
	}
	return out
}

func mergeVPNPanelSpec(base, over *VPNPanelSpec) *VPNPanelSpec {
	if base == nil && over == nil {
		return nil
	}
	out := &VPNPanelSpec{}
	if base != nil {
		*out = *base
		out.Enabled = cloneBoolPtr(base.Enabled)
		out.AlwaysOn = cloneBoolPtr(base.AlwaysOn)
		out.DNS = slices.Clone(base.DNS)
		out.BypassCIDRs = slices.Clone(base.BypassCIDRs)
	}
	if over != nil {
		if over.Enabled != nil {
			out.Enabled = cloneBoolPtr(over.Enabled)
		}
		if over.Listen != "" {
			out.Listen = over.Listen
		}
		if over.StateDir != "" {
			out.StateDir = over.StateDir
		}
		if over.AlwaysOn != nil {
			out.AlwaysOn = cloneBoolPtr(over.AlwaysOn)
		}
		if len(over.DNS) > 0 {
			out.DNS = slices.Clone(over.DNS)
		}
		if len(over.BypassCIDRs) > 0 {
			out.BypassCIDRs = slices.Clone(over.BypassCIDRs)
		}
	}
	return out
}

func mergePhoneVPNNodeOverride(base, over *PhoneVPNNodeOverride) *PhoneVPNNodeOverride {
	if base == nil && over == nil {
		return nil
	}
	out := &PhoneVPNNodeOverride{}
	if base != nil {
		*out = *base
		out.Enabled = cloneBoolPtr(base.Enabled)
		out.AdminGroups = slices.Clone(base.AdminGroups)
		out.Exits = slices.Clone(base.Exits)
	}
	if over != nil {
		if over.Enabled != nil {
			out.Enabled = cloneBoolPtr(over.Enabled)
		}
		if over.PoolCIDR != "" {
			out.PoolCIDR = over.PoolCIDR
		}
		if len(over.AdminGroups) > 0 {
			out.AdminGroups = slices.Clone(over.AdminGroups)
		}
		if over.DefaultTTL != "" {
			out.DefaultTTL = over.DefaultTTL
		}
		if over.StateFile != "" {
			out.StateFile = over.StateFile
		}
		if over.ExitGroup != "" {
			out.ExitGroup = over.ExitGroup
			if len(over.Exits) == 0 {
				out.Exits = nil
			}
		}
		if len(over.Exits) > 0 {
			out.Exits = slices.Clone(over.Exits)
			if over.ExitGroup == "" {
				out.ExitGroup = ""
			}
		}
		if over.IssuerCert != "" {
			out.IssuerCert = over.IssuerCert
		}
		if over.IssuerKey != "" {
			out.IssuerKey = over.IssuerKey
		}
		if over.RootCACert != "" {
			out.RootCACert = over.RootCACert
		}
		if over.PeerCACert != "" {
			out.PeerCACert = over.PeerCACert
		}
	}
	return out
}

func deepCloneMap(src map[string]any) map[string]any {
	if src == nil {
		return nil
	}
	dst := make(map[string]any, len(src))
	for k, v := range src {
		dst[k] = deepCloneValue(v)
	}
	return dst
}

func cloneFirewallRules(rules []FirewallRule) []FirewallRule {
	if len(rules) == 0 {
		return nil
	}
	out := make([]FirewallRule, len(rules))
	for i, r := range rules {
		rc := r
		rc.Groups = slices.Clone(r.Groups)
		rc.ExitNatOnly = cloneBoolPtr(r.ExitNatOnly)
		out[i] = rc
	}
	return out
}

func deepCloneValue(v any) any {
	if v == nil {
		return nil
	}
	switch tv := v.(type) {
	case map[string]any:
		return deepCloneMap(tv)
	case []any:
		out := make([]any, len(tv))
		for i, item := range tv {
			out[i] = deepCloneValue(item)
		}
		return out
	}
	rv := reflect.ValueOf(v)
	switch rv.Kind() {
	case reflect.Slice:
		if rv.IsNil() {
			return v
		}
		cp := reflect.MakeSlice(rv.Type(), rv.Len(), rv.Len())
		for i := 0; i < rv.Len(); i++ {
			elem := deepCloneValue(rv.Index(i).Interface())
			if elem != nil {
				cp.Index(i).Set(reflect.ValueOf(elem))
			}
		}
		return cp.Interface()
	case reflect.Map:
		if rv.IsNil() {
			return v
		}
		cp := reflect.MakeMapWithSize(rv.Type(), rv.Len())
		iter := rv.MapRange()
		for iter.Next() {
			val := deepCloneValue(iter.Value().Interface())
			if val != nil {
				cp.SetMapIndex(iter.Key(), reflect.ValueOf(val))
			} else {
				cp.SetMapIndex(iter.Key(), reflect.Zero(rv.Type().Elem()))
			}
		}
		return cp.Interface()
	default:
		return v
	}
}

func deepMergeMap(dst, src map[string]any) {
	for k, sv := range src {
		if sm, ok := sv.(map[string]any); ok {
			if dm, ok := dst[k].(map[string]any); ok {
				deepMergeMap(dm, sm)
				continue
			}
			dst[k] = deepCloneMap(sm)
			continue
		}
		dst[k] = deepCloneValue(sv)
	}
}
