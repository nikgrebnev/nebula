package nebula

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
	"github.com/slackhq/nebula/config"
)

const (
	defaultMeshDNSListen  = "127.0.0.1:5353"
	defaultMeshDNSDomain  = "mesh"
	defaultMeshDNSMinTTL  = 60 * time.Second
	defaultMeshDNSMaxTTL  = 1 * time.Hour
	defaultMeshDNSHostTTL = 30 * time.Second

	meshDNSPruneInterval   = 15 * time.Second
	meshDNSUpstreamTimeout = 5 * time.Second
)

var defaultMeshDNSUpstreams = []string{"1.1.1.1:53", "8.8.8.8:53"}

// MeshDomainRoute defines a domain-based split-routing rule evaluated by MeshDNS.
// When Action is "direct", resolved IPs bypass the default exit. Otherwise, DNS
// resolution and resolved IPs are routed through ExitIP or a member of ExitGroup.
type MeshDomainRoute struct {
	Pattern   string     `json:"pattern"`
	ExitGroup string     `json:"exitGroup,omitempty"`
	ExitIP    netip.Addr `json:"exitIp,omitzero"`
	Action    string     `json:"action,omitempty"`
}

// MeshDNSConfig configures the local miekg/dns split-DNS resolver and domain
// routing engine. It never modifies host /etc/resolv.conf.
type MeshDNSConfig struct {
	Enabled      bool                    `json:"enabled"`
	Listen       string                  `json:"listen,omitempty"`
	Domain       string                  `json:"domain"`
	Upstreams    []string                `json:"upstreams"`
	Hosts        map[string][]netip.Addr `json:"hosts,omitempty"`
	ExitGroups   map[string][]netip.Addr `json:"exitGroups,omitempty"`
	DomainRoutes []MeshDomainRoute       `json:"domainRoutes,omitempty"`
	MinTTL       time.Duration           `json:"minTtl"`
	MaxTTL       time.Duration           `json:"maxTtl"`
	HostTTL      time.Duration           `json:"hostTtl"`
}

// MeshDNSOptions supplies runtime hooks and dependencies for MeshDNS.
type MeshDNSOptions struct {
	ExitClient                  *exitClient
	RouteUnmatchedViaActiveExit bool
	UpstreamExchange            func(ctx context.Context, req *dns.Msg, targetExit netip.Addr, upstreams []string) (*dns.Msg, error)
	PickExit                    func(group string, candidates []netip.Addr) netip.Addr
	Now                         func() time.Time
	Logger                      *slog.Logger
}

type compiledDomainRoute struct {
	route      MeshDomainRoute
	exact      string // non-empty for exact domain rules
	suffix     string // non-empty for *.domain / .domain rules
	isWildcard bool
}

// MeshDNS implements a local UDP+TCP split-DNS resolver that serves *.<domain>
// records locally without leaking to public DNS, routes matched domains through
// specific exits (or direct), and injects TTL-bounded /32 and /128 entries into
// exitClient's dynamic split-route table.
type MeshDNS struct {
	l                           *slog.Logger
	exitClient                  *exitClient
	routeUnmatchedViaActiveExit bool
	exchangeFn                  func(ctx context.Context, req *dns.Msg, targetExit netip.Addr, upstreams []string) (*dns.Msg, error)
	pickExitFn                  func(group string, candidates []netip.Addr) netip.Addr
	nowFn                       func() time.Time

	mu       sync.RWMutex
	cfg      MeshDNSConfig
	compiled []compiledDomainRoute

	srvMu     sync.Mutex
	started   bool
	closed    bool
	boundAddr string
	stopCh    chan struct{}
	stopOnce  sync.Once
	runCtx    context.Context
	cancel    context.CancelFunc
	wg        sync.WaitGroup
}

func defaultMeshDNSConfig() MeshDNSConfig {
	return MeshDNSConfig{
		Enabled:   false,
		Listen:    defaultMeshDNSListen,
		Domain:    defaultMeshDNSDomain,
		Upstreams: slices.Clone(defaultMeshDNSUpstreams),
		MinTTL:    defaultMeshDNSMinTTL,
		MaxTTL:    defaultMeshDNSMaxTTL,
		HostTTL:   defaultMeshDNSHostTTL,
	}
}

// NewMeshDNS validates cfg and constructs a ready-to-use MeshDNS resolver.
func NewMeshDNS(cfg MeshDNSConfig, opts MeshDNSOptions) (*MeshDNS, error) {
	norm, compiled, err := normalizeMeshDNSConfig(cfg)
	if err != nil {
		return nil, err
	}

	l := opts.Logger
	if l == nil {
		l = slog.Default()
	}
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	m := &MeshDNS{
		l:                           l,
		exitClient:                  opts.ExitClient,
		routeUnmatchedViaActiveExit: opts.RouteUnmatchedViaActiveExit,
		nowFn:                       nowFn,
		cfg:                         norm,
		compiled:                    compiled,
		stopCh:                      make(chan struct{}),
	}
	if opts.UpstreamExchange != nil {
		m.exchangeFn = opts.UpstreamExchange
	} else {
		m.exchangeFn = defaultMeshDNSUpstreamExchange
	}
	if opts.PickExit != nil {
		m.pickExitFn = opts.PickExit
	} else {
		m.pickExitFn = m.defaultPickExit
	}
	return m, nil
}

// parseMeshDNSConfig reads and validates the optional mesh_dns YAML section.
func parseMeshDNSConfig(c *config.C) (MeshDNSConfig, error) {
	cfg := defaultMeshDNSConfig()
	if c == nil || !c.IsSet("mesh_dns") {
		return cfg, nil
	}

	var err error
	if cfg.Enabled, err = parseExitNatBool(c, "mesh_dns.enabled", false); err != nil {
		return cfg, err
	}

	if rawListen := c.Get("mesh_dns.listen"); rawListen != nil {
		s, ok := rawListen.(string)
		if !ok {
			return cfg, fmt.Errorf("mesh_dns.listen must be a string, got %T", rawListen)
		}
		cfg.Listen = strings.TrimSpace(s)
	}

	if rawDomain := c.Get("mesh_dns.domain"); rawDomain != nil {
		s, ok := rawDomain.(string)
		if !ok {
			return cfg, fmt.Errorf("mesh_dns.domain must be a string, got %T", rawDomain)
		}
		dom := normalizeDNSName(s)
		if dom == "" {
			return cfg, errors.New("mesh_dns.domain must not be empty")
		}
		cfg.Domain = dom
	}

	if c.IsSet("mesh_dns.upstreams") {
		upstreams, err := c.GetStringSliceStrict("mesh_dns.upstreams")
		if err != nil {
			return cfg, err
		}
		if upstreams == nil {
			upstreams = []string{}
		}
		cfg.Upstreams = upstreams
	}

	if cfg.Hosts, err = parseMeshDNSHosts(c); err != nil {
		return cfg, err
	}
	if cfg.ExitGroups, err = parseMeshDNSExitGroups(c); err != nil {
		return cfg, err
	}
	if cfg.DomainRoutes, err = parseMeshDNSDomainRoutes(c); err != nil {
		return cfg, err
	}
	if cfg.MinTTL, err = parseExitNatDuration(c, "mesh_dns.min_ttl", defaultMeshDNSMinTTL); err != nil {
		return cfg, err
	}
	if cfg.MaxTTL, err = parseExitNatDuration(c, "mesh_dns.max_ttl", defaultMeshDNSMaxTTL); err != nil {
		return cfg, err
	}
	if cfg.HostTTL, err = parseExitNatDuration(c, "mesh_dns.host_ttl", defaultMeshDNSHostTTL); err != nil {
		return cfg, err
	}

	norm, _, err := normalizeMeshDNSConfig(cfg)
	return norm, err
}

func parseMeshDNSHosts(c *config.C) (map[string][]netip.Addr, error) {
	raw := c.Get("mesh_dns.hosts")
	if raw == nil {
		return nil, nil
	}
	hm, ok := raw.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("mesh_dns.hosts must be a map, got %T", raw)
	}
	out := make(map[string][]netip.Addr, len(hm))
	for k, v := range hm {
		host := normalizeDNSName(k)
		if host == "" || !isValidHostLabelSet(host) {
			return nil, fmt.Errorf("mesh_dns.hosts: invalid host name %q", k)
		}
		addrs, err := parseMeshDNSAddrValue(fmt.Sprintf("mesh_dns.hosts.%s", k), v, true)
		if err != nil {
			return nil, err
		}
		out[host] = addrs
	}
	return out, nil
}

func parseMeshDNSExitGroups(c *config.C) (map[string][]netip.Addr, error) {
	raw := c.Get("mesh_dns.exit_groups")
	if raw == nil {
		return nil, nil
	}
	gm, ok := raw.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("mesh_dns.exit_groups must be a map, got %T", raw)
	}
	out := make(map[string][]netip.Addr, len(gm))
	for k, v := range gm {
		name := strings.TrimSpace(k)
		if name == "" {
			return nil, errors.New("mesh_dns.exit_groups: group name must not be empty")
		}
		addrs, err := parseMeshDNSAddrValue(fmt.Sprintf("mesh_dns.exit_groups.%s", k), v, false)
		if err != nil {
			return nil, err
		}
		out[name] = addrs
	}
	return out, nil
}

func parseMeshDNSAddrValue(field string, raw any, allowSingle bool) ([]netip.Addr, error) {
	var rawStrs []string
	switch v := raw.(type) {
	case string:
		if !allowSingle {
			return nil, fmt.Errorf("%s must be a list of IP addresses, got string", field)
		}
		if strings.TrimSpace(v) == "" {
			return nil, fmt.Errorf("%s must not be empty", field)
		}
		rawStrs = []string{v}
	case []string:
		rawStrs = v
	case []any:
		rawStrs = make([]string, len(v))
		for i, item := range v {
			s, ok := item.(string)
			if !ok {
				return nil, fmt.Errorf("%s[%d] must be an IP string, got %T", field, i, item)
			}
			rawStrs[i] = s
		}
	default:
		return nil, fmt.Errorf("%s must be an IP list, got %T", field, raw)
	}
	if len(rawStrs) == 0 {
		return nil, fmt.Errorf("%s must contain at least one IP address", field)
	}
	out := make([]netip.Addr, 0, len(rawStrs))
	for i, s := range rawStrs {
		ip, err := netip.ParseAddr(strings.TrimSpace(s))
		if err != nil {
			return nil, fmt.Errorf("%s[%d] %q: %w", field, i, s, err)
		}
		if !ip.IsValid() || ip.IsUnspecified() || ip.Is4In6() {
			return nil, fmt.Errorf("%s[%d]: invalid IP address %q", field, i, s)
		}
		out = append(out, ip)
	}
	return out, nil
}

func parseMeshDNSDomainRoutes(c *config.C) ([]MeshDomainRoute, error) {
	raw := c.Get("mesh_dns.domain_routes")
	if raw == nil {
		return nil, nil
	}
	list, ok := raw.([]any)
	if !ok {
		return nil, fmt.Errorf("mesh_dns.domain_routes must be a list, got %T", raw)
	}
	out := make([]MeshDomainRoute, 0, len(list))
	for i, item := range list {
		rm, ok := item.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("mesh_dns.domain_routes[%d] must be a map, got %T", i, item)
		}
		var r MeshDomainRoute
		pat, ok := rm["pattern"].(string)
		if !ok {
			return nil, fmt.Errorf("mesh_dns.domain_routes[%d]: pattern is required", i)
		}
		r.Pattern = pat

		if rawGroup, exists := rm["exit_group"]; exists && rawGroup != nil {
			s, ok := rawGroup.(string)
			if !ok {
				return nil, fmt.Errorf("mesh_dns.domain_routes[%d]: exit_group must be a string, got %T", i, rawGroup)
			}
			r.ExitGroup = strings.TrimSpace(s)
		}
		if rawIP, exists := rm["exit_ip"]; exists && rawIP != nil {
			s, ok := rawIP.(string)
			if !ok {
				return nil, fmt.Errorf("mesh_dns.domain_routes[%d]: exit_ip must be a string, got %T", i, rawIP)
			}
			if strings.TrimSpace(s) != "" {
				ip, err := netip.ParseAddr(strings.TrimSpace(s))
				if err != nil {
					return nil, fmt.Errorf("mesh_dns.domain_routes[%d]: invalid exit_ip %q: %w", i, s, err)
				}
				r.ExitIP = ip
			}
		}
		if rawAction, exists := rm["action"]; exists && rawAction != nil {
			s, ok := rawAction.(string)
			if !ok {
				return nil, fmt.Errorf("mesh_dns.domain_routes[%d]: action must be a string, got %T", i, rawAction)
			}
			r.Action = strings.TrimSpace(s)
		}
		out = append(out, r)
	}
	return out, nil
}

func normalizeMeshDNSConfig(in MeshDNSConfig) (MeshDNSConfig, []compiledDomainRoute, error) {
	out := in
	out.Listen = strings.TrimSpace(out.Listen)
	if out.Listen != "" {
		_, portStr, err := net.SplitHostPort(out.Listen)
		if err != nil {
			return MeshDNSConfig{}, nil, fmt.Errorf("mesh_dns.listen %q: %w", out.Listen, err)
		}
		port, err := strconv.Atoi(portStr)
		if err != nil || port < 0 || port > 65535 {
			return MeshDNSConfig{}, nil, fmt.Errorf("mesh_dns.listen %q: invalid port %q", out.Listen, portStr)
		}
	}

	if strings.TrimSpace(out.Domain) == "" {
		out.Domain = defaultMeshDNSDomain
	} else {
		out.Domain = normalizeDNSName(out.Domain)
	}
	if out.Domain == "" || !isValidHostLabelSet(out.Domain) {
		return MeshDNSConfig{}, nil, fmt.Errorf("mesh_dns.domain %q is invalid", in.Domain)
	}

	if out.Upstreams == nil {
		out.Upstreams = slices.Clone(defaultMeshDNSUpstreams)
	} else {
		normUpstreams := make([]string, 0, len(out.Upstreams))
		for i, raw := range out.Upstreams {
			s := strings.TrimSpace(raw)
			ap, err := netip.ParseAddrPort(s)
			if err != nil {
				return MeshDNSConfig{}, nil, fmt.Errorf("mesh_dns.upstreams[%d] %q: %w", i, raw, err)
			}
			if !ap.Addr().IsValid() || ap.Addr().IsUnspecified() || ap.Addr().Is4In6() || ap.Port() == 0 {
				return MeshDNSConfig{}, nil, fmt.Errorf("mesh_dns.upstreams[%d] %q: invalid upstream address", i, raw)
			}
			normUpstreams = append(normUpstreams, ap.String())
		}
		out.Upstreams = normUpstreams
	}

	if out.MinTTL == 0 {
		out.MinTTL = defaultMeshDNSMinTTL
	} else if out.MinTTL < 0 {
		return MeshDNSConfig{}, nil, fmt.Errorf("mesh_dns.min_ttl must be > 0, got %s", out.MinTTL)
	}
	if out.MaxTTL == 0 {
		out.MaxTTL = defaultMeshDNSMaxTTL
	} else if out.MaxTTL < 0 {
		return MeshDNSConfig{}, nil, fmt.Errorf("mesh_dns.max_ttl must be > 0, got %s", out.MaxTTL)
	}
	if out.MinTTL > out.MaxTTL {
		return MeshDNSConfig{}, nil, fmt.Errorf("mesh_dns.min_ttl (%s) must be <= mesh_dns.max_ttl (%s)", out.MinTTL, out.MaxTTL)
	}
	if out.HostTTL == 0 {
		out.HostTTL = defaultMeshDNSHostTTL
	} else if out.HostTTL < 0 {
		return MeshDNSConfig{}, nil, fmt.Errorf("mesh_dns.host_ttl must be > 0, got %s", out.HostTTL)
	}

	var err error
	out.Hosts, err = validateAndNormalizeHostMap(out.Hosts)
	if err != nil {
		return MeshDNSConfig{}, nil, err
	}

	out.ExitGroups, err = validateAndNormalizeExitGroups(out.ExitGroups)
	if err != nil {
		return MeshDNSConfig{}, nil, err
	}

	compiled, normRoutes, err := compileDomainRoutes(out.DomainRoutes, out.ExitGroups)
	if err != nil {
		return MeshDNSConfig{}, nil, err
	}
	out.DomainRoutes = normRoutes
	return out, compiled, nil
}

func validateAndNormalizeHostMap(in map[string][]netip.Addr) (map[string][]netip.Addr, error) {
	if len(in) == 0 {
		return nil, nil
	}
	out := make(map[string][]netip.Addr, len(in))
	for rawHost, rawAddrs := range in {
		host := normalizeDNSName(rawHost)
		if host == "" || !isValidHostLabelSet(host) {
			return nil, fmt.Errorf("mesh_dns.hosts: invalid host name %q", rawHost)
		}
		if len(rawAddrs) == 0 {
			return nil, fmt.Errorf("mesh_dns.hosts.%s must contain at least one IP address", rawHost)
		}
		valid := make([]netip.Addr, 0, len(rawAddrs))
		for i, ip := range rawAddrs {
			if !ip.IsValid() || ip.IsUnspecified() || ip.Is4In6() {
				return nil, fmt.Errorf("mesh_dns.hosts.%s[%d]: invalid IP address %q", rawHost, i, ip)
			}
			valid = append(valid, ip)
		}
		out[host] = valid
	}
	return out, nil
}

func validateAndNormalizeExitGroups(in map[string][]netip.Addr) (map[string][]netip.Addr, error) {
	if len(in) == 0 {
		return nil, nil
	}
	out := make(map[string][]netip.Addr, len(in))
	for rawGroup, rawAddrs := range in {
		name := strings.TrimSpace(rawGroup)
		if name == "" {
			return nil, errors.New("mesh_dns.exit_groups: group name must not be empty")
		}
		if len(rawAddrs) == 0 {
			return nil, fmt.Errorf("mesh_dns.exit_groups.%s must contain at least one IP address", name)
		}
		valid := make([]netip.Addr, 0, len(rawAddrs))
		for i, ip := range rawAddrs {
			if !ip.IsValid() || ip.IsUnspecified() || ip.Is4In6() {
				return nil, fmt.Errorf("mesh_dns.exit_groups.%s[%d]: invalid IP address %q", name, i, ip)
			}
			valid = append(valid, ip)
		}
		out[name] = valid
	}
	return out, nil
}

func normalizeHostMap(in map[string][]netip.Addr) map[string][]netip.Addr {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string][]netip.Addr, len(in))
	for rawHost, rawAddrs := range in {
		host := normalizeDNSName(rawHost)
		if host == "" {
			continue
		}
		valid := filterValidAddrs(rawAddrs)
		if len(valid) > 0 {
			out[host] = valid
		}
	}
	return out
}

func normalizeExitGroups(in map[string][]netip.Addr) map[string][]netip.Addr {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string][]netip.Addr, len(in))
	for rawGroup, rawAddrs := range in {
		name := strings.TrimSpace(rawGroup)
		if name == "" {
			continue
		}
		valid := filterValidAddrs(rawAddrs)
		if len(valid) > 0 {
			out[name] = valid
		}
	}
	return out
}

func filterValidAddrs(in []netip.Addr) []netip.Addr {
	if len(in) == 0 {
		return nil
	}
	out := make([]netip.Addr, 0, len(in))
	for _, ip := range in {
		if !ip.IsValid() || ip.IsUnspecified() || ip.Is4In6() {
			continue
		}
		out = append(out, ip)
	}
	return out
}

func compileDomainRoutes(routes []MeshDomainRoute, exitGroups map[string][]netip.Addr) ([]compiledDomainRoute, []MeshDomainRoute, error) {
	if len(routes) == 0 {
		return nil, nil, nil
	}
	compiled := make([]compiledDomainRoute, 0, len(routes))
	norm := make([]MeshDomainRoute, 0, len(routes))

	for i, r := range routes {
		cr, nr, err := validateAndCompileDomainRoute(r, exitGroups)
		if err != nil {
			return nil, nil, fmt.Errorf("mesh_dns.domain_routes[%d]: %w", i, err)
		}
		compiled = append(compiled, cr)
		norm = append(norm, nr)
	}
	return compiled, norm, nil
}

func validateAndCompileDomainRoute(r MeshDomainRoute, exitGroups map[string][]netip.Addr) (compiledDomainRoute, MeshDomainRoute, error) {
	pat, exact, suffix, isWildcard, err := parseDomainPattern(r.Pattern)
	if err != nil {
		return compiledDomainRoute{}, MeshDomainRoute{}, err
	}

	action := strings.ToLower(strings.TrimSpace(r.Action))
	group := strings.TrimSpace(r.ExitGroup)
	exitIP := r.ExitIP

	switch action {
	case "", "exit":
		if group != "" && exitIP.IsValid() {
			return compiledDomainRoute{}, MeshDomainRoute{}, fmt.Errorf("pattern %q cannot set both exit_group and exit_ip", r.Pattern)
		}
		if group == "" && !exitIP.IsValid() {
			return compiledDomainRoute{}, MeshDomainRoute{}, fmt.Errorf("pattern %q requires exit_group, exit_ip, or action=direct", r.Pattern)
		}
		if group != "" {
			if len(exitGroups[group]) == 0 {
				return compiledDomainRoute{}, MeshDomainRoute{}, fmt.Errorf("pattern %q references unknown exit_group %q", r.Pattern, group)
			}
		}
		if exitIP.IsValid() {
			if exitIP.IsUnspecified() || exitIP.Is4In6() {
				return compiledDomainRoute{}, MeshDomainRoute{}, fmt.Errorf("pattern %q has invalid exit_ip %s", r.Pattern, exitIP)
			}
		}
	case "direct":
		if group != "" || exitIP.IsValid() {
			return compiledDomainRoute{}, MeshDomainRoute{}, fmt.Errorf("pattern %q with action=direct cannot also set exit_group or exit_ip", r.Pattern)
		}
	default:
		return compiledDomainRoute{}, MeshDomainRoute{}, fmt.Errorf("pattern %q has unsupported action %q", r.Pattern, r.Action)
	}

	nr := MeshDomainRoute{
		Pattern:   pat,
		ExitGroup: group,
		ExitIP:    exitIP,
		Action:    action,
	}
	cr := compiledDomainRoute{
		route:      nr,
		exact:      exact,
		suffix:     suffix,
		isWildcard: isWildcard,
	}
	return cr, nr, nil
}

func parseDomainPattern(raw string) (canonical, exact, suffix string, isWildcard bool, err error) {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" {
		return "", "", "", false, errors.New("pattern must not be empty")
	}
	if strings.ContainsAny(s, " \t\r\n/:") {
		return "", "", "", false, fmt.Errorf("invalid pattern %q", raw)
	}
	if strings.HasSuffix(s, ".") {
		s = strings.TrimSuffix(s, ".")
	}
	if s == "" || strings.HasSuffix(s, ".") {
		return "", "", "", false, fmt.Errorf("invalid pattern %q", raw)
	}

	switch {
	case strings.HasPrefix(s, "*."):
		base := strings.TrimPrefix(s, "*.")
		if !isValidHostLabelSet(base) {
			return "", "", "", false, fmt.Errorf("invalid wildcard pattern %q", raw)
		}
		return "*." + base, "", base, true, nil
	case strings.HasPrefix(s, "."):
		base := strings.TrimPrefix(s, ".")
		if !isValidHostLabelSet(base) {
			return "", "", "", false, fmt.Errorf("invalid wildcard pattern %q", raw)
		}
		return "*." + base, "", base, true, nil
	default:
		if !isValidHostLabelSet(s) {
			return "", "", "", false, fmt.Errorf("invalid exact pattern %q", raw)
		}
		return s, s, "", false, nil
	}
}

func isValidHostLabelSet(domain string) bool {
	if domain == "" || strings.Contains(domain, "*") || strings.ContainsAny(domain, " \t\r\n/:") {
		return false
	}
	labels := strings.Split(domain, ".")
	for _, lbl := range labels {
		if lbl == "" || len(lbl) > 63 {
			return false
		}
	}
	return true
}

func normalizeDNSName(name string) string {
	s := strings.ToLower(strings.TrimSpace(name))
	for strings.HasSuffix(s, ".") {
		s = strings.TrimSuffix(s, ".")
	}
	return s
}

// MatchDomainRoute finds the highest-precedence domain_routes rule matching qname.
// Precedence is deterministic: exact match beats any wildcard, and among wildcard
// rules ("*.example.org" or ".example.org", matching example.org and *.example.org),
// the longest matching suffix wins regardless of rule ordering.
func (m *MeshDNS) MatchDomainRoute(qname string) (MeshDomainRoute, bool) {
	if m == nil {
		return MeshDomainRoute{}, false
	}
	norm := normalizeDNSName(qname)
	if norm == "" {
		return MeshDomainRoute{}, false
	}
	m.mu.RLock()
	compiled := m.compiled
	m.mu.RUnlock()
	return matchCompiledDomainRoute(compiled, norm)
}

func matchCompiledDomainRoute(compiled []compiledDomainRoute, qname string) (MeshDomainRoute, bool) {
	var bestWildcard compiledDomainRoute
	hasWildcard := false
	bestSuffixLen := -1

	for _, cr := range compiled {
		if !cr.isWildcard {
			if cr.exact == qname {
				return cr.route, true
			}
			continue
		}
		if qname == cr.suffix || strings.HasSuffix(qname, "."+cr.suffix) {
			if len(cr.suffix) > bestSuffixLen {
				bestWildcard = cr
				bestSuffixLen = len(cr.suffix)
				hasWildcard = true
			}
		}
	}
	if hasWildcard {
		return bestWildcard.route, true
	}
	return MeshDomainRoute{}, false
}

// UpdateHosts replaces the internal *.<domain> host table without restart.
func (m *MeshDNS) UpdateHosts(hosts map[string][]netip.Addr) {
	if m == nil {
		return
	}
	norm := normalizeHostMap(hosts)
	m.mu.Lock()
	m.cfg.Hosts = norm
	m.mu.Unlock()
}

// UpdateExitGroups replaces named exit groups without restart.
func (m *MeshDNS) UpdateExitGroups(groups map[string][]netip.Addr) {
	if m == nil {
		return
	}
	norm := normalizeExitGroups(groups)
	m.mu.Lock()
	m.cfg.ExitGroups = norm
	m.mu.Unlock()
}

// UpdateDomainRoutes validates and replaces domain_routes against the current
// exit_groups without restart.
func (m *MeshDNS) UpdateDomainRoutes(routes []MeshDomainRoute) error {
	if m == nil {
		return errors.New("mesh_dns is nil")
	}
	m.mu.Lock()
	defer m.mu.Unlock()

	compiled, normRoutes, err := compileDomainRoutes(routes, m.cfg.ExitGroups)
	if err != nil {
		return err
	}
	m.cfg.DomainRoutes = normRoutes
	m.compiled = compiled
	return nil
}

// ReloadConfig validates and atomically swaps the live MeshDNS configuration.
func (m *MeshDNS) ReloadConfig(cfg MeshDNSConfig) error {
	if m == nil {
		return errors.New("mesh_dns is nil")
	}
	norm, compiled, err := normalizeMeshDNSConfig(cfg)
	if err != nil {
		return err
	}
	m.mu.Lock()
	m.cfg = norm
	m.compiled = compiled
	m.mu.Unlock()
	return nil
}

// ServeDNS implements dns.Handler for UDP/TCP miekg/dns servers.
func (m *MeshDNS) ServeDNS(w dns.ResponseWriter, r *dns.Msg) {
	if m == nil || r == nil {
		return
	}
	ctx, cancel := context.WithTimeout(m.queryBaseContext(), meshDNSUpstreamTimeout)
	defer cancel()
	resp := m.HandleQuery(ctx, r)
	if resp != nil {
		_ = w.WriteMsg(resp)
	}
}

func (m *MeshDNS) queryBaseContext() context.Context {
	m.srvMu.Lock()
	ctx := m.runCtx
	m.srvMu.Unlock()
	if ctx != nil {
		return ctx
	}
	return context.Background()
}

// HandleQuery resolves a single DNS query, handling *.<domain> internally without
// forwarding upstream, routing matched domain_routes through their configured
// target (and injecting TTL-clamped /32 and /128 split routes), and forwarding
// unmatched public queries directly (or via activeExit if configured).
func (m *MeshDNS) HandleQuery(ctx context.Context, req *dns.Msg) *dns.Msg {
	if req == nil {
		return nil
	}
	if m == nil {
		return servfailReply(req)
	}
	if ctx == nil {
		ctx = context.Background()
	}

	if len(req.Question) != 1 {
		resp := new(dns.Msg)
		resp.SetReply(req)
		resp.Rcode = dns.RcodeFormatError
		return resp
	}

	q := req.Question[0]
	qname := normalizeDNSName(q.Name)

	m.mu.RLock()
	domain := m.cfg.Domain
	hosts := m.cfg.Hosts
	exitGroups := m.cfg.ExitGroups
	compiled := m.compiled
	upstreams := slices.Clone(m.cfg.Upstreams)
	minTTL := m.cfg.MinTTL
	maxTTL := m.cfg.MaxTTL
	hostTTL := m.cfg.HostTTL
	m.mu.RUnlock()

	if isInternalMeshDomain(qname, domain) {
		return m.resolveLocalHost(req, q, qname, domain, hosts, hostTTL)
	}

	if route, matched := matchCompiledDomainRoute(compiled, qname); matched {
		return m.handleMatchedDomainRoute(ctx, req, qname, route, hosts, exitGroups, compiled, upstreams, minTTL, maxTTL)
	}

	var defaultTarget netip.Addr
	if m.routeUnmatchedViaActiveExit && m.exitClient != nil {
		if active, ok := m.exitClient.ActiveExitForDNS(); ok {
			defaultTarget = active
		}
	}
	return m.exchangeUpstreamReply(ctx, req, defaultTarget, upstreams)
}

func isInternalMeshDomain(qname, domain string) bool {
	if domain == "" || qname == "" {
		return false
	}
	return qname == domain || strings.HasSuffix(qname, "."+domain)
}

func (m *MeshDNS) resolveLocalHost(
	req *dns.Msg,
	q dns.Question,
	qname, domain string,
	hosts map[string][]netip.Addr,
	hostTTL time.Duration,
) *dns.Msg {
	resp := new(dns.Msg)
	resp.SetReply(req)
	resp.Authoritative = true
	resp.RecursionAvailable = true

	addrs := lookupMeshHostAddrs(qname, domain, hosts)
	if len(addrs) == 0 {
		resp.Rcode = dns.RcodeNameError
		return resp
	}

	ttlSec := uint32(max(1, int64(hostTTL/time.Second)))
	resp.Rcode = dns.RcodeSuccess

	for _, ip := range addrs {
		switch q.Qtype {
		case dns.TypeA:
			if ip.Is4() {
				resp.Answer = append(resp.Answer, &dns.A{
					Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: ttlSec},
					A:   ip.AsSlice(),
				})
			}
		case dns.TypeAAAA:
			if ip.Is6() {
				resp.Answer = append(resp.Answer, &dns.AAAA{
					Hdr:  dns.RR_Header{Name: q.Name, Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: ttlSec},
					AAAA: ip.AsSlice(),
				})
			}
		case dns.TypeANY:
			if ip.Is4() {
				resp.Answer = append(resp.Answer, &dns.A{
					Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: ttlSec},
					A:   ip.AsSlice(),
				})
			} else if ip.Is6() {
				resp.Answer = append(resp.Answer, &dns.AAAA{
					Hdr:  dns.RR_Header{Name: q.Name, Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: ttlSec},
					AAAA: ip.AsSlice(),
				})
			}
		}
	}
	return resp
}

func lookupMeshHostAddrs(qname, domain string, hosts map[string][]netip.Addr) []netip.Addr {
	if len(hosts) == 0 {
		return nil
	}
	if addrs := hosts[qname]; len(addrs) > 0 {
		return addrs
	}
	if domain != "" && strings.HasSuffix(qname, "."+domain) {
		short := strings.TrimSuffix(qname, "."+domain)
		if addrs := hosts[short]; len(addrs) > 0 {
			return addrs
		}
	}
	return nil
}

func (m *MeshDNS) isSelfAddr(ip netip.Addr) bool {
	if m == nil || m.exitClient == nil || m.exitClient.isSelfFn == nil || !ip.IsValid() {
		return false
	}
	return m.exitClient.isSelfFn(ip)
}

func (m *MeshDNS) handleMatchedDomainRoute(
	ctx context.Context,
	req *dns.Msg,
	qname string,
	route MeshDomainRoute,
	hosts map[string][]netip.Addr,
	exitGroups map[string][]netip.Addr,
	compiled []compiledDomainRoute,
	upstreams []string,
	minTTL, maxTTL time.Duration,
) *dns.Msg {
	direct := strings.EqualFold(route.Action, "direct")
	var targetExit netip.Addr
	if !direct {
		if route.ExitIP.IsValid() {
			targetExit = route.ExitIP.Unmap()
			if m.isSelfAddr(targetExit) {
				m.l.Warn("mesh_dns domain route exit_ip matches node own overlay IP", "domain", qname, "pattern", route.Pattern, "exitIP", targetExit)
				return servfailReply(req)
			}
		} else if route.ExitGroup != "" {
			candidates := slices.Clone(exitGroups[route.ExitGroup])
			targetExit = m.pickExitFn(route.ExitGroup, candidates).Unmap()
		}
		if !targetExit.IsValid() || targetExit.IsUnspecified() || m.isSelfAddr(targetExit) {
			m.l.Warn("mesh_dns domain route has no available exit", "domain", qname, "pattern", route.Pattern, "exitGroup", route.ExitGroup)
			return servfailReply(req)
		}
	}

	resp := m.exchangeUpstreamReply(ctx, req, targetExit, upstreams)
	if resp == nil || resp.Rcode != dns.RcodeSuccess || len(resp.Answer) == 0 || m.exitClient == nil {
		return resp
	}

	protected := collectProtectedRouteIPs(hosts, exitGroups, compiled, targetExit)
	entries := extractDynamicSplitRoutes(qname, resp.Answer, direct, targetExit, minTTL, maxTTL, m.isSelfAddr, protected)
	if len(entries) > 0 {
		m.exitClient.UpsertDynamicSplitRoutes(entries)
	}
	return resp
}

func collectProtectedRouteIPs(
	hosts map[string][]netip.Addr,
	exitGroups map[string][]netip.Addr,
	compiled []compiledDomainRoute,
	targetExit netip.Addr,
) map[netip.Addr]struct{} {
	out := make(map[netip.Addr]struct{})
	for _, addrs := range hosts {
		for _, ip := range addrs {
			if ip.IsValid() {
				out[ip.Unmap()] = struct{}{}
			}
		}
	}
	for _, addrs := range exitGroups {
		for _, ip := range addrs {
			if ip.IsValid() {
				out[ip.Unmap()] = struct{}{}
			}
		}
	}
	for _, cr := range compiled {
		if cr.route.ExitIP.IsValid() {
			out[cr.route.ExitIP.Unmap()] = struct{}{}
		}
	}
	if targetExit.IsValid() {
		out[targetExit.Unmap()] = struct{}{}
	}
	return out
}

func (m *MeshDNS) exchangeUpstreamReply(ctx context.Context, req *dns.Msg, targetExit netip.Addr, upstreams []string) *dns.Msg {
	upstreamResp, err := m.exchangeFn(ctx, req.Copy(), targetExit, upstreams)
	if err != nil || upstreamResp == nil {
		if err != nil {
			m.l.Debug("mesh_dns upstream exchange failed", "error", err, "targetExit", targetExit)
		}
		return servfailReply(req)
	}
	reply := upstreamResp.Copy()
	reply.Id = req.Id
	return reply
}

func servfailReply(req *dns.Msg) *dns.Msg {
	resp := new(dns.Msg)
	resp.SetReply(req)
	resp.Rcode = dns.RcodeServerFailure
	resp.RecursionAvailable = true
	return resp
}

func extractDynamicSplitRoutes(
	domain string,
	answers []dns.RR,
	direct bool,
	targetExit netip.Addr,
	minTTL, maxTTL time.Duration,
	isSelf func(netip.Addr) bool,
	protectedIPs map[netip.Addr]struct{},
) []DynamicSplitRouteEntry {
	entries := make([]DynamicSplitRouteEntry, 0, len(answers))
	for _, rr := range answers {
		switch r := rr.(type) {
		case *dns.A:
			ip, ok := netip.AddrFromSlice(r.A.To4())
			if !ok || !isAllowedDynamicRouteIP(ip, direct, targetExit, isSelf, protectedIPs) {
				continue
			}
			pfx := netip.PrefixFrom(ip, 32)
			entries = append(entries, buildDynamicEntry(domain, pfx, r.Hdr.Ttl, direct, targetExit, minTTL, maxTTL))
		case *dns.AAAA:
			ip, ok := netip.AddrFromSlice(r.AAAA.To16())
			if !ok || ip.Is4In6() || !isAllowedDynamicRouteIP(ip, direct, targetExit, isSelf, protectedIPs) {
				continue
			}
			pfx := netip.PrefixFrom(ip, 128)
			entries = append(entries, buildDynamicEntry(domain, pfx, r.Hdr.Ttl, direct, targetExit, minTTL, maxTTL))
		}
	}
	return entries
}

func isAllowedDynamicRouteIP(
	ip netip.Addr,
	direct bool,
	targetExit netip.Addr,
	isSelf func(netip.Addr) bool,
	protectedIPs map[netip.Addr]struct{},
) bool {
	if !isSafeDynamicSplitAddr(ip) {
		return false
	}
	if !direct && targetExit.IsValid() && ip == targetExit.Unmap() {
		return false
	}
	if isSelf != nil && isSelf(ip) {
		return false
	}
	if _, protected := protectedIPs[ip]; protected {
		return false
	}
	return true
}

func buildDynamicEntry(
	domain string,
	pfx netip.Prefix,
	rawTTL uint32,
	direct bool,
	targetExit netip.Addr,
	minTTL, maxTTL time.Duration,
) DynamicSplitRouteEntry {
	ttl := clampTTL(time.Duration(rawTTL)*time.Second, minTTL, maxTTL)
	route := ExitSplitRoute{
		CIDR:    pfx,
		Direct:  direct,
		Comment: "mesh_dns:" + domain,
	}
	if !direct {
		route.Via = targetExit
	}
	return DynamicSplitRouteEntry{
		Prefix: pfx,
		Route:  route,
		TTL:    ttl,
		Domain: domain,
	}
}

func clampTTL(ttl, minTTL, maxTTL time.Duration) time.Duration {
	if minTTL > 0 && ttl < minTTL {
		ttl = minTTL
	}
	if maxTTL > 0 && ttl > maxTTL {
		ttl = maxTTL
	}
	if ttl <= 0 {
		ttl = defaultMeshDNSMinTTL
	}
	return ttl
}

func (m *MeshDNS) defaultPickExit(_ string, candidates []netip.Addr) netip.Addr {
	raw := filterValidAddrs(candidates)
	valid := make([]netip.Addr, 0, len(raw))
	for _, ip := range raw {
		if m.isSelfAddr(ip) {
			continue
		}
		valid = append(valid, ip)
	}
	if len(valid) == 0 {
		return netip.Addr{}
	}
	if m.exitClient != nil {
		snap := m.exitClient.routeSnap.Load()
		hSnap := m.exitClient.healthSnap.Load()
		if hSnap != nil && len(hSnap.peers) > 0 {
			if snap != nil && snap.activeExit.IsValid() && slices.Contains(valid, snap.activeExit) {
				if h, ok := hSnap.peers[snap.activeExit]; ok && h.isHealthy() {
					return snap.activeExit
				}
			}
			if best, ok := bestHealthyCandidate(valid, netip.Addr{}, hSnap.peers); ok {
				return best
			}
		}
		if snap != nil && snap.activeExit.IsValid() && slices.Contains(valid, snap.activeExit) {
			return snap.activeExit
		}
	}
	return valid[0]
}

func defaultMeshDNSUpstreamExchange(ctx context.Context, req *dns.Msg, targetExit netip.Addr, upstreams []string) (*dns.Msg, error) {
	if targetExit.IsValid() {
		return nil, fmt.Errorf("mesh_dns: exit-routed DNS exchange requires an exit-aware UpstreamExchange (targetExit=%s)", targetExit)
	}
	if len(upstreams) == 0 {
		return nil, errors.New("no upstream DNS servers configured")
	}
	udpClient := &dns.Client{Net: "udp", Timeout: meshDNSUpstreamTimeout}
	tcpClient := &dns.Client{Net: "tcp", Timeout: meshDNSUpstreamTimeout}

	var lastErr error
	for _, upstream := range upstreams {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		resp, _, err := udpClient.ExchangeContext(ctx, req, upstream)
		if err == nil && resp != nil && resp.Truncated {
			resp, _, err = tcpClient.ExchangeContext(ctx, req, upstream)
		}
		if err == nil && resp != nil {
			return resp, nil
		}
		lastErr = err
	}
	if lastErr == nil {
		lastErr = errors.New("all upstream DNS servers failed")
	}
	return nil, lastErr
}

// Start binds UDP and TCP miekg/dns listeners on cfg.Listen when Enabled &&
// Listen != "" and launches the periodic 15s dynamic split-route TTL pruner.
// Idempotent; shuts down cleanly when ctx is canceled or Close is called.
func (m *MeshDNS) Start(ctx context.Context) error {
	if m == nil {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}

	m.mu.RLock()
	enabled := m.cfg.Enabled
	listen := m.cfg.Listen
	m.mu.RUnlock()

	if !enabled {
		return nil
	}

	m.srvMu.Lock()
	if m.closed {
		m.srvMu.Unlock()
		return errors.New("mesh_dns is closed")
	}
	if m.started {
		m.srvMu.Unlock()
		return nil
	}

	var (
		pc        net.PacketConn
		ln        net.Listener
		boundAddr string
		err       error
	)
	if listen != "" {
		pc, ln, boundAddr, err = bindDualStackDNSListeners(listen)
		if err != nil {
			m.srvMu.Unlock()
			return err
		}
	}

	runCtx, cancel := context.WithCancel(ctx)
	m.runCtx = runCtx
	m.cancel = cancel
	m.started = true
	m.boundAddr = boundAddr

	var (
		udpSrv, tcpSrv         *dns.Server
		udpStarted, tcpStarted chan struct{}
		markUDP, markTCP       func()
	)
	if pc != nil && ln != nil {
		udpStarted = make(chan struct{})
		tcpStarted = make(chan struct{})
		var udpStartedOnce, tcpStartedOnce sync.Once
		markUDP = func() { udpStartedOnce.Do(func() { close(udpStarted) }) }
		markTCP = func() { tcpStartedOnce.Do(func() { close(tcpStarted) }) }

		udpSrv = &dns.Server{
			PacketConn:        pc,
			Handler:           m,
			NotifyStartedFunc: markUDP,
		}
		tcpSrv = &dns.Server{
			Listener:          ln,
			Handler:           m,
			NotifyStartedFunc: markTCP,
		}
		m.wg.Add(2)
	}
	m.wg.Add(2)
	m.srvMu.Unlock()

	if udpSrv != nil && tcpSrv != nil {
		go func() {
			defer m.wg.Done()
			defer markUDP()
			if err := udpSrv.ActivateAndServe(); err != nil {
				m.l.Debug("mesh_dns UDP server exited", "error", err)
			}
		}()
		go func() {
			defer m.wg.Done()
			defer markTCP()
			if err := tcpSrv.ActivateAndServe(); err != nil {
				m.l.Debug("mesh_dns TCP server exited", "error", err)
			}
		}()

		<-udpStarted
		<-tcpStarted
	}

	go m.pruneLoop(runCtx)
	go m.shutdownLoop(runCtx, udpSrv, tcpSrv)
	return nil
}

func bindDualStackDNSListeners(listen string) (net.PacketConn, net.Listener, string, error) {
	host, portStr, err := net.SplitHostPort(listen)
	if err != nil {
		return nil, nil, "", err
	}
	attempts := 1
	if portStr == "0" || portStr == "" {
		attempts = 5
	}
	var lastErr error
	for range attempts {
		pc, err := net.ListenPacket("udp", listen)
		if err != nil {
			lastErr = err
			continue
		}
		udpAddr, ok := pc.LocalAddr().(*net.UDPAddr)
		if !ok {
			_ = pc.Close()
			return nil, nil, "", fmt.Errorf("unexpected UDP local address type %T", pc.LocalAddr())
		}
		tcpTarget := listen
		if portStr == "0" || portStr == "" {
			tcpTarget = net.JoinHostPort(host, strconv.Itoa(udpAddr.Port))
		}
		ln, err := net.Listen("tcp", tcpTarget)
		if err != nil {
			_ = pc.Close()
			lastErr = err
			continue
		}
		return pc, ln, ln.Addr().String(), nil
	}
	return nil, nil, "", lastErr
}

func (m *MeshDNS) pruneLoop(ctx context.Context) {
	defer m.wg.Done()
	ticker := time.NewTicker(meshDNSPruneInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-m.stopCh:
			return
		case <-ticker.C:
			if m.exitClient != nil {
				m.exitClient.PruneDynamicSplitRoutes(m.nowFn())
			}
		}
	}
}

func (m *MeshDNS) shutdownLoop(ctx context.Context, udpSrv, tcpSrv *dns.Server) {
	defer m.wg.Done()
	select {
	case <-ctx.Done():
	case <-m.stopCh:
	}
	if udpSrv != nil {
		_ = udpSrv.Shutdown()
	}
	if tcpSrv != nil {
		_ = tcpSrv.Shutdown()
	}
}

// BoundAddr returns the actual bound host:port (useful when listening on :0),
// or "" if no listener is bound.
func (m *MeshDNS) BoundAddr() string {
	if m == nil {
		return ""
	}
	m.srvMu.Lock()
	defer m.srvMu.Unlock()
	return m.boundAddr
}

// Close shuts down the UDP/TCP DNS servers and prune goroutine. Idempotent.
func (m *MeshDNS) Close() error {
	if m == nil {
		return nil
	}
	m.srvMu.Lock()
	m.closed = true
	cancel := m.cancel
	m.stopOnce.Do(func() { close(m.stopCh) })
	m.srvMu.Unlock()

	if cancel != nil {
		cancel()
	}
	m.wg.Wait()
	return nil
}

// snapshotConfig returns a defensive deep copy of the current MeshDNSConfig for
// inspection or tests.
func (m *MeshDNS) snapshotConfig() MeshDNSConfig {
	m.mu.RLock()
	defer m.mu.RUnlock()
	cp := m.cfg
	cp.Upstreams = slices.Clone(m.cfg.Upstreams)
	if m.cfg.Hosts != nil {
		cp.Hosts = make(map[string][]netip.Addr, len(m.cfg.Hosts))
		for k, v := range m.cfg.Hosts {
			cp.Hosts[k] = slices.Clone(v)
		}
	}
	if m.cfg.ExitGroups != nil {
		cp.ExitGroups = make(map[string][]netip.Addr, len(m.cfg.ExitGroups))
		for k, v := range m.cfg.ExitGroups {
			cp.ExitGroups[k] = slices.Clone(v)
		}
	}
	cp.DomainRoutes = slices.Clone(m.cfg.DomainRoutes)
	return cp
}
