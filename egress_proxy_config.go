package nebula

import (
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/gaissmai/bart"
	"github.com/slackhq/nebula/config"
)

const (
	defaultEgressProxyMaxConns         = 4096
	defaultEgressProxyDialTimeout      = 10 * time.Second
	defaultEgressProxyIdleTimeout      = 5 * time.Minute
	defaultEgressProxyHandshakeTimeout = 10 * time.Second
)

// egressProxyConfig holds startup and initial reloadable configuration for the
// embedded server-side egress_proxy (SOCKS5 TCP CONNECT + HTTP CONNECT).
type egressProxyConfig struct {
	Enabled bool
	Listen  string
	Policy  *egressProxyPolicy
}

// egressProxyPolicy holds the reloadable runtime policy for egress_proxy.
// Instances are immutable once constructed and swapped via atomic.Pointer so
// connection handlers never take a lock.
type egressProxyPolicy struct {
	allowSocks5      bool
	allowHTTPConnect bool
	mark             int
	hasAllowList     bool
	allowTable       *bart.Lite
	denyTable        *bart.Lite
	maxConns         int
	dialTimeout      time.Duration
	idleTimeout      time.Duration
}

// statusEgressProxy reports live egress_proxy state and counters for /status.json.
type statusEgressProxy struct {
	Enabled          bool   `json:"enabled"`
	Listen           string `json:"listen"`
	AllowSocks5      bool   `json:"allowSocks5"`
	AllowHTTPConnect bool   `json:"allowHttpConnect"`
	ActiveConns      int64  `json:"activeConns"`
	TotalConns       int64  `json:"totalConns"`
	Socks5Conns      int64  `json:"socks5Conns"`
	HTTPConnectConns int64  `json:"httpConnectConns"`
	Denied           int64  `json:"denied"`
	Rejected         int64  `json:"rejected"`
	DialErrors       int64  `json:"dialErrors"`
	ProtocolErrors   int64  `json:"protocolErrors"`
}

// parseEgressProxyConfig parses and validates both startup-only and reloadable
// egress_proxy settings. ownOverlayIPs must contain this node's own overlay VPN
// IPs (from the Nebula certificate) so egress_proxy.listen is guaranteed to bind
// strictly to the overlay interface and never to a wildcard or underlay address.
func parseEgressProxyConfig(c *config.C, ownOverlayIPs []netip.Addr) (*egressProxyConfig, error) {
	enabled, err := parseExitNatBool(c, "egress_proxy.enabled", false)
	if err != nil {
		return nil, err
	}
	if !enabled {
		return &egressProxyConfig{Enabled: false}, nil
	}

	rawListen := c.Get("egress_proxy.listen")
	if rawListen == nil {
		return nil, fmt.Errorf("egress_proxy.listen is required when egress_proxy.enabled is true")
	}
	listenStr, ok := rawListen.(string)
	if !ok {
		return nil, fmt.Errorf("egress_proxy.listen must be a string, got %T", rawListen)
	}
	listen, err := parseEgressProxyListen(listenStr, ownOverlayIPs)
	if err != nil {
		return nil, err
	}

	pol, err := parseEgressProxyPolicy(c)
	if err != nil {
		return nil, err
	}

	return &egressProxyConfig{
		Enabled: true,
		Listen:  listen,
		Policy:  pol,
	}, nil
}

// parseEgressProxyListen validates that raw is a valid literal IP:port whose IP
// is strictly one of this node's own overlay VPN IPs.
func parseEgressProxyListen(raw string, ownOverlayIPs []netip.Addr) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", fmt.Errorf("egress_proxy.listen must not be empty")
	}
	host, portStr, err := net.SplitHostPort(raw)
	if err != nil {
		return "", fmt.Errorf("egress_proxy.listen %q is not host:port: %w", raw, err)
	}
	if host == "" {
		return "", fmt.Errorf("egress_proxy.listen %q must specify an explicit overlay VPN IP, not a wildcard", raw)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port <= 0 || port > 65535 {
		return "", fmt.Errorf("egress_proxy.listen %q has invalid port %q (must be 1..65535)", raw, portStr)
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return "", fmt.Errorf("egress_proxy.listen %q host must be a literal overlay IP address: %w", raw, err)
	}
	if addr.Zone() != "" {
		return "", fmt.Errorf("egress_proxy.listen %q must not contain an IPv6 zone", raw)
	}
	if addr.Is4In6() {
		return "", fmt.Errorf("egress_proxy.listen %q must not use an IPv4-mapped IPv6 address", raw)
	}
	if addr.IsUnspecified() {
		return "", fmt.Errorf("egress_proxy.listen %q must bind to an overlay VPN IP, not wildcard %s", raw, addr)
	}

	allowed := make([]string, 0, len(ownOverlayIPs))
	matched := false
	for _, own := range ownOverlayIPs {
		if !own.IsValid() {
			continue
		}
		u := own.Unmap()
		allowed = append(allowed, u.String())
		if addr == u {
			matched = true
		}
	}
	if !matched {
		return "", fmt.Errorf("egress_proxy.listen %q must bind strictly to one of this node's own overlay VPN IPs [%s]", raw, strings.Join(allowed, ", "))
	}

	return net.JoinHostPort(addr.String(), strconv.Itoa(port)), nil
}

// parseEgressProxyPolicy parses and validates all reloadable egress_proxy settings.
func parseEgressProxyPolicy(c *config.C) (*egressProxyPolicy, error) {
	p := &egressProxyPolicy{
		allowSocks5:      true,
		allowHTTPConnect: true,
		maxConns:         defaultEgressProxyMaxConns,
		dialTimeout:      defaultEgressProxyDialTimeout,
		idleTimeout:      defaultEgressProxyIdleTimeout,
	}

	var err error
	if p.allowSocks5, err = parseExitNatBool(c, "egress_proxy.allow_socks5", true); err != nil {
		return nil, err
	}
	if p.allowHTTPConnect, err = parseExitNatBool(c, "egress_proxy.allow_http_connect", true); err != nil {
		return nil, err
	}
	if !p.allowSocks5 && !p.allowHTTPConnect {
		return nil, fmt.Errorf("egress_proxy: at least one of allow_socks5 or allow_http_connect must be true")
	}
	if p.mark, err = parseExitNatNonNegInt(c, "egress_proxy.mark", 0, 0); err != nil {
		return nil, err
	}
	if p.maxConns, err = parseExitNatPosInt(c, "egress_proxy.max_conns", defaultEgressProxyMaxConns); err != nil {
		return nil, err
	}
	if p.dialTimeout, err = parseExitNatDuration(c, "egress_proxy.dial_timeout", defaultEgressProxyDialTimeout); err != nil {
		return nil, err
	}
	if p.idleTimeout, err = parseExitNatDuration(c, "egress_proxy.idle_timeout", defaultEgressProxyIdleTimeout); err != nil {
		return nil, err
	}
	if err = parseEgressProxyCIDRs(c, p); err != nil {
		return nil, err
	}
	return p, nil
}

func parseEgressProxyCIDRs(c *config.C, p *egressProxyPolicy) error {
	allowCIDRs, err := c.GetStringSliceStrict("egress_proxy.allow_cidrs")
	if err != nil {
		return err
	}
	if len(allowCIDRs) > 0 {
		tbl, _, err := parseExitNatAllowTable("egress_proxy.allow_cidrs", allowCIDRs)
		if err != nil {
			return err
		}
		p.hasAllowList = true
		p.allowTable = tbl
	}

	// Distinguish omitted deny_cidrs (apply safe RFC1918/CGNAT/link-local/ULA defaults)
	// from an explicit empty list deny_cidrs: [] (only unconditional denies apply).
	if !c.IsSet("egress_proxy.deny_cidrs") {
		p.denyTable = exitNatDefaultDenyTable
		return nil
	}
	denyCIDRs, err := c.GetStringSliceStrict("egress_proxy.deny_cidrs")
	if err != nil {
		return err
	}
	tbl, err := parseExitNatPrefixTable("egress_proxy.deny_cidrs", denyCIDRs)
	if err != nil {
		return err
	}
	p.denyTable = tbl
	return nil
}
