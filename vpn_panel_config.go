package nebula

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/slackhq/nebula/config"
)

const (
	defaultVpnPanelListen   = "127.0.0.1:4288"
	defaultVpnPanelStateDir = "/var/run/nebula-vpn-panel"
)

var (
	defaultVpnPanelDNS         = []string{"1.1.1.1", "8.8.8.8"}
	defaultVpnPanelBypassCIDRs = []string{"192.168.0.0/24", "172.20.0.0/16"}
)

// vpnPanelConfig holds the parsed vpn_panel YAML stanza.
// Enabled, Listen, and StateDir are startup-only; AlwaysOn, DNS, and BypassCIDRs are reloadable.
type vpnPanelConfig struct {
	Enabled     bool
	AlwaysOn    bool
	Listen      string
	StateDir    string
	DNS         []netip.Addr
	BypassCIDRs []netip.Prefix
}

func defaultVpnPanelConfig() vpnPanelConfig {
	dns := make([]netip.Addr, len(defaultVpnPanelDNS))
	for i, s := range defaultVpnPanelDNS {
		dns[i] = netip.MustParseAddr(s)
	}
	bypass := make([]netip.Prefix, len(defaultVpnPanelBypassCIDRs))
	for i, s := range defaultVpnPanelBypassCIDRs {
		bypass[i] = netip.MustParsePrefix(s)
	}
	return vpnPanelConfig{
		Enabled:     false,
		AlwaysOn:    false,
		Listen:      defaultVpnPanelListen,
		StateDir:    defaultVpnPanelStateDir,
		DNS:         dns,
		BypassCIDRs: bypass,
	}
}

// parseVpnPanelConfig parses and validates the top-level vpn_panel stanza.
// Loopback binding is enforced at both startup and -test whenever configured.
func parseVpnPanelConfig(c *config.C) (vpnPanelConfig, error) {
	cfg := defaultVpnPanelConfig()
	if !c.IsSet("vpn_panel") {
		return cfg, nil
	}
	var err error
	if cfg.Enabled, err = parseExitNatBool(c, "vpn_panel.enabled", false); err != nil {
		return cfg, err
	}
	if cfg.AlwaysOn, err = parseExitNatBool(c, "vpn_panel.always_on", false); err != nil {
		return cfg, err
	}
	cfg.Listen = strings.TrimSpace(c.GetString("vpn_panel.listen", defaultVpnPanelListen))
	if err = validateLoopbackListen(cfg.Listen); err != nil {
		return cfg, err
	}
	if c.IsSet("vpn_panel.state_dir") {
		dir := strings.TrimSpace(c.GetString("vpn_panel.state_dir", ""))
		if dir == "" {
			return cfg, errors.New("vpn_panel.state_dir must not be empty")
		}
		cfg.StateDir = dir
	}
	if cfg.DNS, err = parseVpnPanelDNS(c); err != nil {
		return cfg, err
	}
	if cfg.BypassCIDRs, err = parseVpnPanelBypassCIDRs(c); err != nil {
		return cfg, err
	}
	return cfg, nil
}

func parseVpnPanelDNS(c *config.C) ([]netip.Addr, error) {
	if !c.IsSet("vpn_panel.dns") {
		return defaultVpnPanelConfig().DNS, nil
	}
	raw, err := c.GetStringSliceStrict("vpn_panel.dns")
	if err != nil {
		return nil, err
	}
	return parseDNSAddrStrings("vpn_panel.dns", raw)
}

func parseDNSAddrStrings(field string, raw []string) ([]netip.Addr, error) {
	out := make([]netip.Addr, 0, len(raw))
	seen := make(map[netip.Addr]struct{}, len(raw))
	for i, s := range raw {
		ip, err := netip.ParseAddr(strings.TrimSpace(s))
		if err != nil || !ip.IsValid() || ip.IsUnspecified() {
			return nil, fmt.Errorf("%s[%d] %q: invalid DNS IP address", field, i, s)
		}
		ip = ip.Unmap()
		if _, dup := seen[ip]; dup {
			continue
		}
		seen[ip] = struct{}{}
		out = append(out, ip)
	}
	return out, nil
}

func parseVpnPanelBypassCIDRs(c *config.C) ([]netip.Prefix, error) {
	if !c.IsSet("vpn_panel.bypass_cidrs") {
		return defaultVpnPanelConfig().BypassCIDRs, nil
	}
	raw, err := c.GetStringSliceStrict("vpn_panel.bypass_cidrs")
	if err != nil {
		return nil, err
	}
	return parseBypassPrefixStrings("vpn_panel.bypass_cidrs", raw)
}

func parseBypassPrefixStrings(field string, raw []string) ([]netip.Prefix, error) {
	out := make([]netip.Prefix, 0, len(raw))
	seen := make(map[netip.Prefix]struct{}, len(raw))
	for i, s := range raw {
		p, err := netip.ParsePrefix(strings.TrimSpace(s))
		if err != nil {
			return nil, fmt.Errorf("%s[%d] %q: %w", field, i, s, err)
		}
		if p.Addr().Is4In6() {
			return nil, fmt.Errorf("%s[%d] %q: IPv4-mapped IPv6 prefix is not allowed; use IPv4 CIDR", field, i, s)
		}
		if p.Bits() == 0 {
			return nil, fmt.Errorf("%s[%d] %q: default /0 prefix is not allowed in bypass_cidrs", field, i, s)
		}
		p = p.Masked()
		if _, dup := seen[p]; dup {
			continue
		}
		seen[p] = struct{}{}
		out = append(out, p)
	}
	return out, nil
}

// validateLoopbackListen enforces that vpn_panel.listen binds exclusively to a
// loopback interface (127.0.0.0/8, ::1, or localhost resolving only to loopback).
func validateLoopbackListen(addr string) error {
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("vpn_panel.listen %q must be host:port: %w", addr, err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 0 || port > 65535 {
		return fmt.Errorf("vpn_panel.listen %q has invalid port %q", addr, portStr)
	}
	if host == "" {
		return fmt.Errorf("vpn_panel.listen %q must specify an explicit loopback host (refusing wildcard bind)", addr)
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		if !ip.Unmap().IsLoopback() {
			return fmt.Errorf("vpn_panel.listen %q must be loopback-only (refusing %s)", addr, ip)
		}
		return nil
	}
	if !strings.EqualFold(host, "localhost") {
		return fmt.Errorf("vpn_panel.listen host %q must be loopback (127.0.0.1, ::1, or localhost)", host)
	}
	return validateLocalhostResolution(host)
}

func validateLocalhostResolution(host string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil || len(ips) == 0 {
		return fmt.Errorf("vpn_panel.listen could not resolve %q to loopback: %w", host, err)
	}
	for _, ip := range ips {
		if !ip.Unmap().IsLoopback() {
			return fmt.Errorf("vpn_panel.listen %q resolved to non-loopback address %s", host, ip)
		}
	}
	return nil
}

// isLoopbackHostHeader guards against DNS rebinding by requiring the HTTP Host
// header to be a literal loopback IP or localhost (and matching boundPort if known).
func isLoopbackHostHeader(hostHeader, boundPort string) bool {
	if hostHeader == "" || strings.ContainsAny(hostHeader, " \t\r\n/@") {
		return false
	}
	host, port, ok := splitHostHeader(hostHeader)
	if !ok {
		return false
	}
	if boundPort != "" && port != boundPort {
		return false
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip, err := netip.ParseAddr(host)
	return err == nil && ip.Unmap().IsLoopback()
}

func splitHostHeader(raw string) (host, port string, ok bool) {
	if strings.HasPrefix(raw, "[") {
		if strings.HasSuffix(raw, "]") {
			return raw[1 : len(raw)-1], "", true
		}
		h, p, err := net.SplitHostPort(raw)
		if err != nil || !isNumericPort(p) {
			return "", "", false
		}
		return h, p, true
	}
	if strings.Contains(raw, ":") {
		h, p, err := net.SplitHostPort(raw)
		if err != nil || !isNumericPort(p) {
			return "", "", false
		}
		return h, p, true
	}
	return raw, "", true
}

func isNumericPort(p string) bool {
	n, err := strconv.Atoi(p)
	return err == nil && n > 0 && n <= 65535
}

// checkOriginMatchesHost validates an HTTP Origin header against the request Host
// to block cross-origin state mutations from arbitrary web pages.
func checkOriginMatchesHost(origin, reqHost string) bool {
	if origin == "" {
		return true
	}
	u, err := url.Parse(origin)
	if err != nil || u.Host == "" {
		return false
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return false
	}
	return strings.EqualFold(u.Host, reqHost) && isLoopbackHostHeader(u.Host, "")
}

func generateCSRFToken() (string, error) {
	var buf [32]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return "", fmt.Errorf("generate vpn_panel CSRF token: %w", err)
	}
	return hex.EncodeToString(buf[:]), nil
}
