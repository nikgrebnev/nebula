package nebula

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/slackhq/nebula/config"
)

const defaultPhoneVpnTTL = 8760 * time.Hour

// PhoneVpnConfig holds the parsed top-level phone_vpn YAML configuration block.
// Enabled and StateFile are startup-only; AdminGroups, PoolCIDR, DefaultTTL,
// Exits, and issuer/root PEM settings are validated strictly at startup and on reload.
type PhoneVpnConfig struct {
	Enabled       bool
	StateFile     string
	AdminGroups   []string
	IssuerCert    string
	IssuerKey     string
	RootCACert    string
	PeerCACertPEM string
	PoolCIDR      netip.Prefix
	DefaultTTL    time.Duration
	Exits         []netip.Addr
}

func defaultPhoneVpnConfig() PhoneVpnConfig {
	return PhoneVpnConfig{
		Enabled:    false,
		DefaultTTL: defaultPhoneVpnTTL,
	}
}

func (cfg PhoneVpnConfig) clone() PhoneVpnConfig {
	out := cfg
	out.AdminGroups = slices.Clone(cfg.AdminGroups)
	out.Exits = slices.Clone(cfg.Exits)
	return out
}

func (cfg PhoneVpnConfig) adminGroupSet() map[string]struct{} {
	if len(cfg.AdminGroups) == 0 {
		return nil
	}
	set := make(map[string]struct{}, len(cfg.AdminGroups))
	for _, g := range cfg.AdminGroups {
		set[g] = struct{}{}
	}
	return set
}

// parsePhoneVpnConfig parses and strictly validates the optional top-level
// phone_vpn YAML block.
func parsePhoneVpnConfig(c *config.C) (PhoneVpnConfig, error) {
	cfg := defaultPhoneVpnConfig()
	if c == nil || !c.IsSet("phone_vpn") {
		return cfg, nil
	}
	if _, ok := c.Get("phone_vpn").(map[string]any); !ok {
		return cfg, errors.New("phone_vpn must be a map")
	}

	var err error
	if cfg.Enabled, err = parseExitNatBool(c, "phone_vpn.enabled", false); err != nil {
		return cfg, err
	}

	if cfg.StateFile, err = parsePhoneVpnOptionalString(c, "phone_vpn.state_file"); err != nil {
		return cfg, err
	}
	if cfg.IssuerCert, err = parsePhoneVpnOptionalString(c, "phone_vpn.issuer_cert"); err != nil {
		return cfg, err
	}
	if cfg.IssuerKey, err = parsePhoneVpnOptionalString(c, "phone_vpn.issuer_key"); err != nil {
		return cfg, err
	}
	if cfg.RootCACert, err = parsePhoneVpnOptionalString(c, "phone_vpn.root_ca_cert"); err != nil {
		return cfg, err
	}
	if cfg.PeerCACertPEM, err = parsePhoneVpnOptionalString(c, "phone_vpn.peer_ca_cert"); err != nil {
		return cfg, err
	}

	if cfg.AdminGroups, err = parsePhoneVpnAdminGroups(c); err != nil {
		return cfg, err
	}
	if cfg.PoolCIDR, err = parsePhoneVpnPoolCIDR(c); err != nil {
		return cfg, err
	}
	if cfg.DefaultTTL, err = parsePhoneVpnDefaultTTL(c); err != nil {
		return cfg, err
	}
	if cfg.Exits, err = parsePhoneVpnExits(c); err != nil {
		return cfg, err
	}

	return cfg, nil
}

func parsePhoneVpnOptionalString(c *config.C, key string) (string, error) {
	raw := c.Get(key)
	if raw == nil {
		return "", nil
	}
	s, ok := raw.(string)
	if !ok {
		return "", fmt.Errorf("%s must be a string, got %T", key, raw)
	}
	s = strings.TrimSpace(s)
	if s == "" {
		return "", fmt.Errorf("%s must not be empty", key)
	}
	return s, nil
}

func parsePhoneVpnAdminGroups(c *config.C) ([]string, error) {
	raw, err := c.GetStringSliceStrict("phone_vpn.admin_groups")
	if err != nil {
		return nil, err
	}
	if len(raw) == 0 {
		return nil, nil
	}
	out := make([]string, 0, len(raw))
	seen := make(map[string]struct{}, len(raw))
	for i, entry := range raw {
		g := strings.TrimSpace(entry)
		if g == "" {
			return nil, fmt.Errorf("phone_vpn.admin_groups[%d]: group name must not be empty", i)
		}
		if _, dup := seen[g]; dup {
			continue
		}
		seen[g] = struct{}{}
		out = append(out, g)
	}
	return out, nil
}

func parsePhoneVpnPoolCIDR(c *config.C) (netip.Prefix, error) {
	raw := c.Get("phone_vpn.pool_cidr")
	if raw == nil {
		return netip.Prefix{}, nil
	}
	s, ok := raw.(string)
	if !ok {
		return netip.Prefix{}, fmt.Errorf("phone_vpn.pool_cidr must be a CIDR string, got %T", raw)
	}
	s = strings.TrimSpace(s)
	if s == "" {
		return netip.Prefix{}, errors.New("phone_vpn.pool_cidr must not be empty")
	}
	p, err := netip.ParsePrefix(s)
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("phone_vpn.pool_cidr %q: %w", s, err)
	}
	if p.Addr().Is4In6() {
		return netip.Prefix{}, fmt.Errorf("phone_vpn.pool_cidr %q: IPv4-mapped IPv6 prefix is not allowed; use IPv4 CIDR", s)
	}
	if p.Bits() == 0 {
		return netip.Prefix{}, fmt.Errorf("phone_vpn.pool_cidr %q: /0 prefix is not allowed", s)
	}
	if p.Addr().Is4() && p.Bits() > 30 {
		return netip.Prefix{}, fmt.Errorf("phone_vpn.pool_cidr %q: IPv4 pool prefix must be /30 or larger", s)
	}
	if p.Addr().Is6() && p.Bits() > 126 {
		return netip.Prefix{}, fmt.Errorf("phone_vpn.pool_cidr %q: IPv6 pool prefix must be /126 or larger", s)
	}
	return p.Masked(), nil
}

func parsePhoneVpnDefaultTTL(c *config.C) (time.Duration, error) {
	raw := c.Get("phone_vpn.default_ttl")
	if raw == nil {
		return defaultPhoneVpnTTL, nil
	}
	s, ok := raw.(string)
	if !ok {
		return 0, fmt.Errorf("phone_vpn.default_ttl must be a duration string, got %T", raw)
	}
	s = strings.TrimSpace(s)
	if s == "" {
		return 0, errors.New("phone_vpn.default_ttl must not be empty")
	}
	d, err := time.ParseDuration(s)
	if err != nil {
		return 0, fmt.Errorf("phone_vpn.default_ttl %q: %w", s, err)
	}
	if d <= 0 {
		return 0, fmt.Errorf("phone_vpn.default_ttl %q must be positive", s)
	}
	return d, nil
}

func parsePhoneVpnExits(c *config.C) ([]netip.Addr, error) {
	raw, err := c.GetStringSliceStrict("phone_vpn.exits")
	if err != nil {
		return nil, err
	}
	if len(raw) == 0 {
		return nil, nil
	}
	out := make([]netip.Addr, 0, len(raw))
	seen := make(map[netip.Addr]struct{}, len(raw))
	for i, entry := range raw {
		s := strings.TrimSpace(entry)
		ip, err := netip.ParseAddr(s)
		if err != nil || !ip.IsValid() || ip.IsUnspecified() {
			return nil, fmt.Errorf("phone_vpn.exits[%d] %q: invalid exit VPN IP address", i, entry)
		}
		if ip.Is4In6() {
			return nil, fmt.Errorf("phone_vpn.exits[%d] %q: IPv4-mapped IPv6 address is not allowed; use IPv4 address", i, entry)
		}
		if _, dup := seen[ip]; dup {
			continue
		}
		seen[ip] = struct{}{}
		out = append(out, ip)
	}
	return out, nil
}
