package nebula

import (
	"fmt"
	"math"
	"net/netip"
	"strconv"
	"time"

	"github.com/gaissmai/bart"
	"github.com/slackhq/nebula/config"
)

const (
	defaultExitNatMaxTCPConns    = 4096
	defaultExitNatMaxUDPSessions = 4096
	defaultExitNatTCPDialTimeout = 10 * time.Second
	defaultExitNatTCPIdleTimeout = 5 * time.Minute
	defaultExitNatUDPIdleTimeout = 2 * time.Minute

	exitNatMinIPv4MTU = 576
	exitNatMinIPv6MTU = 1280
)

// defaultExitNatDenyCIDRs blocks private and link-local ranges behind the exit
// node by default so enabling exit_nat does not expose the host's LAN unless
// the operator explicitly sets exit_nat.deny_cidrs: [].
var defaultExitNatDenyCIDRs = []string{
	"10.0.0.0/8",
	"172.16.0.0/12",
	"192.168.0.0/16",
	"169.254.0.0/16",
	"100.64.0.0/10",
	"fc00::/7",
	"fe80::/10",
}

var (
	exitNatLoopbackTable    = mustBuildPrefixTable([]string{"127.0.0.0/8", "::1/128"})
	exitNatAlwaysDenyTable  = mustBuildPrefixTable([]string{"0.0.0.0/8", "::/128", "224.0.0.0/4", "ff00::/8", "255.255.255.255/32"})
	exitNatDefaultDenyTable = mustBuildPrefixTable(defaultExitNatDenyCIDRs)
)

// exitNatPolicy holds the reloadable runtime policy for userspace exit NAT.
// Instances are immutable once constructed and swapped via atomic.Pointer so
// the packet path never takes a lock.
type exitNatPolicy struct {
	mtu               int
	mark              int
	hasAllowList      bool
	allowHasDefault   bool
	allowTable        *bart.Lite
	denyTable         *bart.Lite
	isolatedDenyTable *bart.Lite
	maxTCPConns       int
	maxUDPSessions    int
	tcpDialTimeout    time.Duration
	tcpIdleTimeout    time.Duration
	udpIdleTimeout    time.Duration
	icmpEnabled       bool
}

// statusExitNatClient reports per-client live exit_nat stats for /status.json.
type statusExitNatClient struct {
	IP        string `json:"ip"`
	Name      string `json:"name"`
	Kind      string `json:"kind"`
	RxBytes   int64  `json:"rxBytes"`
	TxBytes   int64  `json:"txBytes"`
	RxPackets int64  `json:"rxPackets"`
	TxPackets int64  `json:"txPackets"`
	TCPActive int64  `json:"tcpActive"`
	UDPActive int64  `json:"udpActive"`
	LastSeen  int64  `json:"lastSeen"`
}

// statusExitNat reports live exit_nat state and counters for /status.json.
type statusExitNat struct {
	Enabled       bool                  `json:"enabled"`
	MTU           int                   `json:"mtu"`
	TCPActive     int64                 `json:"tcpActive"`
	UDPActive     int64                 `json:"udpActive"`
	RxPackets     int64                 `json:"rxPackets"`
	TxPackets     int64                 `json:"txPackets"`
	RxBytes       int64                 `json:"rxBytes"`
	TxBytes       int64                 `json:"txBytes"`
	DroppedDenied int64                 `json:"droppedDenied"`
	DroppedMTU    int64                 `json:"droppedMtu"`
	TCPRejected   int64                 `json:"tcpRejected"`
	TCPDialErrors int64                 `json:"tcpDialErrors"`
	UDPRejected   int64                 `json:"udpRejected"`
	Clients       []statusExitNatClient `json:"clients,omitempty"`
}

func mustBuildPrefixTable(cidrs []string) *bart.Lite {
	tbl, err := parseExitNatPrefixTable("builtin", cidrs)
	if err != nil {
		panic(err)
	}
	return tbl
}

func parseExitNatPrefixTable(field string, cidrs []string) (*bart.Lite, error) {
	tbl, _, err := parseExitNatAllowTable(field, cidrs)
	return tbl, err
}

func parseExitNatAllowTable(field string, cidrs []string) (*bart.Lite, bool, error) {
	tbl := new(bart.Lite)
	hasDefault := false
	for i, raw := range cidrs {
		p, err := netip.ParsePrefix(raw)
		if err != nil {
			return nil, false, fmt.Errorf("%s[%d] %q: %w", field, i, raw, err)
		}
		if p.Addr().Is4In6() {
			return nil, false, fmt.Errorf("%s[%d] %q: IPv4-mapped IPv6 prefix is not allowed; use IPv4 CIDR", field, i, raw)
		}
		masked := p.Masked()
		if masked.Bits() == 0 {
			hasDefault = true
		}
		tbl.Insert(masked)
	}
	return tbl, hasDefault, nil
}

// parseExitNatPolicy parses and validates all reloadable exit_nat settings.
func parseExitNatPolicy(c *config.C) (*exitNatPolicy, error) {
	p := &exitNatPolicy{
		maxTCPConns:    defaultExitNatMaxTCPConns,
		maxUDPSessions: defaultExitNatMaxUDPSessions,
		tcpDialTimeout: defaultExitNatTCPDialTimeout,
		tcpIdleTimeout: defaultExitNatTCPIdleTimeout,
		udpIdleTimeout: defaultExitNatUDPIdleTimeout,
		icmpEnabled:    true,
	}

	var err error
	if p.mtu, err = parseExitNatNonNegInt(c, "exit_nat.mtu", 0, 10); err != nil {
		return nil, err
	}
	if p.mark, err = parseExitNatNonNegInt(c, "exit_nat.mark", 0, 0); err != nil {
		return nil, err
	}
	if p.maxTCPConns, err = parseExitNatPosInt(c, "exit_nat.max_tcp_conns", defaultExitNatMaxTCPConns); err != nil {
		return nil, err
	}
	if p.maxUDPSessions, err = parseExitNatPosInt(c, "exit_nat.max_udp_sessions", defaultExitNatMaxUDPSessions); err != nil {
		return nil, err
	}
	if p.tcpDialTimeout, err = parseExitNatDuration(c, "exit_nat.tcp_dial_timeout", defaultExitNatTCPDialTimeout); err != nil {
		return nil, err
	}
	if p.tcpIdleTimeout, err = parseExitNatDuration(c, "exit_nat.tcp_idle_timeout", defaultExitNatTCPIdleTimeout); err != nil {
		return nil, err
	}
	if p.udpIdleTimeout, err = parseExitNatDuration(c, "exit_nat.udp_idle_timeout", defaultExitNatUDPIdleTimeout); err != nil {
		return nil, err
	}
	if p.icmpEnabled, err = parseExitNatBool(c, "exit_nat.icmp_enabled", true); err != nil {
		return nil, err
	}
	if err = parseExitNatCIDRs(c, p); err != nil {
		return nil, err
	}
	return p, nil
}

func parseExitNatCIDRs(c *config.C, p *exitNatPolicy) error {
	allowCIDRs, err := c.GetStringSliceStrict("exit_nat.allow_cidrs")
	if err != nil {
		return err
	}
	if len(allowCIDRs) > 0 {
		tbl, hasDef, err := parseExitNatAllowTable("exit_nat.allow_cidrs", allowCIDRs)
		if err != nil {
			return err
		}
		p.hasAllowList = true
		p.allowHasDefault = hasDef
		p.allowTable = tbl
	}

	isolatedDenyCIDRs, err := c.GetStringSliceStrict("exit_nat.isolated_deny_cidrs")
	if err != nil {
		return err
	}
	if len(isolatedDenyCIDRs) > 0 {
		tbl, err := parseExitNatPrefixTable("exit_nat.isolated_deny_cidrs", isolatedDenyCIDRs)
		if err != nil {
			return err
		}
		p.isolatedDenyTable = tbl
	}

	// Distinguish omitted deny_cidrs (apply safe RFC1918 defaults) from an
	// explicit empty list deny_cidrs: [] (allow RFC1918 LAN targets).
	if !c.IsSet("exit_nat.deny_cidrs") {
		p.denyTable = exitNatDefaultDenyTable
		return nil
	}
	denyCIDRs, err := c.GetStringSliceStrict("exit_nat.deny_cidrs")
	if err != nil {
		return err
	}
	tbl, err := parseExitNatPrefixTable("exit_nat.deny_cidrs", denyCIDRs)
	if err != nil {
		return err
	}
	p.denyTable = tbl
	return nil
}

func parseExitNatNonNegInt(c *config.C, key string, def, base int) (int, error) {
	raw := c.Get(key)
	if raw == nil {
		return def, nil
	}
	n, err := parseExitNatIntValue(raw, base)
	if err != nil {
		return 0, fmt.Errorf("%s: %w", key, err)
	}
	return n, nil
}

func parseExitNatPosInt(c *config.C, key string, def int) (int, error) {
	n, err := parseExitNatNonNegInt(c, key, def, 10)
	if err != nil {
		return 0, err
	}
	if n <= 0 {
		return 0, fmt.Errorf("%s must be > 0, got %d", key, n)
	}
	return n, nil
}

func parseExitNatIntValue(v any, base int) (int, error) {
	var n int64
	switch t := v.(type) {
	case int:
		n = int64(t)
	case int64:
		n = t
	case uint64:
		if t > math.MaxInt32 {
			return 0, fmt.Errorf("%d is out of range", t)
		}
		n = int64(t)
	case string:
		var err error
		if n, err = strconv.ParseInt(t, base, 32); err != nil {
			return 0, err
		}
	default:
		return 0, fmt.Errorf("expected integer, got %T", v)
	}
	if n < 0 || n > math.MaxInt32 {
		return 0, fmt.Errorf("%d is out of range", n)
	}
	return int(n), nil
}

func parseExitNatDuration(c *config.C, key string, def time.Duration) (time.Duration, error) {
	raw := c.Get(key)
	if raw == nil {
		return def, nil
	}
	s, ok := raw.(string)
	if !ok {
		return 0, fmt.Errorf("%s must be a duration string, got %T", key, raw)
	}
	d, err := time.ParseDuration(s)
	if err != nil {
		return 0, fmt.Errorf("%s: %w", key, err)
	}
	if d <= 0 {
		return 0, fmt.Errorf("%s must be > 0, got %s", key, d)
	}
	return d, nil
}

func parseExitNatBool(c *config.C, key string, def bool) (bool, error) {
	raw := c.Get(key)
	if raw == nil {
		return def, nil
	}
	if b, ok := config.AsBool(raw); ok {
		return b, nil
	}
	if s, ok := raw.(string); ok {
		if b, err := strconv.ParseBool(s); err == nil {
			return b, nil
		}
	}
	return false, fmt.Errorf("%s must be a boolean, got %v", key, raw)
}
