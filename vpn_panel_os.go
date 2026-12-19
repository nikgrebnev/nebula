package nebula

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"time"
)

// errNoPhysicalGateway indicates that the host temporarily has no usable IPv4
// default gateway on a physical interface (for example, Ethernet unplugged
// while Wi-Fi DHCP is still acquiring). Callers must stay fail-closed and
// retry automatically once a physical gateway appears.
var errNoPhysicalGateway = errors.New("physical IPv4 default gateway temporarily unavailable")

const externalIPTimeout = 4 * time.Second

var defaultExternalIPEndpoints = []string{
	"https://api.ipify.org",
	"https://ifconfig.me/ip",
	"https://icanhazip.com",
}

// vpnOSCapabilities advertises which OS-level features the host platform supports.
type vpnOSCapabilities struct {
	Supported           bool `json:"supported"`
	KillswitchSupported bool `json:"killswitchSupported"`
	DNSSupported        bool `json:"dnsSupported"`
	RouteSupported      bool `json:"routeSupported"`
}

// vpnOSApplyRequest describes the desired host-level routing, firewall, and DNS state.
type vpnOSApplyRequest struct {
	TunDev           string
	DefaultViaTunnel bool
	Killswitch       bool
	BlockIPv6        bool
	ManageDNS        bool
	DNSServers       []netip.Addr
	BypassCIDRs      []netip.Prefix
	UnderlayPeers    []netip.Prefix
	SplitTunnelCIDRs []netip.Prefix
	SplitDirectCIDRs []netip.Prefix
}

// vpnOSStatus reports live host-level routing, PF killswitch, and DNS status.
type vpnOSStatus struct {
	Supported           bool     `json:"supported"`
	KillswitchSupported bool     `json:"killswitchSupported"`
	DNSSupported        bool     `json:"dnsSupported"`
	ActiveGW            string   `json:"activeGW,omitempty"`
	ActiveIface         string   `json:"activeIface,omitempty"`
	ActiveService       string   `json:"activeService,omitempty"`
	KillswitchActive    bool     `json:"killswitchActive"`
	IPv6Blocked         bool     `json:"ipv6Blocked"`
	DNSActive           bool     `json:"dnsActive"`
	AppliedDNS          []string `json:"appliedDNS"`
	LastError           string   `json:"lastError,omitempty"`
}

// vpnExternalIPResult is returned by POST /api/external-ip.
type vpnExternalIPResult struct {
	IP        string `json:"ip,omitempty"`
	ElapsedMs int64  `json:"elapsedMs"`
	Error     string `json:"error,omitempty"`
}

// vpnOSDriver abstracts platform-specific host routes, killswitch firewall, and DNS.
type vpnOSDriver interface {
	Capabilities() vpnOSCapabilities
	Recover() error
	Apply(req vpnOSApplyRequest) error
	Restore() error
	Status() vpnOSStatus
	ProbePhysicalGateway() (gw string, iface string, ok bool)
	CheckExternalIP(ctx context.Context) vpnExternalIPResult
}

func (req vpnOSApplyRequest) isEmpty() bool {
	return !req.DefaultViaTunnel &&
		!req.Killswitch &&
		!req.BlockIPv6 &&
		!req.ManageDNS &&
		len(req.SplitTunnelCIDRs) == 0 &&
		len(req.SplitDirectCIDRs) == 0
}

func (req vpnOSApplyRequest) clone() vpnOSApplyRequest {
	req.DNSServers = slices.Clone(req.DNSServers)
	req.BypassCIDRs = slices.Clone(req.BypassCIDRs)
	req.UnderlayPeers = slices.Clone(req.UnderlayPeers)
	req.SplitTunnelCIDRs = slices.Clone(req.SplitTunnelCIDRs)
	req.SplitDirectCIDRs = slices.Clone(req.SplitDirectCIDRs)
	return req
}

// checkExternalIP queries endpoints sequentially until one returns a valid IP address.
// Uses a short-lived Transport with keep-alives disabled so probes leave zero idle goroutines.
func checkExternalIP(ctx context.Context, endpoints []string) vpnExternalIPResult {
	start := time.Now()
	if len(endpoints) == 0 {
		endpoints = defaultExternalIPEndpoints
	}
	probeCtx, cancel := context.WithTimeout(ctx, externalIPTimeout)
	defer cancel()

	tr := &http.Transport{DisableKeepAlives: true}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr}

	var lastErr string
	for _, endpoint := range endpoints {
		ip, err := queryExternalIPEndpoint(probeCtx, client, endpoint)
		if err == nil {
			return vpnExternalIPResult{
				IP:        ip.String(),
				ElapsedMs: time.Since(start).Milliseconds(),
			}
		}
		lastErr = err.Error()
		if probeCtx.Err() != nil {
			break
		}
	}
	if lastErr == "" {
		lastErr = "no external IP endpoints responded"
	}
	return vpnExternalIPResult{
		ElapsedMs: time.Since(start).Milliseconds(),
		Error:     lastErr,
	}
}

func queryExternalIPEndpoint(ctx context.Context, client *http.Client, endpoint string) (netip.Addr, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return netip.Addr{}, err
	}
	req.Header.Set("User-Agent", "nebula-vpn-panel")
	resp, err := client.Do(req)
	if err != nil {
		return netip.Addr{}, err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 128))
	if err != nil {
		return netip.Addr{}, err
	}
	ip, err := netip.ParseAddr(strings.TrimSpace(string(body)))
	if err != nil {
		return netip.Addr{}, err
	}
	return ip.Unmap(), nil
}
