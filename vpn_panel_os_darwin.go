//go:build darwin

package nebula

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
)

const (
	darwinPFConfName  = "pf.conf"
	darwinPFTokenName = "pf.token"
	darwinStateName   = "os_state.json"
)

type darwinPersistedState struct {
	OrigGW         string   `json:"origGW,omitempty"`
	OrigIface      string   `json:"origIface,omitempty"`
	OrigService    string   `json:"origService,omitempty"`
	SavedDNS       []string `json:"savedDNS,omitempty"`
	SavedDNSEmpty  bool     `json:"savedDNSEmpty,omitempty"`
	DNSModified    bool     `json:"dnsModified,omitempty"`
	AppliedDNS     []string `json:"appliedDNS,omitempty"`
	UnderlayRoutes []string `json:"underlayRoutes,omitempty"`
	TunnelRoutes   []string `json:"tunnelRoutes,omitempty"`
	DefaultRoutes  bool     `json:"defaultRoutes,omitempty"`
	TunDev         string   `json:"tunDev,omitempty"`
	PFActive       bool     `json:"pfActive,omitempty"`
	KillswitchOn   bool     `json:"killswitchOn,omitempty"`
	IPv6Blocked    bool     `json:"ipv6Blocked,omitempty"`
}

type darwinVpnOSDriver struct {
	l        *slog.Logger
	stateDir string
	runCmd   func(name string, args ...string) (string, error)
	isRoot   func() bool

	mu             sync.Mutex
	active         bool
	hasLastApplied bool
	lastAppliedReq vpnOSApplyRequest
	state          darwinPersistedState
	lastError      string
}

func newVpnOSDriver(l *slog.Logger, stateDir string) vpnOSDriver {
	if l == nil {
		l = slog.Default()
	}
	if stateDir == "" {
		stateDir = defaultVpnPanelStateDir
	}
	return &darwinVpnOSDriver{
		l:        l,
		stateDir: stateDir,
		runCmd:   execDarwinCmd,
		isRoot:   func() bool { return os.Geteuid() == 0 },
	}
}

func execDarwinCmd(name string, args ...string) (string, error) {
	out, err := exec.Command(name, args...).CombinedOutput()
	return string(out), err
}

func (d *darwinVpnOSDriver) Capabilities() vpnOSCapabilities {
	return vpnOSCapabilities{
		Supported:           true,
		KillswitchSupported: true,
		DNSSupported:        true,
		RouteSupported:      true,
	}
}

func (d *darwinVpnOSDriver) pfConfPath() string  { return filepath.Join(d.stateDir, darwinPFConfName) }
func (d *darwinVpnOSDriver) pfTokenPath() string { return filepath.Join(d.stateDir, darwinPFTokenName) }
func (d *darwinVpnOSDriver) statePath() string   { return filepath.Join(d.stateDir, darwinStateName) }

// Recover inspects stateDir for leftover artifacts from an unclean shutdown and
// cleanly releases any saved PF token, routes, and DNS changes.
func (d *darwinVpnOSDriver) Recover() error {
	d.mu.Lock()
	defer d.mu.Unlock()

	hasState := fileExists(d.statePath())
	hasToken := fileExists(d.pfTokenPath())
	if !hasState && !hasToken {
		return nil
	}
	if !d.isRoot() {
		return errors.New("macOS vpn_panel recovery requires root privileges (run via sudo)")
	}
	d.l.Warn("Recovering leftover macOS vpn_panel OS state from previous run", "stateDir", d.stateDir)

	var saved darwinPersistedState
	if hasState {
		if raw, err := os.ReadFile(d.statePath()); err == nil {
			_ = json.Unmarshal(raw, &saved)
		}
	}
	d.state = saved
	d.active = true
	return d.restoreLocked()
}

func (d *darwinVpnOSDriver) Apply(req vpnOSApplyRequest) error {
	d.mu.Lock()
	defer d.mu.Unlock()

	if req.isEmpty() {
		return d.restoreLocked()
	}
	if !d.isRoot() {
		err := errors.New("macOS routing, PF killswitch, and DNS changes require root privileges (run Nebula via sudo or LaunchDaemon)")
		d.lastError = err.Error()
		return err
	}
	if err := validateApplyTunDev(req); err != nil {
		d.lastError = err.Error()
		return err
	}

	wasActive := d.active
	hadToken := readDarwinPFToken(d.pfTokenPath()) != ""
	if !d.active {
		d.adoptPersistedStateLocked()
	}
	if err := d.refreshUnderlayLocked(req.TunDev); err != nil {
		d.lastError = err.Error()
		return err
	}
	if err := d.ensureStateDir(); err != nil {
		d.lastError = err.Error()
		return err
	}

	if err := d.applySequenceLocked(req); err != nil {
		d.lastError = err.Error()
		keepFailClosed := hadToken || d.state.KillswitchOn
		if wasActive {
			d.rollbackToLastAppliedLocked()
		} else if !keepFailClosed {
			_ = d.restoreLocked()
		}
		return err
	}

	d.active = true
	d.hasLastApplied = true
	d.lastAppliedReq = req.clone()
	d.lastError = ""
	return d.persistStateLocked()
}

// adoptPersistedStateLocked loads os_state.json left by a prior Always-On run so
// saved DNS servers, active routes, and PF killswitch state are preserved on restart.
func (d *darwinVpnOSDriver) adoptPersistedStateLocked() {
	raw, err := os.ReadFile(d.statePath())
	if err != nil {
		return
	}
	var saved darwinPersistedState
	if err := json.Unmarshal(raw, &saved); err == nil {
		d.state = saved
	}
}

func validateApplyTunDev(req vpnOSApplyRequest) error {
	needTun := req.DefaultViaTunnel || len(req.SplitTunnelCIDRs) > 0 || req.Killswitch || req.BlockIPv6
	if needTun && !isSafeInterfaceName(req.TunDev) {
		return fmt.Errorf("invalid tunnel device name %q", req.TunDev)
	}
	return nil
}

// rollbackToLastAppliedLocked restores the last known-good request after a
// mid-sequence failure while active, preventing host kernel and UI split-brain.
func (d *darwinVpnOSDriver) rollbackToLastAppliedLocked() {
	if d.hasLastApplied && !d.lastAppliedReq.isEmpty() {
		if err := d.applySequenceLocked(d.lastAppliedReq); err == nil {
			_ = d.persistStateLocked()
			return
		} else {
			d.l.Warn("Failed to re-apply previous macOS vpn_panel state; restoring host defaults", "error", err)
		}
	}
	_ = d.restoreLocked()
}

func (d *darwinVpnOSDriver) applySequenceLocked(req vpnOSApplyRequest) error {
	if err := validateApplyTunDev(req); err != nil {
		return err
	}
	origGW, err := netip.ParseAddr(d.state.OrigGW)
	if err != nil {
		return fmt.Errorf("invalid saved physical gateway %q: %w", d.state.OrigGW, err)
	}
	d.state.TunDev = req.TunDev

	// 1. Activate or update PF killswitch FIRST (fail-closed zero-leak order).
	if err := d.applyPFLocked(req, origGW); err != nil {
		return err
	}

	// 2. Install underlay routes (bypass + Nebula peers + split-direct) via physical GW.
	underlayTargets := mergeIPv4Prefixes(req.BypassCIDRs, req.UnderlayPeers, req.SplitDirectCIDRs)
	if err := d.reconcileUnderlayRoutesLocked(underlayTargets, origGW); err != nil {
		return err
	}

	// Persist state before touching split-default routes or DNS so crashes recover cleanly.
	if err := d.persistStateLocked(); err != nil {
		return err
	}

	// 3. Reconcile split-default and split-tunnel routes via TUN interface.
	if err := d.reconcileTunnelRoutesLocked(req); err != nil {
		return err
	}

	// 4. Reconcile system DNS servers.
	if err := d.reconcileDNSLocked(req); err != nil {
		return err
	}
	return nil
}

func (d *darwinVpnOSDriver) refreshUnderlayLocked(tunDev string) error {
	out, err := d.runCmd("route", "-n", "get", "default")
	if err != nil {
		if d.state.OrigGW != "" {
			d.l.Warn("Could not refresh macOS default gateway; keeping existing gateway",
				"gw", d.state.OrigGW, "error", err)
			return nil
		}
		return fmt.Errorf("detect default gateway: %w (%s)", err, strings.TrimSpace(out))
	}
	gw, iface := parseDarwinRouteGetDefault(out)
	if !gw.IsValid() || !gw.Is4() || iface == "" || iface == tunDev {
		if d.state.OrigGW != "" {
			d.l.Warn("Physical IPv4 default gateway temporarily unavailable; keeping existing gateway",
				"gw", d.state.OrigGW, "gotGW", gw, "gotIface", iface)
			return nil
		}
		return fmt.Errorf("cannot determine physical IPv4 default gateway (got gw=%q iface=%q)", gw, iface)
	}
	svc := d.state.OrigService
	if iface != d.state.OrigIface {
		if d.state.DNSModified && d.state.OrigService != "" {
			// Restore DNS on the previous network service before switching interfaces so a
			// failed networksetup lookup for the new interface never orphans old DNS.
			d.restoreDNSLocked()
		}
		svc = ""
		if svcOut, err := d.runCmd("networksetup", "-listnetworkserviceorder"); err == nil {
			svc = parseDarwinServiceForIface(svcOut, iface)
		}
	} else if svc == "" {
		if svcOut, err := d.runCmd("networksetup", "-listnetworkserviceorder"); err == nil {
			svc = parseDarwinServiceForIface(svcOut, iface)
		}
	}
	d.state.OrigGW = gw.String()
	d.state.OrigIface = iface
	d.state.OrigService = svc
	return nil
}

func (d *darwinVpnOSDriver) applyPFLocked(req vpnOSApplyRequest, origGW netip.Addr) error {
	if !req.Killswitch && !req.BlockIPv6 {
		if d.state.PFActive || fileExists(d.pfTokenPath()) {
			d.disablePFLocked()
		}
		return nil
	}

	bypassAll := mergeIPv4Prefixes(req.BypassCIDRs, req.SplitDirectCIDRs, nil)
	conf, err := generateDarwinPFConf(vpnPFConfig{
		TunDev:      req.TunDev,
		Killswitch:  req.Killswitch,
		BlockIPv6:   req.BlockIPv6,
		UnderlayGW:  origGW,
		BypassCIDRs: bypassAll,
		PeerCIDRs:   req.UnderlayPeers,
	})
	if err != nil {
		return fmt.Errorf("generate PF rules: %w", err)
	}
	if err := os.WriteFile(d.pfConfPath(), []byte(conf), 0o600); err != nil {
		return fmt.Errorf("write PF config: %w", err)
	}
	if out, err := d.runCmd("pfctl", "-n", "-f", d.pfConfPath()); err != nil {
		return fmt.Errorf("validate PF config: %w (%s)", err, strings.TrimSpace(out))
	}

	hasToken := readDarwinPFToken(d.pfTokenPath()) != ""
	alreadyEnabled := hasToken && d.isPFEnabledLocked()
	wasKillswitchActive := d.state.KillswitchOn || (!d.active && alreadyEnabled)

	if alreadyEnabled {
		// Atomic in-place rule swap preserving the existing PF reference token
		// (zero-gap fail-closed across Always-On restarts and network changes).
		if out, err := d.runCmd("pfctl", "-f", d.pfConfPath()); err != nil {
			return fmt.Errorf("reload PF rules: %w (%s)", err, strings.TrimSpace(out))
		}
	} else {
		out, err := d.runCmd("pfctl", "-E", "-f", d.pfConfPath())
		if err != nil {
			return fmt.Errorf("enable PF killswitch: %w (%s)", err, strings.TrimSpace(out))
		}
		token := parseDarwinPFToken(out)
		if token == "" {
			_, _ = d.runCmd("pfctl", "-f", "/etc/pf.conf")
			return fmt.Errorf("enable PF killswitch: pfctl -E did not return a reference token (%s)", strings.TrimSpace(out))
		}
		if err := os.WriteFile(d.pfTokenPath(), []byte(token+"\n"), 0o600); err != nil {
			_, _ = d.runCmd("pfctl", "-f", "/etc/pf.conf")
			_, _ = d.runCmd("pfctl", "-X", token)
			return fmt.Errorf("write PF token: %w", err)
		}
	}
	// Only flush PF states when PF/killswitch was not already active so live
	// underlay/Always-On rule reloads never sever active VPN TCP sessions.
	if req.Killswitch && (!alreadyEnabled || !wasKillswitchActive) {
		_, _ = d.runCmd("pfctl", "-F", "states")
	}
	d.state.PFActive = true
	d.state.KillswitchOn = req.Killswitch
	d.state.IPv6Blocked = req.BlockIPv6
	return nil
}

func (d *darwinVpnOSDriver) isPFEnabledLocked() bool {
	out, err := d.runCmd("pfctl", "-s", "info")
	if err != nil {
		return false
	}
	return strings.Contains(out, "Status: Enabled")
}

func readDarwinPFToken(path string) string {
	raw, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(raw))
}

func (d *darwinVpnOSDriver) disablePFLocked() {
	_, _ = d.runCmd("pfctl", "-f", "/etc/pf.conf")
	if raw, err := os.ReadFile(d.pfTokenPath()); err == nil {
		if token := strings.TrimSpace(string(raw)); token != "" {
			_, _ = d.runCmd("pfctl", "-X", token)
		}
	}
	_ = os.Remove(d.pfTokenPath())
	_ = os.Remove(d.pfConfPath())
	d.state.PFActive = false
	d.state.KillswitchOn = false
	d.state.IPv6Blocked = false
}

func (d *darwinVpnOSDriver) reconcileUnderlayRoutesLocked(desired []netip.Prefix, gw netip.Addr) error {
	directLinks := d.queryDirectLinkNets()
	wantSet := make(map[string]struct{}, len(desired))
	for _, p := range desired {
		if isPrefixCoveredByDirectLinks(directLinks, p) {
			continue
		}
		wantSet[p.String()] = struct{}{}
	}
	kept := make([]string, 0, len(d.state.UnderlayRoutes))
	for _, old := range d.state.UnderlayRoutes {
		if _, keep := wantSet[old]; !keep {
			_, _ = d.runCmd("route", "-n", "delete", "-net", old)
		} else {
			kept = append(kept, old)
		}
	}
	d.state.UnderlayRoutes = kept

	gwStr := gw.String()
	for _, p := range desired {
		if isPrefixCoveredByDirectLinks(directLinks, p) {
			continue
		}
		cidr := p.String()
		_, _ = d.runCmd("route", "-n", "delete", "-net", cidr)
		d.state.UnderlayRoutes = removeRouteEntry(d.state.UnderlayRoutes, cidr)
		if out, err := d.runCmd("route", "-n", "add", "-net", cidr, gwStr); err != nil {
			return fmt.Errorf("add underlay route %s via %s: %w (%s)", cidr, gwStr, err, strings.TrimSpace(out))
		}
		d.state.UnderlayRoutes = append(d.state.UnderlayRoutes, cidr)
	}
	return nil
}

func (d *darwinVpnOSDriver) reconcileTunnelRoutesLocked(req vpnOSApplyRequest) error {
	needTun := req.DefaultViaTunnel || len(req.SplitTunnelCIDRs) > 0
	if needTun {
		if out, err := d.runCmd("ifconfig", req.TunDev); err != nil {
			return fmt.Errorf("tunnel interface %s is not up: %w (%s)", req.TunDev, err, strings.TrimSpace(out))
		}
	}
	if req.DefaultViaTunnel {
		for _, half := range []string{"0.0.0.0/1", "128.0.0.0/1"} {
			_, _ = d.runCmd("route", "-n", "delete", "-net", half)
			if out, err := d.runCmd("route", "-n", "add", "-net", half, "-interface", req.TunDev); err != nil {
				return fmt.Errorf("add split-default route %s via %s: %w (%s)", half, req.TunDev, err, strings.TrimSpace(out))
			}
			d.state.DefaultRoutes = true
		}
	} else if d.state.DefaultRoutes {
		d.deleteDefaultTunnelRoutesLocked()
	}

	desired := normalizeIPv4Prefixes(req.SplitTunnelCIDRs, netip.Addr{})
	wantSet := make(map[string]struct{}, len(desired))
	for _, p := range desired {
		wantSet[p.String()] = struct{}{}
	}
	kept := make([]string, 0, len(d.state.TunnelRoutes))
	for _, old := range d.state.TunnelRoutes {
		if _, keep := wantSet[old]; !keep {
			_, _ = d.runCmd("route", "-n", "delete", "-net", old)
		} else {
			kept = append(kept, old)
		}
	}
	d.state.TunnelRoutes = kept

	for _, p := range desired {
		cidr := p.String()
		_, _ = d.runCmd("route", "-n", "delete", "-net", cidr)
		d.state.TunnelRoutes = removeRouteEntry(d.state.TunnelRoutes, cidr)
		if out, err := d.runCmd("route", "-n", "add", "-net", cidr, "-interface", req.TunDev); err != nil {
			return fmt.Errorf("add split-tunnel route %s via %s: %w (%s)", cidr, req.TunDev, err, strings.TrimSpace(out))
		}
		d.state.TunnelRoutes = append(d.state.TunnelRoutes, cidr)
	}
	return nil
}

func removeRouteEntry(routes []string, target string) []string {
	return slices.DeleteFunc(routes, func(s string) bool { return s == target })
}

func (d *darwinVpnOSDriver) deleteDefaultTunnelRoutesLocked() {
	_, _ = d.runCmd("route", "-n", "delete", "-net", "0.0.0.0/1")
	_, _ = d.runCmd("route", "-n", "delete", "-net", "128.0.0.0/1")
	d.state.DefaultRoutes = false
}

func (d *darwinVpnOSDriver) reconcileDNSLocked(req vpnOSApplyRequest) error {
	if !req.ManageDNS || len(req.DNSServers) == 0 {
		if d.state.DNSModified {
			d.restoreDNSLocked()
		}
		return nil
	}
	svc := d.state.OrigService
	if svc == "" {
		return errors.New("cannot manage DNS: macOS network service for physical interface could not be detected")
	}
	if !d.state.DNSModified {
		out, err := d.runCmd("networksetup", "-getdnsservers", svc)
		if err != nil {
			return fmt.Errorf("read current DNS servers on %q: %w (%s)", svc, err, strings.TrimSpace(out))
		}
		saved, isEmpty, err := parseDarwinDNSOutput(out)
		if err != nil {
			return fmt.Errorf("parse current DNS servers on %q: %w", svc, err)
		}
		d.state.SavedDNS = saved
		d.state.SavedDNSEmpty = isEmpty
	}
	args := make([]string, 0, 2+len(req.DNSServers))
	args = append(args, "-setdnsservers", svc)
	applied := make([]string, len(req.DNSServers))
	for i, ip := range req.DNSServers {
		s := ip.String()
		args = append(args, s)
		applied[i] = s
	}
	if out, err := d.runCmd("networksetup", args...); err != nil {
		return fmt.Errorf("set DNS servers on %q: %w (%s)", svc, err, strings.TrimSpace(out))
	}
	d.flushDarwinDNS()
	d.state.DNSModified = true
	d.state.AppliedDNS = applied
	return nil
}

func (d *darwinVpnOSDriver) restoreDNSLocked() {
	svc := d.state.OrigService
	if svc != "" && d.state.DNSModified {
		if d.state.SavedDNSEmpty || len(d.state.SavedDNS) == 0 {
			_, _ = d.runCmd("networksetup", "-setdnsservers", svc, "empty")
		} else {
			args := append([]string{"-setdnsservers", svc}, d.state.SavedDNS...)
			_, _ = d.runCmd("networksetup", args...)
		}
		d.flushDarwinDNS()
	}
	d.state.DNSModified = false
	d.state.AppliedDNS = nil
}

func (d *darwinVpnOSDriver) flushDarwinDNS() {
	_, _ = d.runCmd("dscacheutil", "-flushcache")
	_, _ = d.runCmd("killall", "-HUP", "mDNSResponder")
}

func (d *darwinVpnOSDriver) Restore() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.restoreLocked()
}

func (d *darwinVpnOSDriver) restoreLocked() error {
	if !d.active && !fileExists(d.statePath()) && !fileExists(d.pfTokenPath()) {
		return nil
	}
	d.deleteDefaultTunnelRoutesLocked()
	for _, cidr := range d.state.TunnelRoutes {
		_, _ = d.runCmd("route", "-n", "delete", "-net", cidr)
	}
	directLinks := d.queryDirectLinkNets()
	for _, cidr := range d.state.UnderlayRoutes {
		if p, err := netip.ParsePrefix(cidr); err == nil && isPrefixCoveredByDirectLinks(directLinks, p.Masked()) {
			continue
		}
		_, _ = d.runCmd("route", "-n", "delete", "-net", cidr)
	}
	d.restoreDNSLocked()
	d.disablePFLocked()
	_ = os.Remove(d.statePath())

	d.active = false
	d.hasLastApplied = false
	d.lastAppliedReq = vpnOSApplyRequest{}
	d.state = darwinPersistedState{}
	return nil
}

func (d *darwinVpnOSDriver) Status() vpnOSStatus {
	d.mu.Lock()
	st := vpnOSStatus{
		Supported:           true,
		KillswitchSupported: true,
		DNSSupported:        true,
		ActiveGW:            d.state.OrigGW,
		ActiveIface:         d.state.OrigIface,
		ActiveService:       d.state.OrigService,
		KillswitchActive:    d.state.KillswitchOn,
		IPv6Blocked:         d.state.IPv6Blocked,
		DNSActive:           d.state.DNSModified,
		AppliedDNS:          slices.Clone(d.state.AppliedDNS),
		LastError:           d.lastError,
	}
	active := d.active
	d.mu.Unlock()

	if st.AppliedDNS == nil {
		st.AppliedDNS = []string{}
	}
	if !active && st.ActiveGW == "" {
		if out, err := d.runCmd("route", "-n", "get", "default"); err == nil {
			gw, iface := parseDarwinRouteGetDefault(out)
			if gw.IsValid() {
				st.ActiveGW = gw.String()
			}
			st.ActiveIface = iface
			if iface != "" {
				if svcOut, err := d.runCmd("networksetup", "-listnetworkserviceorder"); err == nil {
					st.ActiveService = parseDarwinServiceForIface(svcOut, iface)
				}
			}
		}
	}
	return st
}

func (d *darwinVpnOSDriver) CheckExternalIP(ctx context.Context) vpnExternalIPResult {
	return checkExternalIP(ctx, defaultExternalIPEndpoints)
}

func (d *darwinVpnOSDriver) ensureStateDir() error {
	if err := os.MkdirAll(d.stateDir, 0o700); err != nil {
		return fmt.Errorf("create state_dir %q: %w", d.stateDir, err)
	}
	return os.Chmod(d.stateDir, 0o700)
}

func (d *darwinVpnOSDriver) persistStateLocked() error {
	raw, err := json.MarshalIndent(d.state, "", "  ")
	if err != nil {
		return err
	}
	tmp := d.statePath() + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, d.statePath())
}

func (d *darwinVpnOSDriver) queryDirectLinkNets() []netip.Prefix {
	out, err := d.runCmd("netstat", "-rn", "-f", "inet")
	if err != nil {
		return nil
	}
	return parseDarwinDirectLinkNets(out)
}

func mergeIPv4Prefixes(a, b, c []netip.Prefix) []netip.Prefix {
	all := make([]netip.Prefix, 0, len(a)+len(b)+len(c))
	all = append(all, a...)
	all = append(all, b...)
	all = append(all, c...)
	return normalizeIPv4Prefixes(all, netip.Addr{})
}

func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}
