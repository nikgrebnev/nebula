package nebula

import (
	"context"
	"flag"
	"fmt"
	"io"
	"net/netip"
	"strings"
	"time"

	"github.com/slackhq/nebula/commands"
)

type vpnOnFlags struct {
	fl           *flag.FlagSet
	Exit         string
	Exits        string
	Killswitch   bool
	AlwaysOn     bool
	IPv6Block    bool
	ManageDNS    bool
	DNSServers   string
	Bypass       string
	AutoFailover bool
	AutoFailback bool
}

type vpnOffFlags struct {
	ClearSplit bool
}

type vpnSplitAddFlags struct {
	CIDR    string
	Via     string
	Direct  bool
	Comment string
}

func attachVpnCommands(reg *commands.Registry, f *Interface) {
	reg.Register(&commands.Command{
		Name:             commands.VpnStatus,
		ShortDescription: "Prints VPN control panel and exit client status",
		Run: func(fs any, a []string) (commands.Result, error) {
			return runVpnStatus(f, a)
		},
		Text: commands.Typed(textVpnStatus),
	})

	reg.Register(commands.Flagged(&commands.Command{
		Name:             commands.VpnOn,
		ShortDescription: "Enables VPN default exit routing and optional host protection",
		Help:             "Only explicitly passed flags overwrite existing vpn_panel settings; default exit routing is always enabled.",
	}, defineVpnOnFlags, func(s *vpnOnFlags, a []string) (commands.Result, error) {
		return runVpnOn(f, s, a)
	}))

	reg.Register(commands.Flagged(&commands.Command{
		Name:             commands.VpnOff,
		ShortDescription: "Disables VPN default exit routing and host protection",
		Help:             "Clears default VPN exit, killswitch, always-on, IPv6 block, and managed DNS while preserving split routes unless -clear-split is set.",
	}, func(fl *flag.FlagSet, s *vpnOffFlags) {
		fl.BoolVar(&s.ClearSplit, "clear-split", false, "Also clear configured split routes")
	}, func(s *vpnOffFlags, a []string) (commands.Result, error) {
		return runVpnOff(f, s, a)
	}))

	reg.Register(&commands.Command{
		Name:             commands.VpnExit,
		ShortDescription: "Switches the active exit node immediately",
		Help:             "Usage: vpn-exit <vpn_ip>. Switches active exit in userspace without disturbing host routes, PF killswitch, or DNS.",
		Run: func(fs any, a []string) (commands.Result, error) {
			return runVpnExit(f, a)
		},
	})

	reg.Register(commands.Flagged(&commands.Command{
		Name:             commands.VpnSplitAdd,
		ShortDescription: "Adds or updates a split-routing CIDR rule",
		Help:             "Upserts a split route by normalized CIDR and applies immediately to exit_client, host OS routes, and desired.json.",
	}, defineVpnSplitAddFlags, func(s *vpnSplitAddFlags, a []string) (commands.Result, error) {
		return runVpnSplitAdd(f, s, a)
	}))

	reg.Register(&commands.Command{
		Name:             commands.VpnSplitDel,
		ShortDescription: "Deletes a split-routing CIDR rule",
		Help:             "Usage: vpn-split-del <cidr>. Removes the matching CIDR from split routes and updates host OS routes.",
		Run: func(fs any, a []string) (commands.Result, error) {
			return runVpnSplitDel(f, a)
		},
	})

	reg.Register(&commands.Command{
		Name:             commands.VpnExternalIP,
		ShortDescription: "Checks current external egress IP address",
		Run: func(fs any, a []string) (commands.Result, error) {
			return runVpnExternalIP(f, a)
		},
		Text: commands.Typed(textVpnExternalIP),
	})
}

func defineVpnOnFlags(fl *flag.FlagSet, s *vpnOnFlags) {
	s.fl = fl
	fl.StringVar(&s.Exit, "exit", "", "Active exit VPN IP")
	fl.StringVar(&s.Exits, "exits", "", "Comma-separated Active-Standby exit VPN IP priority list")
	fl.BoolVar(&s.Killswitch, "killswitch", false, "Enable fail-closed PF killswitch")
	fl.BoolVar(&s.AlwaysOn, "always-on", false, "Persist desired state and keep killswitch across restarts")
	fl.BoolVar(&s.IPv6Block, "ipv6-block", false, "Block outbound IPv6 traffic")
	fl.BoolVar(&s.ManageDNS, "dns", false, "Manage host DNS servers while VPN is active")
	fl.StringVar(&s.DNSServers, "dns-servers", "", "Comma-separated DNS server IPs")
	fl.StringVar(&s.Bypass, "bypass", "", "Comma-separated bypass CIDRs")
	fl.BoolVar(&s.AutoFailover, "auto-failover", false, "Enable automatic exit failover")
	fl.BoolVar(&s.AutoFailback, "auto-failback", false, "Enable automatic failback to higher-priority exits")
}

func defineVpnSplitAddFlags(fl *flag.FlagSet, s *vpnSplitAddFlags) {
	fl.StringVar(&s.CIDR, "cidr", "", "Destination CIDR to match (required)")
	fl.StringVar(&s.Via, "via", "", "Exit node VPN IP for matching destinations")
	fl.BoolVar(&s.Direct, "direct", false, "Bypass VPN and route directly via physical gateway")
	fl.StringVar(&s.Comment, "comment", "", "Optional description for the split route")
}

func runVpnStatus(f *Interface, a []string) (commands.Result, error) {
	if len(a) > 0 {
		return commands.Failed("vpn-status takes no arguments"), nil
	}
	if f != nil && f.vpnPanel != nil {
		return commands.Value(f.vpnPanel.State()), nil
	}
	return commands.Value(buildMinimalVpnState(f)), nil
}

func buildMinimalVpnState(f *Interface) vpnPanelState {
	st := vpnPanelState{
		Uplinks:            []statusUplink{},
		Lighthouses:        []ControlLighthouse{},
		OSStatus:           vpnOSStatus{AppliedDNS: []string{}},
		ExitClient:         vpnPanelExitClient{Exits: []string{}, AvailableExits: []ExitNodeView{}},
		DNSServers:         []string{},
		BypassCIDRs:        []string{},
		SplitRoutes:        []ExitSplitRoute{},
		DirectPeers:        []vpnPanelPeerView{},
		RelayedPeers:       []vpnPanelPeerView{},
		DirectBypassRoutes: []vpnPanelBypassRoute{},
	}
	if f == nil {
		return st
	}
	if len(f.myVpnAddrs) > 0 {
		st.Self = f.myVpnAddrs[0].String()
	}
	if f.inside != nil {
		st.TunDev = f.inside.Name()
	}
	if f.exitClient != nil {
		snap := f.exitClient.Snapshot(time.Now())
		st.ExitClient = panelExitClientOf(snap)
		st.SplitRoutes = nonNilSplitRoutes(snap.SplitRoutes)
	}
	if f.exitNat != nil {
		st.LocalExitNat = f.exitNat.Status()
	}
	return st
}

func runVpnOn(f *Interface, s *vpnOnFlags, a []string) (commands.Result, error) {
	if len(a) > 0 {
		return commands.Failed("vpn-on takes flags only; unexpected argument %q", a[0]), nil
	}
	if f == nil {
		return commands.Failed("interface is unavailable"), nil
	}
	req, hasOSFlags := buildVpnOnRequest(s)
	if f.vpnPanel != nil {
		st, err := f.vpnPanel.ApplyUpdate(req)
		if err != nil {
			return commands.Failed("%s", err), nil
		}
		return commands.Did("VPN enabled (active exit: %s, killswitch: %s, always-on: %s, ipv6-block: %s, dns: %s)",
			noneOr(st.ExitClient.ActiveExit), onOff(st.Killswitch), onOff(st.AlwaysOn), onOff(st.BlockIPv6), onOff(st.ManageDNS)), nil
	}
	if hasOSFlags {
		return commands.Failed("vpn_panel is not enabled; OS protection flags require vpn_panel"), nil
	}
	if f.exitClient == nil {
		return commands.Failed("exit_client is unavailable"), nil
	}
	upd, err := buildExitClientUpdate(req)
	if err != nil {
		return commands.Failed("%s", err), nil
	}
	prev := f.exitClient.Snapshot(time.Now())
	if err := f.exitClient.Configure(upd); err != nil {
		return commands.Failed("%s", err), nil
	}
	cur := f.exitClient.Snapshot(time.Now())
	if cur.DefaultEnabled && !cur.ActiveExit.IsValid() {
		_ = f.exitClient.Configure(rollbackUpdateFromSnapshot(prev))
		return commands.Failed("cannot enable VPN without at least one exit node"), nil
	}
	return commands.Did("VPN enabled (active exit: %s)", cur.ActiveExit.String()), nil
}

func buildVpnOnRequest(s *vpnOnFlags) (vpnPanelUpdateRequest, bool) {
	on := true
	req := vpnPanelUpdateRequest{DefaultEnabled: &on}
	hasOSFlags := false
	if s.fl == nil {
		return req, false
	}
	s.fl.Visit(func(fl *flag.Flag) {
		switch fl.Name {
		case "exit":
			v := strings.TrimSpace(s.Exit)
			req.ActiveExit = &v
		case "exits":
			list := splitCommaList(s.Exits)
			req.Exits = &list
		case "killswitch":
			v := s.Killswitch
			req.Killswitch = &v
			hasOSFlags = true
		case "always-on":
			v := s.AlwaysOn
			req.AlwaysOn = &v
			hasOSFlags = true
		case "ipv6-block":
			v := s.IPv6Block
			req.BlockIPv6 = &v
			hasOSFlags = true
		case "dns":
			v := s.ManageDNS
			req.ManageDNS = &v
			hasOSFlags = true
		case "dns-servers":
			list := splitCommaList(s.DNSServers)
			req.DNSServers = &list
			hasOSFlags = true
		case "bypass":
			list := splitCommaList(s.Bypass)
			req.BypassCIDRs = &list
			hasOSFlags = true
		case "auto-failover":
			v := s.AutoFailover
			req.AutoFailover = &v
		case "auto-failback":
			v := s.AutoFailback
			req.AutoFailback = &v
		}
	})
	return req, hasOSFlags
}

func runVpnOff(f *Interface, s *vpnOffFlags, a []string) (commands.Result, error) {
	if len(a) > 0 {
		return commands.Failed("vpn-off takes no positional arguments"), nil
	}
	if f == nil {
		return commands.Failed("interface is unavailable"), nil
	}
	if f.vpnPanel != nil {
		st, err := f.vpnPanel.DisableVpn(s.ClearSplit)
		if err != nil {
			return commands.Failed("%s", err), nil
		}
		if s.ClearSplit {
			return commands.Did("VPN disabled (split routes cleared)"), nil
		}
		return commands.Did("VPN disabled (split routes preserved: %d)", len(st.SplitRoutes)), nil
	}
	if f.exitClient == nil {
		return commands.Failed("exit_client is unavailable"), nil
	}
	off := false
	upd := ExitClientUpdate{DefaultEnabled: &off}
	if s.ClearSplit {
		empty := []ExitSplitRoute{}
		upd.SplitRoutes = &empty
	}
	if err := f.exitClient.Configure(upd); err != nil {
		return commands.Failed("%s", err), nil
	}
	if s.ClearSplit {
		return commands.Did("VPN disabled (split routes cleared)"), nil
	}
	return commands.Did("VPN disabled (split routes preserved: %d)", len(f.exitClient.Snapshot(time.Now()).SplitRoutes)), nil
}

func runVpnExit(f *Interface, a []string) (commands.Result, error) {
	if len(a) == 0 {
		return commands.Failed("No exit VPN IP was provided"), nil
	}
	if len(a) > 1 {
		return commands.Failed("expected a single exit VPN IP"), nil
	}
	ip, err := netip.ParseAddr(strings.TrimSpace(a[0]))
	if err != nil {
		return commands.Failed("invalid exit IP %q: %s", a[0], err), nil
	}
	if f == nil {
		return commands.Failed("interface is unavailable"), nil
	}
	if f.vpnPanel != nil {
		if _, err := f.vpnPanel.SelectExit(ip); err != nil {
			return commands.Failed("%s", err), nil
		}
		return commands.Did("Active exit switched to %s", ip.Unmap()), nil
	}
	if f.exitClient == nil {
		return commands.Failed("exit_client is unavailable"), nil
	}
	if err := f.exitClient.SelectActiveExit(ip); err != nil {
		return commands.Failed("%s", err), nil
	}
	return commands.Did("Active exit switched to %s", ip.Unmap()), nil
}

func runVpnSplitAdd(f *Interface, s *vpnSplitAddFlags, a []string) (commands.Result, error) {
	if len(a) > 0 {
		return commands.Failed("vpn-split-add takes flags only; use -cidr <cidr>"), nil
	}
	if strings.TrimSpace(s.CIDR) == "" {
		return commands.Failed("-cidr is required"), nil
	}
	parsed, err := parseSplitRouteInputs([]vpnPanelSplitRouteInput{{
		CIDR:    s.CIDR,
		Via:     s.Via,
		Direct:  s.Direct,
		Comment: s.Comment,
	}})
	if err != nil {
		return commands.Failed("%s", err), nil
	}
	rule := parsed[0]
	if f == nil {
		return commands.Failed("interface is unavailable"), nil
	}
	var updated bool
	if f.vpnPanel != nil {
		_, updated, err = f.vpnPanel.UpsertSplitRoute(rule)
		if err != nil {
			return commands.Failed("%s", err), nil
		}
	} else {
		if f.exitClient == nil {
			return commands.Failed("exit_client is unavailable"), nil
		}
		var routes []ExitSplitRoute
		routes, updated = upsertSplitRouteList(f.exitClient.Snapshot(time.Now()).SplitRoutes, rule)
		if err := f.exitClient.Configure(ExitClientUpdate{SplitRoutes: &routes}); err != nil {
			return commands.Failed("%s", err), nil
		}
	}
	verb := "added"
	if updated {
		verb = "updated"
	}
	return commands.Did("Split route %s %s (%s)", rule.CIDR, verb, formatSplitTarget(rule)), nil
}

func runVpnSplitDel(f *Interface, a []string) (commands.Result, error) {
	if len(a) == 0 {
		return commands.Failed("No CIDR was provided"), nil
	}
	if len(a) > 1 {
		return commands.Failed("expected a single CIDR argument"), nil
	}
	pfx, err := netip.ParsePrefix(strings.TrimSpace(a[0]))
	if err != nil {
		return commands.Failed("invalid CIDR %q: %s", a[0], err), nil
	}
	norm := pfx.Masked()
	if f == nil {
		return commands.Failed("interface is unavailable"), nil
	}
	if f.vpnPanel != nil {
		if _, err := f.vpnPanel.DeleteSplitRoute(norm); err != nil {
			return commands.Failed("%s", err), nil
		}
		return commands.Did("Split route %s deleted", norm), nil
	}
	if f.exitClient == nil {
		return commands.Failed("exit_client is unavailable"), nil
	}
	routes, found := deleteSplitRouteList(f.exitClient.Snapshot(time.Now()).SplitRoutes, norm)
	if !found {
		return commands.Failed("split route %s not found", norm), nil
	}
	if err := f.exitClient.Configure(ExitClientUpdate{SplitRoutes: &routes}); err != nil {
		return commands.Failed("%s", err), nil
	}
	return commands.Did("Split route %s deleted", norm), nil
}

func runVpnExternalIP(f *Interface, a []string) (commands.Result, error) {
	if len(a) > 0 {
		return commands.Failed("vpn-external-ip takes no arguments"), nil
	}
	ctx := context.Background()
	var res vpnExternalIPResult
	if f != nil && f.vpnPanel != nil {
		res = f.vpnPanel.CheckExternalIP(ctx)
	} else {
		probeCtx, cancel := context.WithTimeout(ctx, externalIPTimeout)
		defer cancel()
		res = checkExternalIP(probeCtx, defaultExternalIPEndpoints)
	}
	if res.Error != "" {
		return commands.Failed("external IP check failed (%dms): %s", res.ElapsedMs, res.Error), nil
	}
	return commands.Value(res), nil
}

func textVpnExternalIP(res vpnExternalIPResult, w io.Writer) error {
	if res.Error != "" {
		_, err := fmt.Fprintf(w, "Error: %s (%dms)\n", res.Error, res.ElapsedMs)
		return err
	}
	_, err := fmt.Fprintf(w, "External IP: %s (%dms)\n", res.IP, res.ElapsedMs)
	return err
}

func textVpnStatus(st vpnPanelState, w io.Writer) error {
	vpnState := "OFF"
	if st.ExitClient.DefaultEnabled {
		vpnState = "ON"
	}
	lines := []string{
		fmt.Sprintf("VPN: %s", vpnState),
		fmt.Sprintf("Active Exit: %s", noneOr(st.ExitClient.ActiveExit)),
		fmt.Sprintf("Exits: %s (auto-failover=%s, auto-failback=%s)",
			joinOrNone(st.ExitClient.Exits), onOff(st.ExitClient.AutoFailover), onOff(st.ExitClient.AutoFailback)),
	}
	if st.ExitClient.LastSwitchReason != "" {
		lines = append(lines, fmt.Sprintf("Last Switch: %s (%s)", st.ExitClient.LastSwitchReason, st.ExitClient.LastSwitchAt))
	}
	lines = append(lines,
		fmt.Sprintf("Protection: killswitch=%s always-on=%s ipv6-block=%s dns=%s",
			onOff(st.Killswitch), onOff(st.AlwaysOn), onOff(st.BlockIPv6), onOff(st.ManageDNS)),
		fmt.Sprintf("DNS Servers: %s", joinOrNone(st.DNSServers)),
	)
	if st.OSStatus.DNSActive {
		lines = append(lines, fmt.Sprintf("Applied DNS: %s", joinOrNone(st.OSStatus.AppliedDNS)))
	}
	lines = append(lines, formatVpnOSLine(st))
	if len(st.BypassCIDRs) > 0 {
		lines = append(lines, fmt.Sprintf("Bypass CIDRs: %s", strings.Join(st.BypassCIDRs, ", ")))
	}
	lines = append(lines, formatVpnSplitLines(st.SplitRoutes)...)
	if st.LocalExitNat != nil {
		en := st.LocalExitNat
		lines = append(lines, fmt.Sprintf("Local Exit NAT: enabled=%v mtu=%d tcp=%d udp=%d rx=%d tx=%d denied=%d",
			en.Enabled, en.MTU, en.TCPActive, en.UDPActive, en.RxPackets, en.TxPackets, en.DroppedDenied))
	}
	lines = append(lines, formatAvailableExitsLines(st.ExitClient.AvailableExits)...)
	_, err := io.WriteString(w, strings.Join(lines, "\n")+"\n")
	return err
}

func formatVpnOSLine(st vpnPanelState) string {
	osSt := st.OSStatus
	if !osSt.Supported {
		return fmt.Sprintf("Physical GW: %s (iface=%s, tun=%s, os-driver=unsupported)",
			noneOr(osSt.ActiveGW), noneOr(osSt.ActiveIface), noneOr(st.TunDev))
	}
	line := fmt.Sprintf("Physical GW: %s (iface=%s, service=%s, tun=%s, pf-ks=%s, pf-v6=%s)",
		noneOr(osSt.ActiveGW), noneOr(osSt.ActiveIface), noneOr(osSt.ActiveService), noneOr(st.TunDev),
		onOff(osSt.KillswitchActive), onOff(osSt.IPv6Blocked))
	if osSt.LastError != "" {
		line += fmt.Sprintf(" [last-error: %s]", osSt.LastError)
	}
	return line
}

func formatVpnSplitLines(routes []ExitSplitRoute) []string {
	if len(routes) == 0 {
		return []string{"Split Routes: (none)"}
	}
	out := make([]string, 0, len(routes)+1)
	out = append(out, "Split Routes:")
	for _, r := range routes {
		entry := fmt.Sprintf("  - %s -> %s", r.CIDR, formatSplitTarget(r))
		if r.Comment != "" {
			entry += fmt.Sprintf(" (%s)", r.Comment)
		}
		out = append(out, entry)
	}
	return out
}

func formatAvailableExitsLines(exits []ExitNodeView) []string {
	if len(exits) == 0 {
		return []string{"Available Exits: (none)"}
	}
	out := make([]string, 0, len(exits)+1)
	out = append(out, "Available Exits:")
	for _, e := range exits {
		mark := " "
		if e.Active {
			mark = "*"
		}
		path := "relayed"
		if e.Direct {
			path = "direct"
		}
		health := "unhealthy"
		if e.Healthy {
			health = "healthy"
		}
		name := e.Name
		if name == "" {
			name = "-"
		}
		out = append(out, fmt.Sprintf("  %s %s (%s) %s %s rtt=%.1fms loss=%.1f%%",
			mark, e.VPNIP, name, health, path, e.RTTMs, e.LossPct))
	}
	return out
}

func formatSplitTarget(r ExitSplitRoute) string {
	if r.Direct {
		return "direct"
	}
	if r.Via.IsValid() {
		return "via " + r.Via.String()
	}
	return "via active exit"
}

func splitCommaList(raw string) []string {
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if t := strings.TrimSpace(p); t != "" {
			out = append(out, t)
		}
	}
	return out
}

func onOff(b bool) string {
	if b {
		return "on"
	}
	return "off"
}

func noneOr(s string) string {
	if strings.TrimSpace(s) == "" {
		return "(none)"
	}
	return s
}

func joinOrNone(items []string) string {
	if len(items) == 0 {
		return "(none)"
	}
	return strings.Join(items, ", ")
}
