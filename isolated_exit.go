package nebula

import (
	"fmt"
	"net/netip"
	"slices"
	"sync/atomic"
	"time"

	"github.com/gaissmai/bart"
	"github.com/slackhq/nebula/config"
)

// isolatedExitPolicy holds the reloadable CIDR sets for isolated exit peers.
// Each prefix table is immutable once built and swapped via atomic.Pointer so
// packet and control-plane hot paths remain lock-free.
type isolatedExitPolicy struct {
	cidrs          atomic.Pointer[bart.Lite]
	allowedTargets atomic.Pointer[bart.Lite]
}

func newIsolatedExitPolicyFromConfig(c *config.C) (*isolatedExitPolicy, error) {
	p := &isolatedExitPolicy{}
	if c == nil {
		return p, nil
	}
	if err := p.reload(c); err != nil {
		return nil, err
	}
	return p, nil
}

func (p *isolatedExitPolicy) store(cidrs, allowed *bart.Lite) {
	// Store allowedTargets before cidrs so newly isolated peers immediately see
	// any explicitly configured bootstrap targets without a transient reject.
	p.allowedTargets.Store(allowed)
	p.cidrs.Store(cidrs)
}

func (p *isolatedExitPolicy) reload(c *config.C) error {
	cidrs, err := parseIsolatedExitCIDRs(c)
	if err != nil {
		return err
	}
	allowed, err := parseIsolatedExitAllowedTargets(c)
	if err != nil {
		return err
	}
	p.store(cidrs, allowed)
	return nil
}

func (p *isolatedExitPolicy) contains(addr netip.Addr) bool {
	if p == nil || !addr.IsValid() {
		return false
	}
	tbl := p.cidrs.Load()
	if tbl == nil {
		return false
	}
	return tbl.Contains(addr.Unmap())
}

func (p *isolatedExitPolicy) containsAny(addrs []netip.Addr) bool {
	if p == nil || len(addrs) == 0 {
		return false
	}
	tbl := p.cidrs.Load()
	if tbl == nil {
		return false
	}
	for _, a := range addrs {
		if a.IsValid() && tbl.Contains(a.Unmap()) {
			return true
		}
	}
	return false
}

func (p *isolatedExitPolicy) hasExplicitAllowedTargets() bool {
	return p != nil && p.allowedTargets.Load() != nil
}

func (p *isolatedExitPolicy) isAllowedTargetConfig(addr netip.Addr) bool {
	if p == nil || !addr.IsValid() {
		return false
	}
	tbl := p.allowedTargets.Load()
	if tbl == nil {
		return false
	}
	return tbl.Contains(addr.Unmap())
}

func parseIsolatedExitCIDRs(c *config.C) (*bart.Lite, error) {
	raw, err := c.GetStringSliceStrict("isolated_exit_cidrs")
	if err != nil {
		return nil, err
	}
	if len(raw) == 0 {
		return nil, nil
	}
	tbl := new(bart.Lite)
	for i, entry := range raw {
		p, err := netip.ParsePrefix(entry)
		if err != nil {
			return nil, fmt.Errorf("isolated_exit_cidrs[%d] %q: %w", i, entry, err)
		}
		if p.Addr().Is4In6() {
			return nil, fmt.Errorf("isolated_exit_cidrs[%d] %q: IPv4-mapped IPv6 prefix is not allowed; use IPv4 CIDR", i, entry)
		}
		tbl.Insert(p.Masked())
	}
	return tbl, nil
}

func parseIsolatedExitAllowedTargets(c *config.C) (*bart.Lite, error) {
	raw, err := c.GetStringSliceStrict("isolated_exit_allowed_targets")
	if err != nil {
		return nil, err
	}
	if len(raw) == 0 {
		return nil, nil
	}
	tbl := new(bart.Lite)
	for i, entry := range raw {
		if p, err := netip.ParsePrefix(entry); err == nil {
			if p.Addr().Is4In6() {
				return nil, fmt.Errorf("isolated_exit_allowed_targets[%d] %q: IPv4-mapped IPv6 prefix is not allowed; use IPv4 CIDR", i, entry)
			}
			tbl.Insert(p.Masked())
			continue
		}
		if addr, err := netip.ParseAddr(entry); err == nil {
			if addr.Is4In6() {
				return nil, fmt.Errorf("isolated_exit_allowed_targets[%d] %q: IPv4-mapped IPv6 address is not allowed; use IPv4 address", i, entry)
			}
			tbl.Insert(netip.PrefixFrom(addr, addr.BitLen()))
			continue
		}
		return nil, fmt.Errorf("isolated_exit_allowed_targets[%d] %q: must be a valid IP address or CIDR prefix", i, entry)
	}
	return tbl, nil
}

func (f *Interface) reloadIsolatedExit(c *config.C, r *config.Reload) {
	if f.isolatedExit == nil {
		return
	}
	if err := f.isolatedExit.reload(c); err != nil {
		if f.l != nil {
			f.l.Error("Failed to reload isolated_exit config", "error", err)
		}
		if r != nil {
			r.Failed()
		}
		return
	}
	if !c.InitialLoad() && (c.HasChanged("isolated_exit_cidrs") || c.HasChanged("isolated_exit_allowed_targets")) {
		if f.l != nil {
			f.l.Info("Reloaded isolated_exit policy")
		}
	}
}

func (f *Interface) incIsolatedDropped() {
	if f != nil && f.metricIsolatedDropped != nil {
		f.metricIsolatedDropped.Inc(1)
	}
}

func (f *Interface) isIsolatedExitAddr(addr netip.Addr) bool {
	if f == nil {
		return false
	}
	return f.isolatedExit.contains(addr)
}

func (f *Interface) isAnyIsolatedExitAddr(addrs []netip.Addr) bool {
	if f == nil {
		return false
	}
	return f.isolatedExit.containsAny(addrs)
}

// isAllowedIsolatedTarget reports whether an isolated exit peer is permitted to
// discover, query, or relay to addr. Allowed targets are lighthouses, live
// exit_nat nodes, this node itself when acting as a lighthouse or exit_nat,
// and any addresses matched by isolated_exit_allowed_targets.
func (f *Interface) isAllowedIsolatedTarget(addr netip.Addr) bool {
	return f.isAllowedIsolatedTargetAt(addr, time.Now())
}

func (f *Interface) isAllowedIsolatedTargetAt(addr netip.Addr, now time.Time) bool {
	if f == nil || !addr.IsValid() {
		return false
	}
	addr = addr.Unmap()

	// An isolated exit peer can never be an allowed target for another isolated peer.
	if f.isIsolatedExitAddr(addr) {
		return false
	}

	if f.lightHouse != nil {
		if f.lightHouse.isKnownLighthouse(addr) {
			return true
		}
		if f.lightHouse.amLighthouse && f.myVpnAddrsTable != nil && f.myVpnAddrsTable.Contains(addr) {
			return true
		}
	}

	if f.exitNat != nil && f.myVpnAddrsTable != nil && f.myVpnAddrsTable.Contains(addr) {
		return true
	}

	if f.isolatedExit.hasExplicitAllowedTargets() {
		return f.isolatedExit.isAllowedTargetConfig(addr)
	}

	if f.lightHouse != nil && f.lightHouse.routeMap().hasExitNatFlagAt(addr, now) {
		return true
	}

	return false
}

func (f *Interface) isAllowedIsolatedSender(from netip.Addr, senderAddrs []netip.Addr) bool {
	if f == nil || !from.IsValid() {
		return false
	}
	if f.isIsolatedExitAddr(from) || f.isAnyIsolatedExitAddr(senderAddrs) {
		return false
	}
	return f.isAllowedIsolatedTarget(from)
}

func (lh *LightHouse) hasExplicitIsolatedAllowedTargets() bool {
	if lh == nil {
		return false
	}
	if ifce, ok := lh.ifce.(*Interface); ok && ifce != nil {
		return ifce.isolatedExit.hasExplicitAllowedTargets()
	}
	return lh.isolatedExit.hasExplicitAllowedTargets()
}

func (lh *LightHouse) isKnownLighthouse(addr netip.Addr) bool {
	if lh == nil || !addr.IsValid() {
		return false
	}
	if lhs := lh.lighthouses.Load(); lhs != nil && slices.Contains(*lhs, addr) {
		return true
	}
	if lh.inSyncWith(addr) {
		return true
	}
	if lh.amLighthouse && lh.myVpnAddrsTable != nil && lh.myVpnAddrsTable.Contains(addr) {
		return true
	}
	return false
}

func (lh *LightHouse) isIsolatedExitAddr(addr netip.Addr) bool {
	if lh == nil {
		return false
	}
	if ifce, ok := lh.ifce.(*Interface); ok && ifce != nil {
		return ifce.isIsolatedExitAddr(addr)
	}
	return lh.isolatedExit.contains(addr)
}

func (lh *LightHouse) isAnyIsolatedExitAddr(addrs []netip.Addr) bool {
	if lh == nil {
		return false
	}
	if ifce, ok := lh.ifce.(*Interface); ok && ifce != nil {
		return ifce.isAnyIsolatedExitAddr(addrs)
	}
	return lh.isolatedExit.containsAny(addrs)
}

func (lh *LightHouse) isAllowedIsolatedTargetAt(addr netip.Addr, now time.Time) bool {
	if lh == nil || !addr.IsValid() {
		return false
	}
	if ifce, ok := lh.ifce.(*Interface); ok && ifce != nil {
		return ifce.isAllowedIsolatedTargetAt(addr, now)
	}
	addr = addr.Unmap()
	if lh.isIsolatedExitAddr(addr) {
		return false
	}
	if lh.isKnownLighthouse(addr) {
		return true
	}
	if lh.isolatedExit.hasExplicitAllowedTargets() {
		return lh.isolatedExit.isAllowedTargetConfig(addr)
	}
	return lh.routeMap().hasExitNatFlagAt(addr, now)
}
