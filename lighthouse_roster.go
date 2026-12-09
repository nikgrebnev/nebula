package nebula

import (
	"fmt"
	"log/slog"
	"net/netip"

	"github.com/gaissmai/bart"
	"github.com/slackhq/nebula/util"
)

// A roster rides in every HostUpdateNotificationAck, so it must stay small:
// well under one underlay packet even on the lowmtu path to fi1.
const (
	rosterMaxEntries = 16
	rosterMaxAddrs   = 4    // per lighthouse, v4 and v6 together
	rosterMaxBytes   = 1000 // encoded Roster field, all entries
)

// parseRoster reads lighthouse.roster: every lighthouse of the network
// with the underlay addresses nodes should try. Only a lighthouse sends it.
func parseRoster(l *slog.Logger, raw any, myNets *bart.Lite) ([]*LighthouseEntry, error) {
	if raw == nil {
		return nil, nil
	}
	items, ok := raw.([]any)
	if !ok {
		return nil, fmt.Errorf("lighthouse.roster must be a list, got %T", raw)
	}
	if len(items) > rosterMaxEntries {
		return nil, fmt.Errorf("lighthouse.roster has %d entries, at most %d allowed", len(items), rosterMaxEntries)
	}

	out := make([]*LighthouseEntry, 0, len(items))
	seen := make(map[netip.Addr]struct{}, len(items))
	size := 0
	for i, item := range items {
		vpn, e, err := parseRosterEntry(item)
		if err != nil {
			return nil, util.NewContextualError("Unable to parse lighthouse.roster entry", m{"entry": i + 1}, err)
		}
		if _, dup := seen[vpn]; dup {
			return nil, util.NewContextualError("Duplicate vpn in lighthouse.roster", m{"entry": i + 1, "vpn": vpn}, nil)
		}
		seen[vpn] = struct{}{}
		if !myNets.Contains(vpn) {
			// A node drops such an entry anyway (phase 032).
			l.Warn("lighthouse.roster entry is not within our networks, skipping", "entry", i+1, "vpn", vpn)
			continue
		}
		size += e.Size() + 3
		out = append(out, e)
	}
	if size > rosterMaxBytes {
		return nil, fmt.Errorf("lighthouse.roster encodes to %d bytes, at most %d allowed", size, rosterMaxBytes)
	}
	return out, nil
}

func parseRosterEntry(item any) (netip.Addr, *LighthouseEntry, error) {
	var vpn netip.Addr
	em, ok := item.(map[string]any)
	if !ok {
		return vpn, nil, fmt.Errorf("entry is not a map")
	}
	vs, ok := em["vpn"].(string)
	if !ok {
		return vpn, nil, fmt.Errorf("missing vpn")
	}
	vpn, err := netip.ParseAddr(vs)
	if err != nil {
		return vpn, nil, fmt.Errorf("bad vpn %q: %w", vs, err)
	}
	e := &LighthouseEntry{Vpn: netAddrToProtoAddr(vpn)}
	if err := parseRosterAddrs(e, em["addrs"]); err != nil {
		return vpn, nil, err
	}
	return vpn, e, nil
}

// parseRosterAddrs takes ip:port literals only. mknet writes the list, so
// names are never needed, and a node is simpler without a resolver here.
func parseRosterAddrs(e *LighthouseEntry, raw any) error {
	list, ok := raw.([]any)
	if !ok || len(list) == 0 {
		return fmt.Errorf("addrs must be a non-empty list")
	}
	if len(list) > rosterMaxAddrs {
		return fmt.Errorf("%d addrs, at most %d allowed", len(list), rosterMaxAddrs)
	}
	for _, a := range list {
		s, ok := a.(string)
		if !ok {
			return fmt.Errorf("addr %v is not a string", a)
		}
		ap, err := netip.ParseAddrPort(s)
		if err != nil {
			return fmt.Errorf("bad addr %q (ip:port, no names): %w", s, err)
		}
		if ap.Addr().Is4() {
			e.V4AddrPorts = append(e.V4AddrPorts, netAddrToProtoV4AddrPort(ap.Addr(), ap.Port()))
		} else {
			e.V6AddrPorts = append(e.V6AddrPorts, netAddrToProtoV6AddrPort(ap.Addr(), ap.Port()))
		}
	}
	return nil
}

// reloadRoster applies lighthouse.roster. On a node the key is ignored; on a
// lighthouse a bad list is an error and the previous list stays in place.
func (lh *LightHouse) reloadRoster(raw any, initial bool) error {
	if !lh.amLighthouse {
		if raw != nil {
			lh.l.Warn("lighthouse.roster is only used by lighthouses")
		}
		return nil
	}
	list, err := parseRoster(lh.l, raw, lh.myVpnNetworksTable)
	if err != nil {
		return err
	}
	lh.rosterOut.Store(&list)
	if !initial {
		lh.l.Info("lighthouse.roster has changed", "entries", len(list))
	}
	return nil
}
