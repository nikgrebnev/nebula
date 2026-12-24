package nebula

import (
	"cmp"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/slackhq/nebula/firewall"
	"github.com/slackhq/nebula/iputil"
)

const (
	appFlowCacheMaxEntries     = 4096
	appFlowCacheTTL            = 2 * time.Minute
	appFlowCacheNegativeTTL    = 60 * time.Second
	appFlowCacheUnknownUIDTTL  = 2 * time.Second
	appFlowCacheSlidingRefresh = 30 * time.Second
	appFlowCacheSweepInterval  = 30 * time.Second
	appFlowCacheEvictSample    = 64
)

// ConnectionUIDResolver resolves the owning local OS UID for a 5-tuple outbound
// packet. Returns UID >= 0 if resolved, or -1 if unknown/unavailable.
type ConnectionUIDResolver func(proto uint8, srcAddr netip.Addr, srcPort uint16, dstAddr netip.Addr, dstPort uint16) int32

type uidResolverHolder struct {
	fn ConnectionUIDResolver
}

// AppExitRule pins a local application UID to an ordered subset of exit VPN IPs.
// Empty Exits clears any override for UID.
type AppExitRule struct {
	UID   int32        `json:"uid"`
	Exits []netip.Addr `json:"exits"`
}

type appRulesSnapshot struct {
	gen        uint64
	byUID      map[int32][]netip.Addr
	rules      []AppExitRule
	extraExits []netip.Addr
	extraSet   map[netip.Addr]struct{}
}

type exitHealthSnapshot struct {
	peers map[netip.Addr]exitPeerHealth
}

type appFlowKey struct {
	proto   uint8
	srcAddr netip.Addr
	srcPort uint16
	dstAddr netip.Addr
	dstPort uint16
}

type appFlowEntry struct {
	uid         int32
	hasRule     bool
	exit        netip.Addr
	rulesGen    uint64
	lastRefresh time.Time
	expiresAt   time.Time
}

type appFlowCache struct {
	mu         sync.RWMutex
	maxEntries int
	lastSweep  time.Time
	entries    map[appFlowKey]appFlowEntry
}

func newAppFlowCache(maxEntries int) *appFlowCache {
	if maxEntries <= 0 {
		maxEntries = appFlowCacheMaxEntries
	}
	return &appFlowCache{
		maxEntries: maxEntries,
	}
}

func (c *appFlowCache) len() int {
	c.mu.RLock()
	n := len(c.entries)
	c.mu.RUnlock()
	return n
}

func (c *appFlowCache) lookup(key appFlowKey, rulesGen uint64, now time.Time) (appFlowEntry, bool) {
	c.mu.RLock()
	e, ok := c.entries[key]
	c.mu.RUnlock()
	if !ok || e.rulesGen != rulesGen || !now.Before(e.expiresAt) {
		return appFlowEntry{}, false
	}
	return e, true
}

func (c *appFlowCache) put(key appFlowKey, entry appFlowEntry, now time.Time) {
	c.mu.Lock()
	if c.entries == nil {
		c.entries = make(map[appFlowKey]appFlowEntry)
	}
	if _, exists := c.entries[key]; !exists && len(c.entries) >= c.maxEntries {
		c.evictLocked(now)
	}
	c.entries[key] = entry
	c.mu.Unlock()
}

func (c *appFlowCache) evictLocked(now time.Time) {
	if c.lastSweep.IsZero() || now.Sub(c.lastSweep) >= appFlowCacheSweepInterval {
		for k, e := range c.entries {
			if !now.Before(e.expiresAt) {
				delete(c.entries, k)
			}
		}
		c.lastSweep = now
	}
	for len(c.entries) >= c.maxEntries {
		var oldestKey appFlowKey
		var oldestExp time.Time
		found := false
		expiredDeleted := 0
		checked := 0
		for k, e := range c.entries {
			if !now.Before(e.expiresAt) {
				delete(c.entries, k)
				expiredDeleted++
				if len(c.entries) < c.maxEntries {
					return
				}
				continue
			}
			if !found || e.expiresAt.Before(oldestExp) {
				oldestKey = k
				oldestExp = e.expiresAt
				found = true
			}
			checked++
			if checked >= appFlowCacheEvictSample {
				break
			}
		}
		if len(c.entries) < c.maxEntries {
			return
		}
		if found {
			delete(c.entries, oldestKey)
			continue
		}
		if expiredDeleted == 0 {
			return
		}
	}
}

func (c *appFlowCache) onRulesUpdated(prev, next *appRulesSnapshot) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.entries) == 0 {
		return
	}
	if next == nil || len(next.byUID) == 0 {
		clear(c.entries)
		c.entries = nil
		return
	}
	for k, e := range c.entries {
		if !e.hasRule {
			if e.uid < 0 {
				delete(c.entries, k)
				continue
			}
			if _, nowHas := next.byUID[e.uid]; nowHas {
				delete(c.entries, k)
				continue
			}
			e.rulesGen = next.gen
			c.entries[k] = e
			continue
		}
		newExits, stillHas := next.byUID[e.uid]
		var oldExits []netip.Addr
		if prev != nil {
			oldExits = prev.byUID[e.uid]
		}
		if !stillHas || !slices.Equal(oldExits, newExits) {
			delete(c.entries, k)
			continue
		}
		e.rulesGen = next.gen
		c.entries[k] = e
	}
}

// SetConnectionUIDResolver configures the UID resolver used by per-app exit routing.
// Setting nil disables per-app routing on the packet fast path.
func (ec *exitClient) SetConnectionUIDResolver(fn ConnectionUIDResolver) {
	if ec == nil {
		return
	}
	if fn == nil {
		ec.uidResolver.Store(nil)
		return
	}
	ec.uidResolver.Store(&uidResolverHolder{fn: fn})
}

// SetAppExitRules validates and atomically replaces the per-UID exit override table,
// clears stale flow cache entries whose UID rule changed, and updates health/warmup
// exit tracking. If any rule has a negative UID or any invalid/unconfigured exit IP,
// the entire update fails and previous rules remain unchanged.
func (ec *exitClient) SetAppExitRules(rules []AppExitRule) error {
	if ec == nil {
		return errors.New("exit_client is unavailable")
	}

	ec.mu.Lock()
	configuredExits := make(map[netip.Addr]struct{}, len(ec.cfg.Exits))
	for _, ex := range ec.cfg.Exits {
		if ex.IsValid() {
			configuredExits[ex.Unmap()] = struct{}{}
		}
	}

	byUID := make(map[int32][]netip.Addr, len(rules))
	var discoveredToAdd []netip.Addr
	for _, r := range rules {
		if r.UID < 0 {
			ec.mu.Unlock()
			return fmt.Errorf("app exit rule uid %d must be non-negative", r.UID)
		}
		if len(r.Exits) == 0 {
			delete(byUID, r.UID)
			continue
		}
		norm, err := validateAppExitAddrs(r.UID, r.Exits, ec.isSelfFn, configuredExits, ec.hasMapDiscovery)
		if err != nil {
			ec.mu.Unlock()
			return err
		}
		byUID[r.UID] = norm
		if ec.hasMapDiscovery {
			for _, ip := range norm {
				if _, ok := configuredExits[ip]; !ok {
					configuredExits[ip] = struct{}{}
					discoveredToAdd = append(discoveredToAdd, ip)
				}
			}
		}
	}

	if len(discoveredToAdd) > 0 {
		ec.cfg.Exits = append(slices.Clone(ec.cfg.Exits), discoveredToAdd...)
		ec.gen++
		ec.publishSnapshotLocked()
	}

	ec.appMu.Lock()
	prev := ec.appRulesSnap.Load()
	ec.appGen++
	next := buildAppRulesSnapshot(ec.appGen, byUID)
	ec.appRulesSnap.Store(next)
	if ec.flowCache != nil {
		ec.flowCache.onRulesUpdated(prev, next)
	}
	ec.appMu.Unlock()

	defaultEnabled := ec.cfg.DefaultEnabled
	ec.mu.Unlock()

	if defaultEnabled && len(next.extraExits) > 0 {
		ec.refreshAppHealthSnapshot(next.extraExits)
	}
	ec.nudgeMonitor()
	return nil
}

// reconcileAppExitRulesLocked prunes exits removed from cfg.Exits out of any
// active per-UID rules, removing rules whose exit list becomes empty. Caller
// must hold ec.mu.
func (ec *exitClient) reconcileAppExitRulesLocked(allowedExits []netip.Addr) {
	ec.appMu.Lock()
	defer ec.appMu.Unlock()

	prev := ec.appRulesSnap.Load()
	if prev == nil || len(prev.byUID) == 0 {
		return
	}

	allowedSet := make(map[netip.Addr]struct{}, len(allowedExits))
	for _, ex := range allowedExits {
		if ex.IsValid() {
			allowedSet[ex.Unmap()] = struct{}{}
		}
	}

	needsPrune := false
	for _, ex := range prev.extraExits {
		if _, ok := allowedSet[ex]; !ok {
			needsPrune = true
			break
		}
	}
	if !needsPrune {
		return
	}

	byUID := make(map[int32][]netip.Addr, len(prev.byUID))
	for uid, exits := range prev.byUID {
		kept := make([]netip.Addr, 0, len(exits))
		for _, ip := range exits {
			if _, ok := allowedSet[ip]; ok {
				kept = append(kept, ip)
			}
		}
		if len(kept) > 0 {
			byUID[uid] = kept
		}
	}

	ec.appGen++
	next := buildAppRulesSnapshot(ec.appGen, byUID)
	ec.appRulesSnap.Store(next)
	if ec.flowCache != nil {
		ec.flowCache.onRulesUpdated(prev, next)
	}
}

func buildAppRulesSnapshot(gen uint64, byUID map[int32][]netip.Addr) *appRulesSnapshot {
	var normRules []AppExitRule
	var extraExits []netip.Addr
	var extraSet map[netip.Addr]struct{}
	if len(byUID) > 0 {
		normRules = make([]AppExitRule, 0, len(byUID))
		extraSet = make(map[netip.Addr]struct{})
		for uid, exits := range byUID {
			normRules = append(normRules, AppExitRule{
				UID:   uid,
				Exits: slices.Clone(exits),
			})
			for _, ip := range exits {
				extraSet[ip] = struct{}{}
			}
		}
		slices.SortFunc(normRules, func(a, b AppExitRule) int {
			return cmp.Compare(a.UID, b.UID)
		})
		extraExits = make([]netip.Addr, 0, len(extraSet))
		for ip := range extraSet {
			extraExits = append(extraExits, ip)
		}
		slices.SortFunc(extraExits, netip.Addr.Compare)
	} else {
		byUID = nil
	}
	return &appRulesSnapshot{
		gen:        gen,
		byUID:      byUID,
		rules:      normRules,
		extraExits: extraExits,
		extraSet:   extraSet,
	}
}

// AppExitRules returns a defensive copy of the currently configured per-app exit rules.
func (ec *exitClient) AppExitRules() []AppExitRule {
	if ec == nil {
		return nil
	}
	snap := ec.appRulesSnap.Load()
	if snap == nil || len(snap.rules) == 0 {
		return nil
	}
	out := make([]AppExitRule, len(snap.rules))
	for i, r := range snap.rules {
		out[i] = AppExitRule{
			UID:   r.UID,
			Exits: slices.Clone(r.Exits),
		}
	}
	return out
}

func (ec *exitClient) refreshAppHealthSnapshot(extraExits []netip.Addr) {
	if snap := ec.routeSnap.Load(); snap == nil || !snap.defaultEnabled {
		return
	}
	now := ec.now()
	ec.probeMu.Lock()
	defer ec.probeMu.Unlock()

	var peers map[netip.Addr]exitPeerHealth
	if cur := ec.healthSnap.Load(); cur != nil && len(cur.peers) > 0 {
		peers = maps.Clone(cur.peers)
	} else {
		peers = make(map[netip.Addr]exitPeerHealth, len(extraExits))
	}
	for _, ip := range extraExits {
		peers[ip] = ec.probeFn(ip, now)
	}
	ec.healthSnap.Store(&exitHealthSnapshot{peers: peers})
}

func validateAppExitAddrs(uid int32, exits []netip.Addr, isSelf func(netip.Addr) bool, configured map[netip.Addr]struct{}, allowDiscovered bool) ([]netip.Addr, error) {
	seen := make(map[netip.Addr]struct{}, len(exits))
	out := make([]netip.Addr, 0, len(exits))
	for i, raw := range exits {
		if !raw.IsValid() {
			return nil, fmt.Errorf("app exit rule uid %d exit[%d] is invalid", uid, i)
		}
		ip := raw.Unmap()
		if !ip.IsGlobalUnicast() {
			return nil, fmt.Errorf("app exit rule uid %d exit[%d] %s must be a valid global unicast overlay IP", uid, i, ip)
		}
		if isSelf != nil && isSelf(ip) {
			return nil, fmt.Errorf("app exit rule uid %d exit[%d] %s cannot be this node's own overlay address", uid, i, ip)
		}
		if !allowDiscovered {
			if _, ok := configured[ip]; !ok {
				return nil, fmt.Errorf("app exit rule uid %d exit[%d] %s is not in configured exits", uid, i, ip)
			}
		}
		if _, dup := seen[ip]; dup {
			continue
		}
		seen[ip] = struct{}{}
		out = append(out, ip)
	}
	return out, nil
}

func defaultExitResult(snap *exitRouteSnapshot) (netip.Addr, bool) {
	if snap.defaultEnabled && snap.activeExit.IsValid() {
		return snap.activeExit, true
	}
	return netip.Addr{}, false
}

// RouteForPacket selects the exit gateway for fp, preserving RouteFor semantics
// while applying per-app UID multi-exit rules for eligible TCP/UDP flows when
// both per-app rules and a ConnectionUIDResolver are configured.
func (ec *exitClient) RouteForPacket(fp *firewall.Packet) (netip.Addr, bool) {
	if ec == nil || fp == nil || !fp.RemoteAddr.IsValid() {
		return netip.Addr{}, false
	}
	if m := ec.probePortOverrides.Load(); m != nil {
		if fp.LocalPort != 0 && (fp.Protocol == iputil.IPProtocolTCP || fp.Protocol == iputil.IPProtocolUDP) {
			if target, ok := (*m)[fp.LocalPort]; ok && target.IsValid() {
				return target, true
			}
		}
	}
	snap := ec.routeSnap.Load()
	if snap == nil {
		return netip.Addr{}, false
	}
	dst := fp.RemoteAddr.Unmap()
	if snap.splitTable != nil {
		if rule, ok := snap.splitTable.Lookup(dst); ok {
			if rule.Direct {
				return netip.Addr{}, true
			}
			return rule.Via, true
		}
	}
	if !snap.defaultEnabled {
		return netip.Addr{}, false
	}

	// Zero-overhead fast path when per-app routing is unused.
	appSnap := ec.appRulesSnap.Load()
	if appSnap == nil || len(appSnap.byUID) == 0 {
		return defaultExitResult(snap)
	}
	resHolder := ec.uidResolver.Load()
	if resHolder == nil || resHolder.fn == nil {
		return defaultExitResult(snap)
	}

	if fp.Fragment || fp.LocalPort == 0 || fp.RemotePort == 0 ||
		(fp.Protocol != iputil.IPProtocolTCP && fp.Protocol != iputil.IPProtocolUDP) {
		return defaultExitResult(snap)
	}

	key := appFlowKey{
		proto:   fp.Protocol,
		srcAddr: fp.LocalAddr.Unmap(),
		srcPort: fp.LocalPort,
		dstAddr: dst,
		dstPort: fp.RemotePort,
	}

	now := ec.now()
	healthSnap := ec.healthSnap.Load()
	if ec.flowCache != nil {
		if entry, hit := ec.flowCache.lookup(key, appSnap.gen, now); hit {
			return ec.resolveCachedFlow(key, entry, appSnap, healthSnap, snap, now)
		}
	}

	// Cache miss: resolve UID outside any flowCache lock because Android's
	// getConnectionOwnerUid IPC may block briefly.
	uid := resHolder.fn(fp.Protocol, key.srcAddr, fp.LocalPort, dst, fp.RemotePort)
	allowed, hasRule := appSnap.byUID[uid]
	if !hasRule {
		if ec.flowCache != nil {
			ttl := appFlowCacheNegativeTTL
			if uid < 0 {
				ttl = appFlowCacheUnknownUIDTTL
			}
			ec.flowCache.put(key, appFlowEntry{
				uid:         uid,
				hasRule:     false,
				rulesGen:    appSnap.gen,
				lastRefresh: now,
				expiresAt:   now.Add(ttl),
			}, now)
		}
		return defaultExitResult(snap)
	}

	chosen := selectBestExitFrom(allowed, healthSnap)
	if ec.flowCache != nil {
		ec.flowCache.put(key, appFlowEntry{
			uid:         uid,
			hasRule:     true,
			exit:        chosen,
			rulesGen:    appSnap.gen,
			lastRefresh: now,
			expiresAt:   now.Add(appFlowCacheTTL),
		}, now)
	}
	return chosen, true
}

func (ec *exitClient) resolveCachedFlow(
	key appFlowKey,
	entry appFlowEntry,
	appSnap *appRulesSnapshot,
	healthSnap *exitHealthSnapshot,
	snap *exitRouteSnapshot,
	now time.Time,
) (netip.Addr, bool) {
	needRefresh := now.Sub(entry.lastRefresh) >= appFlowCacheSlidingRefresh
	if !entry.hasRule {
		if entry.uid >= 0 && needRefresh {
			ec.flowCache.mu.Lock()
			if cur, ok := ec.flowCache.entries[key]; ok && cur.rulesGen == appSnap.gen && now.Before(cur.expiresAt) && !cur.hasRule && cur.uid >= 0 {
				cur.lastRefresh = now
				cur.expiresAt = now.Add(appFlowCacheNegativeTTL)
				ec.flowCache.entries[key] = cur
			}
			ec.flowCache.mu.Unlock()
		}
		return defaultExitResult(snap)
	}

	allowed, ok := appSnap.byUID[entry.uid]
	if !ok || len(allowed) == 0 {
		return defaultExitResult(snap)
	}
	stillAllowed := entry.exit.IsValid() && slices.Contains(allowed, entry.exit)
	stillHealthy := stillAllowed && isExitHealthyInSnap(healthSnap, entry.exit)
	if stillHealthy && !needRefresh {
		return entry.exit, true
	}

	chosen := entry.exit
	if !stillHealthy {
		chosen = selectBestExitFrom(allowed, healthSnap)
	}

	ec.flowCache.mu.Lock()
	if cur, exists := ec.flowCache.entries[key]; exists && cur.rulesGen == appSnap.gen && now.Before(cur.expiresAt) && cur.hasRule {
		if !stillHealthy {
			cur.exit = chosen
		}
		if needRefresh || !stillHealthy {
			cur.lastRefresh = now
			cur.expiresAt = now.Add(appFlowCacheTTL)
		}
		ec.flowCache.entries[key] = cur
	}
	ec.flowCache.mu.Unlock()
	return chosen, true
}

func isExitHealthyInSnap(healthSnap *exitHealthSnapshot, ip netip.Addr) bool {
	if healthSnap == nil || len(healthSnap.peers) == 0 {
		return true
	}
	h, ok := healthSnap.peers[ip]
	if !ok {
		return true
	}
	return h.isHealthy()
}

// selectBestExitFrom picks the lowest-RTT healthy exit from allowed using the
// cached health snapshot. If all exits in allowed are unhealthy, it fails closed
// to allowed[0] rather than leaking traffic to an unallowed exit.
func selectBestExitFrom(allowed []netip.Addr, healthSnap *exitHealthSnapshot) netip.Addr {
	if len(allowed) == 0 {
		return netip.Addr{}
	}
	if healthSnap == nil || len(healthSnap.peers) == 0 {
		return allowed[0]
	}
	if best, ok := bestHealthyCandidate(allowed, netip.Addr{}, healthSnap.peers); ok {
		return best
	}
	return allowed[0]
}
