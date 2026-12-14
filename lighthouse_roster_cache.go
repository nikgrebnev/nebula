package nebula

import (
	"encoding/json"
	"errors"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"time"
)

const (
	rosterCacheVersion  = 1
	rosterCacheMaxBytes = 64 << 10
	rosterCacheMaxItems = 4 * rosterMaxEntries
	rosterCacheRetry    = 60 * time.Second // after a failed write
)

// rosterCacheSender stands for "addresses read from the cache file" in
// rosterEntry.bySender. It is the zero netip.Addr: no real lighthouse has it.
var rosterCacheSender = netip.Addr{}

type rosterCacheFile struct {
	Version     int                `json:"version"`
	Lighthouses []rosterCacheEntry `json:"lighthouses"`
}

type rosterCacheEntry struct {
	Vpn   string   `json:"vpn"`
	Addrs []string `json:"addrs"`
	Seen  string   `json:"seen"`
}

// reloadRosterCache applies lighthouse.roster_cache. A new path only changes
// where the next write goes: the file is read once, at start.
func (lh *LightHouse) reloadRosterCache(path string, initial bool) {
	r := lh.roster
	r.mu.Lock()
	old := r.cachePath
	r.cachePath = path
	if path != old {
		if !initial {
			r.dirty = true
		}
		r.cacheNextTry = time.Time{}
	}
	r.mu.Unlock()
	if !initial && path != old {
		lh.l.Info("lighthouse.roster_cache has changed", "path", path)
	}
}

// snapshotCache copies what the file holds and clears dirty. Needs mu.
// Rejected hosts stay out: they are not lighthouses and must not be dialed.
func (r *lhRoster) snapshotCache() rosterCacheFile {
	f := rosterCacheFile{Version: rosterCacheVersion, Lighthouses: []rosterCacheEntry{}}
	for vpn, e := range r.entries {
		if e.state == rosterRejected {
			continue
		}
		addrs := []string{}
		for i, ap := range e.union() {
			if i >= rosterMaxAddrs {
				break
			}
			addrs = append(addrs, ap.String())
		}
		f.Lighthouses = append(f.Lighthouses, rosterCacheEntry{
			Vpn: vpn.String(), Addrs: addrs, Seen: e.lastSeen.UTC().Format(time.RFC3339),
		})
	}
	// Sorted, so the file does not change without a reason.
	slices.SortFunc(f.Lighthouses, func(a, b rosterCacheEntry) int {
		return netip.MustParseAddr(a.Vpn).Compare(netip.MustParseAddr(b.Vpn))
	})
	if len(f.Lighthouses) > rosterCacheMaxItems {
		f.Lighthouses = f.Lighthouses[:rosterCacheMaxItems]
	}
	r.dirty = false
	return f
}

// flushRosterCache writes the file when something changed. The file is written
// without any roster lock held: a slow disk must not stall the packet path.
func (lh *LightHouse) flushRosterCache(now time.Time) {
	r := lh.roster
	r.cacheMu.Lock()
	defer r.cacheMu.Unlock()

	r.mu.Lock()
	path := r.cachePath
	if path == "" || r.group == "" || !r.dirty || now.Before(r.cacheNextTry) {
		r.mu.Unlock()
		return
	}
	snap := r.snapshotCache()
	r.mu.Unlock()

	data, err := json.Marshal(snap)
	if err == nil {
		err = writeRosterCache(path, append(data, '\n'))
	}
	r.mu.Lock()
	failing := r.cacheFailing
	r.cacheFailing = err != nil
	if err != nil {
		r.dirty = true
		r.cacheNextTry = now.Add(rosterCacheRetry)
	}
	r.mu.Unlock()

	switch {
	case err != nil && !failing:
		lh.l.Warn("cannot write lighthouse roster cache", "path", path, "error", err)
	case err == nil && failing:
		lh.l.Info("lighthouse roster cache is writable again", "path", path)
	}
}

// createRosterTemp is a variable so a test can make the directory unwritable
// even when it runs as root, which ignores directory permissions.
var createRosterTemp = os.CreateTemp

// writeRosterCache replaces the file atomically: a crash or a full disk
// leaves the old file in place, never half of a new one.
func writeRosterCache(path string, data []byte) (err error) {
	f, err := createRosterTemp(filepath.Dir(path), ".lighthouses-*.tmp")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer func() {
		if err != nil {
			_ = f.Close()
			_ = os.Remove(tmp)
		}
	}()
	if _, err = f.Write(data); err != nil {
		return err
	}
	if err = f.Sync(); err != nil {
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	if err = os.Chmod(tmp, 0600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// readRosterCache returns nil without a word when there is no file. Anything
// else wrong with it is reported, and the node starts without a cache.
func (lh *LightHouse) readRosterCache(path string) *rosterCacheFile {
	fh, err := os.Open(path)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			lh.l.Warn("cannot read lighthouse roster cache", "path", path, "error", err)
		}
		return nil
	}
	defer fh.Close()
	data, err := io.ReadAll(io.LimitReader(fh, rosterCacheMaxBytes+1))
	if err != nil {
		lh.l.Warn("cannot read lighthouse roster cache", "path", path, "error", err)
		return nil
	}
	if len(data) > rosterCacheMaxBytes {
		lh.l.Warn("lighthouse roster cache is too big, ignoring it", "path", path, "limit", rosterCacheMaxBytes)
		return nil
	}
	var f rosterCacheFile
	if err := json.Unmarshal(data, &f); err != nil {
		lh.l.Warn("lighthouse roster cache is not valid JSON, ignoring it", "path", path, "error", err)
		return nil
	}
	if f.Version != rosterCacheVersion {
		lh.l.Warn("lighthouse roster cache has an unknown version, ignoring it", "path", path, "version", f.Version)
		return nil
	}
	return &f
}

// rosterCacheRecords turns the file into records, skipping what a node could
// not use anyway: foreign or own addresses, expired entries, bad addresses.
func (lh *LightHouse) rosterCacheRecords(f *rosterCacheFile, now time.Time) []rosterCacheRecord {
	var out []rosterCacheRecord
	for _, it := range f.Lighthouses {
		if len(out) >= rosterCacheMaxItems {
			break
		}
		vpn, err := netip.ParseAddr(it.Vpn)
		if err != nil || !lh.myVpnNetworksTable.Contains(vpn) || lh.isMyVpnAddr(vpn) {
			continue
		}
		seen, err := time.Parse(time.RFC3339, it.Seen)
		if err != nil || now.Sub(seen) > rosterExpire {
			continue
		}
		if seen.After(now) { // a clock that was set back must not make it immortal
			seen = now
		}
		out = append(out, rosterCacheRecord{vpn: vpn, addrs: parseCacheAddrs(it.Addrs), seen: seen})
	}
	return out
}

type rosterCacheRecord struct {
	vpn   netip.Addr
	addrs []netip.AddrPort
	seen  time.Time
}

func parseCacheAddrs(in []string) []netip.AddrPort {
	var out []netip.AddrPort
	for _, s := range in {
		ap, err := netip.ParseAddrPort(s)
		if err != nil || slices.Contains(out, ap) {
			continue
		}
		if len(out) < rosterMaxAddrs {
			out = append(out, ap)
		}
	}
	return out
}

// loadRosterCache reads the cache once, at start, before the worker runs.
// Hosts from it are candidates like any other: after a restart each one
// proves its certificate again, since it may have been revoked meanwhile.
func (lh *LightHouse) loadRosterCache(path string, now time.Time) {
	r := lh.roster
	r.mu.Lock()
	group := r.group
	r.mu.Unlock()
	if path == "" || group == "" {
		return
	}
	f := lh.readRosterCache(path)
	if f == nil {
		return
	}
	recs := lh.rosterCacheRecords(f, now)

	r.applyMu.Lock()
	defer r.applyMu.Unlock()
	var cfg []netip.Addr
	if p := lh.configLighthouses.Load(); p != nil {
		cfg = *p
	}
	r.mu.Lock()
	for _, rec := range recs {
		r.addCached(rec, cfg)
	}
	r.mu.Unlock()
	lh.writeRosterUnions()
	lh.l.Info("loaded lighthouse roster cache", "path", path, "entries", len(recs))
}

// addCached puts one cache record into the table. Needs mu.
func (r *lhRoster) addCached(rec rosterCacheRecord, cfg []netip.Addr) {
	e, ok := r.entries[rec.vpn]
	if !ok {
		e = &rosterEntry{vpn: rec.vpn, bySender: make(map[netip.Addr][]netip.AddrPort)}
		if slices.Contains(cfg, rec.vpn) {
			e.source, e.state = rosterFromConfig, rosterActive
		} else {
			e.source, e.state = rosterFromCache, rosterCandidate
		}
		r.entries[rec.vpn] = e
	}
	e.bySender[rosterCacheSender] = rec.addrs
	if rec.seen.After(e.lastSeen) {
		e.lastSeen = rec.seen
	}
	if rec.seen.After(e.lastSeenByOther) {
		e.lastSeenByOther = rec.seen
	}
}
