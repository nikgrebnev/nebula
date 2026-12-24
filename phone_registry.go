package nebula

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
	"io"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/rcrowley/go-metrics"
	"github.com/slackhq/nebula/cert"
	"github.com/slackhq/nebula/config"
	"github.com/slackhq/nebula/header"
)

const (
	phoneRegistryMaxRecords           = 512
	phoneRegistryMaxRevokedTombstones = 2048
	maxRevokedIssuers                 = 128
	maxPhoneRegistryFileBytes         = 4 << 20
	phoneSyncMaxPayloadBytes          = 900
	phoneSyncMaxPacketBytes           = 1000
	phoneSyncMaxFutureSkew            = int64(300)
	phoneSyncLReqCooldown             = 5 * time.Second
	phoneSyncAntiEntropyInterval      = 60 * time.Second
	phoneSyncExitPullInterval         = 30 * time.Second
	phoneOnlineThreshold              = 2 * time.Minute
	phoneMaxNameLen                   = 64
	phoneMaxDisplayNameRunes          = 48
	phoneMaxDisplayNameBytes          = phoneMaxDisplayNameRunes * utf8.UTFMax
	phoneMaxFingerprintLen            = 128

	phoneSyncOpReg  = "reg"
	phoneSyncOpRev  = "rev"
	phoneSyncOpLReq = "lreq"
	phoneSyncOpSync = "sync"

	phoneRevScopePhone  = "phone"
	phoneRevScopeIssuer = "issuer"
	phoneRevScopeAll    = "all"
)

var (
	// ErrPhonePoolExhausted is returned by PickNextFreeIP when no usable IP remains in the pool.
	ErrPhonePoolExhausted = errors.New("phone VPN IP pool is exhausted")
	// ErrInvalidPhoneRecord is returned when a PhoneRecord fails validation.
	ErrInvalidPhoneRecord = errors.New("invalid phone record")
	// ErrPhoneNotFound is returned when a requested phone record does not exist.
	ErrPhoneNotFound = errors.New("phone record not found")
	// ErrPhoneRevoked is returned when mutating a phone record that has already been revoked.
	ErrPhoneRevoked = errors.New("phone record is revoked")
	// ErrPhoneExpired is returned when reissuing a phone record that has already expired.
	ErrPhoneExpired = errors.New("phone record is expired")
	// ErrPhoneIPConflict is returned when reissuing a phone whose IP is already held by another active record.
	ErrPhoneIPConflict = errors.New("phone IP is already held by another active record")
)

// PhoneRecord describes one issued phone certificate in the distributed registry.
// Compact JSON field tags are used for both atomic disk persistence and MTU-safe
// PhoneSync wire packets.
type PhoneRecord struct {
	Fingerprint       string `json:"fp"`
	Name              string `json:"n,omitempty"`
	NameUpdatedAt     int64  `json:"nu,omitempty"`
	IP                string `json:"ip,omitempty"`
	IssuerFingerprint string `json:"ifp,omitempty"`
	IssuerName        string `json:"in,omitempty"`
	CreatedAt         int64  `json:"ca,omitempty"`
	ExpiresAt         int64  `json:"ea,omitempty"`
	RevokedAt         int64  `json:"ra,omitempty"`
	RevokedBy         string `json:"rb,omitempty"`
	LastSeen          int64  `json:"ls,omitempty"`
}

// PhoneView is a computed read-only projection of a PhoneRecord for management UIs.
type PhoneView struct {
	Fingerprint       string `json:"fingerprint"`
	Name              string `json:"name"`
	NameUpdatedAt     int64  `json:"name_updated_at,omitempty"`
	IP                string `json:"ip"`
	IssuerFingerprint string `json:"issuer_fingerprint"`
	IssuerName        string `json:"issuer_name"`
	CreatedAt         int64  `json:"created_at"`
	ExpiresAt         int64  `json:"expires_at"`
	RevokedAt         int64  `json:"revoked_at"`
	RevokedBy         string `json:"revoked_by"`
	LastSeen          int64  `json:"last_seen"`
	Active            bool   `json:"active"`
	Expired           bool   `json:"expired"`
	Revoked           bool   `json:"revoked"`
	Online            bool   `json:"online"`
}

type phoneRegistryState struct {
	Records         map[string]*PhoneRecord `json:"records"`
	RevokedIssuers  map[string]int64        `json:"revoked_issuers"`
	RevokeAllBefore int64                   `json:"revoke_all_before"`
}

type phoneSyncMsg struct {
	Op         string           `json:"op"`
	Rec        *PhoneRecord     `json:"rec,omitempty"`
	Scope      string           `json:"scope,omitempty"`
	Target     string           `json:"target,omitempty"`
	RevAt      int64            `json:"rev_at,omitempty"`
	By         string           `json:"by,omitempty"`
	KillAll    int64            `json:"kill_all,omitempty"`
	RevIssuers map[string]int64 `json:"rev_issuers,omitempty"`
	Recs       []PhoneRecord    `json:"recs,omitempty"`
}

// PhoneRegistry maintains a conflict-free replicated registry of phone certificates,
// issuer revocations, and global kill-list watermarks with optional atomic disk
// persistence and instant tunnel teardown.
type PhoneRegistry struct {
	mu      sync.RWMutex
	state   phoneRegistryState
	ipIndex map[netip.Addr][]string

	lastSeenMu sync.RWMutex
	lastSeen   map[string]int64

	cfgMu       sync.RWMutex
	cfg         PhoneVpnConfig
	adminGroups map[string]struct{}

	saveMu sync.Mutex

	lreqMu       sync.Mutex
	lreqLast     map[netip.Addr]time.Time
	lreqCooldown time.Duration

	ifce *Interface
	lh   *LightHouse
	l    *slog.Logger

	nowFn func() time.Time

	rejectedCount  atomic.Uint64
	metricRejected metrics.Counter
	metricRevoked  metrics.Counter
}

func newPhoneRegistry(l *slog.Logger, cfg PhoneVpnConfig, ifce *Interface, lh *LightHouse) (*PhoneRegistry, error) {
	c := cfg.clone()
	r := &PhoneRegistry{
		state: phoneRegistryState{
			Records:        make(map[string]*PhoneRecord),
			RevokedIssuers: make(map[string]int64),
		},
		ipIndex:        make(map[netip.Addr][]string),
		lastSeen:       make(map[string]int64),
		lreqLast:       make(map[netip.Addr]time.Time),
		lreqCooldown:   phoneSyncLReqCooldown,
		cfg:            c,
		adminGroups:    c.adminGroupSet(),
		ifce:           ifce,
		lh:             lh,
		l:              l,
		nowFn:          time.Now,
		metricRejected: metrics.GetOrRegisterCounter("phone_vpn.sync.rejected", nil),
		metricRevoked:  metrics.GetOrRegisterCounter("phone_vpn.revocations.enforced", nil),
	}
	if c.StateFile != "" {
		if err := r.Load(); err != nil {
			return nil, err
		}
	}
	r.applyRevocations()
	return r, nil
}

func (r *PhoneRegistry) now() time.Time {
	if r != nil && r.nowFn != nil {
		return r.nowFn()
	}
	return time.Now()
}

// Config returns a copy of the active PhoneVpnConfig.
func (r *PhoneRegistry) Config() PhoneVpnConfig {
	if r == nil {
		return defaultPhoneVpnConfig()
	}
	r.cfgMu.RLock()
	defer r.cfgMu.RUnlock()
	return r.cfg.clone()
}

func (r *PhoneRegistry) reloadConfig(c *config.C, rel *config.Reload) {
	if r == nil {
		return
	}
	next, err := parsePhoneVpnConfig(c)
	if err != nil {
		if r.l != nil {
			r.l.Error("Failed to reload phone_vpn config, keeping previous settings", "error", err)
		}
		if rel != nil {
			rel.Failed()
		}
		return
	}

	r.cfgMu.Lock()
	// Keep startup-only fields pinned to their initial startup values.
	next.Enabled = r.cfg.Enabled
	next.StateFile = r.cfg.StateFile
	r.cfg = next.clone()
	r.adminGroups = r.cfg.adminGroupSet()
	r.cfgMu.Unlock()

	if !c.InitialLoad() && (c.HasChanged("phone_vpn.admin_groups") || c.HasChanged("phone_vpn.exits") || c.HasChanged("phone_vpn.default_ttl") || c.HasChanged("phone_vpn.pool_cidr")) {
		if r.l != nil {
			r.l.Info("Reloaded phone_vpn configuration")
		}
	}
}

func (r *PhoneRegistry) isAdminCert(cc *cert.CachedCertificate) bool {
	if r == nil || cc == nil || len(cc.InvertedGroups) == 0 {
		return false
	}
	r.cfgMu.RLock()
	groups := r.adminGroups
	r.cfgMu.RUnlock()
	if len(groups) == 0 {
		return false
	}
	for g := range groups {
		if _, ok := cc.InvertedGroups[g]; ok {
			return true
		}
	}
	return false
}

func (r *PhoneRegistry) recordRejected(reason string, from netip.Addr) {
	if r == nil {
		return
	}
	r.rejectedCount.Add(1)
	if r.metricRejected != nil {
		r.metricRejected.Inc(1)
	}
	if r.l != nil && r.l.Enabled(context.Background(), slog.LevelDebug) {
		r.l.Debug("Rejected PhoneSync message", "reason", reason, "from", from)
	}
}

func normalizePhoneFingerprint(fp string) string {
	norm := strings.ToLower(strings.TrimSpace(fp))
	if len(norm) != 64 && len(norm) != 128 {
		return ""
	}
	for i := 0; i < len(norm); i++ {
		c := norm[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return ""
		}
	}
	return norm
}

func (r *PhoneRegistry) clampFutureTimestamp(ts, nowUnix int64) int64 {
	if ts <= 0 {
		return 0
	}
	maxTs := nowUnix + phoneSyncMaxFutureSkew
	if ts > maxTs {
		return maxTs
	}
	return ts
}

func sanitizePhoneDisplayName(raw string) string {
	trimmed := strings.TrimSpace(raw)
	var b strings.Builder
	b.Grow(min(len(trimmed), phoneMaxDisplayNameBytes))

	runes := 0
	for _, r := range trimmed {
		if r == utf8.RuneError {
			continue
		}
		if unicode.IsControl(r) || r == '<' || r == '>' || r == '"' || r == '\'' || r == '\\' || r == '/' || r == '`' || r == '&' || r == '\u2028' || r == '\u2029' {
			r = '-'
		}
		if runes >= phoneMaxDisplayNameRunes {
			break
		}
		b.WriteRune(r)
		runes++
	}
	return strings.TrimSpace(b.String())
}

func sanitizePhoneString(s string, maxBytes int) string {
	var b strings.Builder
	b.Grow(min(len(s), maxBytes))
	for _, r := range strings.TrimSpace(s) {
		if r < 0x20 || r == 0x7f {
			continue
		}
		rl := utf8.RuneLen(r)
		if rl < 0 || b.Len()+rl > maxBytes {
			break
		}
		b.WriteRune(r)
	}
	return strings.TrimSpace(b.String())
}

func normalizePhoneIP(ipStr string) (string, netip.Addr, error) {
	s := strings.TrimSpace(ipStr)
	ip, err := netip.ParseAddr(s)
	if err != nil || !ip.IsValid() || ip.IsUnspecified() || ip.Is4In6() {
		return "", netip.Addr{}, fmt.Errorf("%w: invalid IP %q", ErrInvalidPhoneRecord, ipStr)
	}
	return ip.String(), ip, nil
}

func normalizePhoneRecord(rec PhoneRecord, allowTombstone bool) (PhoneRecord, netip.Addr, error) {
	fp := normalizePhoneFingerprint(rec.Fingerprint)
	if fp == "" {
		return PhoneRecord{}, netip.Addr{}, fmt.Errorf("%w: invalid fingerprint", ErrInvalidPhoneRecord)
	}

	var normIP string
	var parsedIP netip.Addr
	if strings.TrimSpace(rec.IP) != "" {
		var err error
		normIP, parsedIP, err = normalizePhoneIP(rec.IP)
		if err != nil {
			return PhoneRecord{}, netip.Addr{}, err
		}
	} else if !allowTombstone || rec.RevokedAt <= 0 {
		return PhoneRecord{}, netip.Addr{}, fmt.Errorf("%w: missing IP", ErrInvalidPhoneRecord)
	}

	var issuerFp string
	if strings.TrimSpace(rec.IssuerFingerprint) != "" {
		issuerFp = normalizePhoneFingerprint(rec.IssuerFingerprint)
		if issuerFp == "" {
			return PhoneRecord{}, netip.Addr{}, fmt.Errorf("%w: invalid issuer fingerprint", ErrInvalidPhoneRecord)
		}
	}

	out := PhoneRecord{
		Fingerprint:       fp,
		Name:              sanitizePhoneDisplayName(rec.Name),
		NameUpdatedAt:     max(rec.NameUpdatedAt, 0),
		IP:                normIP,
		IssuerFingerprint: issuerFp,
		IssuerName:        sanitizePhoneString(rec.IssuerName, phoneMaxNameLen),
		CreatedAt:         max(rec.CreatedAt, 0),
		ExpiresAt:         max(rec.ExpiresAt, 0),
		RevokedAt:         max(rec.RevokedAt, 0),
		RevokedBy:         sanitizePhoneString(rec.RevokedBy, phoneMaxNameLen),
		LastSeen:          max(rec.LastSeen, 0),
	}
	return out, parsedIP, nil
}

// MergeRecord merges one PhoneRecord using deterministic CRDT rules:
// revocations are monotonic (higher RevokedAt always wins and a non-zero
// RevokedAt can never be cleared by a stale registration).
func (r *PhoneRegistry) MergeRecord(rec PhoneRecord) bool {
	return r.mergeRecord(rec, false)
}

func (r *PhoneRegistry) mergeRecord(rec PhoneRecord, allowTombstone bool) bool {
	if r == nil {
		return false
	}
	norm, parsedIP, err := normalizePhoneRecord(rec, allowTombstone)
	if err != nil {
		return false
	}
	nowUnix := r.now().Unix()
	norm.RevokedAt = r.clampFutureTimestamp(norm.RevokedAt, nowUnix)
	norm.NameUpdatedAt = r.clampFutureTimestamp(norm.NameUpdatedAt, nowUnix)
	incomingLastSeen := norm.LastSeen
	norm.LastSeen = 0

	r.mu.Lock()
	changed := r.mergeRecordLocked(norm, parsedIP)
	r.mu.Unlock()

	if incomingLastSeen > 0 {
		r.updateLastSeen(norm.Fingerprint, incomingLastSeen)
	}
	return changed
}

func (r *PhoneRegistry) mergeRecordLocked(norm PhoneRecord, parsedIP netip.Addr) bool {
	cur := r.state.Records[norm.Fingerprint]
	if cur == nil {
		cp := norm
		r.state.Records[norm.Fingerprint] = &cp
		if parsedIP.IsValid() {
			r.addIPIndexLocked(parsedIP, norm.Fingerprint)
		}
		r.pruneLocked()
		return true
	}

	changed := false
	if norm.RevokedAt > cur.RevokedAt {
		cur.RevokedAt = norm.RevokedAt
		if norm.RevokedBy != "" {
			cur.RevokedBy = norm.RevokedBy
		}
		changed = true
	} else if norm.RevokedAt > 0 && norm.RevokedAt == cur.RevokedAt && cur.RevokedBy == "" && norm.RevokedBy != "" {
		cur.RevokedBy = norm.RevokedBy
		changed = true
	}

	if norm.Name != "" {
		if cur.Name == "" {
			cur.Name = norm.Name
			cur.NameUpdatedAt = max(cur.NameUpdatedAt, norm.NameUpdatedAt)
			changed = true
		} else if norm.NameUpdatedAt > cur.NameUpdatedAt {
			cur.Name = norm.Name
			cur.NameUpdatedAt = norm.NameUpdatedAt
			changed = true
		} else if norm.NameUpdatedAt > 0 && norm.NameUpdatedAt == cur.NameUpdatedAt && norm.Name > cur.Name {
			cur.Name = norm.Name
			changed = true
		}
	}
	if cur.IP == "" && norm.IP != "" {
		cur.IP = norm.IP
		if parsedIP.IsValid() {
			r.addIPIndexLocked(parsedIP, norm.Fingerprint)
		}
		changed = true
	}
	if cur.IssuerFingerprint == "" && norm.IssuerFingerprint != "" {
		cur.IssuerFingerprint = norm.IssuerFingerprint
		changed = true
	}
	if cur.IssuerName == "" && norm.IssuerName != "" {
		cur.IssuerName = norm.IssuerName
		changed = true
	}
	if cur.CreatedAt == 0 && norm.CreatedAt > 0 {
		cur.CreatedAt = norm.CreatedAt
		changed = true
	}
	if cur.ExpiresAt == 0 && norm.ExpiresAt > 0 {
		cur.ExpiresAt = norm.ExpiresAt
		changed = true
	}
	return changed
}

// MergeRevokePhone monotonically records a revocation for phone fingerprint fp.
func (r *PhoneRegistry) MergeRevokePhone(fp string, revAt int64, by string) bool {
	if r == nil {
		return false
	}
	normFp := normalizePhoneFingerprint(fp)
	if normFp == "" {
		return false
	}
	nowUnix := r.now().Unix()
	if revAt <= 0 {
		revAt = nowUnix
	} else {
		revAt = r.clampFutureTimestamp(revAt, nowUnix)
	}
	normBy := sanitizePhoneString(by, phoneMaxNameLen)

	r.mu.Lock()
	defer r.mu.Unlock()
	cur := r.state.Records[normFp]
	if cur == nil {
		r.state.Records[normFp] = &PhoneRecord{
			Fingerprint: normFp,
			RevokedAt:   revAt,
			RevokedBy:   normBy,
		}
		r.pruneLocked()
		return true
	}
	if revAt > cur.RevokedAt {
		cur.RevokedAt = revAt
		if normBy != "" {
			cur.RevokedBy = normBy
		}
		return true
	}
	if revAt == cur.RevokedAt && cur.RevokedBy == "" && normBy != "" {
		cur.RevokedBy = normBy
		return true
	}
	return false
}

// MergeRevokeIssuer monotonically records a revocation for a subordinate CA issuer fingerprint.
func (r *PhoneRegistry) MergeRevokeIssuer(issuerFp string, revAt int64) bool {
	if r == nil {
		return false
	}
	normFp := normalizePhoneFingerprint(issuerFp)
	if normFp == "" {
		return false
	}
	nowUnix := r.now().Unix()
	if revAt <= 0 {
		revAt = nowUnix
	} else {
		revAt = r.clampFutureTimestamp(revAt, nowUnix)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if revAt > r.state.RevokedIssuers[normFp] {
		r.state.RevokedIssuers[normFp] = revAt
		r.pruneRevokedIssuersLocked()
		_, kept := r.state.RevokedIssuers[normFp]
		return kept
	}
	return false
}

// MergeRevokeAll monotonically advances the global RevokeAllBefore kill watermark.
func (r *PhoneRegistry) MergeRevokeAll(before int64) bool {
	if r == nil || before <= 0 {
		return false
	}
	before = r.clampFutureTimestamp(before, r.now().Unix())
	r.mu.Lock()
	defer r.mu.Unlock()
	if before > r.state.RevokeAllBefore {
		r.state.RevokeAllBefore = before
		return true
	}
	return false
}

func (r *PhoneRegistry) pruneRevokedIssuersLocked() {
	if len(r.state.RevokedIssuers) <= maxRevokedIssuers {
		return
	}
	type issuerEntry struct {
		fp    string
		revAt int64
	}
	entries := make([]issuerEntry, 0, len(r.state.RevokedIssuers))
	for fp, revAt := range r.state.RevokedIssuers {
		entries = append(entries, issuerEntry{fp: fp, revAt: revAt})
	}
	sort.Slice(entries, func(i, j int) bool {
		if entries[i].revAt != entries[j].revAt {
			return entries[i].revAt < entries[j].revAt
		}
		return entries[i].fp < entries[j].fp
	})
	excess := len(entries) - maxRevokedIssuers
	for i := 0; i < excess; i++ {
		delete(r.state.RevokedIssuers, entries[i].fp)
	}
}

func (r *PhoneRegistry) addIPIndexLocked(ip netip.Addr, fp string) {
	list := r.ipIndex[ip]
	if slices.Contains(list, fp) {
		return
	}
	r.ipIndex[ip] = append(list, fp)
}

func (r *PhoneRegistry) removeIPIndexLocked(ipStr, fp string) {
	if ipStr == "" {
		return
	}
	ip, err := netip.ParseAddr(ipStr)
	if err != nil {
		return
	}
	list := r.ipIndex[ip]
	idx := slices.Index(list, fp)
	if idx < 0 {
		return
	}
	list = slices.Delete(list, idx, idx+1)
	if len(list) == 0 {
		delete(r.ipIndex, ip)
	} else {
		r.ipIndex[ip] = list
	}
}

func (r *PhoneRegistry) rebuildIPIndexLocked() {
	r.ipIndex = make(map[netip.Addr][]string, len(r.state.Records))
	for fp, rec := range r.state.Records {
		if rec == nil || rec.IP == "" {
			continue
		}
		if ip, err := netip.ParseAddr(rec.IP); err == nil && ip.IsValid() {
			r.addIPIndexLocked(ip.Unmap(), fp)
		}
	}
}

func (r *PhoneRegistry) pruneLocked() {
	if len(r.state.Records) <= phoneRegistryMaxRecords {
		return
	}
	nowUnix := r.now().Unix()
	type candidate struct {
		fp       string
		priority int
		ts       int64
		created  int64
	}
	evictable := make([]candidate, 0, len(r.state.Records))
	var unexpiredRevoked []candidate
	for fp, rec := range r.state.Records {
		if rec == nil {
			delete(r.state.Records, fp)
			continue
		}
		expired := rec.ExpiresAt > 0 && rec.ExpiresAt <= nowUnix
		revoked := rec.RevokedAt > 0
		switch {
		case expired:
			// Priority 1: expired records (expired certs are already rejected by cert expiry).
			evictable = append(evictable, candidate{fp: fp, priority: 1, ts: rec.ExpiresAt, created: rec.CreatedAt})
		case !revoked:
			// Priority 2: active (non-revoked) records, oldest CreatedAt first.
			evictable = append(evictable, candidate{fp: fp, priority: 2, ts: rec.CreatedAt, created: rec.CreatedAt})
		default:
			// Never evict unexpired revoked tombstones during normal pruning;
			// track separately for the extreme DoS ceiling only.
			unexpiredRevoked = append(unexpiredRevoked, candidate{fp: fp, priority: 3, ts: rec.RevokedAt, created: rec.CreatedAt})
		}
	}

	sortCandidates := func(cands []candidate) {
		sort.Slice(cands, func(i, j int) bool {
			if cands[i].priority != cands[j].priority {
				return cands[i].priority < cands[j].priority
			}
			if cands[i].ts != cands[j].ts {
				return cands[i].ts < cands[j].ts
			}
			if cands[i].created != cands[j].created {
				return cands[i].created < cands[j].created
			}
			return cands[i].fp < cands[j].fp
		})
	}

	if len(r.state.Records) > phoneRegistryMaxRecords && len(evictable) > 0 {
		sortCandidates(evictable)
		excess := min(len(r.state.Records)-phoneRegistryMaxRecords, len(evictable))
		for i := 0; i < excess; i++ {
			fp := evictable[i].fp
			if rec := r.state.Records[fp]; rec != nil {
				r.removeIPIndexLocked(rec.IP, fp)
			}
			delete(r.state.Records, fp)
		}
	}

	if len(unexpiredRevoked) > phoneRegistryMaxRevokedTombstones {
		sortCandidates(unexpiredRevoked)
		excess := len(unexpiredRevoked) - phoneRegistryMaxRevokedTombstones
		for i := 0; i < excess; i++ {
			fp := unexpiredRevoked[i].fp
			if rec := r.state.Records[fp]; rec != nil {
				r.removeIPIndexLocked(rec.IP, fp)
			}
			delete(r.state.Records, fp)
		}
	}
}

func (r *PhoneRegistry) updateLastSeen(fp string, ts int64) {
	if r == nil || fp == "" || ts <= 0 {
		return
	}
	r.lastSeenMu.Lock()
	if ts > r.lastSeen[fp] {
		r.lastSeen[fp] = ts
	}
	r.lastSeenMu.Unlock()
}

func (r *PhoneRegistry) getLastSeen(fp string) int64 {
	if r == nil || fp == "" {
		return 0
	}
	r.lastSeenMu.RLock()
	ts := r.lastSeen[fp]
	r.lastSeenMu.RUnlock()
	return ts
}

// TouchLastSeen updates in-memory LastSeen for any registered phone matching one
// of addrs. Non-phone addresses incur only a single O(1) RLock map lookup.
func (r *PhoneRegistry) TouchLastSeen(addrs []netip.Addr, now time.Time) {
	if r == nil || len(addrs) == 0 {
		return
	}
	var matched []string
	r.mu.RLock()
	for _, a := range addrs {
		if !a.IsValid() {
			continue
		}
		if fps := r.ipIndex[a.Unmap()]; len(fps) > 0 {
			matched = append(matched, fps...)
		}
	}
	r.mu.RUnlock()
	if len(matched) == 0 {
		return
	}
	ts := now.Unix()
	if ts <= 0 {
		return
	}
	r.lastSeenMu.Lock()
	for _, fp := range matched {
		if ts > r.lastSeen[fp] {
			r.lastSeen[fp] = ts
		}
	}
	r.lastSeenMu.Unlock()
}

// Load reads persisted registry state from state_file (if configured and present)
// and restores dynamic blocklist entries. Missing files are not an error.
func (r *PhoneRegistry) Load() error {
	if r == nil {
		return nil
	}
	r.cfgMu.RLock()
	path := r.cfg.StateFile
	r.cfgMu.RUnlock()
	if path == "" {
		return nil
	}

	f, err := os.Open(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("open phone registry state %q: %w", path, err)
	}
	defer f.Close()

	raw, err := io.ReadAll(io.LimitReader(f, maxPhoneRegistryFileBytes+1))
	if err != nil {
		return fmt.Errorf("read phone registry state %q: %w", path, err)
	}
	if len(raw) > maxPhoneRegistryFileBytes {
		return fmt.Errorf("phone registry state %q exceeds max size (%d bytes)", path, maxPhoneRegistryFileBytes)
	}
	if len(strings.TrimSpace(string(raw))) == 0 {
		return nil
	}

	var loaded phoneRegistryState
	if err := json.Unmarshal(raw, &loaded); err != nil {
		return fmt.Errorf("parse phone registry state %q: %w", path, err)
	}

	nowUnix := r.now().Unix()
	r.mu.Lock()
	if killAll := r.clampFutureTimestamp(loaded.RevokeAllBefore, nowUnix); killAll > r.state.RevokeAllBefore {
		r.state.RevokeAllBefore = killAll
	}
	for issuerFp, revAt := range loaded.RevokedIssuers {
		normFp := normalizePhoneFingerprint(issuerFp)
		clampedRevAt := r.clampFutureTimestamp(revAt, nowUnix)
		if normFp != "" && clampedRevAt > r.state.RevokedIssuers[normFp] {
			r.state.RevokedIssuers[normFp] = clampedRevAt
		}
	}
	r.pruneRevokedIssuersLocked()
	for keyFp, rec := range loaded.Records {
		if rec == nil {
			continue
		}
		cp := *rec
		if cp.Fingerprint == "" {
			cp.Fingerprint = keyFp
		}
		norm, parsedIP, err := normalizePhoneRecord(cp, true)
		if err != nil {
			continue
		}
		norm.RevokedAt = r.clampFutureTimestamp(norm.RevokedAt, nowUnix)
		norm.NameUpdatedAt = r.clampFutureTimestamp(norm.NameUpdatedAt, nowUnix)
		ls := norm.LastSeen
		norm.LastSeen = 0
		r.mergeRecordLocked(norm, parsedIP)
		if ls > 0 {
			r.updateLastSeen(norm.Fingerprint, ls)
		}
	}
	r.rebuildIPIndexLocked()
	r.pruneLocked()
	r.mu.Unlock()

	r.applyRevocations()
	return nil
}

// Save atomically persists the current registry state to state_file via
// a unique temp file (.phone_registry-*.tmp, mode 0600) + fsync + os.Rename.
func (r *PhoneRegistry) Save() error {
	if r == nil {
		return nil
	}
	r.cfgMu.RLock()
	path := r.cfg.StateFile
	r.cfgMu.RUnlock()
	if path == "" {
		return nil
	}

	r.saveMu.Lock()
	defer r.saveMu.Unlock()

	r.mu.RLock()
	data, err := json.MarshalIndent(r.state, "", "  ")
	r.mu.RUnlock()
	if err != nil {
		return fmt.Errorf("marshal phone registry state: %w", err)
	}

	dir := filepath.Dir(path)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0700); err != nil {
			return fmt.Errorf("create phone registry state dir %q: %w", dir, err)
		}
	}
	tmpDir := dir
	if tmpDir == "" {
		tmpDir = "."
	}

	f, err := os.CreateTemp(tmpDir, ".phone_registry-*.tmp")
	if err != nil {
		return fmt.Errorf("create temp phone registry state in %q: %w", tmpDir, err)
	}
	tmpPath := f.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if err := f.Chmod(0600); err != nil {
		_ = f.Close()
		return fmt.Errorf("chmod temp phone registry state %q: %w", tmpPath, err)
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return fmt.Errorf("write temp phone registry state %q: %w", tmpPath, err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return fmt.Errorf("sync temp phone registry state %q: %w", tmpPath, err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("close temp phone registry state %q: %w", tmpPath, err)
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return fmt.Errorf("rename phone registry state %q -> %q: %w", tmpPath, path, err)
	}
	cleanup = false
	return nil
}

func (r *PhoneRegistry) saveBestEffort() {
	if err := r.Save(); err != nil && r.l != nil {
		r.l.Error("Failed to persist phone registry state", "error", err)
	}
}

// IsRevokedCert reports whether a verified peer certificate is revoked by the
// phone registry (individual phone revocation, Sub-CA issuer revocation, or the
// global RevokeAllBefore watermark for Sub-CA leaves).
func (r *PhoneRegistry) IsRevokedCert(cc *cert.CachedCertificate) bool {
	if r == nil || cc == nil || cc.Certificate == nil {
		return false
	}
	leafFp := strings.ToLower(strings.TrimSpace(cc.Fingerprint))
	issuerFp := strings.ToLower(strings.TrimSpace(cc.IssuerFingerprint))

	r.mu.RLock()
	defer r.mu.RUnlock()

	if leafFp != "" {
		if rec := r.state.Records[leafFp]; rec != nil && rec.RevokedAt > 0 {
			return true
		}
	}
	if issuerFp != "" {
		if r.state.RevokedIssuers[issuerFp] > 0 {
			return true
		}
		if r.state.RevokeAllBefore > 0 && cc.Certificate.NotBefore().Unix() <= r.state.RevokeAllBefore {
			return true
		}
	}
	return false
}

func (r *PhoneRegistry) isRecordRevokedLocked(rec *PhoneRecord) bool {
	if rec == nil {
		return false
	}
	if rec.RevokedAt > 0 {
		return true
	}
	if rec.IssuerFingerprint != "" && r.state.RevokedIssuers[rec.IssuerFingerprint] > 0 {
		return true
	}
	if r.state.RevokeAllBefore > 0 && (rec.CreatedAt == 0 || rec.CreatedAt <= r.state.RevokeAllBefore) {
		return true
	}
	return false
}

// isPendingVpnAddrsRevoked reports whether any addr in addrs belongs solely to
// revoked phone record(s) (with no active unexpired phone holding that IP).
func (r *PhoneRegistry) isPendingVpnAddrsRevoked(addrs []netip.Addr) bool {
	if r == nil || len(addrs) == 0 {
		return false
	}
	nowUnix := r.now().Unix()
	r.mu.RLock()
	defer r.mu.RUnlock()
	for _, a := range addrs {
		if !a.IsValid() {
			continue
		}
		fps := r.ipIndex[a.Unmap()]
		if len(fps) == 0 {
			continue
		}
		hasRevoked := false
		hasActive := false
		for _, fp := range fps {
			rec := r.state.Records[fp]
			if rec == nil {
				continue
			}
			if r.isRecordRevokedLocked(rec) {
				hasRevoked = true
			} else if rec.ExpiresAt == 0 || nowUnix < rec.ExpiresAt {
				hasActive = true
			}
		}
		if hasRevoked && !hasActive {
			return true
		}
	}
	return false
}

// applyRevocations pushes all revoked phone and issuer fingerprints into
// PKI.DynamicBlocklist() and immediately tears down any active HostMap tunnels
// and in-flight pending handshakes whose peer certificates are now blocklisted or revoked.
func (r *PhoneRegistry) applyRevocations() {
	if r == nil {
		return
	}

	r.mu.RLock()
	var fps []string
	for fp, rec := range r.state.Records {
		if rec != nil && rec.RevokedAt > 0 {
			fps = append(fps, fp)
		}
	}
	for issuerFp, revAt := range r.state.RevokedIssuers {
		if revAt > 0 {
			fps = append(fps, issuerFp)
		}
	}
	r.mu.RUnlock()

	if r.ifce == nil {
		return
	}
	if r.ifce.pki != nil {
		if db := r.ifce.pki.DynamicBlocklist(); db != nil && len(fps) > 0 {
			db.Add(fps...)
		}
	}

	var caPool *cert.CAPool
	if r.ifce.pki != nil {
		caPool = r.ifce.pki.GetCAPool()
	}

	isRevokedCert := func(pc *cert.CachedCertificate) bool {
		if pc == nil {
			return false
		}
		if r.IsRevokedCert(pc) {
			return true
		}
		if caPool != nil {
			if caPool.IsBlocklisted(pc.Fingerprint) || (pc.IssuerFingerprint != "" && caPool.IsBlocklisted(pc.IssuerFingerprint)) {
				return true
			}
		}
		return false
	}

	if r.ifce.hostMap != nil {
		var toClose []*HostInfo
		seen := make(map[*HostInfo]struct{})
		checkHI := func(hi *HostInfo) {
			if hi == nil {
				return
			}
			if _, dup := seen[hi]; dup {
				return
			}
			seen[hi] = struct{}{}
			if hi.ConnectionState == nil || hi.ConnectionState.peerCert == nil {
				return
			}
			if isRevokedCert(hi.ConnectionState.peerCert) {
				toClose = append(toClose, hi)
			}
		}

		r.ifce.hostMap.RLock()
		for _, hi := range r.ifce.hostMap.Indexes {
			checkHI(hi)
		}
		for _, hi := range r.ifce.hostMap.Hosts {
			checkHI(hi)
		}
		for _, list := range r.ifce.hostMap.moreHosts {
			for _, hi := range list {
				checkHI(hi)
			}
		}
		r.ifce.hostMap.RUnlock()

		for _, hi := range toClose {
			if len(r.ifce.writers) > 0 && r.ifce.writers[0] != nil && hi.ConnectionState != nil && hi.ConnectionState.eKey != nil && r.ifce.messageMetrics != nil {
				r.ifce.sendCloseTunnel(hi)
			}
			if r.ifce.lightHouse != nil {
				r.ifce.closeTunnel(hi)
			} else {
				r.ifce.hostMap.DeleteHostInfo(hi)
			}
			if r.ifce.handshakeManager != nil {
				r.ifce.handshakeManager.DeleteHostInfo(hi)
			}
			if r.metricRevoked != nil {
				r.metricRevoked.Inc(1)
			}
		}
	}

	if r.ifce.handshakeManager != nil {
		pendingRemoved := r.ifce.handshakeManager.DeletePendingByFilter(func(hi *HostInfo) bool {
			if hi == nil {
				return false
			}
			if hi.ConnectionState != nil && hi.ConnectionState.peerCert != nil {
				return isRevokedCert(hi.ConnectionState.peerCert)
			}
			return r.isPendingVpnAddrsRevoked(hi.vpnAddrs)
		})
		if pendingRemoved > 0 && r.metricRevoked != nil {
			r.metricRevoked.Inc(int64(pendingRemoved))
		}
	}
}

// ListPhones returns a deterministic view of all known phone records sorted by
// CreatedAt descending (tie-broken by Name asc, then Fingerprint asc).
func (r *PhoneRegistry) ListPhones() []PhoneView {
	if r == nil {
		return nil
	}
	now := r.now()
	nowUnix := now.Unix()

	r.mu.RLock()
	views := make([]PhoneView, 0, len(r.state.Records))
	for _, rec := range r.state.Records {
		if rec == nil {
			continue
		}
		revoked := r.isRecordRevokedLocked(rec)
		expired := rec.ExpiresAt > 0 && nowUnix >= rec.ExpiresAt
		active := !revoked && !expired
		ls := r.getLastSeen(rec.Fingerprint)
		online := active && ls > 0 && now.Sub(time.Unix(ls, 0)) < phoneOnlineThreshold
		views = append(views, PhoneView{
			Fingerprint:       rec.Fingerprint,
			Name:              rec.Name,
			NameUpdatedAt:     rec.NameUpdatedAt,
			IP:                rec.IP,
			IssuerFingerprint: rec.IssuerFingerprint,
			IssuerName:        rec.IssuerName,
			CreatedAt:         rec.CreatedAt,
			ExpiresAt:         rec.ExpiresAt,
			RevokedAt:         rec.RevokedAt,
			RevokedBy:         rec.RevokedBy,
			LastSeen:          ls,
			Active:            active,
			Expired:           expired,
			Revoked:           revoked,
			Online:            online,
		})
	}
	r.mu.RUnlock()

	sort.Slice(views, func(i, j int) bool {
		if views[i].CreatedAt != views[j].CreatedAt {
			return views[i].CreatedAt > views[j].CreatedAt
		}
		if views[i].Name != views[j].Name {
			return views[i].Name < views[j].Name
		}
		return views[i].Fingerprint < views[j].Fingerprint
	})
	return views
}

// RevokeAllBefore returns the current monotonic global kill watermark (Unix seconds).
func (r *PhoneRegistry) RevokeAllBefore() int64 {
	if r == nil {
		return 0
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.state.RevokeAllBefore
}

// RegisterPhone validates, merges locally, persists atomically, and broadcasts
// a phone registration to lighthouses (or sync_with peers when invoked on a lighthouse).
func (r *PhoneRegistry) RegisterPhone(rec PhoneRecord) error {
	if r == nil {
		return errors.New("phone registry is not enabled")
	}
	norm, parsedIP, err := normalizePhoneRecord(rec, false)
	if err != nil {
		return err
	}
	nowUnix := r.now().Unix()
	if norm.CreatedAt == 0 {
		norm.CreatedAt = nowUnix
	}
	norm.RevokedAt = r.clampFutureTimestamp(norm.RevokedAt, nowUnix)
	norm.NameUpdatedAt = r.clampFutureTimestamp(norm.NameUpdatedAt, nowUnix)
	norm.LastSeen = 0

	r.mu.Lock()
	changed := r.mergeRecordLocked(norm, parsedIP)
	r.mu.Unlock()

	if changed {
		if err := r.Save(); err != nil {
			return err
		}
	}
	if norm.RevokedAt > 0 {
		r.applyRevocations()
	}

	raw, err := marshalPhoneSyncPacket(phoneSyncMsg{Op: phoneSyncOpReg, Rec: &norm})
	if err != nil {
		return err
	}
	if norm.RevokedAt > 0 {
		r.broadcastRevocation(raw)
	} else {
		r.broadcastToLighthouses(raw)
	}
	return nil
}

// RenamePhone updates a registered phone's display name locally with a monotonic
// NameUpdatedAt timestamp, persists atomically, and broadcasts the updated
// PhoneRecord to lighthouses (or sync_with peers when invoked on a lighthouse).
func (r *PhoneRegistry) RenamePhone(fp, newName string) (PhoneRecord, error) {
	if r == nil {
		return PhoneRecord{}, errors.New("phone registry is not enabled")
	}
	normFp := normalizePhoneFingerprint(fp)
	if normFp == "" {
		return PhoneRecord{}, fmt.Errorf("%w: invalid phone fingerprint", ErrInvalidPhoneRecord)
	}
	cleanName := sanitizePhoneDisplayName(newName)
	if cleanName == "" {
		return PhoneRecord{}, fmt.Errorf("%w: phone name is required", ErrInvalidPhoneRecord)
	}

	nowUnix := r.now().Unix()
	r.mu.Lock()
	cur := r.state.Records[normFp]
	if cur == nil {
		r.mu.Unlock()
		return PhoneRecord{}, ErrPhoneNotFound
	}
	if r.isRecordRevokedLocked(cur) {
		r.mu.Unlock()
		return PhoneRecord{}, ErrPhoneRevoked
	}
	prevName := cur.Name
	prevNameUpdatedAt := cur.NameUpdatedAt
	nextNameUpdatedAt := max(nowUnix, prevNameUpdatedAt+1)

	cp := *cur
	cp.Name = cleanName
	cp.NameUpdatedAt = nextNameUpdatedAt
	cp.LastSeen = 0

	raw, err := marshalPhoneSyncPacket(phoneSyncMsg{Op: phoneSyncOpReg, Rec: &cp})
	if err != nil {
		r.mu.Unlock()
		return PhoneRecord{}, err
	}

	cur.Name = cleanName
	cur.NameUpdatedAt = nextNameUpdatedAt
	r.mu.Unlock()

	if err := r.Save(); err != nil {
		r.mu.Lock()
		if r.state.Records[normFp] == cur && cur.Name == cleanName && cur.NameUpdatedAt == nextNameUpdatedAt {
			cur.Name = prevName
			cur.NameUpdatedAt = prevNameUpdatedAt
		}
		r.mu.Unlock()
		return PhoneRecord{}, err
	}

	r.broadcastToLighthouses(raw)
	return cp, nil
}

// lookupActiveForReissue validates that fp identifies an active (non-revoked,
// non-expired) phone record whose IP is not currently held by any other active
// record, and returns a defensive copy of that record.
func (r *PhoneRegistry) lookupActiveForReissue(fp string, nowUnix int64) (PhoneRecord, error) {
	if r == nil {
		return PhoneRecord{}, errors.New("phone registry is not enabled")
	}
	normFp := normalizePhoneFingerprint(fp)
	if normFp == "" {
		return PhoneRecord{}, fmt.Errorf("%w: invalid phone fingerprint", ErrInvalidPhoneRecord)
	}

	r.mu.RLock()
	defer r.mu.RUnlock()

	cur := r.state.Records[normFp]
	if cur == nil {
		return PhoneRecord{}, ErrPhoneNotFound
	}
	if r.isRecordRevokedLocked(cur) {
		return PhoneRecord{}, ErrPhoneRevoked
	}
	if cur.ExpiresAt > 0 && nowUnix >= cur.ExpiresAt {
		return PhoneRecord{}, ErrPhoneExpired
	}
	if strings.TrimSpace(cur.IP) == "" {
		return PhoneRecord{}, fmt.Errorf("%w: missing IP", ErrInvalidPhoneRecord)
	}
	_, ip, err := normalizePhoneIP(cur.IP)
	if err != nil {
		return PhoneRecord{}, err
	}
	for _, otherFp := range r.ipIndex[ip] {
		if otherFp == normFp {
			continue
		}
		other := r.state.Records[otherFp]
		if other == nil || r.isRecordRevokedLocked(other) {
			continue
		}
		if other.ExpiresAt > 0 && nowUnix >= other.ExpiresAt {
			continue
		}
		return PhoneRecord{}, fmt.Errorf("%w: %s", ErrPhoneIPConflict, ip)
	}
	return *cur, nil
}

// DisplayNameForIP returns the current display name for an active (non-revoked,
// non-expired) phone record assigned to ip, or "" when ip does not belong to an
// active phone. Performs an O(1) RLock lookup via ipIndex.
func (r *PhoneRegistry) DisplayNameForIP(ip netip.Addr) string {
	name, _, ok := r.DisplayInfoForIP(ip)
	if !ok {
		return ""
	}
	return name
}

// DisplayInfoForIP returns the current display name and name version timestamp
// for an active (non-revoked, non-expired) phone record assigned to ip, or
// ok=false when ip does not belong to an active phone.
func (r *PhoneRegistry) DisplayInfoForIP(ip netip.Addr) (name string, nameUpdatedAt int64, ok bool) {
	if r == nil || !ip.IsValid() {
		return "", 0, false
	}
	nowUnix := r.now().Unix()
	ip = ip.Unmap()

	r.mu.RLock()
	defer r.mu.RUnlock()
	fps := r.ipIndex[ip]
	if len(fps) == 0 {
		return "", 0, false
	}
	var best *PhoneRecord
	for _, fp := range fps {
		rec := r.state.Records[fp]
		if rec == nil || rec.Name == "" {
			continue
		}
		if r.isRecordRevokedLocked(rec) {
			continue
		}
		if rec.ExpiresAt > 0 && nowUnix >= rec.ExpiresAt {
			continue
		}
		if best == nil || rec.CreatedAt > best.CreatedAt || (rec.CreatedAt == best.CreatedAt && rec.Fingerprint < best.Fingerprint) {
			best = rec
		}
	}
	if best == nil {
		return "", 0, false
	}
	return best.Name, best.NameUpdatedAt, true
}

// RevokePhone revokes a single phone certificate fingerprint locally, tears down
// any active tunnel immediately, persists state, and broadcasts the revocation.
func (r *PhoneRegistry) RevokePhone(fp, by string) error {
	if r == nil {
		return errors.New("phone registry is not enabled")
	}
	normFp := normalizePhoneFingerprint(fp)
	if normFp == "" {
		return fmt.Errorf("%w: invalid phone fingerprint", ErrInvalidPhoneRecord)
	}
	nowUnix := r.now().Unix()
	normBy := sanitizePhoneString(by, phoneMaxNameLen)

	changed := r.MergeRevokePhone(normFp, nowUnix, normBy)
	if changed {
		if err := r.Save(); err != nil {
			return err
		}
	}
	r.applyRevocations()

	raw, err := marshalPhoneSyncPacket(phoneSyncMsg{
		Op:     phoneSyncOpRev,
		Scope:  phoneRevScopePhone,
		Target: normFp,
		RevAt:  nowUnix,
		By:     normBy,
	})
	if err != nil {
		return err
	}
	r.broadcastRevocation(raw)
	return nil
}

// RevokeIssuer revokes an entire subordinate CA issuer fingerprint locally, tears
// down all active tunnels signed by it, persists state, and broadcasts the revocation.
func (r *PhoneRegistry) RevokeIssuer(issuerFp, by string) error {
	if r == nil {
		return errors.New("phone registry is not enabled")
	}
	normFp := normalizePhoneFingerprint(issuerFp)
	if normFp == "" {
		return fmt.Errorf("%w: invalid issuer fingerprint", ErrInvalidPhoneRecord)
	}
	nowUnix := r.now().Unix()
	normBy := sanitizePhoneString(by, phoneMaxNameLen)

	changed := r.MergeRevokeIssuer(normFp, nowUnix)
	if changed {
		if err := r.Save(); err != nil {
			return err
		}
	}
	r.applyRevocations()

	raw, err := marshalPhoneSyncPacket(phoneSyncMsg{
		Op:     phoneSyncOpRev,
		Scope:  phoneRevScopeIssuer,
		Target: normFp,
		RevAt:  nowUnix,
		By:     normBy,
	})
	if err != nil {
		return err
	}
	r.broadcastRevocation(raw)
	return nil
}

// RevokeAll advances the global RevokeAllBefore watermark to now, tears down all
// active Sub-CA phone tunnels issued at or before now, persists state, and broadcasts.
func (r *PhoneRegistry) RevokeAll(by string) error {
	if r == nil {
		return errors.New("phone registry is not enabled")
	}
	nowUnix := r.now().Unix()
	normBy := sanitizePhoneString(by, phoneMaxNameLen)

	changed := r.MergeRevokeAll(nowUnix)
	if changed {
		if err := r.Save(); err != nil {
			return err
		}
	}
	r.applyRevocations()

	raw, err := marshalPhoneSyncPacket(phoneSyncMsg{
		Op:    phoneSyncOpRev,
		Scope: phoneRevScopeAll,
		RevAt: nowUnix,
		By:    normBy,
	})
	if err != nil {
		return err
	}
	r.broadcastRevocation(raw)
	return nil
}

// RequestSync sends a snapshot request (lreq) to lighthouses (or sync_with peer
// lighthouses when called on a lighthouse).
func (r *PhoneRegistry) RequestSync() {
	if r == nil {
		return
	}
	raw, err := marshalPhoneSyncPacket(phoneSyncMsg{Op: phoneSyncOpLReq})
	if err != nil {
		return
	}
	r.broadcastToLighthouses(raw)
}

// PickNextFreeIP picks the next unused VPN IP inside pool starting from a
// deterministic FNV-32a offset derived from selfSeed. Usable range skips network
// (.0) / broadcast (.255) addresses as well as the pool's first and last address
// (so a /27 yields 30 usable slots). Revoked and expired phone records release
// their IP slot immediately.
func (r *PhoneRegistry) PickNextFreeIP(pool netip.Prefix, selfSeed string) (netip.Addr, error) {
	if !pool.IsValid() || pool.Addr().Is4In6() {
		return netip.Addr{}, fmt.Errorf("invalid pool CIDR %q", pool)
	}
	pool = pool.Masked()
	if !pool.Addr().Is4() {
		return r.pickNextFreeIPv6(pool, selfSeed)
	}
	bits := pool.Bits()
	if bits == 0 || bits > 30 {
		return netip.Addr{}, fmt.Errorf("IPv4 pool CIDR %s has no usable host slots", pool)
	}

	activeIPs := r.activeIPSet()
	base := binary.BigEndian.Uint32(pool.Addr().AsSlice())
	hostCount := uint64(1) << (32 - bits)
	first := base + 1
	last := base + uint32(hostCount-2)
	span := uint64(last-first) + 1

	h := fnv.New32a()
	_, _ = h.Write([]byte(selfSeed))
	startOffset := uint64(h.Sum32()) % span

	for i := uint64(0); i < span; i++ {
		cand := first + uint32((startOffset+i)%span)
		// Skip .0 network and .255 broadcast octets inside larger-than-/24 pools.
		lastOctet := byte(cand)
		if lastOctet == 0 || lastOctet == 255 {
			continue
		}
		var b [4]byte
		binary.BigEndian.PutUint32(b[:], cand)
		ip := netip.AddrFrom4(b)
		if _, used := activeIPs[ip]; !used {
			return ip, nil
		}
	}
	return netip.Addr{}, ErrPhonePoolExhausted
}

func (r *PhoneRegistry) pickNextFreeIPv6(pool netip.Prefix, selfSeed string) (netip.Addr, error) {
	bits := pool.Bits()
	if bits == 0 || bits > 126 {
		return netip.Addr{}, fmt.Errorf("IPv6 pool CIDR %s has no usable host slots", pool)
	}
	activeIPs := r.activeIPSet()
	hostBits := 128 - bits
	var span uint64
	if hostBits >= 16 {
		span = 65534
	} else {
		span = (uint64(1) << hostBits) - 2
	}
	raw := pool.Addr().As16()
	loBase := binary.BigEndian.Uint64(raw[8:16])

	h := fnv.New32a()
	_, _ = h.Write([]byte(selfSeed))
	startOffset := uint64(h.Sum32()) % span

	for i := uint64(0); i < span; i++ {
		offset := 1 + ((startOffset + i) % span)
		cand := raw
		binary.BigEndian.PutUint64(cand[8:16], loBase+offset)
		ip := netip.AddrFrom16(cand)
		if !pool.Contains(ip) {
			continue
		}
		if _, used := activeIPs[ip]; !used {
			return ip, nil
		}
	}
	return netip.Addr{}, ErrPhonePoolExhausted
}

func (r *PhoneRegistry) activeIPSet() map[netip.Addr]struct{} {
	used := make(map[netip.Addr]struct{})
	if r == nil {
		return used
	}
	nowUnix := r.now().Unix()
	r.mu.RLock()
	for _, rec := range r.state.Records {
		if rec == nil || rec.IP == "" {
			continue
		}
		if r.isRecordRevokedLocked(rec) {
			continue
		}
		if rec.ExpiresAt > 0 && nowUnix >= rec.ExpiresAt {
			continue
		}
		if ip, err := netip.ParseAddr(rec.IP); err == nil && ip.IsValid() {
			used[ip.Unmap()] = struct{}{}
		}
	}
	r.mu.RUnlock()
	return used
}

func marshalPhoneSyncPacket(msg phoneSyncMsg) ([]byte, error) {
	payload, err := json.Marshal(msg)
	if err != nil {
		return nil, err
	}
	if len(payload) > phoneSyncMaxPayloadBytes {
		return nil, fmt.Errorf("phone sync payload size %d exceeds max %d", len(payload), phoneSyncMaxPayloadBytes)
	}
	meta := NebulaMeta{
		Type: NebulaMeta_PhoneSync,
		Details: &NebulaMetaDetails{
			PhonePayload: payload,
		},
	}
	raw, err := meta.Marshal()
	if err != nil {
		return nil, err
	}
	if len(raw) > phoneSyncMaxPacketBytes {
		return nil, fmt.Errorf("phone sync packet size %d exceeds max %d", len(raw), phoneSyncMaxPacketBytes)
	}
	return raw, nil
}

func phoneSyncFits(msg phoneSyncMsg) bool {
	payload, err := json.Marshal(msg)
	if err != nil || len(payload) > phoneSyncMaxPayloadBytes {
		return false
	}
	meta := NebulaMeta{
		Type: NebulaMeta_PhoneSync,
		Details: &NebulaMetaDetails{
			PhonePayload: payload,
		},
	}
	return meta.Size() <= phoneSyncMaxPacketBytes
}

// encodeSyncChunks serializes the full registry snapshot into one or more
// NebulaMeta_PhoneSync packets, each guaranteed <= 1000 bytes (payload <= 900 bytes).
func (r *PhoneRegistry) encodeSyncChunks() ([][]byte, error) {
	if r == nil {
		return nil, nil
	}

	r.mu.RLock()
	killAll := r.state.RevokeAllBefore
	issuerKeys := make([]string, 0, len(r.state.RevokedIssuers))
	revIssuersCopy := make(map[string]int64, len(r.state.RevokedIssuers))
	for k, v := range r.state.RevokedIssuers {
		issuerKeys = append(issuerKeys, k)
		revIssuersCopy[k] = v
	}
	recs := make([]PhoneRecord, 0, len(r.state.Records))
	for _, rec := range r.state.Records {
		if rec == nil {
			continue
		}
		cp := *rec
		cp.LastSeen = r.getLastSeen(rec.Fingerprint)
		recs = append(recs, cp)
	}
	r.mu.RUnlock()

	sort.Strings(issuerKeys)
	sort.Slice(recs, func(i, j int) bool {
		return recs[i].Fingerprint < recs[j].Fingerprint
	})

	var chunks [][]byte
	cur := phoneSyncMsg{
		Op:      phoneSyncOpSync,
		KillAll: killAll,
	}
	hasItems := func(m phoneSyncMsg) bool {
		return len(m.RevIssuers) > 0 || len(m.Recs) > 0
	}
	flush := func() error {
		raw, err := marshalPhoneSyncPacket(cur)
		if err != nil {
			return err
		}
		chunks = append(chunks, raw)
		cur = phoneSyncMsg{
			Op:      phoneSyncOpSync,
			KillAll: killAll,
		}
		return nil
	}

	for _, k := range issuerKeys {
		if cur.RevIssuers == nil {
			cur.RevIssuers = make(map[string]int64)
		}
		cur.RevIssuers[k] = revIssuersCopy[k]
		if !phoneSyncFits(cur) {
			delete(cur.RevIssuers, k)
			if len(cur.RevIssuers) == 0 {
				cur.RevIssuers = nil
			}
			if hasItems(cur) {
				if err := flush(); err != nil {
					return nil, err
				}
			}
			cur.RevIssuers = map[string]int64{k: revIssuersCopy[k]}
		}
	}

	for _, rec := range recs {
		cur.Recs = append(cur.Recs, rec)
		if !phoneSyncFits(cur) {
			cur.Recs = cur.Recs[:len(cur.Recs)-1]
			if hasItems(cur) {
				if err := flush(); err != nil {
					return nil, err
				}
			}
			cur.Recs = []PhoneRecord{rec}
			// If a single record somehow still exceeds budget (defensive), trim optional metadata
			// and finally truncate/clear Name on the chunk copy so snapshot sync cannot stall.
			if !phoneSyncFits(cur) {
				trimmed := rec
				trimmed.IssuerName = ""
				trimmed.RevokedBy = ""
				cur.Recs = []PhoneRecord{trimmed}
				if !phoneSyncFits(cur) {
					runes := []rune(trimmed.Name)
					for len(runes) > 0 && !phoneSyncFits(cur) {
						runes = runes[:len(runes)/2]
						trimmed.Name = strings.TrimSpace(string(runes))
						cur.Recs = []PhoneRecord{trimmed}
					}
					if !phoneSyncFits(cur) {
						trimmed.Name = ""
						cur.Recs = []PhoneRecord{trimmed}
					}
				}
			}
		}
	}

	if len(chunks) == 0 || hasItems(cur) {
		if err := flush(); err != nil {
			return nil, err
		}
	}
	return chunks, nil
}

func (r *PhoneRegistry) broadcastToLighthouses(raw []byte) {
	if r == nil || r.lh == nil || r.lh.ifce == nil || len(raw) == 0 {
		return
	}
	var targets []netip.Addr
	if r.lh.amLighthouse {
		targets = r.lh.GetSyncWith()
	} else {
		targets = r.lh.GetLighthouses()
	}
	if len(targets) == 0 {
		return
	}
	nb := make([]byte, 12)
	out := make([]byte, mtu)
	sent := 0
	for _, dst := range targets {
		if !dst.IsValid() || r.lh.isMyVpnAddr(dst) {
			continue
		}
		r.lh.ifce.SendMessageToVpnAddr(header.LightHouse, 0, dst, raw, nb, out[:0])
		sent++
	}
	if sent > 0 {
		r.lh.metricTx(NebulaMeta_PhoneSync, int64(sent))
	}
}

func (r *PhoneRegistry) broadcastRevocation(raw []byte) {
	r.broadcastToLighthouses(raw)
	if r != nil && r.lh != nil && r.lh.amLighthouse && r.lh.ifce != nil {
		nb := make([]byte, 12)
		out := make([]byte, mtu)
		r.pushPacketsToConnectedExits(r.lh.ifce, [][]byte{raw}, r.now(), nb, out)
	}
}

func (r *PhoneRegistry) forwardToSyncWith(w EncWriter, raw []byte, except netip.Addr, nb, out []byte) {
	if r == nil || r.lh == nil || w == nil || len(raw) == 0 {
		return
	}
	targets := r.lh.GetSyncWith()
	if len(targets) == 0 {
		return
	}
	sent := 0
	for _, dst := range targets {
		if !dst.IsValid() || dst == except || r.lh.isMyVpnAddr(dst) {
			continue
		}
		w.SendMessageToVpnAddr(header.LightHouse, 0, dst, raw, nb, out[:0])
		sent++
	}
	if sent > 0 {
		r.lh.metricTx(NebulaMeta_PhoneSync, int64(sent))
	}
}

func (r *PhoneRegistry) sendSyncSnapshotTo(w EncWriter, dst netip.Addr, nb, out []byte) {
	if r == nil || r.lh == nil || w == nil || !dst.IsValid() {
		return
	}
	chunks, err := r.encodeSyncChunks()
	if err != nil {
		if r.l != nil {
			r.l.Error("Failed to encode PhoneSync snapshot", "error", err)
		}
		return
	}
	for _, raw := range chunks {
		w.SendMessageToVpnAddr(header.LightHouse, 0, dst, raw, nb, out[:0])
	}
	if len(chunks) > 0 {
		r.lh.metricTx(NebulaMeta_PhoneSync, int64(len(chunks)))
	}
}

func (r *PhoneRegistry) connectedExitHostInfos(now time.Time) []*HostInfo {
	if r == nil || r.ifce == nil || r.ifce.hostMap == nil || r.lh == nil {
		return nil
	}
	var exits []*HostInfo
	seen := make(map[*HostInfo]struct{})
	r.ifce.hostMap.RLock()
	for _, hi := range r.ifce.hostMap.Hosts {
		if hi == nil || hi.ConnectionState == nil {
			continue
		}
		if _, dup := seen[hi]; dup {
			continue
		}
		seen[hi] = struct{}{}
		if r.lh.isAnyIsolatedExitAddr(hi.vpnAddrs) {
			continue
		}
		if r.lh.isExitNodeAddrsAt(hi.vpnAddrs, now) {
			exits = append(exits, hi)
		}
	}
	r.ifce.hostMap.RUnlock()
	return exits
}

func (r *PhoneRegistry) pushPacketsToConnectedExits(w EncWriter, packets [][]byte, now time.Time, nb, out []byte) {
	if r == nil || r.lh == nil || w == nil || len(packets) == 0 {
		return
	}
	exits := r.connectedExitHostInfos(now)
	if len(exits) == 0 {
		return
	}
	sent := 0
	for _, hi := range exits {
		for _, raw := range packets {
			w.SendMessageToHostInfo(header.LightHouse, 0, hi, raw, nb, out[:0])
			sent++
		}
	}
	if sent > 0 {
		r.lh.metricTx(NebulaMeta_PhoneSync, int64(sent))
	}
}

// StartPhoneRegistryWorker runs periodic anti-entropy sync on lighthouses (every
// 60s, plus an initial lreq to sync_with peers) and periodic snapshot pulls on
// non-lighthouse exit/admin nodes (on boot and every 30s).
func (r *PhoneRegistry) StartPhoneRegistryWorker(ctx context.Context) {
	if r == nil || r.lh == nil {
		return
	}
	// Request initial snapshot on boot so restarts converge immediately.
	r.RequestSync()

	interval := phoneSyncExitPullInterval
	if r.lh.amLighthouse {
		interval = phoneSyncAntiEntropyInterval
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			r.workerTick()
		}
	}
}

func (r *PhoneRegistry) workerTick() {
	if r == nil || r.lh == nil || r.lh.ifce == nil {
		return
	}
	if !r.lh.amLighthouse {
		r.RequestSync()
		return
	}
	targets := r.lh.GetSyncWith()
	if len(targets) == 0 {
		return
	}
	chunks, err := r.encodeSyncChunks()
	if err != nil {
		if r.l != nil {
			r.l.Error("Failed to encode PhoneSync anti-entropy snapshot", "error", err)
		}
		return
	}
	nb := make([]byte, 12)
	out := make([]byte, mtu)
	sent := 0
	for _, dst := range targets {
		if !dst.IsValid() || r.lh.isMyVpnAddr(dst) {
			continue
		}
		for _, raw := range chunks {
			r.lh.ifce.SendMessageToVpnAddr(header.LightHouse, 0, dst, raw, nb, out[:0])
			sent++
		}
	}
	if sent > 0 {
		r.lh.metricTx(NebulaMeta_PhoneSync, int64(sent))
	}
}

func (r *PhoneRegistry) allowLReq(sender netip.Addr, now time.Time) bool {
	if r == nil {
		return false
	}
	cooldown := r.lreqCooldown
	if cooldown <= 0 {
		return true
	}
	sender = sender.Unmap()
	r.lreqMu.Lock()
	defer r.lreqMu.Unlock()
	if r.lreqLast == nil {
		r.lreqLast = make(map[netip.Addr]time.Time)
	}
	if last, ok := r.lreqLast[sender]; ok {
		if elapsed := now.Sub(last); elapsed >= 0 && elapsed < cooldown {
			return false
		}
	}
	if len(r.lreqLast) >= 256 {
		for addr, ts := range r.lreqLast {
			if elapsed := now.Sub(ts); elapsed < 0 || elapsed >= cooldown {
				delete(r.lreqLast, addr)
			}
		}
		if len(r.lreqLast) >= 1024 {
			clear(r.lreqLast)
		}
	}
	r.lreqLast[sender] = now
	return true
}

func (lh *LightHouse) isExitNodeAddrAt(addr netip.Addr, now time.Time) bool {
	if lh == nil || !addr.IsValid() {
		return false
	}
	addr = addr.Unmap()
	if lh.isIsolatedExitAddr(addr) || lh.isKnownLighthouse(addr) {
		return false
	}
	if lh.hasExplicitIsolatedAllowedTargets() {
		if ifce, ok := lh.ifce.(*Interface); ok && ifce != nil && ifce.isolatedExit != nil {
			return ifce.isolatedExit.isAllowedTargetConfig(addr)
		}
		return lh.isolatedExit != nil && lh.isolatedExit.isAllowedTargetConfig(addr)
	}
	return lh.routeMap().hasExitNatFlagAt(addr, now)
}

func (lh *LightHouse) isExitNodeAddrsAt(addrs []netip.Addr, now time.Time) bool {
	for _, a := range addrs {
		if lh.isExitNodeAddrAt(a, now) {
			return true
		}
	}
	return false
}

func (lh *LightHouse) touchPhoneLastSeen(fromVpnAddrs []netip.Addr, now time.Time) {
	if lh == nil || !lh.amLighthouse || lh.phoneRegistry == nil {
		return
	}
	lh.phoneRegistry.TouchLastSeen(fromVpnAddrs, now)
}

func (r *PhoneRegistry) applySyncPayload(msg phoneSyncMsg) (stateChanged bool, revLearned bool) {
	if msg.KillAll > 0 && r.MergeRevokeAll(msg.KillAll) {
		stateChanged = true
		revLearned = true
	}
	for issuerFp, revAt := range msg.RevIssuers {
		if revAt > 0 && r.MergeRevokeIssuer(issuerFp, revAt) {
			stateChanged = true
			revLearned = true
		}
	}
	for _, rec := range msg.Recs {
		if r.mergeRecord(rec, true) {
			stateChanged = true
			if rec.RevokedAt > 0 {
				revLearned = true
			}
		}
	}
	return stateChanged, revLearned
}

func (r *PhoneRegistry) applyRevPayload(msg phoneSyncMsg, authBy string, forceAuthBy bool, nowUnix int64) (sanitized phoneSyncMsg, stateChanged bool, ok bool) {
	revAt := msg.RevAt
	if revAt <= 0 {
		revAt = nowUnix
	} else {
		revAt = r.clampFutureTimestamp(revAt, nowUnix)
	}
	normAuthBy := sanitizePhoneString(authBy, phoneMaxNameLen)
	by := sanitizePhoneString(msg.By, phoneMaxNameLen)
	if forceAuthBy && normAuthBy != "" {
		by = normAuthBy
	} else if by == "" {
		by = normAuthBy
	}

	switch msg.Scope {
	case phoneRevScopePhone:
		fp := normalizePhoneFingerprint(msg.Target)
		if fp == "" {
			return phoneSyncMsg{}, false, false
		}
		stateChanged = r.MergeRevokePhone(fp, revAt, by)
		return phoneSyncMsg{
			Op:     phoneSyncOpRev,
			Scope:  phoneRevScopePhone,
			Target: fp,
			RevAt:  revAt,
			By:     by,
		}, stateChanged, true

	case phoneRevScopeIssuer:
		fp := normalizePhoneFingerprint(msg.Target)
		if fp == "" {
			return phoneSyncMsg{}, false, false
		}
		stateChanged = r.MergeRevokeIssuer(fp, revAt)
		return phoneSyncMsg{
			Op:     phoneSyncOpRev,
			Scope:  phoneRevScopeIssuer,
			Target: fp,
			RevAt:  revAt,
			By:     by,
		}, stateChanged, true

	case phoneRevScopeAll:
		stateChanged = r.MergeRevokeAll(revAt)
		return phoneSyncMsg{
			Op:    phoneSyncOpRev,
			Scope: phoneRevScopeAll,
			RevAt: revAt,
			By:    by,
		}, stateChanged, true

	default:
		return phoneSyncMsg{}, false, false
	}
}

// handlePhoneSync authenticates and processes an incoming NebulaMeta_PhoneSync packet.
func (lhh *LightHouseHandler) handlePhoneSync(n *NebulaMeta, fromVpnAddrs []netip.Addr, w EncWriter) {
	if lhh.lh == nil || lhh.lh.phoneRegistry == nil || len(fromVpnAddrs) == 0 || n.Details == nil {
		return
	}
	reg := lhh.lh.phoneRegistry
	sender := fromVpnAddrs[0]

	if len(n.Details.PhonePayload) == 0 || len(n.Details.PhonePayload) > phoneSyncMaxPayloadBytes {
		reg.recordRejected("invalid_payload_size", sender)
		return
	}

	// Hard invariant: isolated exit peers (phones) are NEVER permitted to send
	// any PhoneSync message, regardless of certificate groups.
	if lhh.lh.isAnyIsolatedExitAddr(fromVpnAddrs) {
		reg.recordRejected("isolated_sender", sender)
		return
	}

	var hi *HostInfo
	if w != nil {
		hi = w.GetHostInfo(sender)
	}
	if hi != nil && lhh.lh.isAnyIsolatedExitAddr(hi.vpnAddrs) {
		reg.recordRejected("isolated_hostinfo", sender)
		return
	}
	var peerCert *cert.CachedCertificate
	if hi != nil {
		peerCert = hi.GetCert()
	}

	var msg phoneSyncMsg
	if err := json.Unmarshal(n.Details.PhonePayload, &msg); err != nil {
		reg.recordRejected("malformed_json", sender)
		return
	}

	now := reg.now()

	// Non-lighthouse nodes (exits and admins) accept state updates strictly from
	// known lighthouses.
	if !lhh.lh.amLighthouse {
		if !lhh.lh.IsAnyLighthouseAddr(fromVpnAddrs) {
			reg.recordRejected("non_lighthouse_sender", sender)
			return
		}
		switch msg.Op {
		case phoneSyncOpSync:
			stateChanged, _ := reg.applySyncPayload(msg)
			if stateChanged {
				reg.saveBestEffort()
			}
			reg.applyRevocations()

		case phoneSyncOpRev:
			_, stateChanged, ok := reg.applyRevPayload(msg, "", false, now.Unix())
			if !ok {
				reg.recordRejected("invalid_rev", sender)
				return
			}
			if stateChanged {
				reg.saveBestEffort()
			}
			reg.applyRevocations()

		case phoneSyncOpReg:
			if msg.Rec == nil {
				reg.recordRejected("missing_reg_record", sender)
				return
			}
			rec := *msg.Rec
			rec.LastSeen = 0
			if reg.mergeRecord(rec, false) {
				reg.saveBestEffort()
			}
			if rec.RevokedAt > 0 {
				reg.applyRevocations()
			}

		default:
			reg.recordRejected("unsupported_client_op", sender)
		}
		return
	}

	// Lighthouse authorization matrix:
	// - sync_with peer lighthouses: sync, lreq, forwarded reg/rev
	// - admin_groups peers (non-isolated): reg, rev, lreq
	// - exit nodes (exit_nat / isolated_exit_allowed_targets): lreq
	_, isPeerLH := lhh.lh.firstSyncWithAddr(fromVpnAddrs)
	isAdmin := peerCert != nil && reg.isAdminCert(peerCert)
	isExit := lhh.lh.isExitNodeAddrsAt(fromVpnAddrs, now)

	switch msg.Op {
	case phoneSyncOpLReq:
		if !isPeerLH && !isAdmin && !isExit {
			reg.recordRejected("unauthorized_lreq", sender)
			return
		}
		if !reg.allowLReq(sender, now) {
			reg.recordRejected("lreq_cooldown", sender)
			return
		}
		reg.sendSyncSnapshotTo(w, sender, lhh.nb, lhh.out)

	case phoneSyncOpSync:
		if !isPeerLH {
			reg.recordRejected("unauthorized_sync", sender)
			return
		}
		stateChanged, revLearned := reg.applySyncPayload(msg)
		if stateChanged {
			reg.saveBestEffort()
		}
		if revLearned {
			reg.applyRevocations()
			if chunks, err := reg.encodeSyncChunks(); err == nil {
				reg.pushPacketsToConnectedExits(w, chunks, now, lhh.nb, lhh.out)
			}
		}

	case phoneSyncOpReg:
		if !isAdmin && !isPeerLH {
			reg.recordRejected("unauthorized_reg", sender)
			return
		}
		if msg.Rec == nil {
			reg.recordRejected("missing_reg_record", sender)
			return
		}
		norm, parsedIP, err := normalizePhoneRecord(*msg.Rec, false)
		if err != nil {
			reg.recordRejected("invalid_reg_record", sender)
			return
		}
		if norm.CreatedAt == 0 {
			norm.CreatedAt = now.Unix()
		}
		norm.RevokedAt = reg.clampFutureTimestamp(norm.RevokedAt, now.Unix())
		norm.NameUpdatedAt = reg.clampFutureTimestamp(norm.NameUpdatedAt, now.Unix())
		norm.LastSeen = 0
		if !isPeerLH && norm.RevokedAt > 0 && peerCert != nil && peerCert.Certificate != nil {
			if authName := sanitizePhoneString(peerCert.Certificate.Name(), phoneMaxNameLen); authName != "" {
				norm.RevokedBy = authName
			}
		}

		reg.mu.Lock()
		stateChanged := reg.mergeRecordLocked(norm, parsedIP)
		reg.mu.Unlock()
		if stateChanged {
			reg.saveBestEffort()
		}
		if norm.RevokedAt > 0 {
			reg.applyRevocations()
		}
		if !isPeerLH || norm.RevokedAt > 0 {
			if raw, err := marshalPhoneSyncPacket(phoneSyncMsg{Op: phoneSyncOpReg, Rec: &norm}); err == nil {
				if !isPeerLH {
					reg.forwardToSyncWith(w, raw, sender, lhh.nb, lhh.out)
				}
				if norm.RevokedAt > 0 {
					reg.pushPacketsToConnectedExits(w, [][]byte{raw}, now, lhh.nb, lhh.out)
				}
			}
		}

	case phoneSyncOpRev:
		if !isAdmin && !isPeerLH {
			reg.recordRejected("unauthorized_rev", sender)
			return
		}
		var authBy string
		if peerCert != nil && peerCert.Certificate != nil {
			authBy = peerCert.Certificate.Name()
		}
		sanitized, stateChanged, ok := reg.applyRevPayload(msg, authBy, !isPeerLH, now.Unix())
		if !ok {
			reg.recordRejected("invalid_rev", sender)
			return
		}
		if stateChanged {
			reg.saveBestEffort()
		}
		reg.applyRevocations()

		if raw, err := marshalPhoneSyncPacket(sanitized); err == nil {
			if !isPeerLH {
				reg.forwardToSyncWith(w, raw, sender, lhh.nb, lhh.out)
			}
			reg.pushPacketsToConnectedExits(w, [][]byte{raw}, now, lhh.nb, lhh.out)
		}

	default:
		reg.recordRejected("unknown_op", sender)
	}
}
