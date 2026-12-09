package nebula

import (
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gaissmai/bart"
	"github.com/slackhq/nebula/config"
	"github.com/slackhq/nebula/test"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const rosL4 = "10.1.0.5"

// cacheNode is a node with roster_cache set and the given lighthouses in its config.
func cacheNode(t *testing.T, path, group string, hosts ...string) (*LightHouse, *rosterTestWriter) {
	l := test.NewLogger()
	c := config.NewC(l)
	y := strings.Replace(rosterNodeYAML(group, hosts...), "  roster_group:", "  roster_cache: \""+path+"\"\n  roster_group:", 1)
	require.NoError(t, c.LoadString(y))
	myVpnNet := netip.MustParsePrefix("10.1.0.1/24")
	nt := new(bart.Lite)
	nt.Insert(myVpnNet)
	cs := &CertState{myVpnNetworks: []netip.Prefix{myVpnNet}, myVpnNetworksTable: nt}
	lh, err := NewLightHouseFromConfig(t.Context(), l, c, cs, nil, nil)
	require.NoError(t, err)
	w := newRosterTestWriter()
	lh.ifce = w
	return lh, w
}

func rec(vpn string, addrs ...string) rosterRecord {
	r := rosterRecord{vpn: netip.MustParseAddr(vpn)}
	for _, a := range addrs {
		r.addrs = append(r.addrs, netip.MustParseAddrPort(a))
	}
	return r
}

func readCacheFile(t *testing.T, path string) rosterCacheFile {
	b, err := os.ReadFile(path)
	require.NoError(t, err)
	var f rosterCacheFile
	require.NoError(t, json.Unmarshal(b, &f))
	return f
}

func cacheVpns(f rosterCacheFile) []string {
	var out []string
	for _, e := range f.Lighthouses {
		out = append(out, e.Vpn)
	}
	return out
}

func noTmp(t *testing.T, dir string) {
	m, err := filepath.Glob(filepath.Join(dir, ".lighthouses-*.tmp"))
	require.NoError(t, err)
	assert.Empty(t, m)
}

func Test_RosterCache_WriteRead(t *testing.T) {
	path := filepath.Join(t.TempDir(), "lighthouses.json")
	lh, w := cacheNode(t, path, "lh", rosL1)
	t0 := time.Now()
	lh.acceptRoster(netip.MustParseAddr(rosL1), []rosterRecord{rec(rosL1, "203.0.113.2:4242"), rec(rosL2, "203.0.113.3:4242")}, t0)
	w.tunnel(rosL2, "lh")
	lh.rosterTick(t0)

	f := readCacheFile(t, path)
	assert.Equal(t, 1, f.Version)
	assert.Equal(t, []string{rosL1, rosL2}, cacheVpns(f))
	st, err := os.Stat(path)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0600), st.Mode().Perm())

	lh2, _ := cacheNode(t, path, "lh", rosL1)
	lh2.loadRosterCache(path, t0.Add(time.Minute))
	e := rosterEntryOf(lh2, rosL2)
	require.NotNil(t, e)
	assert.Equal(t, rosterFromCache, e.source)
	assert.Equal(t, rosterCandidate, e.state)
	assert.Equal(t, []string{"203.0.113.3:4242"}, rosterAddrs(lh2, rosL2))
	e = rosterEntryOf(lh2, rosL1)
	require.NotNil(t, e)
	assert.Equal(t, rosterFromConfig, e.source)
	assert.Contains(t, rosterAddrs(lh2, rosL1), "203.0.113.2:4242")
	assert.Equal(t, []string{rosL1}, lhStrings(lh2), "a cached host is not a lighthouse until it proves itself")
}

func Test_RosterCache_NoRejected(t *testing.T) {
	path := filepath.Join(t.TempDir(), "l.json")
	lh, w := cacheNode(t, path, "lh", rosL1)
	t0 := time.Now()
	lh.acceptRoster(netip.MustParseAddr(rosL1), []rosterRecord{rec(rosL1), rec(rosL2, "203.0.113.3:4242")}, t0)
	w.tunnel(rosL2, "other")
	lh.rosterTick(t0)
	require.Equal(t, rosterRejected, rosterEntryOf(lh, rosL2).state)
	assert.Equal(t, []string{rosL1}, cacheVpns(readCacheFile(t, path)))
}

func Test_RosterCache_WriteOnlyWhenDirty(t *testing.T) {
	path := filepath.Join(t.TempDir(), "l.json")
	lh, _ := cacheNode(t, path, "lh", rosL1)
	t0 := time.Now()
	lh.acceptRoster(netip.MustParseAddr(rosL1), []rosterRecord{rec(rosL1, "203.0.113.2:4242")}, t0)
	lh.rosterTick(t0)
	old := t0.Add(-time.Hour)
	require.NoError(t, os.Chtimes(path, old, old))

	lh.rosterTick(t0.Add(5 * time.Second))
	lh.rosterTick(t0.Add(10 * time.Second))
	st, err := os.Stat(path)
	require.NoError(t, err)
	assert.True(t, st.ModTime().Equal(old), "file was rewritten without a change")

	lh.acceptRoster(netip.MustParseAddr(rosL1), []rosterRecord{rec(rosL1, "203.0.113.9:4242")}, t0.Add(15*time.Second))
	lh.rosterTick(t0.Add(15 * time.Second))
	st, err = os.Stat(path)
	require.NoError(t, err)
	assert.False(t, st.ModTime().Equal(old))
}

// A failed rename (the target is a non-empty directory) is a write error that
// happens after the temp file exists, and works even when tests run as root.
func Test_RosterCache_FailedWriteCleansUp(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "l.json")
	require.NoError(t, os.MkdirAll(filepath.Join(path, "x"), 0755))
	lh, _ := cacheNode(t, path, "lh", rosL1)
	t0 := time.Now()
	lh.acceptRoster(netip.MustParseAddr(rosL1), []rosterRecord{rec(rosL1, "203.0.113.2:4242")}, t0)
	lh.rosterTick(t0)
	noTmp(t, dir)
	assert.True(t, lh.roster.dirty, "a failed write must be retried")

	require.NoError(t, os.RemoveAll(path))
	lh.rosterTick(t0.Add(10 * time.Second))
	_, err := os.Stat(path)
	assert.Error(t, err, "retry is not due yet")
	lh.rosterTick(t0.Add(61 * time.Second))
	assert.Equal(t, []string{rosL1}, cacheVpns(readCacheFile(t, path)))
	assert.False(t, lh.roster.cacheFailing)
}

func Test_RosterCache_Atomic(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "l.json")
	lh, _ := cacheNode(t, path, "lh", rosL1)
	t.Cleanup(func() { createRosterTemp = os.CreateTemp })
	t0 := time.Now()
	from := netip.MustParseAddr(rosL1)
	lh.acceptRoster(from, []rosterRecord{rec(rosL1, "203.0.113.2:4242")}, t0)
	lh.rosterTick(t0)
	before, err := os.ReadFile(path)
	require.NoError(t, err)

	// Not a chmod: root, as in the test container, ignores it.
	createRosterTemp = func(string, string) (*os.File, error) { return nil, os.ErrPermission }
	lh.acceptRoster(from, []rosterRecord{rec(rosL1, "203.0.113.9:4242")}, t0)
	lh.rosterTick(t0.Add(time.Second))
	after, err := os.ReadFile(path)
	require.NoError(t, err)
	assert.Equal(t, before, after)
	noTmp(t, dir)

	createRosterTemp = os.CreateTemp
	lh.rosterTick(t0.Add(70 * time.Second))
	after, err = os.ReadFile(path)
	require.NoError(t, err)
	assert.Contains(t, string(after), "203.0.113.9:4242")
	noTmp(t, dir)
}

func Test_RosterCache_BadFiles(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	fresh := now.Add(-time.Hour).Format(time.RFC3339)
	old := now.Add(-25 * time.Hour).Format(time.RFC3339)
	good := `{"vpn":"` + rosL2 + `","addrs":["203.0.113.3:4242","bad"],"seen":"` + fresh + `"}`
	cases := []struct {
		name    string
		content *string
		want    []string
	}{
		{"no file", nil, nil},
		{"empty", ptr(""), nil},
		{"bad json", ptr("{not json"), nil},
		{"version 2", ptr(`{"version":2,"lighthouses":[` + good + `]}`), nil},
		{"100 KiB", ptr(`{"version":1,"lighthouses":[` + good + `]}` + strings.Repeat(" ", 100<<10)), nil},
		{"bad vpn", ptr(`{"version":1,"lighthouses":[{"vpn":"nope","addrs":[],"seen":"` + fresh + `"}]}`), nil},
		{"foreign vpn", ptr(`{"version":1,"lighthouses":[{"vpn":"10.9.0.1","addrs":[],"seen":"` + fresh + `"}]}`), nil},
		{"own vpn", ptr(`{"version":1,"lighthouses":[{"vpn":"10.1.0.1","addrs":[],"seen":"` + fresh + `"}]}`), nil},
		{"old", ptr(`{"version":1,"lighthouses":[{"vpn":"` + rosL2 + `","addrs":[],"seen":"` + old + `"}]}`), nil},
		{"mixed", ptr(`{"version":1,"lighthouses":[{"vpn":"x","addrs":[],"seen":"` + fresh + `"},` + good + `,{"vpn":"` + rosL3 + `","addrs":[],"seen":"` + old + `"}]}`), []string{rosL2}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "l.json")
			if tc.content != nil {
				require.NoError(t, os.WriteFile(path, []byte(*tc.content), 0600))
			}
			lh, _ := cacheNode(t, path, "lh", rosL1)
			assert.NotPanics(t, func() { lh.loadRosterCache(path, now) })
			var got []string
			for vpn := range lh.roster.entries {
				got = append(got, vpn.String())
			}
			assert.Equal(t, tc.want, got)
		})
	}
}

func ptr(s string) *string { return &s }

func Test_RosterCache_FreshRosterWins(t *testing.T) {
	path := filepath.Join(t.TempDir(), "l.json")
	now := time.Now()
	content := `{"version":1,"lighthouses":[{"vpn":"` + rosL2 + `","addrs":["203.0.113.3:1111"],"seen":"` + now.UTC().Format(time.RFC3339) + `"}]}`
	require.NoError(t, os.WriteFile(path, []byte(content), 0600))
	lh, _ := cacheNode(t, path, "lh", rosL1)
	lh.loadRosterCache(path, now)
	require.Equal(t, []string{"203.0.113.3:1111"}, rosterAddrs(lh, rosL2))

	lh.acceptRoster(netip.MustParseAddr(rosL1), []rosterRecord{rec(rosL1), rec(rosL2, "203.0.113.3:2222")}, now)
	assert.Equal(t, []string{"203.0.113.3:2222"}, rosterAddrs(lh, rosL2))
}

func Test_Roster_ExpireNeedsFreshRosters(t *testing.T) {
	path := filepath.Join(t.TempDir(), "l.json")
	lh, w := cacheNode(t, path, "lh", rosL1)
	l1 := netip.MustParseAddr(rosL1)
	t0 := time.Now()
	lh.acceptRoster(l1, []rosterRecord{rec(rosL1), rec(rosL2, "203.0.113.3:4242")}, t0)
	w.tunnel(rosL2, "lh")
	lh.rosterTick(t0)
	require.Equal(t, []string{rosL1, rosL2}, lhStrings(lh))

	late := t0.Add(25 * time.Hour)
	lh.rosterTick(late)
	assert.Equal(t, []string{rosL1, rosL2}, lhStrings(lh), "no fresh roster, nothing to judge by")

	lh.acceptRoster(l1, []rosterRecord{rec(rosL1)}, late)
	lh.rosterTick(late)
	assert.Equal(t, []string{rosL1}, lhStrings(lh))
	assert.Nil(t, rosterEntryOf(lh, rosL2))
	assert.Empty(t, rosterAddrs(lh, rosL2))
	assert.Equal(t, []string{rosL1}, cacheVpns(readCacheFile(t, path)))
}

func Test_Roster_ConfigNeverExpires(t *testing.T) {
	lh, _ := cacheNode(t, "", "lh", rosL1, rosL2)
	l2 := netip.MustParseAddr(rosL2)
	t0 := time.Now()
	lh.acceptRoster(l2, []rosterRecord{rec(rosL1, "203.0.113.2:4242"), rec(rosL2)}, t0)
	for i := 1; i <= 48; i++ {
		now := t0.Add(time.Duration(i) * time.Hour)
		lh.acceptRoster(l2, []rosterRecord{rec(rosL2)}, now)
		lh.rosterTick(now)
	}
	require.NotNil(t, rosterEntryOf(lh, rosL1))
	assert.Equal(t, []string{rosL1, rosL2}, lhStrings(lh))
}

func Test_Roster_DropsGoneSender(t *testing.T) {
	lh, w := cacheNode(t, "", "lh", rosL1)
	l1 := netip.MustParseAddr(rosL1)
	t0 := time.Now()
	lh.acceptRoster(l1, []rosterRecord{rec(rosL1), rec(rosL2)}, t0)
	w.tunnel(rosL2, "lh")
	lh.rosterTick(t0)
	lh.acceptRoster(netip.MustParseAddr(rosL2), []rosterRecord{rec(rosL4, "203.0.113.5:4242")}, t0)
	require.Equal(t, []string{"203.0.113.5:4242"}, rosterAddrs(lh, rosL4))

	late := t0.Add(25 * time.Hour)
	lh.acceptRoster(l1, []rosterRecord{rec(rosL1), rec(rosL4)}, late)
	lh.rosterTick(late)
	assert.Nil(t, rosterEntryOf(lh, rosL2))
	require.NotNil(t, rosterEntryOf(lh, rosL4))
	assert.Empty(t, rosterAddrs(lh, rosL4))
}

func Test_RosterCache_DisabledNoFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "l.json")
	lh, w := cacheNode(t, path, "", rosL1)
	lh.loadRosterCache(path, time.Now())
	lh.acceptRoster(netip.MustParseAddr(rosL1), []rosterRecord{rec(rosL2)}, time.Now())
	lh.rosterTick(time.Now())
	_, err := os.Stat(path)
	assert.True(t, os.IsNotExist(err))
	assert.Equal(t, 0, w.count(rosL2))

	content := `{"version":1,"lighthouses":[{"vpn":"` + rosL2 + `","addrs":[],"seen":"` + time.Now().UTC().Format(time.RFC3339) + `"}]}`
	require.NoError(t, os.WriteFile(path, []byte(content), 0600))
	lh.loadRosterCache(path, time.Now())
	assert.Empty(t, lh.roster.entries, "roster is off: the file is not read")
}
