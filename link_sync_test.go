package nebula

import (
	"bytes"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/gaissmai/bart"
	"github.com/slackhq/nebula/config"
	"github.com/slackhq/nebula/test"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var (
	syncA = netip.MustParseAddr("10.128.0.1")
	syncB = netip.MustParseAddr("10.128.0.2")
	syncC = netip.MustParseAddr("10.128.0.3")
	syncN = netip.MustParseAddr("10.128.0.10")
)

func syncLighthouse(t *testing.T, amLh bool, extra string) (*LightHouse, *config.C, *bytes.Buffer) {
	buf := &bytes.Buffer{}
	l := test.NewLoggerWithOutput(buf)
	c := config.NewC(l)
	y := "listen:\n  port: 4242\nlighthouse:\n  am_lighthouse: " + map[bool]string{true: "true", false: "false"}[amLh] + "\n" + extra
	require.NoError(t, c.LoadString(y))
	myVpnNet := netip.MustParsePrefix("10.128.0.1/16")
	nt := new(bart.Lite)
	nt.Insert(myVpnNet)
	cs := &CertState{myVpnNetworks: []netip.Prefix{myVpnNet}, myVpnNetworksTable: nt}
	lh, err := NewLightHouseFromConfig(t.Context(), l, c, cs, nil, nil)
	require.NoError(t, err)
	return lh, c, buf
}

func syncList(hosts ...string) string {
	return "  sync_with: [" + strings.Join(hosts, ", ") + "]\n"
}

func Test_LightHouse_ParseSyncWith(t *testing.T) {
	tests := []struct {
		name    string
		amLh    bool
		hosts   []string
		want    []netip.Addr
		wantErr string
		warn    string
	}{
		{name: "empty", amLh: true, want: []netip.Addr{}},
		{name: "two", amLh: true, hosts: []string{"10.128.0.2", "10.128.0.3"}, want: []netip.Addr{syncB, syncC},
			warn: "has no static_host_map entry"},
		{name: "self dropped", amLh: true, hosts: []string{"10.128.0.1", "10.128.0.2"}, want: []netip.Addr{syncB}},
		{name: "duplicate dropped", amLh: true, hosts: []string{"10.128.0.2", "10.128.0.2"}, want: []netip.Addr{syncB}},
		{name: "garbage", amLh: true, hosts: []string{"10.128.0.2", "nope"}, wantErr: "entry:2"},
		{name: "node ignores", amLh: false, hosts: []string{"10.128.0.2"}, want: []netip.Addr{},
			warn: "lighthouse.sync_with is ignored on a non-lighthouse"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			extra := ""
			if len(tc.hosts) > 0 {
				extra = syncList(tc.hosts...)
			}
			buf := &bytes.Buffer{}
			l := test.NewLoggerWithOutput(buf)
			c := config.NewC(l)
			require.NoError(t, c.LoadString("listen:\n  port: 4242\nlighthouse:\n  am_lighthouse: "+map[bool]string{true: "true", false: "false"}[tc.amLh]+"\n"+extra))
			lh := newTestLighthouse()
			lh.l = l
			lh.amLighthouse = tc.amLh
			lh.myVpnNetworks = []netip.Prefix{netip.MustParsePrefix("10.128.0.1/16")}
			if tc.wantErr != "" {
				_, err := lh.parseSyncWith(c)
				require.Error(t, err)
				assert.Contains(t, err.Error(), tc.wantErr)
				return
			}
			require.NoError(t, lh.reloadSyncWith(c, true, nil))
			assert.Equal(t, tc.want, lh.GetSyncWith())
			if tc.warn != "" {
				assert.Contains(t, buf.String(), tc.warn)
			}
		})
	}
}

func Test_LightHouse_SyncWithReload(t *testing.T) {
	lh, c, _ := syncLighthouse(t, true, syncList("10.128.0.2"))
	assert.Equal(t, []netip.Addr{syncB}, lh.GetSyncWith())

	res := c.ReloadConfigString("listen:\n  port: 4242\nlighthouse:\n  am_lighthouse: true\n" + syncList("10.128.0.2", "10.128.0.3"))
	require.NoError(t, res.Err)
	assert.False(t, res.Failed)
	assert.Equal(t, []netip.Addr{syncB, syncC}, lh.GetSyncWith())

	res = c.ReloadConfigString("listen:\n  port: 4242\nlighthouse:\n  am_lighthouse: true\n" + syncList("10.128.0.2", "nope"))
	require.NoError(t, res.Err)
	assert.True(t, res.Failed)
	assert.Equal(t, []netip.Addr{syncB, syncC}, lh.GetSyncWith())
}

func syncReportBytes(t *testing.T, seq uint64, origin *Addr) []byte {
	msg := NebulaMeta{Type: NebulaMeta_LinkReport, Details: &NebulaMetaDetails{
		Seq: seq, Flags: linkFlagAmRelay, Origin: origin, OriginName: "node-n",
		Links: []*LinkEntry{linkEntry("10.128.0.20", "", 1500, 0)},
	}}
	p, err := msg.Marshal()
	require.NoError(t, err)
	return p
}

var syncRAddr = netip.MustParseAddrPort("1.2.3.4:4242")

func Test_LightHouseHandler_ForwardsDirectReport(t *testing.T) {
	lh, _, _ := syncLighthouse(t, true, syncList("10.128.0.2", "10.128.0.3"))
	w := &linkTestWriter{}
	lhh := lh.NewRequestHandler()
	lhh.HandleRequest(syncRAddr, []netip.Addr{syncN}, syncReportBytes(t, 7, nil), w)

	require.Len(t, lh.linkMap.snapshot(time.Now()), 1)
	assert.Equal(t, syncN, lh.linkMap.snapshot(time.Now())[0].Origin)
	for _, to := range []netip.Addr{syncB, syncC} {
		got := w.to(to)
		require.Len(t, got, 1)
		assert.Equal(t, NebulaMeta_LinkReportForward, got[0].Type)
		assert.Equal(t, syncN, protoAddrOrZero(got[0].Details.Origin))
		assert.Equal(t, "node-n", got[0].Details.OriginName)
		assert.Equal(t, uint64(7), got[0].Details.Seq)
		require.Len(t, got[0].Details.Links, 1)
		assert.Equal(t, uint32(1500), got[0].Details.Links[0].RttUs)
	}
	assert.Empty(t, w.to(syncN))
	assert.Len(t, w.sent, 2)
}

func Test_LightHouseHandler_StaleReportNotForwarded(t *testing.T) {
	lh, _, _ := syncLighthouse(t, true, syncList("10.128.0.2"))
	w := &linkTestWriter{}
	lhh := lh.NewRequestHandler()
	lhh.HandleRequest(syncRAddr, []netip.Addr{syncN}, syncReportBytes(t, 7, nil), w)
	require.Len(t, w.sent, 1)
	lhh.HandleRequest(syncRAddr, []netip.Addr{syncN}, syncReportBytes(t, 3, nil), w)
	assert.Len(t, w.sent, 1)
}

func Test_LightHouseHandler_ForwardAcceptedOnlyFromSyncWith(t *testing.T) {
	x := netip.MustParseAddr("10.128.0.99")
	tests := []struct {
		name   string
		from   netip.Addr
		origin *Addr
		stored bool
	}{
		{"from sync_with", syncB, netAddrToProtoAddr(syncN), true},
		{"from outsider", x, netAddrToProtoAddr(syncN), false},
		{"no origin", syncB, nil, false},
		{"origin is me", syncB, netAddrToProtoAddr(syncA), false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			lh, _, _ := syncLighthouse(t, true, syncList("10.128.0.2", "10.128.0.3"))
			w := &linkTestWriter{}
			msg := NebulaMeta{Type: NebulaMeta_LinkReportForward, Details: &NebulaMetaDetails{
				Seq: 5, Origin: tc.origin, OriginName: "node-n",
				Links: []*LinkEntry{linkEntry("10.128.0.20", "", 1500, 0)},
			}}
			p, err := msg.Marshal()
			require.NoError(t, err)
			lh.NewRequestHandler().HandleRequest(syncRAddr, []netip.Addr{tc.from}, p, w)
			rows := lh.linkMap.snapshot(time.Now())
			if tc.stored {
				require.Len(t, rows, 1)
				assert.Equal(t, syncN, rows[0].Origin)
				assert.Equal(t, "node-n", rows[0].Name)
			} else {
				assert.Empty(t, rows)
			}
			assert.Empty(t, w.sent)
		})
	}
}

func Test_LinkReporter_LighthouseAppliesOwnReport(t *testing.T) {
	lh, c, _ := syncLighthouse(t, true, syncList("10.128.0.2"))
	t0 := time.Now()
	hm := newHostMap(lh.l)
	peer := netip.MustParseAddr("10.128.0.20")
	hm.Hosts[peer] = hostWithStats(peer.String(), map[pathKey]pathStat{{}: statRTT(t0, 10*time.Millisecond, ".")})
	w := &linkTestWriter{}
	r := newLinkReporterFromConfig(lh.l, c, hm, lh, w, syncA,
		func() bool { return true }, func() time.Duration { return time.Minute })

	r.report(t0)

	rows := lh.linkMap.snapshot(t0)
	require.Len(t, rows, 1)
	assert.Equal(t, syncA, rows[0].Origin)
	assert.Len(t, rows[0].Entries, 1)
	got := w.to(syncB)
	require.Len(t, got, 1)
	assert.Equal(t, NebulaMeta_LinkReportForward, got[0].Type)
	assert.Equal(t, syncA, protoAddrOrZero(got[0].Details.Origin))
	require.Len(t, got[0].Details.Links, 1)
}

func Test_ForwardLinkReport_OversizedDoesNotPanic(t *testing.T) {
	lh, _, _ := syncLighthouse(t, true, syncList("10.128.0.2"))
	w := &linkTestWriter{}
	links := make([]*LinkEntry, linkReportMaxEntries+10)
	for i := range links {
		peer := netip.AddrFrom4([4]byte{10, 128, 3, byte(i + 1)})
		via := netip.AddrFrom4([4]byte{10, 128, 4, byte(i + 1)})
		links[i] = &LinkEntry{
			Peer:  netAddrToProtoAddr(peer),
			Via:   netAddrToProtoAddr(via),
			RttUs: 1000,
		}
	}
	msg := &NebulaMeta{
		Type:    NebulaMeta_LinkReport,
		Details: &NebulaMetaDetails{Seq: 9, Links: links},
	}
	assert.NotPanics(t, func() {
		lh.forwardLinkReport(w, msg, syncN, syncN, make([]byte, 32), make([]byte, 12), make([]byte, mtu))
	})
	assert.Empty(t, w.sent)
}
