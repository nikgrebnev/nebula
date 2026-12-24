package nebula

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/slackhq/nebula/config"
	"github.com/slackhq/nebula/test"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func mapJSON(t *testing.T, rep mapReport) string {
	t.Helper()
	w := httptest.NewRecorder()
	require.NoError(t, writeMapJSON(w, rep))
	return w.Body.String()
}

func Test_BuildMapReport(t *testing.T) {
	now := time.Now()
	a := netip.MustParseAddr("10.128.0.10")
	b := netip.MustParseAddr("10.128.0.11")
	r := netip.MustParseAddr("10.128.0.2")

	t.Run("empty", func(t *testing.T) {
		js := mapJSON(t, buildMapReport(nil, nil, now))
		assert.Contains(t, js, `"rows": []`)
		assert.Contains(t, js, `"detours": []`)
	})

	t.Run("row", func(t *testing.T) {
		rows := []linkRowView{{
			Origin: a, Name: "node-a", Seq: 5, Updated: now.Add(-9 * time.Second), Flags: linkFlagAmRelay,
			Entries: []linkEntryView{
				{Peer: b, RttUs: 12345, LossPermille: 55, AgeS: 7, Active: true, BulkState: bulkStateCode("ok"), At: now.Add(-3 * time.Second)},
				{Peer: r, Via: r, RttUs: 2000, BulkState: bulkStateCode("cut"), At: now},
			},
		}}
		rep := buildMapReport(rows, nil, now)
		require.Len(t, rep.Rows, 1)
		row := rep.Rows[0]
		assert.Equal(t, "node-a", row.Name)
		assert.Equal(t, 9, row.AgeS)
		assert.True(t, row.AmRelay)
		assert.False(t, row.ChainReady)
		require.Len(t, row.Entries, 2)
		assert.Equal(t, "direct", row.Entries[0].Via)
		assert.Equal(t, 12.3, row.Entries[0].RttMs)
		assert.Equal(t, 5.5, row.Entries[0].LossPct)
		assert.Equal(t, 10, row.Entries[0].AgeS)
		assert.True(t, row.Entries[0].Active)
		assert.Equal(t, "ok", row.Entries[0].Bulk)
		assert.Equal(t, r.String(), row.Entries[1].Via)
		assert.False(t, row.Entries[1].Active)
		assert.Equal(t, "cut", row.Entries[1].Bulk)
	})

	t.Run("no entries", func(t *testing.T) {
		js := mapJSON(t, buildMapReport([]linkRowView{{Origin: a, Updated: now}}, nil, now))
		assert.Contains(t, js, `"entries": []`)
	})

	t.Run("detours pass through", func(t *testing.T) {
		d := []mapDetour{{Target: a.String(), Relay: r.String(), CostMs: 4.5}}
		assert.Equal(t, d, buildMapReport(nil, d, now).Detours)
	})
}

func Test_MapHandler(t *testing.T) {
	l := test.NewLogger()

	t.Run("no map", func(t *testing.T) {
		h := mapHandler(l, func(time.Time) (mapReport, bool) { return mapReport{}, false })
		w := httptest.NewRecorder()
		h(w, httptest.NewRequest("GET", "/map.json", nil))
		assert.Equal(t, http.StatusNotFound, w.Code)
	})

	t.Run("map", func(t *testing.T) {
		want := buildMapReport([]linkRowView{{Origin: netip.MustParseAddr("10.128.0.10"), Seq: 3, Updated: time.Now()}}, nil, time.Now())
		h := mapHandler(l, func(time.Time) (mapReport, bool) { return want, true })
		w := httptest.NewRecorder()
		h(w, httptest.NewRequest("GET", "/map.json", nil))
		assert.Equal(t, http.StatusOK, w.Code)
		assert.True(t, strings.HasPrefix(w.Header().Get("Content-Type"), "application/json"))
		var got mapReport
		require.NoError(t, json.Unmarshal(w.Body.Bytes(), &got))
		assert.Equal(t, want, got)
	})

	t.Run("post", func(t *testing.T) {
		h := mapHandler(l, func(time.Time) (mapReport, bool) { return mapReport{}, true })
		w := httptest.NewRecorder()
		h(w, httptest.NewRequest("POST", "/map.json", nil))
		assert.Equal(t, http.StatusMethodNotAllowed, w.Code)
		assert.NotEmpty(t, w.Header().Get("Allow"))
	})
}

func Test_StatusServer_MapAndBulkRegistered(t *testing.T) {
	s := &statusServer{
		l:    test.NewLogger(),
		ctrl: &Control{f: &Interface{lightHouse: &LightHouse{}}},
	}
	mux := newStatusMux(s)

	// No map at all (routeMap() is nil): 404.
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, httptest.NewRequest("GET", "/map.json", nil))
	assert.Equal(t, http.StatusNotFound, w.Code)

	// A node with its copy of the map answers 200.
	lh := &LightHouse{nodeMap: newNodeLinkMap()}
	s.ctrl = &Control{f: &Interface{lightHouse: lh}}
	w = httptest.NewRecorder()
	mux.ServeHTTP(w, httptest.NewRequest("GET", "/map.json", nil))
	assert.Equal(t, http.StatusOK, w.Code)

	w = httptest.NewRecorder()
	mux.ServeHTTP(w, httptest.NewRequest("GET", "/whatever", nil))
	assert.Equal(t, http.StatusFound, w.Code)

	// GET /map renders the read-only HTML topology viewer; POST is rejected.
	w = httptest.NewRecorder()
	mux.ServeHTTP(w, httptest.NewRequest("GET", "/map", nil))
	assert.Equal(t, http.StatusOK, w.Code)
	assert.Contains(t, w.Header().Get("Content-Type"), "text/html")
	assert.NotEmpty(t, w.Header().Get("Content-Security-Policy"))
	assert.Contains(t, w.Body.String(), "/map.json")
	assert.Contains(t, w.Body.String(), "/status.json")
	assert.Contains(t, w.Body.String(), "buildHopModel")
	assert.Contains(t, w.Body.String(), `data-mode="hops"`)
	assert.Contains(t, w.Body.String(), "/bulk-test")
	assert.Contains(t, w.Body.String(), "runBulkTest")

	w = httptest.NewRecorder()
	mux.ServeHTTP(w, httptest.NewRequest("HEAD", "/map", nil))
	assert.Equal(t, http.StatusOK, w.Code)
	assert.Empty(t, w.Body.Bytes())

	w = httptest.NewRecorder()
	mux.ServeHTTP(w, httptest.NewRequest("POST", "/map", nil))
	assert.Equal(t, http.StatusMethodNotAllowed, w.Code)

	// GET /bulk-test returns valid JSON; DELETE is rejected.
	w = httptest.NewRecorder()
	mux.ServeHTTP(w, httptest.NewRequest("GET", "/bulk-test", nil))
	assert.Equal(t, http.StatusOK, w.Code)
	assert.Contains(t, w.Header().Get("Content-Type"), "application/json")

	w = httptest.NewRecorder()
	mux.ServeHTTP(w, httptest.NewRequest("DELETE", "/bulk-test", nil))
	assert.Equal(t, http.StatusMethodNotAllowed, w.Code)
}

func Test_BuildLinkEntriesGated_BulkStateAndGate(t *testing.T) {
	now := time.Unix(2000, 0)
	peer := netip.MustParseAddr("10.128.0.20")
	hi := &HostInfo{
		vpnAddrs: []netip.Addr{peer},
		bulkStats: map[pathKey]bulkResult{
			{}: {State: "cut", At: now.Add(-5 * time.Second)},
		},
	}
	hi.notePathRound(&pathProbeState{
		started: now.Add(-2 * time.Second),
		legs:    []probeLeg{{rtt: 5 * time.Millisecond, got: true}},
	})
	r := netip.MustParseAddrPort("10.0.0.20:4242")
	hi.remote.Store(&remoteVia{addr: r})

	ungated := buildLinkEntriesGated([]*HostInfo{hi}, now, time.Minute, false)
	require.Len(t, ungated, 1)
	assert.Equal(t, bulkStateCode("cut"), ungated[0].BulkState)
	assert.Equal(t, uint32(0), ungated[0].LossPermille)

	gated := buildLinkEntriesGated([]*HostInfo{hi}, now, time.Minute, true)
	require.Len(t, gated, 1)
	assert.Equal(t, bulkStateCode("cut"), gated[0].BulkState)
	assert.Equal(t, uint32(1000), gated[0].LossPermille, "bulk_probe_gate must mark cut path 100%% lossy in link reports")
}

func TestLinkFlagExitNat_EndToEnd(t *testing.T) {
	t0 := time.Now().Add(-5 * time.Second)
	l := test.NewLogger()

	exitNode := netip.MustParseAddr("10.128.0.50")
	clientNode := netip.MustParseAddr("10.128.0.60")
	lh1Addr := netip.MustParseAddr("10.128.0.11")
	lh2Addr := netip.MustParseAddr("10.128.0.12")

	// 1. Exit node generates LinkReport with linkFlagExitNat via linkReporter.
	exitLH := newTestLighthouse()
	lhs := []netip.Addr{lh1Addr}
	exitLH.lighthouses.Store(&lhs)
	exitWriter := &linkTestWriter{}
	repCfg := config.NewC(l)
	reporter := newLinkReporterFromConfig(l, repCfg, newHostMap(l), exitLH, exitWriter,
		exitNode, func() bool { return true }, func() time.Duration { return time.Minute })
	reporter.lowMTU = func() bool { return true }
	reporter.exitNat = func() bool { return true }
	reporter.selfName = func() string { return "eu-exit-1" }
	reporter.report(t0)

	sentToLH1 := exitWriter.to(lh1Addr)
	require.Len(t, sentToLH1, 1)
	assert.Equal(t, linkFlagAmRelay|linkFlagLowMTU|linkFlagExitNat, sentToLH1[0].Details.Flags)

	// 2. Lighthouse 1 ingests LinkReport into linkMap and forwards LinkReportForward to Lighthouse 2.
	lh1, _, _ := syncLighthouse(t, true, "  sync_with:\n    - 10.128.0.12\n")
	lh1.myVpnNetworks = []netip.Prefix{netip.PrefixFrom(lh1Addr, 32)}
	lh1Handler := lh1.NewRequestHandler()
	lh1FwdWriter := &linkTestWriter{}
	require.True(t, lh1Handler.handleLinkReport(sentToLH1[0], []netip.Addr{exitNode}, t0))
	lh1.forwardLinkReport(lh1FwdWriter, sentToLH1[0], exitNode, exitNode, make([]byte, mtu), make([]byte, 12), make([]byte, mtu))

	fwdToLH2 := lh1FwdWriter.to(lh2Addr)
	require.Len(t, fwdToLH2, 1)
	assert.Equal(t, NebulaMeta_LinkReportForward, fwdToLH2[0].Type)
	assert.Equal(t, linkFlagAmRelay|linkFlagLowMTU|linkFlagExitNat, fwdToLH2[0].Details.Flags)

	// 3. Lighthouse 2 ingests LinkReportForward and pushes MapPush to clientNode.
	lh2, _, _ := syncLighthouse(t, true, "  sync_with:\n    - 10.128.0.11\n")
	lh2.myVpnNetworks = []netip.Prefix{netip.PrefixFrom(lh2Addr, 32)}
	lh2Handler := lh2.NewRequestHandler()
	require.True(t, lh2Handler.handleLinkReportForward(fwdToLH2[0], []netip.Addr{lh1Addr}, t0))
	// Register clientNode as a reporting node so pushRows sends it exitNode's row.
	require.True(t, lh2.linkMap.apply(clientNode, 1, 0, nil, t0))

	pushWriter := newMapPushTestWriter(clientNode)
	lh2.ifce = pushWriter
	lh2.pushRows(newMapPushWorker(), lh2.linkMap.snapshot(t0), 30*time.Second, t0)

	var pushedToClient []*NebulaMeta
	for _, s := range pushWriter.sent {
		if s.to == clientNode {
			pushedToClient = append(pushedToClient, s.msg)
		}
	}
	require.Len(t, pushedToClient, 1)
	assert.Equal(t, NebulaMeta_MapPush, pushedToClient[0].Type)
	assert.Equal(t, linkFlagAmRelay|linkFlagLowMTU|linkFlagExitNat, pushedToClient[0].Details.Flags)

	// 4. Client node applies MapPush into nodeMap and queries exitNatMapNodes + /map.json.
	clientLH := newTestLighthouse()
	clientLH.myVpnNetworks = []netip.Prefix{netip.PrefixFrom(clientNode, 32)}
	clientLHs := []netip.Addr{lh2Addr}
	clientLH.lighthouses.Store(&clientLHs)
	clientLH.nodeMap = newNodeLinkMap()
	clientLH.NewRequestHandler().handleMapPush(pushedToClient[0], []netip.Addr{lh2Addr}, t0)

	now := t0.Add(5 * time.Second)
	discovered := clientLH.exitNatMapNodes(now)
	require.Len(t, discovered, 1)
	assert.Equal(t, exitNode, discovered[0].VPNAddr)
	assert.Equal(t, "eu-exit-1", discovered[0].Name)
	assert.True(t, discovered[0].LowMTU)
	assert.True(t, discovered[0].AmRelay)
	assert.Equal(t, 5, discovered[0].AgeS)

	s := &statusServer{
		l:    l,
		ctrl: &Control{f: &Interface{lightHouse: clientLH}},
	}
	mux := newStatusMux(s)
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/map.json", nil))
	require.Equal(t, http.StatusOK, w.Code)
	assert.Contains(t, w.Body.String(), `"exitNat": true`)

	var rep mapReport
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &rep))
	require.Len(t, rep.Rows, 1)
	assert.True(t, rep.Rows[0].ExitNat)
	assert.Equal(t, "eu-exit-1", rep.Rows[0].Name)

	// Verify /map UI exposes exitNat flag and E badge.
	uiW := httptest.NewRecorder()
	mux.ServeHTTP(uiW, httptest.NewRequest(http.MethodGet, "/map", nil))
	require.Equal(t, http.StatusOK, uiW.Code)
	assert.Contains(t, uiW.Body.String(), `flags.push("exitNat")`)
	assert.Contains(t, uiW.Body.String(), `r.exitNat ? "E"`)
}

func Test_StatusServer_MapViewReflectsRenamedPhoneName(t *testing.T) {
	l := test.NewLogger()
	now := time.Now().UTC().Truncate(time.Second)
	phoneIP := netip.MustParseAddr("10.99.0.174")

	nm := newNodeLinkMap()
	nm.setOriginName(phoneIP, "phone-174")
	nm.apply(phoneIP, 1, 0, nil, now)

	reg, err := newPhoneRegistry(l, PhoneVpnConfig{Enabled: true}, nil, nil)
	require.NoError(t, err)
	reg.nowFn = func() time.Time { return now }
	fp := strings.Repeat("a", 64)
	require.NoError(t, reg.RegisterPhone(PhoneRecord{
		Fingerprint: fp,
		Name:        "phone-174",
		IP:          phoneIP.String(),
		CreatedAt:   now.Unix(),
		ExpiresAt:   now.Add(24 * time.Hour).Unix(),
	}))
	_, err = reg.RenamePhone(fp, "Travel Phone")
	require.NoError(t, err)

	s := &statusServer{
		l:    l,
		ctrl: &Control{f: &Interface{lightHouse: &LightHouse{nodeMap: nm}, phoneRegistry: reg}},
	}
	rep, ok := s.mapView(now)
	require.True(t, ok)
	require.Len(t, rep.Rows, 1)
	assert.Equal(t, "Travel Phone", rep.Rows[0].Name)
}
