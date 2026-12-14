package nebula

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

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
