package nebula

import (
	"encoding/json"
	"net/http/httptest"
	"net/netip"
	"strings"

	"github.com/slackhq/nebula/test"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func sampleReport() statusReport {
	pin := netip.MustParseAddr("10.0.0.2")
	relay := netip.MustParseAddr("10.0.0.6")
	remote := netip.MustParseAddrPort("192.0.2.5:4242")
	return buildStatusReport([]ControlHostInfo{
		{VpnAddrs: []netip.Addr{netip.MustParseAddr("10.0.0.11")},
			CurrentRemote: remote, PinnedRelay: pin, MessageCounter: 7,
			Paths: []ControlPathStat{{Via: pin, Current: true, HaveRtt: true, RttMs: 12.3, LossPct: 10}}},
		{VpnAddrs: []netip.Addr{netip.MustParseAddr("10.0.0.13")},
			CurrentRelaysToMe: []netip.Addr{relay}},
	}, "1.11.1-test", "5m0s", true, false, nil, nil, nil)
}

// The JSON has to parse back and carry the same numbers, otherwise a metrics
// collector silently records something other than what the page shows.
func Test_StatusJSON_IsValidAndCarriesTheReport(t *testing.T) {
	w := httptest.NewRecorder()
	require.NoError(t, writeStatusJSON(w, sampleReport()))

	assert.Equal(t, "application/json; charset=utf-8", w.Header().Get("Content-Type"))

	var got statusReport
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &got), "response must be parsable JSON")
	assert.Equal(t, "1.11.1-test", got.Version)
	require.Len(t, got.Peers, 2)
	assert.Equal(t, "relay 10.0.0.2 (measured)", got.Peers[0].Path)
	assert.Equal(t, uint64(7), got.Peers[0].Messages)
	assert.Equal(t, 2, got.Counts.Peers)
}

// The template runs on every request, and a failure part way through reaches
// the client as a page that stops in the middle. This is the cheap place to
// find that out.
func Test_StatusHTML_RendersTheSameReport(t *testing.T) {
	w := httptest.NewRecorder()
	require.NoError(t, writeStatusHTML(w, sampleReport()))

	assert.Equal(t, "text/html; charset=utf-8", w.Header().Get("Content-Type"))
	body := w.Body.String()
	assert.Contains(t, body, "nebula 1.11.1-test")
	assert.Contains(t, body, "10.0.0.11")
	assert.Contains(t, body, "relay 10.0.0.2 (measured)")
	assert.Contains(t, body, "relaying for")
	assert.Contains(t, body, "12.3")
	assert.Contains(t, body, "rtt ms")
	assert.Contains(t, body, "loss %")
	assert.False(t, strings.Contains(body, "{{"), "body must not contain unrendered template fields")
}

// An empty listen address means the status page is off, not that the config
// is wrong. Without this, a node with no status block would still start a
// listener: net/http reads a blank Addr as port 80.
func Test_StatusServer_StartWithoutListenIsANoOp(t *testing.T) {
	s := &statusServer{l: test.NewLogger(), listen: ""}
	s.Start()
	assert.Nil(t, s.srv, "server must not start without a listen address")
	s.Stop()
	s.Stop() // a second Stop must be safe
}

func Test_StatusHTML_Lighthouses(t *testing.T) {
	render := func(lhs []ControlLighthouse) string {
		w := httptest.NewRecorder()
		require.NoError(t, writeStatusHTML(w, buildStatusReport(nil, "v", "1s", false, false, lhs, nil, nil)))
		return w.Body.String()
	}
	lhs := []ControlLighthouse{{
		VpnAddr: netip.MustParseAddr("10.0.0.3"), Source: "roster", State: "candidate",
		Addrs:     []netip.AddrPort{netip.MustParseAddrPort("203.0.113.3:4242")},
		From:      []netip.Addr{netip.MustParseAddr("10.0.0.2")},
		LastSeenS: 7,
	}}
	body := render(lhs)
	assert.Contains(t, body, "<h2>lighthouses</h2>")
	assert.Contains(t, body, "203.0.113.3:4242")
	assert.Contains(t, body, "candidate")

	plain := render(nil)
	assert.NotContains(t, plain, "lighthouses")
	assert.Equal(t, plain, render([]ControlLighthouse{}), "an empty list renders like none")
}
