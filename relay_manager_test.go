package nebula

import (
	"bytes"
	"context"
	"log/slog"
	"net/netip"
	"testing"

	"github.com/gaissmai/bart"
	"github.com/slackhq/nebula/config"
	"github.com/slackhq/nebula/test"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestStartRelaysLogDedupe verifies that repeated attempts with the same relay set drop the log
// chatter to Debug, mirroring how the normal handshake retry loop quiets down once it's already
// announced its targets.
func TestStartRelaysLogDedupe(t *testing.T) {
	vpnIp := netip.MustParseAddr("100.64.99.4")
	otherRelay := netip.MustParseAddr("100.64.99.5")

	newHH := func() *HandshakeHostInfo {
		// Use the target's own vpnIp as the "relay" so the loop body skips it without
		// touching any sender-side state. That isolates the test to the level-selection
		// behavior of the top-level "Attempt to relay through hosts" log.
		hostinfo := &HostInfo{
			vpnAddrs:     []netip.Addr{vpnIp},
			localIndexId: 1,
			remotes:      NewRemoteList([]netip.Addr{vpnIp}, nil),
		}
		hostinfo.remotes.relays = []netip.Addr{vpnIp}
		return &HandshakeHostInfo{hostinfo: hostinfo}
	}

	// Park any extra relay addresses we'll introduce mid-test in myVpnAddrsTable so the loop
	// body always skips before touching f.Handshake (which would need a real handshakeManager).
	addrTable := new(bart.Lite)
	addrTable.Insert(netip.PrefixFrom(otherRelay, otherRelay.BitLen()))
	f := &Interface{myVpnAddrsTable: addrTable}

	newRM := func(buf *bytes.Buffer) *relayManager {
		l := test.NewLoggerWithOutputAndLevel(buf, slog.LevelDebug)
		rm := &relayManager{l: l, hostmap: newHostMap(l)}
		rm.useRelays.Store(true)
		return rm
	}

	const msg = `msg="Attempt to relay through hosts"`

	t.Run("first attempt logs at Info", func(t *testing.T) {
		var buf bytes.Buffer
		rm := newRM(&buf)
		hh := newHH()
		rm.StartRelays(f, vpnIp, hh, nil)
		assert.Equal(t, []netip.Addr{vpnIp}, hh.lastRelays, "lastRelays should record the relay set we just attempted")
		assert.Contains(t, buf.String(), "level=INFO "+msg, "expected Info level on first attempt")
	})

	t.Run("repeat attempt with same relays drops to Debug", func(t *testing.T) {
		var buf bytes.Buffer
		rm := newRM(&buf)
		hh := newHH()
		rm.StartRelays(f, vpnIp, hh, nil)
		first := append([]netip.Addr(nil), hh.lastRelays...)
		buf.Reset()
		rm.StartRelays(f, vpnIp, hh, nil)
		assert.Equal(t, first, hh.lastRelays)
		assert.Contains(t, buf.String(), "level=DEBUG "+msg, "expected Debug level on identical retry")
		assert.NotContains(t, buf.String(), "level=INFO "+msg, "Info should not fire on identical retry")
	})

	t.Run("changed relay list bumps back to Info", func(t *testing.T) {
		var buf bytes.Buffer
		rm := newRM(&buf)
		hh := newHH()
		rm.StartRelays(f, vpnIp, hh, nil)
		buf.Reset()

		// The lighthouse handed us a new set this round.
		hh.hostinfo.remotes.relays = []netip.Addr{vpnIp, otherRelay}

		rm.StartRelays(f, vpnIp, hh, nil)
		assert.Equal(t, []netip.Addr{vpnIp, otherRelay}, hh.lastRelays)
		assert.Contains(t, buf.String(), "level=INFO "+msg, "expected Info when the relay list changes")
	})

	t.Run("disabled relays clears lastRelays and emits no Attempt log", func(t *testing.T) {
		var buf bytes.Buffer
		rm := newRM(&buf)
		rm.useRelays.Store(false)
		hh := newHH()
		hh.lastRelays = []netip.Addr{vpnIp}

		rm.StartRelays(f, vpnIp, hh, nil)
		assert.Nil(t, hh.lastRelays, "with relays disabled lastRelays should be cleared")
		assert.NotContains(t, buf.String(), msg, "should not log when we shortcut out")
	})
}

func TestRelayManagerChainKeys(t *testing.T) {
	a1, a2 := netip.MustParseAddr("100.64.0.2"), netip.MustParseAddr("100.64.0.3")
	cases := []struct {
		name      string
		yaml      string
		wantPeers []netip.Addr
		wantUse   bool
		wantReady bool
		notPeer   netip.Addr
	}{
		{"defaults", "relay:\n  am_relay: true\n", nil, false, false, a1},
		{"list", "relay:\n  am_relay: true\n  chain_peers: [100.64.0.2, 100.64.0.3]\n  use_chains: true\n", []netip.Addr{a1, a2}, true, true, netip.MustParseAddr("100.64.0.9")},
		{"bad address skipped", "relay:\n  am_relay: true\n  chain_peers: [nonsense, 100.64.0.2]\n", []netip.Addr{a1}, false, true, a2},
		{"list without am_relay", "relay:\n  chain_peers: [100.64.0.2]\n", []netip.Addr{a1}, false, false, a2},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			l := test.NewLogger()
			c := config.NewC(l)
			require.NoError(t, c.LoadString(tc.yaml))
			rm := NewRelayManager(context.Background(), l, newHostMap(l), c)
			for _, p := range tc.wantPeers {
				assert.True(t, rm.isChainPeer(p), p.String())
			}
			assert.False(t, rm.isChainPeer(tc.notPeer))
			require.NotNil(t, rm.chainPeers.Load(), "empty list must be an empty map, not nil")
			assert.Equal(t, tc.wantUse, rm.GetUseChains())
			assert.Equal(t, tc.wantReady, rm.chainReady())
		})
	}

	t.Run("reload", func(t *testing.T) {
		l := test.NewLogger()
		c := config.NewC(l)
		require.NoError(t, c.LoadString("relay:\n  am_relay: true\n  chain_peers: [100.64.0.2]\n"))
		rm := NewRelayManager(context.Background(), l, newHostMap(l), c)
		require.True(t, rm.chainReady())
		require.NoError(t, c.ReloadConfigString("relay:\n  am_relay: true\n  chain_peers: [100.64.0.3]\n  use_chains: true\n"))
		assert.False(t, rm.isChainPeer(a1))
		assert.True(t, rm.isChainPeer(a2))
		assert.True(t, rm.GetUseChains())
		require.NoError(t, c.ReloadConfigString("relay:\n  am_relay: true\n"))
		assert.False(t, rm.chainReady())
		assert.False(t, rm.GetUseChains())
	})
}
