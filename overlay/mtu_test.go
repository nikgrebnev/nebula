package overlay

import (
	"net/netip"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestMTUTableLookupAndReload(t *testing.T) {
	var tbl mtuTable
	tbl.update(1300, []Route{
		{Cidr: netip.MustParsePrefix("10.1.0.0/24"), MTU: 1360},
		{Cidr: netip.MustParsePrefix("10.1.0.42/32"), MTU: 1180},
		{Cidr: netip.MustParsePrefix("10.2.0.0/24"), MTU: 0},
		{Cidr: netip.MustParsePrefix("fd00:1::/64"), MTU: 1280},
	})

	cases := []struct {
		name string
		ip   netip.Addr
		want int
	}{
		{name: "specific /32 override", ip: netip.MustParseAddr("10.1.0.42"), want: 1180},
		{name: "subnet override", ip: netip.MustParseAddr("10.1.0.99"), want: 1360},
		{name: "zero route MTU falls back to default", ip: netip.MustParseAddr("10.2.0.5"), want: 1300},
		{name: "ipv6 subnet override", ip: netip.MustParseAddr("fd00:1::10"), want: 1280},
		{name: "unknown ip falls back to default", ip: netip.MustParseAddr("192.0.2.1"), want: 1300},
		{name: "v4-mapped ip unmaps to match v4 route", ip: netip.MustParseAddr("::ffff:10.1.0.42"), want: 1180},
		{name: "invalid addr falls back to default", ip: netip.Addr{}, want: 1300},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := tbl.lookup(tc.ip)
			assert.True(t, ok)
			assert.Equal(t, tc.want, got)
		})
	}

	// Reload: raise default MTU, drop /32 override, keep /24 override, add new /32.
	tbl.update(1400, []Route{
		{Cidr: netip.MustParsePrefix("10.1.0.0/24"), MTU: 1360},
		{Cidr: netip.MustParsePrefix("10.9.0.5/32"), MTU: 1200},
	})

	reloadCases := []struct {
		name string
		ip   netip.Addr
		want int
	}{
		{name: "removed /32 now hits /24", ip: netip.MustParseAddr("10.1.0.42"), want: 1360},
		{name: "new /32 override", ip: netip.MustParseAddr("10.9.0.5"), want: 1200},
		{name: "unknown ip uses updated default", ip: netip.MustParseAddr("192.0.2.1"), want: 1400},
	}

	for _, tc := range reloadCases {
		t.Run("after reload/"+tc.name, func(t *testing.T) {
			got, ok := tbl.lookup(tc.ip)
			assert.True(t, ok)
			assert.Equal(t, tc.want, got)
		})
	}
}

func TestMTUTableConcurrentReloadAndLookup(t *testing.T) {
	var tbl mtuTable
	r1 := []Route{
		{Cidr: netip.MustParsePrefix("10.1.0.0/24"), MTU: 1360},
		{Cidr: netip.MustParsePrefix("10.1.0.42/32"), MTU: 1180},
	}
	r2 := []Route{
		{Cidr: netip.MustParsePrefix("10.1.0.0/24"), MTU: 1360},
		{Cidr: netip.MustParsePrefix("10.1.0.42/32"), MTU: 1220},
	}
	tbl.update(1300, r1)

	host := netip.MustParseAddr("10.1.0.42")
	unknown := netip.MustParseAddr("10.99.0.1")

	var wg sync.WaitGroup
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 200 {
				gotHost, ok := tbl.lookup(host)
				assert.True(t, ok)
				assert.Contains(t, []int{1180, 1220}, gotHost)
				gotUnknown, ok := tbl.lookup(unknown)
				assert.True(t, ok)
				assert.Contains(t, []int{1300, 1400}, gotUnknown)
			}
		}()
	}

	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := range 200 {
			if i%2 == 0 {
				tbl.update(1300, r1)
			} else {
				tbl.update(1400, r2)
			}
		}
	}()
	wg.Wait()
}
