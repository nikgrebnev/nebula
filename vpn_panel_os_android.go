//go:build android

package nebula

import (
	"context"
	"log/slog"
	"sync"
)

// androidVpnOSDriver reports Android VpnService status to the loopback
// vpn_panel UI without attempting shell routing, PF, or scutil DNS changes,
// because Android VpnService owns the TUN route (0.0.0.0/0) and DNS.
type androidVpnOSDriver struct {
	mu     sync.Mutex
	active bool
}

func newVpnOSDriver(_ *slog.Logger, _ string) vpnOSDriver {
	return &androidVpnOSDriver{}
}

func (d *androidVpnOSDriver) Capabilities() vpnOSCapabilities {
	return vpnOSCapabilities{
		Supported:           true,
		KillswitchSupported: false,
		DNSSupported:        false,
		RouteSupported:      false,
	}
}

func (d *androidVpnOSDriver) Recover() error {
	return nil
}

func (d *androidVpnOSDriver) Apply(req vpnOSApplyRequest) error {
	d.mu.Lock()
	d.active = !req.isEmpty()
	d.mu.Unlock()
	return nil
}

func (d *androidVpnOSDriver) Restore() error {
	d.mu.Lock()
	d.active = false
	d.mu.Unlock()
	return nil
}

func (d *androidVpnOSDriver) Status() vpnOSStatus {
	d.mu.Lock()
	active := d.active
	d.mu.Unlock()

	st := vpnOSStatus{
		Supported:           true,
		KillswitchSupported: false,
		DNSSupported:        false,
		ActiveService:       "android-vpn",
		AppliedDNS:          []string{},
	}
	if active {
		st.ActiveIface = "tun"
	}
	return st
}

func (d *androidVpnOSDriver) ProbePhysicalGateway() (string, string, bool) {
	return "", "", false
}

func (d *androidVpnOSDriver) CheckExternalIP(ctx context.Context) vpnExternalIPResult {
	return checkExternalIP(ctx, defaultExternalIPEndpoints)
}
