//go:build !darwin && !android

package nebula

import (
	"context"
	"errors"
	"log/slog"
)

// otherVpnOSDriver is used on non-macOS hosts where PF killswitch and macOS DNS
// switching are unavailable, while exit_client Active-Standby, split routing,
// channel telemetry, and external IP checks remain fully functional.
type otherVpnOSDriver struct{}

func newVpnOSDriver(_ *slog.Logger, _ string) vpnOSDriver {
	return &otherVpnOSDriver{}
}

func (d *otherVpnOSDriver) Capabilities() vpnOSCapabilities {
	return vpnOSCapabilities{}
}

func (d *otherVpnOSDriver) Recover() error {
	return nil
}

func (d *otherVpnOSDriver) Apply(req vpnOSApplyRequest) error {
	if req.Killswitch {
		return errors.New("OS PF killswitch is not supported on this platform")
	}
	if req.ManageDNS {
		return errors.New("OS DNS management is not supported on this platform")
	}
	return nil
}

func (d *otherVpnOSDriver) Restore() error {
	return nil
}

func (d *otherVpnOSDriver) Status() vpnOSStatus {
	return vpnOSStatus{
		Supported:           false,
		KillswitchSupported: false,
		DNSSupported:        false,
		AppliedDNS:          []string{},
	}
}

func (d *otherVpnOSDriver) ProbePhysicalGateway() (string, string, bool) {
	return "", "", false
}

func (d *otherVpnOSDriver) CheckExternalIP(ctx context.Context) vpnExternalIPResult {
	return checkExternalIP(ctx, defaultExternalIPEndpoints)
}
