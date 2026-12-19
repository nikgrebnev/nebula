//go:build !linux

package nebula

import (
	"context"
	"log/slog"
	"net"
	"sync"
	"syscall"

	"golang.org/x/net/icmp"
)

var exitNatMarkWarnOnce sync.Once

// exitNatDialControl logs a single warning on platforms without SO_MARK support
// and leaves outbound exit_nat sockets unmarked.
func exitNatDialControl(l *slog.Logger, mark int) func(network, address string, c syscall.RawConn) error {
	if mark != 0 {
		exitNatMarkWarnOnce.Do(func() {
			if l != nil {
				l.Warn("exit_nat.mark is only supported on Linux; ignoring", "mark", mark)
			}
		})
	}
	return nil
}

func listenICMPv4Datagram(l *slog.Logger, mark int) (net.PacketConn, error) {
	_ = exitNatDialControl(l, mark)
	return icmp.ListenPacket("udp4", "0.0.0.0")
}

func listenICMPv4Raw(_ context.Context, l *slog.Logger, mark int) (net.PacketConn, error) {
	_ = exitNatDialControl(l, mark)
	return icmp.ListenPacket("ip4:icmp", "0.0.0.0")
}
