//go:build !e2e_testing

package udp

import (
	"errors"
	"fmt"
	"log/slog"
	"net"
	"sync/atomic"
	"syscall"

	"golang.org/x/sys/unix"
)

type protectHolder struct {
	fn func(fd int) bool
}

var protectFn atomic.Pointer[protectHolder]

// RegisterProtectFn registers the Android VpnService.protect(fd) callback used
// to exempt Nebula's underlay UDP sockets from the VPN tunnel route. Passing nil
// clears the registered callback.
func RegisterProtectFn(fn func(fd int) bool) {
	if fn == nil {
		protectFn.Store(nil)
		return
	}
	protectFn.Store(&protectHolder{fn: fn})
}

func NewListener(l *slog.Logger, s Settings) (Conn, error) {
	warnMarkUnsupported(l, s.Mark)
	return NewGenericListener(l, s)
}

func NewListenConfig(multi bool) net.ListenConfig {
	return net.ListenConfig{
		Control: func(network, address string, c syscall.RawConn) error {
			var controlErr error
			err := c.Control(func(fd uintptr) {
				if h := protectFn.Load(); h != nil && h.fn != nil {
					if !h.fn(int(fd)) {
						controlErr = errors.New("android VpnService.protect failed for UDP socket")
						return
					}
				}
				if multi {
					if err := syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, unix.SO_REUSEPORT, 1); err != nil {
						controlErr = fmt.Errorf("SO_REUSEPORT failed: %v", err)
						return
					}
				}
			})
			if err != nil {
				return err
			}
			return controlErr
		},
	}
}

func (u *GenericConn) Rebind() error {
	if u == nil || u.UDPConn == nil {
		return nil
	}
	h := protectFn.Load()
	if h == nil || h.fn == nil {
		return nil
	}
	rc, err := u.UDPConn.SyscallConn()
	if err != nil {
		return err
	}
	var protectErr error
	if err := rc.Control(func(fd uintptr) {
		if !h.fn(int(fd)) {
			protectErr = errors.New("android VpnService.protect failed on rebind")
		}
	}); err != nil {
		return err
	}
	return protectErr
}
