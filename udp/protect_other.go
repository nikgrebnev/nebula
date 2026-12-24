//go:build !android

package udp

// RegisterProtectFn is a no-op on non-Android platforms where underlay UDP
// sockets do not need VpnService.protect(fd) exemption.
func RegisterProtectFn(_ func(fd int) bool) {}
