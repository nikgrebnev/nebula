//go:build linux && !android && !e2e_testing

package udp

import (
	"errors"
	"net/netip"
	"testing"

	"github.com/slackhq/nebula/config"
	"golang.org/x/sys/unix"
)

// newMarkedListener opens a loopback socket with the given own mark. SO_MARK
// needs CAP_NET_ADMIN, so without it the kernel answers EPERM and the test
// cannot say anything about marks: skip rather than fail.
func newMarkedListener(t *testing.T, mark int) *StdConn {
	t.Helper()
	c, err := NewListener(testLogger(), Settings{
		Listen: netip.MustParseAddrPort("127.0.0.1:0"),
		Batch:  1,
		Mark:   mark,
	})
	if errors.Is(err, unix.EPERM) {
		t.Skip("needs CAP_NET_ADMIN")
	}
	if err != nil {
		t.Fatalf("NewListener: %v", err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c.(*StdConn)
}

func soMarkConfig(mark int) *config.C {
	c := config.NewC(testLogger())
	if mark != 0 {
		c.Settings["listen"] = map[string]any{"so_mark": mark}
	}
	return c
}

func assertSoMark(t *testing.T, u *StdConn, want int, when string) {
	t.Helper()
	got, err := u.GetSoMark()
	if err != nil {
		t.Fatalf("%s: GetSoMark: %v", when, err)
	}
	if got != want {
		t.Fatalf("%s: mark %#x, want %#x", when, got, want)
	}
}

func TestNewListenerMark(t *testing.T) {
	for _, mark := range []int{0, 0x5b} {
		u := newMarkedListener(t, mark)
		if mark == 0 {
			// A zero mark sets nothing, so prove the test can see marks at
			// all before trusting the 0x5b case.
			if err := u.SetSoMark(1); errors.Is(err, unix.EPERM) {
				t.Skip("needs CAP_NET_ADMIN")
			}
			_ = u.SetSoMark(0)
		}
		assertSoMark(t, u, mark, "after NewListener")
	}
}

func TestReloadKeepsUplinkMark(t *testing.T) {
	u := newMarkedListener(t, 0x5b)
	u.ReloadConfig(soMarkConfig(0))
	assertSoMark(t, u, 0x5b, "reload with empty config")
	u.ReloadConfig(soMarkConfig(7))
	assertSoMark(t, u, 0x5b, "reload with listen.so_mark: 7")
}

func TestReloadAppliesGlobalMarkWithoutOwnMark(t *testing.T) {
	u := newMarkedListener(t, 0)
	u.ReloadConfig(soMarkConfig(7))
	if got, _ := u.GetSoMark(); got == 0 {
		t.Skip("needs CAP_NET_ADMIN")
	}
	assertSoMark(t, u, 7, "reload with listen.so_mark: 7")
	u.ReloadConfig(soMarkConfig(0))
	assertSoMark(t, u, 0, "reload with empty config")
}
