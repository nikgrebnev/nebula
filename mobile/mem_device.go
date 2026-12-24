package mobile

import (
	"io"
	"log/slog"
	"net/netip"
	"sync"

	"github.com/slackhq/nebula/config"
	"github.com/slackhq/nebula/overlay"
	"github.com/slackhq/nebula/overlay/tio"
	"github.com/slackhq/nebula/routing"
)

const (
	defaultMemDeviceQueueCap = 256
	memDeviceBatchBufSize    = 65535
)

var (
	_ overlay.Device     = (*memDevice)(nil)
	_ io.ReadWriteCloser = (*memDevice)(nil)
)

// memDevice is an in-memory overlay.Device that bridges Nebula's TUN reader/writer
// goroutines with an external packet pipeline (such as a mobile TUN FD with NAT).
type memDevice struct {
	inboundCh    chan []byte
	onFromNebula func(pkt []byte)
	vpnNetworks  []netip.Prefix
	name         string

	done      chan struct{}
	closeOnce sync.Once
}

func newMemDevice(vpnNetworks []netip.Prefix, onFromNebula func(pkt []byte)) *memDevice {
	nets := make([]netip.Prefix, len(vpnNetworks))
	copy(nets, vpnNetworks)
	return &memDevice{
		inboundCh:    make(chan []byte, defaultMemDeviceQueueCap),
		onFromNebula: onFromNebula,
		vpnNetworks:  nets,
		name:         "mem0",
		done:         make(chan struct{}),
	}
}

func newMemDeviceFactory(onFromNebula func(pkt []byte), out **memDevice) overlay.DeviceFactory {
	return func(_ *config.C, _ *slog.Logger, vpnNetworks []netip.Prefix, _ int) (overlay.Device, error) {
		dev := newMemDevice(vpnNetworks, onFromNebula)
		if out != nil {
			*out = dev
		}
		return dev, nil
	}
}

// injectToNebula copies pkt and enqueues it for Nebula's inside reader without
// blocking. Returns false if the device is closed or its inbound queue is full.
func (d *memDevice) injectToNebula(pkt []byte) bool {
	if d == nil {
		return false
	}
	select {
	case <-d.done:
		return false
	default:
	}

	cp := make([]byte, len(pkt))
	copy(cp, pkt)

	select {
	case <-d.done:
		return false
	case d.inboundCh <- cp:
		return true
	default:
		return false
	}
}

// Read blocks until an injected packet is available or the device is closed.
// Oversized packets that do not fit in b are safely dropped.
func (d *memDevice) Read(b []byte) (int, error) {
	if d == nil {
		return 0, io.EOF
	}
	if len(b) == 0 {
		select {
		case <-d.done:
			return 0, io.EOF
		default:
			return 0, io.ErrShortBuffer
		}
	}

	for {
		select {
		case <-d.done:
			return 0, io.EOF
		default:
		}

		select {
		case <-d.done:
			return 0, io.EOF
		case pkt := <-d.inboundCh:
			if len(pkt) > len(b) {
				continue
			}
			n := copy(b, pkt)
			return n, nil
		}
	}
}

// Write forwards a decrypted packet emitted by Nebula to onFromNebula.
func (d *memDevice) Write(b []byte) (int, error) {
	if d == nil {
		return 0, io.ErrClosedPipe
	}
	select {
	case <-d.done:
		return 0, io.ErrClosedPipe
	default:
	}
	if d.onFromNebula != nil {
		d.onFromNebula(b)
	}
	return len(b), nil
}

// Close closes the device idempotently and unblocks any pending Read.
func (d *memDevice) Close() error {
	if d == nil {
		return nil
	}
	d.closeOnce.Do(func() {
		close(d.done)
	})
	return nil
}

func (d *memDevice) Activate() error {
	return nil
}

func (d *memDevice) Networks() []netip.Prefix {
	return d.vpnNetworks
}

func (d *memDevice) Name() string {
	if d == nil || d.name == "" {
		return "mem0"
	}
	return d.name
}

func (d *memDevice) RoutesFor(_ netip.Addr) routing.Gateways {
	return routing.Gateways{}
}

func (d *memDevice) Queues(_ int) ([]tio.Queue, error) {
	return []tio.Queue{tio.NewSingleQueue(d, memDeviceBatchBufSize)}, nil
}
