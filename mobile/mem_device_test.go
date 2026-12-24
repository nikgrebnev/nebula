package mobile

import (
	"io"
	"net/netip"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMemDevice_ReadWriteAndIsolation(t *testing.T) {
	var fromNebula [][]byte
	pfx := netip.MustParsePrefix("10.99.0.0/16")
	dev := newMemDevice([]netip.Prefix{pfx}, func(pkt []byte) {
		fromNebula = append(fromNebula, append([]byte(nil), pkt...))
	})
	defer func() { _ = dev.Close() }()

	require.NoError(t, dev.Activate())
	assert.Equal(t, "mem0", dev.Name())
	assert.Equal(t, []netip.Prefix{pfx}, dev.Networks())
	assert.Empty(t, dev.RoutesFor(netip.MustParseAddr("198.51.100.1")))

	qs, err := dev.Queues(4)
	require.NoError(t, err)
	require.Len(t, qs, 1)

	// Buffer isolation: caller mutating input slice after injectToNebula must not affect Read.
	orig := []byte{0x45, 0x00, 0x00, 0x1c, 1, 2, 3, 4}
	require.True(t, dev.injectToNebula(orig))
	orig[0] = 0xff
	orig[4] = 0x99

	buf := make([]byte, 64)
	n, err := dev.Read(buf)
	require.NoError(t, err)
	assert.Equal(t, []byte{0x45, 0x00, 0x00, 0x1c, 1, 2, 3, 4}, buf[:n])

	// Write invokes onFromNebula callback.
	outPkt := []byte{0x45, 0x00, 0x00, 0x14, 9, 8, 7}
	wn, err := dev.Write(outPkt)
	require.NoError(t, err)
	assert.Equal(t, len(outPkt), wn)
	require.Len(t, fromNebula, 1)
	assert.Equal(t, outPkt, fromNebula[0])
}

func TestMemDevice_BackpressureAndOversizedDrop(t *testing.T) {
	dev := newMemDevice(nil, nil)
	defer func() { _ = dev.Close() }()

	for i := 0; i < defaultMemDeviceQueueCap; i++ {
		require.True(t, dev.injectToNebula([]byte{byte(i)}))
	}
	assert.False(t, dev.injectToNebula([]byte{0xaa}), "full queue must drop without blocking")

	// Drain one packet and verify oversized packet is dropped safely on Read.
	buf := make([]byte, 4)
	n, err := dev.Read(buf)
	require.NoError(t, err)
	assert.Equal(t, []byte{0}, buf[:n])

	// Drain remaining 255 packets.
	for i := 1; i < defaultMemDeviceQueueCap; i++ {
		n, err = dev.Read(buf)
		require.NoError(t, err)
		assert.Equal(t, 1, n)
	}

	require.True(t, dev.injectToNebula([]byte{1, 2, 3, 4, 5, 6})) // oversized for 4-byte buf
	require.True(t, dev.injectToNebula([]byte{7, 8}))
	n, err = dev.Read(buf)
	require.NoError(t, err)
	assert.Equal(t, []byte{7, 8}, buf[:n])
}

func TestMemDevice_ConcurrentCloseIdempotent(t *testing.T) {
	dev := newMemDevice(nil, func([]byte) {})

	var readErr error
	readDone := make(chan struct{})
	go func() {
		defer close(readDone)
		buf := make([]byte, 64)
		for {
			_, readErr = dev.Read(buf)
			if readErr != nil {
				return
			}
		}
	}()

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				dev.injectToNebula([]byte{byte(id), byte(j)})
				_, _ = dev.Write([]byte{byte(id), byte(j)})
			}
		}(i)
	}
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			assert.NoError(t, dev.Close())
		}()
	}

	wg.Wait()
	<-readDone
	assert.ErrorIs(t, readErr, io.EOF)
	assert.False(t, dev.injectToNebula([]byte{1}))
	_, err := dev.Read(make([]byte, 16))
	assert.ErrorIs(t, err, io.EOF)
	_, err = dev.Write([]byte{1})
	assert.ErrorIs(t, err, io.ErrClosedPipe)
}
