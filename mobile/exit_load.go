package mobile

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/slackhq/nebula"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	gvheader "gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	gvipv4 "gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	gvtcp "gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	gvudp "gvisor.dev/gvisor/pkg/tcpip/transport/udp"
)

const (
	probePortMin   = 58000
	probePortMax   = 58999
	probePortCount = probePortMax - probePortMin + 1

	defaultLoadTestBytes       int64 = 1_048_576
	minLoadTestBytes           int64 = 65_536
	maxLoadTestBytes           int64 = 20_971_520
	maxLoadTestDurationSec           = 180
	defaultLoadTestConcurrency       = 1
	maxLoadTestConcurrency           = 4
	defaultLoadTestTimeoutSec        = 15
	minLoadTestTimeoutSec            = 3
	maxLoadTestTimeoutSec            = 60
	defaultLoadTestDownloadURL       = "https://speed.cloudflare.com/__down?bytes=%d"

	checkIPPrimaryURL  = "https://1.1.1.1/cdn-cgi/trace"
	checkIPFallbackURL = "https://api.ipify.org"
	checkIPTimeout     = 6 * time.Second

	probeDNSServerPrimary  = "1.1.1.1"
	probeDNSServerFallback = "8.8.8.8"
	probeDNSLookupTimeout  = 4 * time.Second
	gvisorLinkQueueSize    = 1024
)

// exitLoadTestConfig configures an internal gVisor-backed exit load/stress test.
type exitLoadTestConfig struct {
	NetworkID   string   `json:"network_id,omitempty"`
	Exits       []string `json:"exits,omitempty"`
	Bytes       int64    `json:"bytes,omitempty"`
	DurationSec int      `json:"duration_sec,omitempty"`
	Concurrency int      `json:"concurrency,omitempty"`
	CheckIP     *bool    `json:"check_ip,omitempty"`
	TimeoutSec  int      `json:"timeout_sec,omitempty"`
	DownloadURL string   `json:"download_url,omitempty"`
}

func (c exitLoadTestConfig) wantCheckIP() bool {
	if c.CheckIP == nil {
		return true
	}
	return *c.CheckIP
}

// exitTelemetrySnapshot captures exit status telemetry before or after a test.
type exitTelemetrySnapshot struct {
	IP        string  `json:"ip"`
	Name      string  `json:"name,omitempty"`
	Via       string  `json:"via,omitempty"`
	ViaName   string  `json:"via_name,omitempty"`
	Direct    bool    `json:"direct"`
	RTTMs     float64 `json:"rtt_ms"`
	LossPct   float64 `json:"loss_pct"`
	Healthy   bool    `json:"healthy"`
	HasTunnel bool    `json:"has_tunnel"`
	Selected  bool    `json:"selected"`
}

// loadSample records one chunk transfer measurement during a load test.
type loadSample struct {
	ElapsedSec float64 `json:"elapsed_sec"`
	ExitIP     string  `json:"exit_ip"`
	ExitName   string  `json:"exit_name,omitempty"`
	Via        string  `json:"via,omitempty"`
	Direct     bool    `json:"direct"`
	RttMs      float64 `json:"rtt_ms"`
	Bytes      int64   `json:"bytes"`
	Mbps       float64 `json:"mbps"`
	TtfbMs     float64 `json:"ttfb_ms"`
	Error      string  `json:"error,omitempty"`
}

// exitLoadExitResult summarizes load-test results for one target exit.
type exitLoadExitResult struct {
	ExitIP        string                 `json:"exit_ip"`
	ExitName      string                 `json:"exit_name,omitempty"`
	ExternalIP    string                 `json:"external_ip,omitempty"`
	ExternalIPErr string                 `json:"external_ip_error,omitempty"`
	Before        *exitTelemetrySnapshot `json:"before,omitempty"`
	After         *exitTelemetrySnapshot `json:"after,omitempty"`
	Bytes         int64                  `json:"bytes"`
	ElapsedMs     int64                  `json:"elapsed_ms"`
	Mbps          float64                `json:"mbps"`
	TtfbMs        float64                `json:"ttfb_ms"`
	ChunksOK      int                    `json:"chunks_ok"`
	ChunksFailed  int                    `json:"chunks_failed"`
	Error         string                 `json:"error,omitempty"`
	Samples       []loadSample           `json:"samples,omitempty"`
}

// exitLoadTestResult is the complete JSON response returned by RunExitLoadTest
// and POST /api/load-test.
type exitLoadTestResult struct {
	NetworkID  string               `json:"network_id"`
	StartedAt  string               `json:"started_at"`
	DurationMs int64                `json:"duration_ms"`
	TotalBytes int64                `json:"total_bytes"`
	AvgMbps    float64              `json:"avg_mbps"`
	Results    []exitLoadExitResult `json:"results"`
	Samples    []loadSample         `json:"samples,omitempty"`
	Error      string               `json:"error,omitempty"`
}

type probeInterceptor struct {
	ep          *channel.Endpoint
	activePorts [probePortCount]atomic.Bool
	closed      atomic.Bool
	portMu      sync.Mutex
	nextIdx     int
}

func newProbeInterceptor(ep *channel.Endpoint) *probeInterceptor {
	return &probeInterceptor{ep: ep}
}

func (p *probeInterceptor) allocPort() (uint16, bool) {
	if p == nil || p.closed.Load() {
		return 0, false
	}
	p.portMu.Lock()
	defer p.portMu.Unlock()
	for i := 0; i < probePortCount; i++ {
		idx := (p.nextIdx + i) % probePortCount
		if !p.activePorts[idx].Load() {
			p.activePorts[idx].Store(true)
			p.nextIdx = (idx + 1) % probePortCount
			return uint16(probePortMin + idx), true
		}
	}
	return 0, false
}

func (p *probeInterceptor) releasePort(port uint16) {
	if p == nil || port < probePortMin || port > probePortMax {
		return
	}
	p.activePorts[int(port-probePortMin)].Store(false)
}

func (p *probeInterceptor) hasPort(port uint16) bool {
	if p == nil || port < probePortMin || port > probePortMax {
		return false
	}
	return p.activePorts[int(port-probePortMin)].Load()
}

func (p *probeInterceptor) clearAll(ctrl *nebula.Control) {
	if p == nil {
		return
	}
	for i := 0; i < probePortCount; i++ {
		if p.activePorts[i].Swap(false) && ctrl != nil {
			ctrl.ClearProbePortExit(uint16(probePortMin + i))
		}
	}
}

func (p *probeInterceptor) maybeIntercept(pkt []byte) bool {
	if p == nil || p.closed.Load() || p.ep == nil {
		return false
	}
	if len(pkt) < ipv4MinHeaderLen || pkt[0]>>4 != 4 {
		return false
	}
	ihl := int(pkt[0]&0x0f) << 2
	if ihl < ipv4MinHeaderLen || len(pkt) < ihl+4 {
		return false
	}
	if binary.BigEndian.Uint16(pkt[6:8])&0x1fff != 0 {
		return false
	}
	proto := pkt[9]
	if proto != ipProtoTCP && proto != ipProtoUDP {
		return false
	}
	dstPort := binary.BigEndian.Uint16(pkt[ihl+2 : ihl+4])
	if !p.hasPort(dstPort) {
		return false
	}
	p.injectInbound(pkt)
	return true
}

func (p *probeInterceptor) injectInbound(pkt []byte) {
	if p == nil || p.closed.Load() || p.ep == nil {
		return
	}
	pb := stack.NewPacketBuffer(stack.PacketBufferOptions{
		Payload: buffer.MakeWithData(bytes.Clone(pkt)),
	})
	p.ep.InjectInbound(gvheader.IPv4ProtocolNumber, pb)
	pb.DecRef()
}

type probeTCPConn struct {
	*gonet.TCPConn
	closeOnce sync.Once
	onClose   func()
}

func (c *probeTCPConn) Close() error {
	err := c.TCPConn.Close()
	c.closeOnce.Do(func() {
		if c.onClose != nil {
			c.onClose()
		}
	})
	return err
}

type probeUDPConn struct {
	*gonet.UDPConn
	closeOnce sync.Once
	onClose   func()
}

func (c *probeUDPConn) Close() error {
	err := c.UDPConn.Close()
	c.closeOnce.Do(func() {
		if c.onClose != nil {
			c.onClose()
		}
	})
	return err
}

// RunExitLoadTest runs an internal gVisor-backed exit load/stress test on the
// specified network (defaulting to cfg.NetworkID or MultiNode's default network)
// and returns the JSON-encoded ExitLoadTestResult.
func (m *MultiNode) RunExitLoadTest(networkID string, configJSON string) (string, error) {
	if err := m.ensureRunning(); err != nil {
		return "", err
	}
	out, err := m.runExitLoadTestJSON(context.Background(), networkID, []byte(configJSON))
	if err != nil {
		return "", err
	}
	return string(out), nil
}

func (m *MultiNode) runExitLoadTestJSON(ctx context.Context, defaultNetID string, body []byte) ([]byte, error) {
	if err := m.ensureRunning(); err != nil {
		return nil, err
	}
	cfg, err := parseExitLoadTestConfig(body)
	if err != nil {
		return nil, err
	}
	netID := strings.TrimSpace(defaultNetID)
	if cfg.NetworkID != "" {
		netID = cfg.NetworkID
	}
	if netID == "" {
		m.mu.RLock()
		netID = m.defaultNetworkID
		m.mu.RUnlock()
	}
	mn := m.networkByID(netID)
	if mn == nil && netID == "" && len(m.networks) > 0 {
		mn = m.networks[0]
	}
	if mn == nil || mn.ctrl == nil || mn.memDev == nil {
		return nil, fmt.Errorf("unknown network %q", netID)
	}

	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	go func() {
		select {
		case <-m.stopCh:
			cancel()
		case <-runCtx.Done():
		}
	}()

	res := m.runExitLoadTest(runCtx, mn, cfg)
	return json.Marshal(res)
}

func parseExitLoadTestConfig(raw []byte) (exitLoadTestConfig, error) {
	var cfg exitLoadTestConfig
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) > 0 {
		dec := json.NewDecoder(bytes.NewReader(trimmed))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&cfg); err != nil {
			return exitLoadTestConfig{}, fmt.Errorf("invalid load test config JSON: %w", err)
		}
		var trailing any
		if err := dec.Decode(&trailing); err != io.EOF {
			return exitLoadTestConfig{}, errors.New("invalid load test config JSON: unexpected trailing data")
		}
	}
	return normalizeExitLoadTestConfig(cfg)
}

func normalizeExitLoadTestConfig(cfg exitLoadTestConfig) (exitLoadTestConfig, error) {
	cfg.NetworkID = strings.TrimSpace(cfg.NetworkID)

	if cfg.Bytes <= 0 {
		cfg.Bytes = defaultLoadTestBytes
	} else if cfg.Bytes < minLoadTestBytes {
		cfg.Bytes = minLoadTestBytes
	} else if cfg.Bytes > maxLoadTestBytes {
		cfg.Bytes = maxLoadTestBytes
	}

	if cfg.DurationSec < 0 {
		cfg.DurationSec = 0
	} else if cfg.DurationSec > maxLoadTestDurationSec {
		cfg.DurationSec = maxLoadTestDurationSec
	}

	if cfg.Concurrency <= 0 {
		cfg.Concurrency = defaultLoadTestConcurrency
	} else if cfg.Concurrency > maxLoadTestConcurrency {
		cfg.Concurrency = maxLoadTestConcurrency
	}

	if cfg.TimeoutSec <= 0 {
		cfg.TimeoutSec = defaultLoadTestTimeoutSec
	} else if cfg.TimeoutSec < minLoadTestTimeoutSec {
		cfg.TimeoutSec = minLoadTestTimeoutSec
	} else if cfg.TimeoutSec > maxLoadTestTimeoutSec {
		cfg.TimeoutSec = maxLoadTestTimeoutSec
	}

	dl := strings.TrimSpace(cfg.DownloadURL)
	if dl == "" {
		dl = fmt.Sprintf(defaultLoadTestDownloadURL, cfg.Bytes)
	} else {
		if strings.Contains(dl, "%d") {
			dl = fmt.Sprintf(dl, cfg.Bytes)
		}
		u, err := url.Parse(dl)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return exitLoadTestConfig{}, fmt.Errorf("invalid download_url %q", cfg.DownloadURL)
		}
	}
	cfg.DownloadURL = dl
	return cfg, nil
}

func resolveLoadTestExits(mn *muxNetwork, rawExits []string) ([]netip.Addr, error) {
	if len(rawExits) == 0 {
		return []netip.Addr{{}}, nil
	}
	if len(rawExits) == 1 && strings.EqualFold(strings.TrimSpace(rawExits[0]), "all") {
		snap := mn.ctrl.MobileStatus()
		seen := make(map[netip.Addr]struct{}, len(snap.Exits))
		out := make([]netip.Addr, 0, len(snap.Exits))
		for _, ex := range snap.Exits {
			ip, err := netip.ParseAddr(strings.TrimSpace(ex.IP))
			if err != nil {
				continue
			}
			ip = ip.Unmap()
			if !ip.IsValid() || ip.IsUnspecified() || ip == mn.vpnIP {
				continue
			}
			if _, dup := seen[ip]; dup {
				continue
			}
			seen[ip] = struct{}{}
			out = append(out, ip)
		}
		if len(out) == 0 {
			return []netip.Addr{{}}, nil
		}
		return out, nil
	}

	seen := make(map[netip.Addr]struct{}, len(rawExits))
	out := make([]netip.Addr, 0, len(rawExits))
	for i, raw := range rawExits {
		s := strings.TrimSpace(raw)
		if s == "" {
			if _, dup := seen[netip.Addr{}]; !dup {
				seen[netip.Addr{}] = struct{}{}
				out = append(out, netip.Addr{})
			}
			continue
		}
		ip, err := netip.ParseAddr(s)
		if err != nil {
			return nil, fmt.Errorf("exits[%d] invalid IP %q: %w", i, raw, err)
		}
		ip = ip.Unmap()
		if !ip.IsValid() || ip.IsUnspecified() {
			return nil, fmt.Errorf("exits[%d] invalid IP %q", i, raw)
		}
		if ip == mn.vpnIP {
			return nil, fmt.Errorf("exits[%d] %s cannot match node's own VPN IP", i, ip)
		}
		if _, dup := seen[ip]; dup {
			continue
		}
		seen[ip] = struct{}{}
		out = append(out, ip)
	}
	return out, nil
}

func snapshotExitTelemetry(ctrl *nebula.Control, targetExit netip.Addr) *exitTelemetrySnapshot {
	if ctrl == nil {
		return nil
	}
	status := ctrl.MobileStatus()
	wantIP := targetExit.String()
	if !targetExit.IsValid() {
		wantIP = status.ActiveExit
	}
	if wantIP == "" {
		return nil
	}
	for _, ex := range status.Exits {
		if ex.IP == wantIP {
			return &exitTelemetrySnapshot{
				IP:        ex.IP,
				Name:      ex.Name,
				Via:       ex.Via,
				ViaName:   ex.ViaName,
				Direct:    ex.Direct,
				RTTMs:     ex.RTTMs,
				LossPct:   ex.LossPct,
				Healthy:   ex.Healthy,
				HasTunnel: ex.HasTunnel,
				Selected:  ex.Selected,
			}
		}
	}
	return &exitTelemetrySnapshot{IP: wantIP}
}

func exitNameMapFromControl(ctrl *nebula.Control) map[string]string {
	if ctrl == nil {
		return nil
	}
	exits := ctrl.MobileStatus().Exits
	if len(exits) == 0 {
		return nil
	}
	names := make(map[string]string, len(exits))
	for _, ex := range exits {
		ip := strings.TrimSpace(ex.IP)
		name := strings.TrimSpace(ex.Name)
		if ip != "" && name != "" {
			names[ip] = name
		}
	}
	return names
}

func resolveExitResultName(displayIP string, before, after *exitTelemetrySnapshot, exitNames map[string]string) string {
	if before != nil && strings.TrimSpace(before.Name) != "" {
		return strings.TrimSpace(before.Name)
	}
	if name := strings.TrimSpace(exitNames[displayIP]); name != "" {
		return name
	}
	if after != nil && strings.TrimSpace(after.Name) != "" {
		return strings.TrimSpace(after.Name)
	}
	return ""
}

func (m *MultiNode) runExitLoadTest(ctx context.Context, mn *muxNetwork, cfg exitLoadTestConfig) exitLoadTestResult {
	start := time.Now()
	res := exitLoadTestResult{
		NetworkID: mn.id,
		StartedAt: start.UTC().Format(time.RFC3339Nano),
		Results:   []exitLoadExitResult{},
	}

	mn.loadTestMu.Lock()
	defer mn.loadTestMu.Unlock()

	targets, err := resolveLoadTestExits(mn, cfg.Exits)
	if err != nil {
		res.Error = err.Error()
		res.DurationMs = time.Since(start).Milliseconds()
		return res
	}

	const nicID = tcpip.NICID(1)
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{gvipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{gvtcp.NewProtocol, gvudp.NewProtocol},
	})
	sack := tcpip.TCPSACKEnabled(true)
	_ = s.SetTransportProtocolOption(gvtcp.ProtocolNumber, &sack)

	ep := channel.New(gvisorLinkQueueSize, defaultMobileMTU, "")
	if tcErr := s.CreateNIC(nicID, ep); tcErr != nil {
		ep.Close()
		s.Close()
		res.Error = fmt.Sprintf("gvisor create NIC: %s", tcErr)
		res.DurationMs = time.Since(start).Milliseconds()
		return res
	}
	vpnAddr := tcpip.AddrFrom4(mn.vpnIP4)
	if tcErr := s.AddProtocolAddress(nicID, tcpip.ProtocolAddress{
		Protocol:          gvipv4.ProtocolNumber,
		AddressWithPrefix: vpnAddr.WithPrefix(),
	}, stack.AddressProperties{}); tcErr != nil {
		ep.Close()
		s.Close()
		res.Error = fmt.Sprintf("gvisor add address: %s", tcErr)
		res.DurationMs = time.Since(start).Milliseconds()
		return res
	}
	v4Sub, _ := tcpip.NewSubnet(tcpip.AddrFrom4([4]byte{}), tcpip.MaskFrom("\x00\x00\x00\x00"))
	s.SetRouteTable([]tcpip.Route{{Destination: v4Sub, NIC: nicID}})

	hook := newProbeInterceptor(ep)
	mn.probeHook.Store(hook)

	pumpCtx, pumpCancel := context.WithCancel(ctx)
	var pumpWG sync.WaitGroup
	pumpWG.Add(1)
	go func() {
		defer pumpWG.Done()
		for {
			pkt := ep.ReadContext(pumpCtx)
			if pkt == nil {
				return
			}
			v := pkt.ToView()
			raw := bytes.Clone(v.AsSlice())
			v.Release()
			pkt.DecRef()
			if !injectToNebulaWithBackoff(pumpCtx, mn.memDev, raw) {
				return
			}
		}
	}()

	defer func() {
		hook.closed.Store(true)
		mn.probeHook.Store(nil)
		hook.clearAll(mn.ctrl)
		pumpCancel()
		ep.Close()
		s.Close()
		s.Wait()
		pumpWG.Wait()
	}()

	var dnsMu sync.Mutex
	dnsCache := make(map[string][]netip.Addr)
	exitNames := exitNameMapFromControl(mn.ctrl)

	for _, targetExit := range targets {
		if ctx.Err() != nil {
			break
		}
		exitRes := runSingleExitLoadTest(ctx, mn, s, nicID, vpnAddr, hook, targetExit, cfg, &dnsMu, dnsCache, exitNames)
		res.Results = append(res.Results, exitRes)
		res.TotalBytes += exitRes.Bytes
		res.Samples = append(res.Samples, exitRes.Samples...)
	}

	res.DurationMs = time.Since(start).Milliseconds()
	if res.DurationMs > 0 && res.TotalBytes > 0 {
		res.AvgMbps = float64(res.TotalBytes*8) / (float64(res.DurationMs) / 1000.0) / 1_000_000.0
	}
	return res
}

func injectToNebulaWithBackoff(ctx context.Context, dev *memDevice, raw []byte) bool {
	if dev == nil {
		return false
	}
	if dev.injectToNebula(raw) {
		return true
	}
	const maxAttempts = 20
	for i := 0; i < maxAttempts; i++ {
		select {
		case <-ctx.Done():
			return false
		case <-dev.done:
			return false
		default:
		}
		timer := time.NewTimer(time.Millisecond)
		select {
		case <-ctx.Done():
			timer.Stop()
			return false
		case <-dev.done:
			timer.Stop()
			return false
		case <-timer.C:
		}
		if dev.injectToNebula(raw) {
			return true
		}
	}
	// Drop after bounded backoff so cancellation or congested tunnels never deadlock.
	return true
}

func runSingleExitLoadTest(
	ctx context.Context,
	mn *muxNetwork,
	s *stack.Stack,
	nicID tcpip.NICID,
	vpnAddr tcpip.Address,
	hook *probeInterceptor,
	targetExit netip.Addr,
	cfg exitLoadTestConfig,
	dnsMu *sync.Mutex,
	dnsCache map[string][]netip.Addr,
	exitNames map[string]string,
) exitLoadExitResult {
	before := snapshotExitTelemetry(mn.ctrl, targetExit)
	displayIP := targetExit.String()
	if !targetExit.IsValid() && before != nil {
		displayIP = before.IP
	}
	out := exitLoadExitResult{
		ExitIP:   displayIP,
		ExitName: resolveExitResultName(displayIP, before, nil, exitNames),
		Before:   before,
	}

	transport := newProbeHTTPTransport(mn.ctrl, s, nicID, vpnAddr, hook, targetExit, dnsMu, dnsCache)
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport}

	if cfg.wantCheckIP() {
		extIP, err := fetchProbeExternalIP(ctx, client)
		if err != nil {
			out.ExternalIPErr = err.Error()
		} else {
			out.ExternalIP = extIP
		}
	}

	start := time.Now()
	timeout := time.Duration(cfg.TimeoutSec) * time.Second
	if cfg.DurationSec <= 0 {
		chunkBytes, ttfbMs, elapsed, err := runDownloadBatch(ctx, client, cfg.DownloadURL, cfg.Concurrency, timeout)
		out.Bytes = chunkBytes
		out.ElapsedMs = elapsed.Milliseconds()
		out.TtfbMs = ttfbMs
		if elapsed > 0 && chunkBytes > 0 {
			out.Mbps = float64(chunkBytes*8) / elapsed.Seconds() / 1_000_000.0
		}
		if err != nil {
			out.ChunksFailed = 1
			out.Error = err.Error()
		} else {
			out.ChunksOK = 1
		}
	} else {
		deadline := start.Add(time.Duration(cfg.DurationSec) * time.Second)
		var totalTTFB float64
		var ttfbCount int
		var lastErr string
		for time.Now().Before(deadline) && ctx.Err() == nil {
			rem := time.Until(deadline)
			chunkTimeout := timeout
			if rem < chunkTimeout {
				chunkTimeout = rem
			}
			if chunkTimeout < 200*time.Millisecond {
				break
			}
			chunkBytes, ttfbMs, elapsed, err := runDownloadBatch(ctx, client, cfg.DownloadURL, cfg.Concurrency, chunkTimeout)
			out.Bytes += chunkBytes
			if ttfbMs > 0 {
				totalTTFB += ttfbMs
				ttfbCount++
			}
			var chunkMbps float64
			if elapsed > 0 && chunkBytes > 0 {
				chunkMbps = float64(chunkBytes*8) / elapsed.Seconds() / 1_000_000.0
			}
			snap := snapshotExitTelemetry(mn.ctrl, targetExit)
			sample := loadSample{
				ElapsedSec: time.Since(start).Seconds(),
				ExitIP:     displayIP,
				ExitName:   out.ExitName,
				Bytes:      chunkBytes,
				Mbps:       chunkMbps,
				TtfbMs:     ttfbMs,
			}
			if snap != nil {
				sample.Via = snap.Via
				sample.Direct = snap.Direct
				sample.RttMs = snap.RTTMs
				if sample.ExitName == "" {
					sample.ExitName = snap.Name
				}
			}
			if err != nil {
				out.ChunksFailed++
				sample.Error = err.Error()
				lastErr = err.Error()
			} else {
				out.ChunksOK++
			}
			out.Samples = append(out.Samples, sample)
		}
		totalElapsed := time.Since(start)
		out.ElapsedMs = totalElapsed.Milliseconds()
		if totalElapsed > 0 && out.Bytes > 0 {
			out.Mbps = float64(out.Bytes*8) / totalElapsed.Seconds() / 1_000_000.0
		}
		if ttfbCount > 0 {
			out.TtfbMs = totalTTFB / float64(ttfbCount)
		}
		if out.ChunksOK == 0 && lastErr != "" {
			out.Error = lastErr
		}
	}

	out.After = snapshotExitTelemetry(mn.ctrl, targetExit)
	if out.ExitName == "" {
		out.ExitName = resolveExitResultName(displayIP, out.Before, out.After, exitNames)
	}
	return out
}

func newProbeHTTPTransport(
	ctrl *nebula.Control,
	s *stack.Stack,
	nicID tcpip.NICID,
	vpnAddr tcpip.Address,
	hook *probeInterceptor,
	targetExit netip.Addr,
	dnsMu *sync.Mutex,
	dnsCache map[string][]netip.Addr,
) *http.Transport {
	return &http.Transport{
		DialContext: func(dialCtx context.Context, network, addr string) (net.Conn, error) {
			if !strings.HasPrefix(network, "tcp") {
				return nil, fmt.Errorf("unsupported probe network %q", network)
			}
			host, portStr, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			portNum, err := strconv.Atoi(portStr)
			if err != nil || portNum <= 0 || portNum > 65535 {
				return nil, fmt.Errorf("invalid port %q", portStr)
			}

			ips, err := resolveProbeHostIPv4(dialCtx, ctrl, s, nicID, vpnAddr, hook, targetExit, host, dnsMu, dnsCache)
			if err != nil {
				return nil, err
			}

			var lastErr error
			for _, dstIP := range ips {
				dst4 := dstIP.Unmap()
				if !dst4.Is4() {
					continue
				}
				localPort, ok := hook.allocPort()
				if !ok {
					return nil, errors.New("exhausted probe ephemeral ports")
				}
				if targetExit.IsValid() {
					ctrl.SetProbePortExit(localPort, targetExit)
				}
				laddr := tcpip.FullAddress{NIC: nicID, Addr: vpnAddr, Port: localPort}
				raddr := tcpip.FullAddress{NIC: nicID, Addr: tcpip.AddrFrom4(dst4.As4()), Port: uint16(portNum)}
				conn, err := gonet.DialTCPWithBind(dialCtx, s, laddr, raddr, gvipv4.ProtocolNumber)
				if err != nil {
					if targetExit.IsValid() {
						ctrl.ClearProbePortExit(localPort)
					}
					hook.releasePort(localPort)
					lastErr = err
					continue
				}
				return &probeTCPConn{
					TCPConn: conn,
					onClose: func() {
						if targetExit.IsValid() {
							ctrl.ClearProbePortExit(localPort)
						}
						hook.releasePort(localPort)
					},
				}, nil
			}
			if lastErr != nil {
				return nil, lastErr
			}
			return nil, fmt.Errorf("no IPv4 addresses for %q", host)
		},
	}
}

func resolveProbeHostIPv4(
	ctx context.Context,
	ctrl *nebula.Control,
	s *stack.Stack,
	nicID tcpip.NICID,
	vpnAddr tcpip.Address,
	hook *probeInterceptor,
	targetExit netip.Addr,
	host string,
	dnsMu *sync.Mutex,
	dnsCache map[string][]netip.Addr,
) ([]netip.Addr, error) {
	if ip, err := netip.ParseAddr(host); err == nil {
		ip = ip.Unmap()
		if !ip.Is4() {
			return nil, fmt.Errorf("non-IPv4 literal %q", host)
		}
		return []netip.Addr{ip}, nil
	}

	dnsMu.Lock()
	cached := dnsCache[host]
	dnsMu.Unlock()
	if len(cached) > 0 {
		return cached, nil
	}

	servers := []string{probeDNSServerPrimary, probeDNSServerFallback}
	var lastErr error
	for _, srv := range servers {
		srvIP := netip.MustParseAddr(srv)
		resolver := &net.Resolver{
			PreferGo: true,
			Dial: func(dialCtx context.Context, network, _ string) (net.Conn, error) {
				localPort, ok := hook.allocPort()
				if !ok {
					return nil, errors.New("exhausted probe ephemeral ports for DNS")
				}
				if targetExit.IsValid() {
					ctrl.SetProbePortExit(localPort, targetExit)
				}
				laddr := &tcpip.FullAddress{NIC: nicID, Addr: vpnAddr, Port: localPort}
				raddr := &tcpip.FullAddress{NIC: nicID, Addr: tcpip.AddrFrom4(srvIP.As4()), Port: 53}
				conn, err := gonet.DialUDP(s, laddr, raddr, gvipv4.ProtocolNumber)
				if err != nil {
					if targetExit.IsValid() {
						ctrl.ClearProbePortExit(localPort)
					}
					hook.releasePort(localPort)
					return nil, err
				}
				return &probeUDPConn{
					UDPConn: conn,
					onClose: func() {
						if targetExit.IsValid() {
							ctrl.ClearProbePortExit(localPort)
						}
						hook.releasePort(localPort)
					},
				}, nil
			},
		}

		lookupCtx, cancel := context.WithTimeout(ctx, probeDNSLookupTimeout)
		addrs, err := resolver.LookupNetIP(lookupCtx, "ip4", host)
		cancel()
		if err == nil && len(addrs) > 0 {
			dnsMu.Lock()
			dnsCache[host] = addrs
			dnsMu.Unlock()
			return addrs, nil
		}
		if err != nil {
			lastErr = err
		}
	}
	if lastErr != nil {
		return nil, fmt.Errorf("DNS lookup %q: %w", host, lastErr)
	}
	return nil, fmt.Errorf("DNS lookup %q returned no IPv4 records", host)
}

func fetchProbeExternalIP(ctx context.Context, client *http.Client) (string, error) {
	return fetchProbeExternalIPFromURLs(ctx, client, []string{checkIPPrimaryURL, checkIPFallbackURL})
}

func fetchProbeExternalIPFromURLs(ctx context.Context, client *http.Client, urls []string) (string, error) {
	var lastErr error
	for _, rawURL := range urls {
		reqCtx, cancel := context.WithTimeout(ctx, checkIPTimeout)
		req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, rawURL, nil)
		if err != nil {
			cancel()
			lastErr = err
			continue
		}
		resp, err := client.Do(req)
		if err != nil {
			cancel()
			lastErr = err
			continue
		}
		body, readErr := io.ReadAll(io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
		cancel()
		if readErr != nil {
			lastErr = readErr
			continue
		}
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			lastErr = fmt.Errorf("%s returned HTTP %d", rawURL, resp.StatusCode)
			continue
		}
		ip, parseErr := parseExternalIPResponse(body)
		if parseErr != nil {
			lastErr = fmt.Errorf("%s: %w", rawURL, parseErr)
			continue
		}
		return ip, nil
	}
	if lastErr != nil {
		return "", lastErr
	}
	return "", errors.New("external IP lookup failed")
}

func parseExternalIPResponse(body []byte) (string, error) {
	text := string(body)
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "ip=") {
			rawIP := strings.TrimSpace(strings.TrimPrefix(line, "ip="))
			addr, err := netip.ParseAddr(rawIP)
			if err != nil || !addr.IsValid() {
				return "", fmt.Errorf("invalid trace ip %q", rawIP)
			}
			return addr.Unmap().String(), nil
		}
	}
	trimmed := strings.TrimSpace(text)
	addr, err := netip.ParseAddr(trimmed)
	if err != nil || !addr.IsValid() {
		return "", errors.New("invalid external IP response")
	}
	return addr.Unmap().String(), nil
}

func runDownloadBatch(ctx context.Context, client *http.Client, downloadURL string, concurrency int, timeout time.Duration) (int64, float64, time.Duration, error) {
	batchStart := time.Now()
	batchCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	var totalBytes atomic.Int64
	var ttfbSumNanos atomic.Int64
	var ttfbCount atomic.Int32
	var errMu sync.Mutex
	var firstErr error

	var wg sync.WaitGroup
	wg.Add(concurrency)
	for i := 0; i < concurrency; i++ {
		go func() {
			defer wg.Done()
			reqStart := time.Now()
			req, err := http.NewRequestWithContext(batchCtx, http.MethodGet, downloadURL, nil)
			if err != nil {
				errMu.Lock()
				if firstErr == nil {
					firstErr = err
				}
				errMu.Unlock()
				return
			}
			resp, err := client.Do(req)
			if err != nil {
				errMu.Lock()
				if firstErr == nil {
					firstErr = err
				}
				errMu.Unlock()
				return
			}
			ttfbSumNanos.Add(time.Since(reqStart).Nanoseconds())
			ttfbCount.Add(1)

			n, copyErr := io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
			totalBytes.Add(n)
			if resp.StatusCode < 200 || resp.StatusCode >= 300 {
				errMu.Lock()
				if firstErr == nil {
					firstErr = fmt.Errorf("HTTP %d", resp.StatusCode)
				}
				errMu.Unlock()
				return
			}
			if copyErr != nil {
				errMu.Lock()
				if firstErr == nil {
					firstErr = copyErr
				}
				errMu.Unlock()
			}
		}()
	}
	wg.Wait()

	elapsed := time.Since(batchStart)
	var avgTTFBMs float64
	if cnt := ttfbCount.Load(); cnt > 0 {
		avgTTFBMs = float64(ttfbSumNanos.Load()) / float64(cnt) / float64(time.Millisecond)
	}
	return totalBytes.Load(), avgTTFBMs, elapsed, firstErr
}
