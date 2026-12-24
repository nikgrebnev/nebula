package mobile

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"

	"github.com/slackhq/nebula"
	"github.com/slackhq/nebula/cert"
	"github.com/slackhq/nebula/config"
	"github.com/slackhq/nebula/overlay"
)

const (
	defaultPanelListen  = "127.0.0.1:4288"
	defaultStatusListen = "127.0.0.1:4280"
	defaultMobileMTU    = 1280
	buildVersion        = "mobile"
)

// PlatformCallback bridges Android/iOS platform services into Nebula.
// All method parameter and return types comply with gomobile bind constraints.
type PlatformCallback interface {
	ProtectSocket(fd int) bool
	ResolveConnectionUID(proto int, srcIP string, srcPort int, dstIP string, dstPort int) int
	OnLog(level string, line string)
	OnStateChanged(state string)
	OnConfigSynced(networkID string, bundleSummaryJSON string)
	OnCertRenewed(networkID string, newQRPayload string, notAfterEpochSec int64)
	OnSyncPendingApproval(networkID string, bundleSummaryJSON string)
}

type inspectQRExit struct {
	IP   string `json:"ip"`
	Name string `json:"name,omitempty"`
}

type inspectQRMetadata struct {
	Version     int             `json:"version"`
	Name        string          `json:"name"`
	VpnIP       string          `json:"vpn_ip"`
	Issuer      string          `json:"issuer"`
	NotBefore   int64           `json:"not_before"`
	NotAfter    int64           `json:"not_after"`
	Lighthouses []string        `json:"lighthouses"`
	Exits       []inspectQRExit `json:"exits"`
}

// InspectQR validates a dabula1: QR payload (signature, CA chain, key match, and
// IP bounds) and returns safe JSON metadata without any private key material.
func InspectQR(qr string) (string, error) {
	prof, err := nebula.DecodePhoneProfileQR(qr)
	if err != nil {
		return "", err
	}

	issuerCert, err := cert.UnmarshalCertificate(prof.IssuerCertVersion, prof.IssuerCert)
	if err != nil {
		return "", fmt.Errorf("invalid issuer certificate: %w", err)
	}
	phoneCert, err := cert.UnmarshalCertificate(prof.PhoneCertVersion, prof.PhoneCert)
	if err != nil {
		return "", fmt.Errorf("invalid phone certificate: %w", err)
	}

	lhs := make([]string, 0, len(prof.Lighthouses))
	for _, lh := range prof.Lighthouses {
		lhs = append(lhs, lh.VpnIP.String())
	}
	exits := make([]inspectQRExit, 0, len(prof.Exits))
	for _, ex := range prof.Exits {
		exits = append(exits, inspectQRExit{
			IP:   ex.VpnIP.String(),
			Name: ex.Name,
		})
	}

	meta := inspectQRMetadata{
		Version:     int(prof.Version),
		Name:        prof.Name,
		VpnIP:       prof.VpnPrefix.Addr().String(),
		Issuer:      issuerCert.Name(),
		NotBefore:   phoneCert.NotBefore().Unix(),
		NotAfter:    phoneCert.NotAfter().Unix(),
		Lighthouses: lhs,
		Exits:       exits,
	}
	raw, err := json.Marshal(meta)
	if err != nil {
		return "", err
	}
	return string(raw), nil
}

func renderAndroidConfigYAML(qr string, dataDir string) (string, error) {
	prof, err := nebula.DecodePhoneProfileQR(qr)
	if err != nil {
		return "", err
	}
	return nebula.RenderPhoneProfileConfigYAML(prof, nebula.PhoneConfigOptions{
		VpnPanelListen: defaultPanelListen,
		StatusListen:   defaultStatusListen,
		StateDir:       strings.TrimSpace(dataDir),
		MTU:            defaultMobileMTU,
		TunDisabled:    false,
	})
}

var (
	activeMu        sync.Mutex
	activeStarting  bool
	activeNode      *Node
	activeMultiNode *MultiNode
)

// Node owns a running Nebula mobile instance and its platform callbacks.
type Node struct {
	mu           sync.Mutex
	ctrl         *nebula.Control
	cb           PlatformCallback
	protectToken uint64
	stopped      bool
	waitCh       chan struct{}
}

// StartNode decodes the dabula1: QR payload, attaches the Android TUN file
// descriptor, registers socket protection, and starts the Nebula node.
// StartNode always takes ownership of tunFd, closing it on any startup error
// or when Stop() is called.
func StartNode(qr string, tunFd int, dataDir string, cb PlatformCallback) (*Node, error) {
	if tunFd < 0 {
		return nil, fmt.Errorf("invalid tun fd %d", tunFd)
	}
	yamlStr, err := renderAndroidConfigYAML(qr, dataDir)
	if err != nil {
		_ = syscall.Close(tunFd)
		return nil, err
	}

	activeMu.Lock()
	if activeStarting || activeNode != nil || activeMultiNode != nil {
		activeMu.Unlock()
		_ = syscall.Close(tunFd)
		return nil, errors.New("nebula mobile node is already running")
	}
	activeStarting = true
	activeMu.Unlock()

	logger := newCallbackLogger(cb)
	protectToken := acquireProtect(cb)

	fd := tunFd
	var fdTaken atomic.Bool
	cleanupOnErr := func() {
		if !fdTaken.Load() && fd >= 0 {
			_ = syscall.Close(fd)
		}
		releaseProtect(protectToken)
		activeMu.Lock()
		activeStarting = false
		activeMu.Unlock()
	}

	c := config.NewC(logger)
	if err := c.LoadString(yamlStr); err != nil {
		cleanupOnErr()
		return nil, err
	}

	baseFactory := overlay.NewFdDeviceFromConfig(&fd)
	deviceFactory := func(cfg *config.C, l *slog.Logger, vpnNetworks []netip.Prefix, routines int) (overlay.Device, error) {
		fdTaken.Store(true)
		return baseFactory(cfg, l, vpnNetworks, routines)
	}
	ctrl, err := nebula.Main(c, false, buildVersion, logger, deviceFactory)
	if err != nil {
		cleanupOnErr()
		return nil, err
	}

	if cb != nil {
		ctrl.SetConnectionUIDResolver(func(proto uint8, srcAddr netip.Addr, srcPort uint16, dstAddr netip.Addr, dstPort uint16) int32 {
			return int32(cb.ResolveConnectionUID(int(proto), srcAddr.String(), int(srcPort), dstAddr.String(), int(dstPort)))
		})
	}

	if err := ctrl.Start(); err != nil {
		ctrl.Stop()
		_ = ctrl.Wait()
		cleanupOnErr()
		return nil, err
	}

	n := &Node{
		ctrl:         ctrl,
		cb:           cb,
		protectToken: protectToken,
		waitCh:       make(chan struct{}),
	}
	activeMu.Lock()
	activeStarting = false
	activeNode = n
	activeMu.Unlock()

	go func() {
		defer close(n.waitCh)
		_ = ctrl.Wait()
	}()

	if cb != nil {
		cb.OnStateChanged("running")
	}
	return n, nil
}

// Stop shuts down the running Nebula node. It is safe and idempotent to call
// multiple times or on a nil Node.
func (n *Node) Stop() error {
	if n == nil {
		return nil
	}
	n.mu.Lock()
	if n.stopped {
		n.mu.Unlock()
		return nil
	}
	n.stopped = true
	ctrl := n.ctrl
	cb := n.cb
	protectToken := n.protectToken
	waitCh := n.waitCh
	n.mu.Unlock()

	if ctrl != nil {
		ctrl.Stop()
	}
	if waitCh != nil {
		<-waitCh
	}

	activeMu.Lock()
	if activeNode == n {
		activeNode = nil
	}
	activeMu.Unlock()
	releaseProtect(protectToken)

	if cb != nil {
		cb.OnStateChanged("stopped")
	}
	return nil
}

// Rebind rebinds underlay UDP sockets and wakes lighthouse and direct-path probes.
func (n *Node) Rebind() error {
	ctrl, err := n.runningCtrl()
	if err != nil {
		return err
	}
	return ctrl.Rebind()
}

type rawAppExitRule struct {
	UID   *int32   `json:"uid"`
	Exits []string `json:"exits"`
}

// SetAppExitRules parses a JSON array of per-UID exit override rules and updates
// exitClient atomically. Passing "[]" clears all per-app rules.
func (n *Node) SetAppExitRules(rulesJSON string) error {
	ctrl, err := n.runningCtrl()
	if err != nil {
		return err
	}
	rules, err := parseAppExitRulesJSON(rulesJSON)
	if err != nil {
		return err
	}
	return ctrl.SetAppExitRules(rules)
}

func parseAppExitRulesJSON(rulesJSON string) ([]nebula.AppExitRule, error) {
	trimmed := strings.TrimSpace(rulesJSON)
	if trimmed == "" {
		return nil, errors.New("rules JSON must not be empty")
	}
	var raw []rawAppExitRule
	dec := json.NewDecoder(strings.NewReader(trimmed))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&raw); err != nil {
		return nil, fmt.Errorf("invalid app exit rules JSON: %w", err)
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return nil, errors.New("invalid app exit rules JSON: unexpected trailing data")
	}
	if raw == nil {
		return nil, errors.New("app exit rules JSON must be an array")
	}

	out := make([]nebula.AppExitRule, 0, len(raw))
	for i, item := range raw {
		if item.UID == nil || *item.UID < 0 {
			return nil, fmt.Errorf("rule[%d] requires non-negative uid", i)
		}
		exits := make([]netip.Addr, 0, len(item.Exits))
		for j, rawIP := range item.Exits {
			ip, err := netip.ParseAddr(strings.TrimSpace(rawIP))
			if err != nil {
				return nil, fmt.Errorf("rule[%d].exits[%d] invalid IP %q: %w", i, j, rawIP, err)
			}
			ip = ip.Unmap()
			if !ip.IsValid() || ip.IsUnspecified() {
				return nil, fmt.Errorf("rule[%d].exits[%d] invalid IP %q", i, j, rawIP)
			}
			exits = append(exits, ip)
		}
		out = append(out, nebula.AppExitRule{
			UID:   *item.UID,
			Exits: exits,
		})
	}
	return out, nil
}

// SelectExit selects an explicit default exit IP, or clears manual pinning when
// exitIP is empty.
func (n *Node) SelectExit(exitIP string) error {
	ctrl, err := n.runningCtrl()
	if err != nil {
		return err
	}
	return ctrl.SelectExit(exitIP)
}

// GetStatusJSON returns the current mobile node and exit status as JSON.
func (n *Node) GetStatusJSON() string {
	if n == nil {
		return `{"running":false,"exits":[]}`
	}
	n.mu.Lock()
	stopped := n.stopped
	ctrl := n.ctrl
	n.mu.Unlock()
	if stopped || ctrl == nil {
		return `{"running":false,"exits":[]}`
	}
	return ctrl.MobileStatusJSON()
}

// PanelURL returns the loopback HTTP URL of the embedded vpn_panel UI.
func (n *Node) PanelURL() string {
	ctrl, err := n.runningCtrl()
	if err != nil {
		return ""
	}
	listen := ctrl.MobileStatus().PanelListen
	if listen == "" {
		return ""
	}
	return "http://" + listen
}

// MapURL returns the loopback HTTP URL of the embedded link-map UI.
func (n *Node) MapURL() string {
	ctrl, err := n.runningCtrl()
	if err != nil {
		return ""
	}
	listen := ctrl.MobileStatus().StatusListen
	if listen == "" {
		return ""
	}
	return "http://" + listen + "/map"
}

func (n *Node) runningCtrl() (*nebula.Control, error) {
	if n == nil {
		return nil, errors.New("nebula node is nil")
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.stopped || n.ctrl == nil {
		return nil, errors.New("nebula node is stopped")
	}
	return n.ctrl, nil
}

func newCallbackLogger(cb PlatformCallback) *slog.Logger {
	if cb == nil {
		return slog.New(slog.DiscardHandler)
	}
	return slog.New(&callbackLogHandler{cb: cb})
}

type callbackLogHandler struct {
	cb     PlatformCallback
	attrs  []slog.Attr
	groups []string
}

func (h *callbackLogHandler) Enabled(_ context.Context, level slog.Level) bool {
	return h != nil && h.cb != nil && level >= slog.LevelInfo
}

func (h *callbackLogHandler) Handle(_ context.Context, r slog.Record) error {
	if h == nil || h.cb == nil {
		return nil
	}
	var buf bytes.Buffer
	th := slog.NewTextHandler(&buf, &slog.HandlerOptions{
		ReplaceAttr: func(_ []string, a slog.Attr) slog.Attr {
			if a.Key == slog.TimeKey || a.Key == slog.LevelKey {
				return slog.Attr{}
			}
			return a
		},
	})
	var handler slog.Handler = th
	if len(h.attrs) > 0 {
		handler = handler.WithAttrs(h.attrs)
	}
	for _, g := range h.groups {
		handler = handler.WithGroup(g)
	}
	if err := handler.Handle(context.Background(), r); err != nil {
		return err
	}
	line := strings.TrimSpace(buf.String())
	h.cb.OnLog(strings.ToLower(r.Level.String()), line)
	return nil
}

func (h *callbackLogHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	next := &callbackLogHandler{
		cb:     h.cb,
		attrs:  append(append([]slog.Attr(nil), h.attrs...), attrs...),
		groups: append([]string(nil), h.groups...),
	}
	return next
}

func (h *callbackLogHandler) WithGroup(name string) slog.Handler {
	if name == "" {
		return h
	}
	next := &callbackLogHandler{
		cb:     h.cb,
		attrs:  append([]slog.Attr(nil), h.attrs...),
		groups: append(append([]string(nil), h.groups...), name),
	}
	return next
}
