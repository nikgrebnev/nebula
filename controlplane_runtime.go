package nebula

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/slackhq/nebula/cert"
	"github.com/slackhq/nebula/config"
	"github.com/slackhq/nebula/controlplane"
	"go.yaml.in/yaml/v3"
)

const (
	defaultControlPlaneListen       = "127.0.0.1:4299"
	defaultControlPlaneTopologyPath = "/etc/dabula/topology.yaml"
	defaultControlPlaneSigningKey   = "/etc/dabula/cp-ed25519.key"

	defaultSyncAgentRenewBefore        = 336 * time.Hour
	defaultSyncAgentRenewCheckInterval = 6 * time.Hour
	renewalCertExpiredGrace            = 24 * time.Hour
	renewalClockSkewMargin             = 5 * time.Minute
)

// ControlPlaneRuntimeConfig configures the embedded Dabula Control Plane HTTP server.
type ControlPlaneRuntimeConfig struct {
	Enabled               bool
	Listen                string
	BootstrapListen       string
	PublicBaseURL         string
	TopologyPath          string
	SigningKeyPath        string
	AdminToken            string
	AllowNonLoopbackAdmin bool
	ReleasesDir           string
	UpstreamReleasesURL   string
	CACert                string
	CAKey                 string
	RootCACert            string
}

// SyncAgentRuntimeConfig configures the in-mesh Control Plane config sync and cert renewal agent.
type SyncAgentRuntimeConfig struct {
	Enabled               bool
	ControlPlaneURL       string
	NetworkID             string
	NodeID                string
	ControlPlanePublicKey string
	ControlPlanePubKey    ed25519.PublicKey
	ConfigPath            string
	StateDir              string
	PollInterval          time.Duration
	RollbackTimeout       time.Duration
	AutoApply             bool
	AutoRenew             bool
	RenewBefore           time.Duration
	RenewCheckInterval    time.Duration
}

func defaultControlPlaneRuntimeConfig() ControlPlaneRuntimeConfig {
	return ControlPlaneRuntimeConfig{
		Enabled:        false,
		Listen:         defaultControlPlaneListen,
		TopologyPath:   defaultControlPlaneTopologyPath,
		SigningKeyPath: defaultControlPlaneSigningKey,
	}
}

func defaultSyncAgentRuntimeConfig() SyncAgentRuntimeConfig {
	return SyncAgentRuntimeConfig{
		Enabled:            false,
		PollInterval:       controlplane.DefaultSyncPollInterval,
		RollbackTimeout:    controlplane.DefaultRollbackTimeout,
		AutoApply:          true,
		AutoRenew:          false,
		RenewBefore:        defaultSyncAgentRenewBefore,
		RenewCheckInterval: defaultSyncAgentRenewCheckInterval,
	}
}

func parseRuntimeString(c *config.C, key string, def string) (string, error) {
	raw := c.Get(key)
	if raw == nil {
		return def, nil
	}
	s, ok := raw.(string)
	if !ok {
		return "", fmt.Errorf("%s must be a string, got %T", key, raw)
	}
	return strings.TrimSpace(s), nil
}

func parseControlPlaneRuntimeConfig(c *config.C) (ControlPlaneRuntimeConfig, error) {
	cfg := defaultControlPlaneRuntimeConfig()
	if c == nil || !c.IsSet("control_plane") {
		return cfg, nil
	}

	var err error
	if cfg.Enabled, err = parseExitNatBool(c, "control_plane.enabled", false); err != nil {
		return cfg, err
	}
	if cfg.Listen, err = parseRuntimeString(c, "control_plane.listen", defaultControlPlaneListen); err != nil {
		return cfg, err
	}
	if cfg.Listen == "" {
		cfg.Listen = defaultControlPlaneListen
	}
	if cfg.BootstrapListen, err = parseRuntimeString(c, "control_plane.bootstrap_listen", ""); err != nil {
		return cfg, err
	}
	if cfg.PublicBaseURL, err = parseRuntimeString(c, "control_plane.public_base_url", ""); err != nil {
		return cfg, err
	}
	if cfg.TopologyPath, err = parseRuntimeString(c, "control_plane.topology_path", defaultControlPlaneTopologyPath); err != nil {
		return cfg, err
	}
	if cfg.SigningKeyPath, err = parseRuntimeString(c, "control_plane.signing_key_path", defaultControlPlaneSigningKey); err != nil {
		return cfg, err
	}
	if cfg.AdminToken, err = parseRuntimeString(c, "control_plane.admin_token", ""); err != nil {
		return cfg, err
	}
	if cfg.AllowNonLoopbackAdmin, err = parseExitNatBool(c, "control_plane.allow_non_loopback_admin", false); err != nil {
		return cfg, err
	}
	if cfg.ReleasesDir, err = parseRuntimeString(c, "control_plane.releases_dir", ""); err != nil {
		return cfg, err
	}
	if cfg.UpstreamReleasesURL, err = parseRuntimeString(c, "control_plane.upstream_releases_url", ""); err != nil {
		return cfg, err
	}
	if cfg.CACert, err = parseRuntimeString(c, "control_plane.ca_cert", ""); err != nil {
		return cfg, err
	}
	if cfg.CAKey, err = parseRuntimeString(c, "control_plane.ca_key", ""); err != nil {
		return cfg, err
	}
	if cfg.RootCACert, err = parseRuntimeString(c, "control_plane.root_ca_cert", ""); err != nil {
		return cfg, err
	}

	if !cfg.Enabled {
		return cfg, nil
	}

	if _, _, err := net.SplitHostPort(cfg.Listen); err != nil {
		return cfg, fmt.Errorf("control_plane.listen %q: %w", cfg.Listen, err)
	}
	if cfg.TopologyPath == "" {
		return cfg, errors.New("control_plane.topology_path must not be empty")
	}
	if cfg.SigningKeyPath == "" {
		return cfg, errors.New("control_plane.signing_key_path must not be empty")
	}
	if err := controlplane.ValidateAdminListen(cfg.Listen, cfg.AllowNonLoopbackAdmin, controlplane.NewStore(cfg.TopologyPath)); err != nil {
		return cfg, err
	}
	if cfg.BootstrapListen != "" {
		if _, _, err := net.SplitHostPort(cfg.BootstrapListen); err != nil {
			return cfg, fmt.Errorf("control_plane.bootstrap_listen %q: %w", cfg.BootstrapListen, err)
		}
	}
	if cfg.PublicBaseURL != "" {
		if cfg.BootstrapListen == "" {
			return cfg, errors.New("control_plane.public_base_url requires control_plane.bootstrap_listen")
		}
		cleanURL, err := controlplane.ValidatePublicBaseURL(cfg.PublicBaseURL)
		if err != nil {
			return cfg, fmt.Errorf("control_plane.public_base_url: %w", err)
		}
		cfg.PublicBaseURL = cleanURL
	}
	if cfg.UpstreamReleasesURL != "" {
		if _, err := controlplane.NewBinaryMirror(controlplane.BinaryMirrorConfig{
			ReleasesDir:     cfg.ReleasesDir,
			UpstreamBaseURL: cfg.UpstreamReleasesURL,
		}); err != nil {
			return cfg, fmt.Errorf("control_plane.upstream_releases_url: %w", err)
		}
	}
	if (cfg.CACert != "") != (cfg.CAKey != "") {
		return cfg, errors.New("control_plane.ca_cert and control_plane.ca_key must both be configured together")
	}
	if cfg.RootCACert != "" && cfg.CACert == "" {
		return cfg, errors.New("control_plane.root_ca_cert requires control_plane.ca_cert and control_plane.ca_key")
	}
	if cfg.CACert != "" && cfg.CAKey != "" {
		if _, _, _, err := newNebulaCACertSignerAndRenewer(cfg.CACert, cfg.CAKey, cfg.RootCACert); err != nil {
			return cfg, fmt.Errorf("control_plane CA configuration: %w", err)
		}
	}

	return cfg, nil
}

func parseSyncAgentRuntimeConfig(c *config.C) (SyncAgentRuntimeConfig, error) {
	cfg := defaultSyncAgentRuntimeConfig()
	if c == nil || !c.IsSet("sync_agent") {
		return cfg, nil
	}

	var err error
	if cfg.Enabled, err = parseExitNatBool(c, "sync_agent.enabled", false); err != nil {
		return cfg, err
	}
	if cfg.ControlPlaneURL, err = parseRuntimeString(c, "sync_agent.control_plane_url", ""); err != nil {
		return cfg, err
	}
	if cfg.NetworkID, err = parseRuntimeString(c, "sync_agent.network_id", ""); err != nil {
		return cfg, err
	}
	if cfg.NodeID, err = parseRuntimeString(c, "sync_agent.node_id", ""); err != nil {
		return cfg, err
	}
	if cfg.ControlPlanePublicKey, err = parseRuntimeString(c, "sync_agent.control_plane_public_key", ""); err != nil {
		return cfg, err
	}
	if cfg.ConfigPath, err = parseRuntimeString(c, "sync_agent.config_path", ""); err != nil {
		return cfg, err
	}
	if cfg.StateDir, err = parseRuntimeString(c, "sync_agent.state_dir", ""); err != nil {
		return cfg, err
	}
	if cfg.PollInterval, err = parseExitNatDuration(c, "sync_agent.poll_interval", controlplane.DefaultSyncPollInterval); err != nil {
		return cfg, err
	}
	if cfg.RollbackTimeout, err = parseExitNatDuration(c, "sync_agent.rollback_timeout", controlplane.DefaultRollbackTimeout); err != nil {
		return cfg, err
	}
	if cfg.AutoApply, err = parseExitNatBool(c, "sync_agent.auto_apply", true); err != nil {
		return cfg, err
	}
	if cfg.AutoRenew, err = parseExitNatBool(c, "sync_agent.auto_renew", false); err != nil {
		return cfg, err
	}
	if cfg.RenewBefore, err = parseExitNatDuration(c, "sync_agent.renew_before", defaultSyncAgentRenewBefore); err != nil {
		return cfg, err
	}
	if cfg.RenewCheckInterval, err = parseExitNatDuration(c, "sync_agent.renew_check_interval", defaultSyncAgentRenewCheckInterval); err != nil {
		return cfg, err
	}

	if !cfg.Enabled {
		return cfg, nil
	}

	u, err := url.Parse(cfg.ControlPlaneURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return cfg, fmt.Errorf("sync_agent.control_plane_url %q must be an http or https URL with host", cfg.ControlPlaneURL)
	}
	cfg.ControlPlaneURL = strings.TrimRight(u.String(), "/")

	if cfg.NetworkID == "" {
		return cfg, errors.New("sync_agent.network_id must not be empty")
	}
	if cfg.NodeID == "" {
		return cfg, errors.New("sync_agent.node_id must not be empty")
	}
	if cfg.ControlPlanePublicKey == "" {
		return cfg, errors.New("sync_agent.control_plane_public_key must not be empty")
	}
	pub, err := controlplane.DecodePublicKey(cfg.ControlPlanePublicKey)
	if err != nil {
		return cfg, fmt.Errorf("sync_agent.control_plane_public_key: %w", err)
	}
	cfg.ControlPlanePubKey = pub

	if cfg.StateDir == "" {
		return cfg, errors.New("sync_agent.state_dir must not be empty")
	}
	if cfg.PollInterval <= 0 {
		return cfg, fmt.Errorf("sync_agent.poll_interval must be > 0, got %s", cfg.PollInterval)
	}
	if cfg.RollbackTimeout <= 0 {
		return cfg, fmt.Errorf("sync_agent.rollback_timeout must be > 0, got %s", cfg.RollbackTimeout)
	}
	if cfg.AutoRenew {
		if cfg.RenewBefore <= 0 {
			return cfg, fmt.Errorf("sync_agent.renew_before must be > 0, got %s", cfg.RenewBefore)
		}
		if cfg.RenewCheckInterval <= 0 {
			return cfg, fmt.Errorf("sync_agent.renew_check_interval must be > 0, got %s", cfg.RenewCheckInterval)
		}
	}

	return cfg, nil
}

func newNebulaConfigValidator(buildVersion string) controlplane.ConfigValidator {
	discardLogger := slog.New(slog.NewTextHandler(io.Discard, nil))
	return func(rawYAML string) error {
		vc := config.NewC(discardLogger)
		if err := vc.LoadString(rawYAML); err != nil {
			return err
		}
		_, err := Main(vc, true, buildVersion, discardLogger, nil)
		return err
	}
}

func newControlPlaneConfigValidator(buildVersion string) controlplane.ConfigValidator {
	discardLogger := slog.New(slog.NewTextHandler(io.Discard, nil))
	return func(rawYAML string) error {
		vc := config.NewC(discardLogger)
		if err := vc.LoadString(rawYAML); err != nil {
			return err
		}
		if err := substituteRemotePKIForValidation(vc); err != nil {
			return err
		}
		_, err := Main(vc, true, buildVersion, discardLogger, nil)
		return err
	}
}

func isInlinePEMString(s string) bool {
	return strings.Contains(s, "-----BEGIN ")
}

func nonInlineFileExists(s string) bool {
	trimmed := strings.TrimSpace(s)
	if trimmed == "" || isInlinePEMString(trimmed) {
		return false
	}
	info, err := os.Stat(trimmed)
	return err == nil && !info.IsDir()
}

func extractValidationOverlayNetworks(vc *config.C) []netip.Prefix {
	var addrs []netip.Addr
	addFromListen := func(key string) {
		raw, ok := vc.Get(key).(string)
		if !ok {
			return
		}
		host, _, err := net.SplitHostPort(strings.TrimSpace(raw))
		if err != nil || host == "" {
			return
		}
		ip, err := netip.ParseAddr(host)
		if err != nil || !ip.IsValid() || ip.IsUnspecified() || ip.Is4In6() || ip.Zone() != "" {
			return
		}
		ip = ip.Unmap()
		if !slices.Contains(addrs, ip) {
			addrs = append(addrs, ip)
		}
	}

	addFromListen("status.listen")
	addFromListen("egress_proxy.listen")

	if len(addrs) == 0 {
		return []netip.Prefix{netip.MustParsePrefix("10.255.255.1/24")}
	}
	out := make([]netip.Prefix, 0, len(addrs))
	for _, ip := range addrs {
		bits := 24
		if ip.Is6() {
			bits = 128
		}
		out = append(out, netip.PrefixFrom(ip, bits))
	}
	return out
}

func synthesizeEphemeralNebulaPKI(networks, unsafeNetworks []netip.Prefix) (caPEM, leafCertPEM, leafKeyPEM string, err error) {
	now := time.Now().UTC().Round(time.Second)
	caPub, caPriv, err := cert.GenerateSigningKeypair(cert.Curve_CURVE25519)
	if err != nil {
		return "", "", "", fmt.Errorf("generate ephemeral validation CA keypair: %w", err)
	}
	caCert, err := (&cert.TBSCertificate{
		Version:   cert.Version2,
		Name:      "validation-ephemeral-ca",
		NotBefore: now.Add(-time.Hour),
		NotAfter:  now.Add(24 * time.Hour),
		PublicKey: caPub,
		IsCA:      true,
		Curve:     cert.Curve_CURVE25519,
	}).Sign(nil, cert.Curve_CURVE25519, caPriv)
	if err != nil {
		return "", "", "", fmt.Errorf("sign ephemeral validation CA: %w", err)
	}
	caBytes, err := caCert.MarshalPEM()
	if err != nil {
		return "", "", "", fmt.Errorf("marshal ephemeral validation CA: %w", err)
	}

	leafPub, leafPriv, err := cert.GenerateKeypair(cert.Curve_CURVE25519)
	if err != nil {
		return "", "", "", fmt.Errorf("generate ephemeral validation leaf keypair: %w", err)
	}
	leafCert, err := (&cert.TBSCertificate{
		Version:        cert.Version2,
		Name:           "validation-ephemeral-node",
		Networks:       networks,
		UnsafeNetworks: unsafeNetworks,
		NotBefore:      now.Add(-time.Minute),
		NotAfter:       now.Add(time.Hour),
		PublicKey:      leafPub,
		IsCA:           false,
		Curve:          cert.Curve_CURVE25519,
	}).Sign(caCert, cert.Curve_CURVE25519, caPriv)
	if err != nil {
		return "", "", "", fmt.Errorf("sign ephemeral validation leaf: %w", err)
	}
	leafBytes, err := leafCert.MarshalPEM()
	if err != nil {
		return "", "", "", fmt.Errorf("marshal ephemeral validation leaf: %w", err)
	}
	leafKeyBytes := cert.MarshalPrivateKeyToPEM(cert.Curve_CURVE25519, leafPriv)
	return string(caBytes), string(leafBytes), string(leafKeyBytes), nil
}

func synthesizeEphemeralPhoneVPNIssuer() (rootCAPEM, subCAPEM, subCAKeyPEM string, err error) {
	now := time.Now().UTC().Round(time.Second)
	rootPub, rootPriv, err := cert.GenerateSigningKeypair(cert.Curve_CURVE25519)
	if err != nil {
		return "", "", "", fmt.Errorf("generate ephemeral phone validation root CA keypair: %w", err)
	}
	rootCA, err := (&cert.TBSCertificate{
		Version:   cert.Version2,
		Name:      "validation-ephemeral-phone-root-ca",
		NotBefore: now.Add(-time.Hour),
		NotAfter:  now.Add(48 * time.Hour),
		PublicKey: rootPub,
		IsCA:      true,
		Curve:     cert.Curve_CURVE25519,
	}).Sign(nil, cert.Curve_CURVE25519, rootPriv)
	if err != nil {
		return "", "", "", fmt.Errorf("sign ephemeral phone validation root CA: %w", err)
	}
	rootBytes, err := rootCA.MarshalPEM()
	if err != nil {
		return "", "", "", fmt.Errorf("marshal ephemeral phone validation root CA: %w", err)
	}

	subPub, subPriv, err := cert.GenerateSigningKeypair(cert.Curve_CURVE25519)
	if err != nil {
		return "", "", "", fmt.Errorf("generate ephemeral phone validation sub-CA keypair: %w", err)
	}
	subCA, err := (&cert.TBSCertificate{
		Version:   cert.Version2,
		Name:      "validation-ephemeral-phone-sub-ca",
		NotBefore: now.Add(-time.Minute),
		NotAfter:  now.Add(24 * time.Hour),
		PublicKey: subPub,
		IsCA:      true,
		Curve:     cert.Curve_CURVE25519,
	}).Sign(rootCA, cert.Curve_CURVE25519, rootPriv)
	if err != nil {
		return "", "", "", fmt.Errorf("sign ephemeral phone validation sub-CA: %w", err)
	}
	subBytes, err := subCA.MarshalPEM()
	if err != nil {
		return "", "", "", fmt.Errorf("marshal ephemeral phone validation sub-CA: %w", err)
	}
	subKeyBytes := cert.MarshalSigningPrivateKeyToPEM(cert.Curve_CURVE25519, subPriv)
	return string(rootBytes), string(subBytes), string(subKeyBytes), nil
}

func substituteRemotePKIForValidation(vc *config.C) error {
	if pkiMap, ok := vc.Settings["pki"].(map[string]any); ok {
		caStr, _ := pkiMap["ca"].(string)
		certStr, _ := pkiMap["cert"].(string)
		keyStr, _ := pkiMap["key"].(string)
		issuerStr, _ := pkiMap["issuer_cert"].(string)

		caTrim := strings.TrimSpace(caStr)
		certTrim := strings.TrimSpace(certStr)
		keyTrim := strings.TrimSpace(keyStr)
		issuerTrim := strings.TrimSpace(issuerStr)

		needsSynth := caTrim != "" && certTrim != "" && keyTrim != "" && (
			!isInlinePEMString(keyTrim) ||
				(!isInlinePEMString(caTrim) && !nonInlineFileExists(caTrim)) ||
				(!isInlinePEMString(certTrim) && !nonInlineFileExists(certTrim)) ||
				(issuerTrim != "" && !isInlinePEMString(issuerTrim) && !nonInlineFileExists(issuerTrim)))
		if needsSynth {
			networks := extractValidationOverlayNetworks(vc)
			var unsafeNetworks []netip.Prefix
			if exitNatEnabled, err := parseExitNatBool(vc, "exit_nat.enabled", false); err == nil && exitNatEnabled {
				unsafeNetworks = []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}
			}
			caPEM, leafPEM, keyPEM, err := synthesizeEphemeralNebulaPKI(networks, unsafeNetworks)
			if err != nil {
				return err
			}
			pkiMap["ca"] = caPEM
			pkiMap["cert"] = leafPEM
			pkiMap["key"] = keyPEM
			delete(pkiMap, "issuer_cert")
		}
	}

	if pvMap, ok := vc.Settings["phone_vpn"].(map[string]any); ok {
		rootStr, _ := pvMap["root_ca_cert"].(string)
		issuerStr, _ := pvMap["issuer_cert"].(string)
		keyStr, _ := pvMap["issuer_key"].(string)
		peerStr, _ := pvMap["peer_ca_cert"].(string)

		missingFile := func(s string) bool {
			t := strings.TrimSpace(s)
			return t != "" && !isInlinePEMString(t) && !nonInlineFileExists(t)
		}
		chainNeedsSynth := missingFile(rootStr) || missingFile(issuerStr) || missingFile(keyStr)
		peerNeedsSynth := missingFile(peerStr)
		if chainNeedsSynth || peerNeedsSynth {
			rootPEM, subPEM, subKeyPEM, err := synthesizeEphemeralPhoneVPNIssuer()
			if err != nil {
				return err
			}
			if chainNeedsSynth {
				if strings.TrimSpace(rootStr) != "" {
					pvMap["root_ca_cert"] = rootPEM
				}
				if strings.TrimSpace(issuerStr) != "" {
					pvMap["issuer_cert"] = subPEM
				}
				if strings.TrimSpace(keyStr) != "" {
					pvMap["issuer_key"] = subKeyPEM
				}
			}
			if peerNeedsSynth {
				pvMap["peer_ca_cert"] = rootPEM
			}
		}
	}

	return nil
}

func readPEMOrFile(input string) ([]byte, error) {
	trimmed := strings.TrimSpace(input)
	if trimmed == "" {
		return nil, errors.New("empty PEM or file path")
	}
	if strings.Contains(trimmed, "-----BEGIN ") {
		return []byte(input), nil
	}
	return os.ReadFile(trimmed)
}

type resolvedCertAttrs struct {
	Name        string
	VPNPrefix   netip.Prefix
	Groups      []string
	CertSubnets []netip.Prefix
}

func resolveNodeCertAttrs(topo *controlplane.Topology, node *controlplane.NodeSpec) (resolvedCertAttrs, error) {
	if topo == nil || node == nil {
		return resolvedCertAttrs{}, errors.New("topology and node are required")
	}
	addr, err := netip.ParseAddr(strings.TrimSpace(node.VPNIP))
	if err != nil {
		return resolvedCertAttrs{}, fmt.Errorf("invalid node vpn_ip %q: %w", node.VPNIP, err)
	}
	addr = addr.Unmap()
	if !addr.IsValid() || addr.IsUnspecified() {
		return resolvedCertAttrs{}, fmt.Errorf("invalid node vpn_ip %q: must be valid and non-unspecified", node.VPNIP)
	}

	maskBits := 32
	if addr.Is6() {
		maskBits = 128
	}
	if rawCIDR := strings.TrimSpace(topo.Network.CIDR); rawCIDR != "" {
		netPfx, err := netip.ParsePrefix(rawCIDR)
		if err != nil {
			return resolvedCertAttrs{}, fmt.Errorf("invalid network.cidr %q: %w", rawCIDR, err)
		}
		if !netPfx.Contains(addr) {
			return resolvedCertAttrs{}, fmt.Errorf("node %q vpn_ip %s is outside network.cidr %s", node.ID, addr, netPfx)
		}
		if (addr.Is4() && netPfx.Addr().Is4()) || (addr.Is6() && netPfx.Addr().Is6()) {
			maskBits = netPfx.Bits()
		}
	}

	var groups []string
	var subnetStrs []string
	addUnique := func(dst []string, items []string) []string {
		for _, item := range items {
			s := strings.TrimSpace(item)
			if s != "" && !slices.Contains(dst, s) {
				dst = append(dst, s)
			}
		}
		return dst
	}

	for _, profName := range node.ProfileNames() {
		if prof, ok := topo.Profiles[profName]; ok {
			groups = addUnique(groups, prof.Groups)
			subnetStrs = addUnique(subnetStrs, prof.CertSubnets)
		}
	}
	groups = addUnique(groups, node.Groups)
	subnetStrs = addUnique(subnetStrs, node.CertSubnets)

	unsafeNetworks := make([]netip.Prefix, 0, len(subnetStrs))
	for _, s := range subnetStrs {
		pfx, err := netip.ParsePrefix(s)
		if err != nil {
			return resolvedCertAttrs{}, fmt.Errorf("invalid cert_subnet %q: %w", s, err)
		}
		unsafeNetworks = append(unsafeNetworks, pfx)
	}

	name := strings.TrimSpace(node.Name)
	if name == "" {
		name = strings.TrimSpace(node.ID)
	}

	return resolvedCertAttrs{
		Name:        name,
		VPNPrefix:   netip.PrefixFrom(addr, maskBits),
		Groups:      groups,
		CertSubnets: unsafeNetworks,
	}, nil
}

func parseCertificateBundle(raw []byte) ([]cert.Certificate, error) {
	var certs []cert.Certificate
	rem := raw
	for len(bytes.TrimSpace(rem)) > 0 {
		c, rest, err := cert.UnmarshalCertificateFromPEM(rem)
		if err != nil {
			return nil, err
		}
		certs = append(certs, c)
		rem = rest
	}
	if len(certs) == 0 {
		return nil, errors.New("no certificates found in PEM")
	}
	return certs, nil
}

func newNebulaCACertSignerAndRenewer(
	caCertInput string,
	caKeyInput string,
	rootCACertInput string,
) (controlplane.CertSigner, controlplane.CertRenewer, func(*ecdh.PrivateKey) controlplane.ProofVerifier, error) {
	rawCACert, err := readPEMOrFile(caCertInput)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("read CA certificate: %w", err)
	}
	caBundle, err := parseCertificateBundle(rawCACert)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("parse CA certificate: %w", err)
	}
	caCert := caBundle[0]
	if !caCert.IsCA() {
		return nil, nil, nil, errors.New("signing certificate is not a CA")
	}

	rawCAKey, err := readPEMOrFile(caKeyInput)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("read CA key: %w", err)
	}
	caKey, _, caCurve, err := cert.UnmarshalSigningPrivateKeyFromPEM(rawCAKey)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("parse CA key: %w", err)
	}
	if err := caCert.VerifyPrivateKey(caCurve, caKey); err != nil {
		return nil, nil, nil, fmt.Errorf("CA certificate does not match CA key: %w", err)
	}
	if caCert.Expired(time.Now()) {
		return nil, nil, nil, errors.New("CA certificate is expired")
	}
	signingCAPEMBytes, err := caCert.MarshalPEM()
	if err != nil {
		return nil, nil, nil, fmt.Errorf("marshal CA certificate: %w", err)
	}
	signingCAPEM := string(signingCAPEMBytes)
	isSubCA := strings.TrimSpace(caCert.Issuer()) != ""

	var (
		caPEM     string
		issuerOut string
	)
	if !isSubCA {
		if strings.TrimSpace(rootCACertInput) != "" {
			rawRoot, err := readPEMOrFile(rootCACertInput)
			if err != nil {
				return nil, nil, nil, fmt.Errorf("read root CA certificate: %w", err)
			}
			rootCert, rootRest, err := cert.UnmarshalCertificateFromPEM(rawRoot)
			if err != nil || len(bytes.TrimSpace(rootRest)) > 0 {
				return nil, nil, nil, fmt.Errorf("parse root CA certificate: %w", err)
			}
			if !rootCert.IsCA() || strings.TrimSpace(rootCert.Issuer()) != "" {
				return nil, nil, nil, errors.New("control_plane.root_ca_cert must be a self-signed root CA certificate")
			}
			if rootCert.Expired(time.Now()) {
				return nil, nil, nil, errors.New("root CA certificate is expired")
			}
		}
		caPEM = signingCAPEM
		issuerOut = ""
	} else {
		var rootCert cert.Certificate
		if strings.TrimSpace(rootCACertInput) != "" {
			rawRoot, err := readPEMOrFile(rootCACertInput)
			if err != nil {
				return nil, nil, nil, fmt.Errorf("read root CA certificate: %w", err)
			}
			rc, rootRest, err := cert.UnmarshalCertificateFromPEM(rawRoot)
			if err != nil {
				return nil, nil, nil, fmt.Errorf("parse root CA certificate: %w", err)
			}
			if len(bytes.TrimSpace(rootRest)) > 0 {
				return nil, nil, nil, errors.New("control_plane.root_ca_cert must contain a single root CA certificate")
			}
			if !rc.IsCA() || strings.TrimSpace(rc.Issuer()) != "" {
				return nil, nil, nil, errors.New("control_plane.root_ca_cert must be a self-signed root CA certificate")
			}
			rootCert = rc
		} else {
			for _, candidate := range caBundle[1:] {
				if candidate.IsCA() && strings.TrimSpace(candidate.Issuer()) == "" && caCert.CheckSignature(candidate.PublicKey()) {
					rootCert = candidate
					break
				}
			}
			if rootCert == nil {
				return nil, nil, nil, errors.New("subordinate CA requires control_plane.root_ca_cert or a multi-cert ca_cert bundle containing the signing self-signed root CA")
			}
		}
		if rootCert.Expired(time.Now()) {
			return nil, nil, nil, errors.New("root CA certificate is expired")
		}
		if !caCert.CheckSignature(rootCert.PublicKey()) {
			return nil, nil, nil, errors.New("subordinate CA certificate signature does not match root CA")
		}
		rootCAPEMBytes, err := rootCert.MarshalPEM()
		if err != nil {
			return nil, nil, nil, fmt.Errorf("marshal root CA certificate: %w", err)
		}
		caPEM = string(rootCAPEMBytes)
		issuerOut = signingCAPEM
	}

	mint := func(topo *controlplane.Topology, node *controlplane.NodeSpec, pubKeyPEM []byte) (string, string, string, time.Time, error) {
		now := time.Now().UTC()
		if caCert.Expired(now) {
			return "", "", "", time.Time{}, errors.New("CA certificate is expired")
		}
		pubKey, rest, pubCurve, err := cert.UnmarshalPublicKeyFromPEM(pubKeyPEM)
		if err != nil {
			return "", "", "", time.Time{}, fmt.Errorf("%w: invalid public key PEM: %v", controlplane.ErrRenewalInvalidReq, err)
		}
		if len(bytes.TrimSpace(rest)) > 0 {
			return "", "", "", time.Time{}, fmt.Errorf("%w: unexpected trailing data after public key PEM", controlplane.ErrRenewalInvalidReq)
		}
		if pubCurve != caCurve {
			return "", "", "", time.Time{}, fmt.Errorf("%w: public key curve %s does not match CA curve %s", controlplane.ErrRenewalInvalidReq, pubCurve, caCurve)
		}

		attrs, err := resolveNodeCertAttrs(topo, node)
		if err != nil {
			return "", "", "", time.Time{}, err
		}

		durStr := strings.TrimSpace(topo.Network.CertDuration)
		if durStr == "" {
			durStr = controlplane.DefaultCertDuration
		}
		dur, err := time.ParseDuration(durStr)
		if err != nil || dur <= 0 {
			return "", "", "", time.Time{}, fmt.Errorf("invalid network.cert_duration %q", durStr)
		}

		notBefore := now.Add(-1 * time.Minute)
		if caCert.NotBefore().UTC().After(notBefore) {
			notBefore = caCert.NotBefore().UTC()
		}
		notAfter := now.Add(dur)
		maxNotAfter := caCert.NotAfter().UTC().Add(-time.Second)
		if !maxNotAfter.After(notBefore) {
			return "", "", "", time.Time{}, errors.New("CA certificate validity window exhausted")
		}
		if notAfter.After(maxNotAfter) {
			notAfter = maxNotAfter
		}

		version := caCert.Version()
		if !caCurve.SupportsVersion(version) {
			version = cert.Version2
		}
		if version == cert.Version1 {
			if attrs.VPNPrefix.Addr().Is6() {
				return "", "", "", time.Time{}, errors.New("v1 certificates cannot carry IPv6 addresses")
			}
			for _, u := range attrs.CertSubnets {
				if u.Addr().Is6() {
					return "", "", "", time.Time{}, errors.New("v1 certificates cannot carry IPv6 cert_subnets")
				}
			}
		}

		tbs := &cert.TBSCertificate{
			Version:        version,
			Name:           attrs.Name,
			Networks:       []netip.Prefix{attrs.VPNPrefix},
			UnsafeNetworks: attrs.CertSubnets,
			Groups:         attrs.Groups,
			NotBefore:      notBefore,
			NotAfter:       notAfter,
			PublicKey:      pubKey,
			IsCA:           false,
			Curve:          caCurve,
		}
		signed, err := tbs.Sign(caCert, caCurve, caKey)
		if err != nil {
			return "", "", "", time.Time{}, fmt.Errorf("sign certificate: %w", err)
		}
		certPEMBytes, err := signed.MarshalPEM()
		if err != nil {
			return "", "", "", time.Time{}, fmt.Errorf("marshal signed certificate: %w", err)
		}
		return string(certPEMBytes), caPEM, issuerOut, notAfter, nil
	}

	signer := func(ctx context.Context, topo *controlplane.Topology, node *controlplane.NodeSpec, pubKeyPEM []byte) (string, string, string, error) {
		certPEM, caOut, issuerPEM, _, err := mint(topo, node, pubKeyPEM)
		return certPEM, caOut, issuerPEM, err
	}

	renewer := func(ctx context.Context, topo *controlplane.Topology, node *controlplane.NodeSpec, newPubKeyPEM string) (string, string, string, time.Time, error) {
		return mint(topo, node, []byte(newPubKeyPEM))
	}

	proofVerifierFactory := func(cpDHPriv *ecdh.PrivateKey) controlplane.ProofVerifier {
		return func(ctx context.Context, node *controlplane.NodeSpec, req controlplane.RenewRequest, payload []byte) error {
			if node == nil || !node.IsActive() {
				return controlplane.ErrRenewalRevoked
			}
			if len(req.Signature) == 0 || len(payload) == 0 {
				return fmt.Errorf("%w: missing proof signature", controlplane.ErrRenewalProofFailed)
			}
			if strings.TrimSpace(req.CurrentCertPEM) == "" {
				return fmt.Errorf("%w: current_cert_pem is required", controlplane.ErrRenewalProofFailed)
			}

			currentCert, certRest, err := cert.UnmarshalCertificateFromPEM([]byte(req.CurrentCertPEM))
			if err != nil || len(bytes.TrimSpace(certRest)) > 0 {
				return fmt.Errorf("%w: invalid current_cert_pem", controlplane.ErrRenewalProofFailed)
			}
			if currentCert.IsCA() {
				return fmt.Errorf("%w: current certificate must not be a CA", controlplane.ErrRenewalProofFailed)
			}
			if !currentCert.CheckSignature(caCert.PublicKey()) {
				return fmt.Errorf("%w: current certificate signature invalid for configured CA", controlplane.ErrRenewalProofFailed)
			}

			now := time.Now().UTC()
			if currentCert.NotBefore().After(now.Add(renewalClockSkewMargin)) {
				return fmt.Errorf("%w: current certificate is not yet valid", controlplane.ErrRenewalProofFailed)
			}
			if now.After(currentCert.NotAfter().Add(renewalCertExpiredGrace)) {
				return fmt.Errorf("%w: current certificate expired beyond grace window", controlplane.ErrRenewalProofFailed)
			}

			nodeAddr, err := netip.ParseAddr(strings.TrimSpace(node.VPNIP))
			if err != nil || !nodeAddr.IsValid() || nodeAddr.IsUnspecified() {
				return fmt.Errorf("%w: invalid node vpn_ip", controlplane.ErrRenewalProofFailed)
			}
			nodeAddr = nodeAddr.Unmap()
			hasNodeIP := false
			for _, pfx := range currentCert.Networks() {
				if pfx.Addr().Unmap() == nodeAddr {
					hasNodeIP = true
					break
				}
			}
			if !hasNodeIP {
				return fmt.Errorf("%w: current certificate does not cover node vpn_ip %s", controlplane.ErrRenewalProofFailed, nodeAddr)
			}

			_, pubRest, pubCurve, err := cert.UnmarshalPublicKeyFromPEM([]byte(req.NewPublicKeyPEM))
			if err != nil || len(bytes.TrimSpace(pubRest)) > 0 {
				return fmt.Errorf("%w: invalid new_public_key_pem", controlplane.ErrRenewalInvalidReq)
			}
			if pubCurve != caCurve {
				return fmt.Errorf("%w: curve mismatch", controlplane.ErrRenewalInvalidReq)
			}

			switch currentCert.Curve() {
			case cert.Curve_CURVE25519:
				return controlplane.VerifyX25519RenewalProof(cpDHPriv, currentCert.PublicKey(), payload, req.Signature)
			case cert.Curve_P256:
				pubKey, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), currentCert.PublicKey())
				if err != nil {
					return fmt.Errorf("%w: parse P256 public key: %v", controlplane.ErrRenewalProofFailed, err)
				}
				h := sha256.Sum256(payload)
				if !ecdsa.VerifyASN1(pubKey, h[:], req.Signature) {
					return fmt.Errorf("%w: P256 proof signature verification failed", controlplane.ErrRenewalProofFailed)
				}
				return nil
			default:
				return fmt.Errorf("%w: unsupported certificate curve %s for renewal proof", controlplane.ErrRenewalProofFailed, currentCert.Curve())
			}
		}
	}

	return signer, renewer, proofVerifierFactory, nil
}

func wireControlPlaneRuntime(
	ctx context.Context,
	l *slog.Logger,
	c *config.C,
	ifce *Interface,
	meshDNSCfg MeshDNSConfig,
	cpCfg ControlPlaneRuntimeConfig,
	syncCfg SyncAgentRuntimeConfig,
	buildVersion string,
	ctrl *Control,
) (retErr error) {
	defer func() {
		if retErr != nil {
			ctrl.closeControlPlaneRuntime()
		}
	}()

	var meshDNS *MeshDNS
	if meshDNSCfg.Enabled {
		var err error
		meshDNS, err = NewMeshDNS(meshDNSCfg, MeshDNSOptions{
			ExitClient: ifce.exitClient,
			Logger:     l,
		})
		if err != nil {
			return fmt.Errorf("create mesh_dns: %w", err)
		}
		c.RegisterReloadCallback(func(nc *config.C, r *config.Reload) {
			r.RestartRequiredIfChanged("mesh_dns.enabled", "mesh_dns.listen")
			nextCfg, pErr := parseMeshDNSConfig(nc)
			if pErr != nil {
				l.Error("Failed to parse mesh_dns on reload", "error", pErr)
				r.Failed()
				return
			}
			if !nextCfg.Enabled {
				return
			}
			if rErr := meshDNS.ReloadConfig(nextCfg); rErr != nil {
				l.Error("Failed to reload mesh_dns", "error", rErr)
				r.Failed()
			}
		})
		ctrl.meshDNSStart = func() {
			if err := meshDNS.Start(ctx); err != nil {
				l.Error("Failed to start mesh_dns", "listen", meshDNSCfg.Listen, "error", err)
			}
		}
		ctrl.meshDNSClose = func() {
			if err := meshDNS.Close(); err != nil {
				l.Error("Failed to close mesh_dns", "error", err)
			}
		}
	}

	if cpCfg.Enabled {
		c.RegisterReloadCallback(func(_ *config.C, r *config.Reload) {
			r.RestartRequiredIfChanged(
				"control_plane.enabled",
				"control_plane.listen",
				"control_plane.bootstrap_listen",
				"control_plane.public_base_url",
				"control_plane.topology_path",
				"control_plane.signing_key_path",
				"control_plane.admin_token",
				"control_plane.allow_non_loopback_admin",
				"control_plane.releases_dir",
				"control_plane.upstream_releases_url",
				"control_plane.ca_cert",
				"control_plane.ca_key",
				"control_plane.root_ca_cert",
			)
		})

		srv, err := buildControlPlaneServer(cpCfg, buildVersion)
		if err != nil {
			return err
		}
		ctrl.controlPlaneStart = func() {
			if err := srv.Start(ctx); err != nil && ctx.Err() == nil && !errors.Is(err, context.Canceled) {
				l.Error("Control plane server exited with error", "error", err)
			}
		}
		ctrl.controlPlaneClose = func() {
			if err := srv.Close(); err != nil {
				l.Error("Failed to close control plane server", "error", err)
			}
		}
	}

	if syncCfg.Enabled {
		c.RegisterReloadCallback(func(_ *config.C, r *config.Reload) {
			r.RestartRequiredIfChanged(
				"sync_agent.enabled",
				"sync_agent.control_plane_url",
				"sync_agent.network_id",
				"sync_agent.node_id",
				"sync_agent.control_plane_public_key",
				"sync_agent.config_path",
				"sync_agent.state_dir",
				"sync_agent.poll_interval",
				"sync_agent.rollback_timeout",
				"sync_agent.auto_apply",
				"sync_agent.auto_renew",
				"sync_agent.renew_before",
				"sync_agent.renew_check_interval",
			)
		})

		syncAgent, renewalAgent, httpClient, err := buildSyncAndRenewalAgents(l, c, ifce, meshDNS, syncCfg, buildVersion, ctrl)
		if err != nil {
			return err
		}
		ctrl.syncAgentStart = func() {
			if err := syncAgent.Start(ctx); err != nil {
				l.Error("Failed to start sync_agent", "error", err)
				return
			}
			if renewalAgent != nil {
				if err := renewalAgent.Start(ctx); err != nil {
					l.Error("Failed to start renewal_agent", "error", err)
				}
			}
		}
		ctrl.syncAgentClose = func() {
			if renewalAgent != nil {
				if err := renewalAgent.Close(); err != nil {
					l.Error("Failed to close renewal_agent", "error", err)
				}
			}
			if err := syncAgent.Close(); err != nil {
				l.Error("Failed to close sync_agent", "error", err)
			}
			if httpClient != nil {
				httpClient.CloseIdleConnections()
			}
		}
	}

	return nil
}

func resolveOrCreateSigningKey(keyPath string) (ed25519.PrivateKey, error) {
	keyPath = strings.TrimSpace(keyPath)
	if keyPath == "" {
		_, priv, err := controlplane.GenerateSigningKeyPair()
		return priv, err
	}
	priv, err := controlplane.LoadSigningKey(keyPath)
	if err == nil {
		return priv, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	_, priv, err = controlplane.GenerateSigningKeyPair()
	if err != nil {
		return nil, fmt.Errorf("generate control_plane signing key: %w", err)
	}
	if err := controlplane.SaveSigningKey(keyPath, priv); err != nil {
		return nil, fmt.Errorf("save control_plane signing key: %w", err)
	}
	return priv, nil
}

func buildControlPlaneServer(cpCfg ControlPlaneRuntimeConfig, buildVersion string) (*controlplane.Server, error) {
	store := controlplane.NewStore(cpCfg.TopologyPath)
	validator := newControlPlaneConfigValidator(buildVersion)
	signingKey, err := resolveOrCreateSigningKey(cpCfg.SigningKeyPath)
	if err != nil {
		return nil, err
	}

	var mirror *controlplane.BinaryMirror
	if cpCfg.ReleasesDir != "" || cpCfg.UpstreamReleasesURL != "" {
		mirror, err = controlplane.NewBinaryMirror(controlplane.BinaryMirrorConfig{
			ReleasesDir:     cpCfg.ReleasesDir,
			UpstreamBaseURL: cpCfg.UpstreamReleasesURL,
			Version:         buildVersion,
		})
		if err != nil {
			return nil, fmt.Errorf("initialize binary mirror: %w", err)
		}
	}

	var (
		signer               controlplane.CertSigner
		renewer              controlplane.CertRenewer
		proofVerifierFactory func(*ecdh.PrivateKey) controlplane.ProofVerifier
	)
	if cpCfg.CACert != "" && cpCfg.CAKey != "" {
		signer, renewer, proofVerifierFactory, err = newNebulaCACertSignerAndRenewer(cpCfg.CACert, cpCfg.CAKey, cpCfg.RootCACert)
		if err != nil {
			return nil, fmt.Errorf("initialize CA issuer: %w", err)
		}
	}

	compileOpts := controlplane.CompileOptions{
		Validator:  validator,
		SigningKey: signingKey,
	}

	var (
		bootHandler     http.Handler
		bootAdminRoutes func(mux *http.ServeMux)
	)
	if cpCfg.BootstrapListen != "" || cpCfg.PublicBaseURL != "" {
		pubBase := cpCfg.PublicBaseURL
		if pubBase == "" && cpCfg.BootstrapListen != "" {
			hostPort := cpCfg.BootstrapListen
			if strings.HasPrefix(hostPort, ":") {
				hostPort = "127.0.0.1" + hostPort
			}
			pubBase = "http://" + hostPort
		}
		bootMgr, err := controlplane.NewBootstrapManager(controlplane.BootstrapConfig{
			Store:          store,
			SigningKey:     signingKey,
			Mirror:         mirror,
			Signer:         signer,
			PublicBaseURL:  pubBase,
			CompileOptions: compileOpts,
		})
		if err != nil {
			return nil, fmt.Errorf("initialize bootstrap manager: %w", err)
		}
		bootHandler = bootMgr.BootstrapHandler()
		bootAdminRoutes = bootMgr.RegisterAdminRoutes
	}

	return controlplane.NewServer(controlplane.ServerConfig{
		Listen:                     cpCfg.Listen,
		BootstrapListen:            cpCfg.BootstrapListen,
		BootstrapHandler:           bootHandler,
		BootstrapAdminRoutes:       bootAdminRoutes,
		CertRenewer:                renewer,
		RenewalProofVerifierWithDH: proofVerifierFactory,
		Store:                      store,
		SigningKey:                 signingKey,
		AdminToken:                 cpCfg.AdminToken,
		CompileOptions:             compileOpts,
		Validator:                  validator,
		AllowNonLoopbackAdmin:      cpCfg.AllowNonLoopbackAdmin,
	})
}

func buildSyncAndRenewalAgents(
	l *slog.Logger,
	c *config.C,
	ifce *Interface,
	meshDNS *MeshDNS,
	syncCfg SyncAgentRuntimeConfig,
	buildVersion string,
	ctrl *Control,
) (*controlplane.SyncAgent, *controlplane.RenewalAgent, *http.Client, error) {
	httpClient := &http.Client{Timeout: 15 * time.Second}

	var renewalAgent *controlplane.RenewalAgent
	var onForceRotate func(context.Context)
	if syncCfg.AutoRenew {
		var err error
		renewalAgent, err = buildRenewalAgent(l, c, ifce, syncCfg, httpClient)
		if err != nil {
			return nil, nil, nil, err
		}
		onForceRotate = func(context.Context) {
			renewalAgent.TriggerForceRotate()
		}
	}

	agentCfg := controlplane.DefaultSyncAgentConfig()
	agentCfg.ControlPlaneURL = syncCfg.ControlPlaneURL
	agentCfg.NetworkID = syncCfg.NetworkID
	agentCfg.NodeID = syncCfg.NodeID
	agentCfg.ControlPlanePubKey = syncCfg.ControlPlanePubKey
	agentCfg.ConfigPath = syncCfg.ConfigPath
	agentCfg.StateDir = syncCfg.StateDir
	agentCfg.BinaryVersion = buildVersion
	agentCfg.PollInterval = syncCfg.PollInterval
	agentCfg.RollbackTimeout = syncCfg.RollbackTimeout
	agentCfg.AutoApply = syncCfg.AutoApply
	agentCfg.HTTPClient = httpClient
	agentCfg.Validator = newNebulaConfigValidator(buildVersion)
	agentCfg.HotApply = buildSyncHotApply(l, c, ifce, meshDNS)
	agentCfg.ConnectivityProbe = buildSyncConnectivityProbe(httpClient, syncCfg.ControlPlaneURL, syncCfg.NodeID)
	agentCfg.OnRestartRequired = func(_ context.Context, cfgPath, reason string) error {
		l.Warn("SyncAgent requires process restart to apply structural change", "config", cfgPath, "reason", reason)
		go ctrl.Stop()
		return controlplane.ErrRestartInitiated
	}
	agentCfg.CertNotAfter = func() time.Time {
		return currentNodeCertNotAfter(ifce)
	}
	agentCfg.OnForceRotate = onForceRotate
	agentCfg.OnRollback = func(rev uint64, reason string) {
		l.Error("SyncAgent rolled back structural config change", "rev", rev, "reason", reason)
	}
	agentCfg.OnError = func(err error) {
		l.Warn("SyncAgent poll error", "error", err)
	}

	syncAgent, err := controlplane.NewSyncAgent(agentCfg)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("create sync_agent: %w", err)
	}
	return syncAgent, renewalAgent, httpClient, nil
}

func buildRenewalAgent(
	l *slog.Logger,
	c *config.C,
	ifce *Interface,
	syncCfg SyncAgentRuntimeConfig,
	httpClient *http.Client,
) (*controlplane.RenewalAgent, error) {
	var (
		dhMu      sync.Mutex
		cachedDH  []byte
		fetchedAt time.Time
	)
	fetchCPDHPub := func() ([]byte, error) {
		dhMu.Lock()
		if len(cachedDH) == 32 && time.Since(fetchedAt) < 5*time.Minute {
			out := slices.Clone(cachedDH)
			dhMu.Unlock()
			return out, nil
		}
		dhMu.Unlock()

		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, syncCfg.ControlPlaneURL+"/api/cp/renew/key", nil)
		if err != nil {
			return nil, err
		}
		resp, err := httpClient.Do(req)
		if err != nil {
			return nil, fmt.Errorf("fetch control plane renewal DH key: %w", err)
		}
		defer func() {
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
			_ = resp.Body.Close()
		}()
		if resp.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("fetch control plane renewal DH key: HTTP %d", resp.StatusCode)
		}
		raw, err := io.ReadAll(io.LimitReader(resp.Body, 8192))
		if err != nil {
			return nil, err
		}
		var payload struct {
			DHPublicKey string `json:"dh_public_key"`
			Signature   string `json:"signature"`
		}
		if err := json.Unmarshal(raw, &payload); err != nil {
			return nil, fmt.Errorf("decode control plane renewal DH key: %w", err)
		}
		dhPub, err := base64.StdEncoding.DecodeString(strings.TrimSpace(payload.DHPublicKey))
		if err != nil {
			return nil, fmt.Errorf("decode dh_public_key: %w", err)
		}
		sig, err := base64.StdEncoding.DecodeString(strings.TrimSpace(payload.Signature))
		if err != nil {
			return nil, fmt.Errorf("decode dh_public_key signature: %w", err)
		}
		if err := controlplane.VerifySignedDHPublicKey(syncCfg.ControlPlanePubKey, dhPub, sig); err != nil {
			return nil, err
		}
		dhMu.Lock()
		cachedDH = slices.Clone(dhPub)
		fetchedAt = time.Now()
		dhMu.Unlock()
		return dhPub, nil
	}

	return controlplane.NewRenewalAgent(controlplane.RenewalAgentConfig{
		ControlPlaneURL: syncCfg.ControlPlaneURL,
		NodeID:          syncCfg.NodeID,
		CheckInterval:   syncCfg.RenewCheckInterval,
		RenewBefore:     syncCfg.RenewBefore,
		HTTPClient:      httpClient,
		CertNotAfter: func() time.Time {
			return currentNodeCertNotAfter(ifce)
		},
		CurrentCertPEM: func() string {
			if ifce == nil || ifce.pki == nil {
				return ""
			}
			cs := ifce.pki.getCertState()
			if cs == nil {
				return ""
			}
			dc := cs.GetDefaultCertificate()
			if dc == nil {
				return ""
			}
			pemBytes, err := dc.MarshalPEM()
			if err != nil {
				return ""
			}
			return string(pemBytes)
		},
		GenerateKeyPair: func() (string, string, error) {
			curve := cert.Curve_CURVE25519
			if ifce != nil && ifce.pki != nil {
				if cs := ifce.pki.getCertState(); cs != nil {
					if dc := cs.GetDefaultCertificate(); dc != nil {
						curve = dc.Curve()
					}
				}
			}
			pub, priv, err := cert.GenerateKeypair(curve)
			if err != nil {
				return "", "", err
			}
			return string(cert.MarshalPublicKeyToPEM(curve, pub)), string(cert.MarshalPrivateKeyToPEM(curve, priv)), nil
		},
		SignWithCurrentKey: func(payload []byte) ([]byte, error) {
			if ifce == nil || ifce.pki == nil {
				return nil, errors.New("PKI not initialized")
			}
			cs := ifce.pki.getCertState()
			if cs == nil || len(cs.privateKey) == 0 {
				return nil, errors.New("current node private key unavailable")
			}
			dc := cs.GetDefaultCertificate()
			if dc == nil {
				return nil, errors.New("current node certificate unavailable")
			}
			switch dc.Curve() {
			case cert.Curve_CURVE25519:
				dhPub, err := fetchCPDHPub()
				if err != nil {
					return nil, err
				}
				return controlplane.ComputeX25519RenewalProof(cs.privateKey, dhPub, payload)
			case cert.Curve_P256:
				pk, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), cs.privateKey)
				if err != nil {
					return nil, fmt.Errorf("parse P256 private key: %w", err)
				}
				h := sha256.Sum256(payload)
				return ecdsa.SignASN1(rand.Reader, pk, h[:])
			default:
				return nil, fmt.Errorf("unsupported curve %s for renewal proof", dc.Curve())
			}
		},
		ApplyRenewedCert: func(_ context.Context, newPrivKeyPEM string, resp *controlplane.RenewResponse) error {
			return applyRenewedCertToNode(l, c, ifce, syncCfg.ConfigPath, newPrivKeyPEM, resp)
		},
		OnRenewed: func(resp *controlplane.RenewResponse) {
			l.Info("Renewed node certificate via control plane", "node", resp.NodeID, "not_after", resp.NotAfter)
		},
		OnError: func(err error) {
			l.Warn("Certificate auto-renewal error", "error", err)
		},
	})
}

func applyRenewedCertToNode(
	l *slog.Logger,
	c *config.C,
	ifce *Interface,
	configPath string,
	newPrivKeyPEM string,
	resp *controlplane.RenewResponse,
) error {
	if c == nil || ifce == nil || ifce.pki == nil {
		return errors.New("PKI runtime is not initialized")
	}
	if resp == nil || strings.TrimSpace(resp.CertPEM) == "" {
		return errors.New("renew response contains empty certificate")
	}

	newCert, certRest, err := cert.UnmarshalCertificateFromPEM([]byte(resp.CertPEM))
	if err != nil || len(bytes.TrimSpace(certRest)) > 0 {
		return fmt.Errorf("parse renewed certificate: %v", err)
	}
	if newCert.IsCA() {
		return errors.New("renewed certificate must not be a CA")
	}
	rawPriv, privRest, privCurve, err := cert.UnmarshalPrivateKeyFromPEM([]byte(newPrivKeyPEM))
	if err != nil || len(bytes.TrimSpace(privRest)) > 0 {
		return fmt.Errorf("parse renewed private key: %v", err)
	}
	if err := newCert.VerifyPrivateKey(privCurve, rawPriv); err != nil {
		return fmt.Errorf("renewed certificate does not match new private key: %w", err)
	}

	var issuerCert cert.Certificate
	if strings.TrimSpace(resp.IssuerCertPEM) != "" {
		ic, icRest, icErr := cert.UnmarshalCertificateFromPEM([]byte(resp.IssuerCertPEM))
		if icErr != nil || len(bytes.TrimSpace(icRest)) > 0 {
			return fmt.Errorf("parse renewed issuer_cert_pem: %v", icErr)
		}
		issuerCert = ic
	}
	caPool := ifce.pki.GetCAPool()
	if caPool == nil {
		return errors.New("CA pool is not initialized")
	}
	if _, err := caPool.VerifyCertificateChain(time.Now().UTC(), newCert, issuerCert); err != nil {
		return fmt.Errorf("renewed certificate failed CA verification: %w", err)
	}

	keySetting := strings.TrimSpace(c.GetString("pki.key", ""))
	certSetting := strings.TrimSpace(c.GetString("pki.cert", ""))
	issuerSetting := strings.TrimSpace(c.GetString("pki.issuer_cert", ""))
	inlineCert := certSetting == "" || strings.Contains(certSetting, "-----BEGIN ")
	inlineKey := keySetting == "" || strings.Contains(keySetting, "-----BEGIN ")

	if inlineCert || inlineKey {
		cfgPath := strings.TrimSpace(configPath)
		if cfgPath == "" {
			return errors.New("sync_agent.config_path is required to persist inline renewed certificate")
		}
		oldRaw, err := os.ReadFile(cfgPath)
		if err != nil {
			return fmt.Errorf("read config %s for inline cert renewal: %w", cfgPath, err)
		}
		var doc map[string]any
		if err := yaml.Unmarshal(oldRaw, &doc); err != nil {
			return fmt.Errorf("parse config %s for inline cert renewal: %w", cfgPath, err)
		}
		if doc == nil {
			doc = make(map[string]any)
		}
		pkiMap, ok := doc["pki"].(map[string]any)
		if !ok {
			pkiMap = make(map[string]any)
			doc["pki"] = pkiMap
		}
		pkiMap["key"] = newPrivKeyPEM
		pkiMap["cert"] = resp.CertPEM
		if strings.TrimSpace(resp.IssuerCertPEM) != "" {
			pkiMap["issuer_cert"] = resp.IssuerCertPEM
		}
		updatedRaw, err := yaml.Marshal(doc)
		if err != nil {
			return fmt.Errorf("marshal updated config: %w", err)
		}
		bakPath := cfgPath + ".bak"
		if err := atomicWriteFileMode(bakPath, oldRaw, 0o600); err != nil {
			return fmt.Errorf("backup config %s: %w", bakPath, err)
		}
		if err := atomicWriteFileMode(cfgPath, updatedRaw, 0o600); err != nil {
			return fmt.Errorf("write renewed inline config %s: %w", cfgPath, err)
		}
		res := c.ReloadConfig()
		if res.Err != nil || res.Failed {
			_ = atomicWriteFileMode(cfgPath, oldRaw, 0o600)
			_ = c.ReloadConfig()
			if res.Err != nil {
				return fmt.Errorf("reload renewed inline config: %w", res.Err)
			}
			return errors.New("reload renewed inline config failed; restored previous config")
		}
		l.Info("Reloaded renewed inline node certificate via ReloadConfig")
		return nil
	}

	oldKey, err := os.ReadFile(keySetting)
	if err != nil {
		return fmt.Errorf("read existing key %s: %w", keySetting, err)
	}
	oldCert, err := os.ReadFile(certSetting)
	if err != nil {
		return fmt.Errorf("read existing cert %s: %w", certSetting, err)
	}
	var oldIssuer []byte
	hasOldIssuer := false
	if issuerSetting != "" && !strings.Contains(issuerSetting, "-----BEGIN ") && strings.TrimSpace(resp.IssuerCertPEM) != "" {
		if b, rErr := os.ReadFile(issuerSetting); rErr == nil {
			oldIssuer = b
			hasOldIssuer = true
		}
	}

	_ = atomicWriteFileMode(keySetting+".bak", oldKey, 0o600)
	_ = atomicWriteFileMode(certSetting+".bak", oldCert, 0o644)
	if hasOldIssuer {
		_ = atomicWriteFileMode(issuerSetting+".bak", oldIssuer, 0o644)
	}

	restoreFiles := func() {
		_ = atomicWriteFileMode(keySetting, oldKey, 0o600)
		_ = atomicWriteFileMode(certSetting, oldCert, 0o644)
		if hasOldIssuer {
			_ = atomicWriteFileMode(issuerSetting, oldIssuer, 0o644)
		}
		_ = c.ReloadConfig()
	}

	if err := atomicWriteFileMode(keySetting, []byte(newPrivKeyPEM), 0o600); err != nil {
		return fmt.Errorf("write renewed key %s: %w", keySetting, err)
	}
	if err := atomicWriteFileMode(certSetting, []byte(resp.CertPEM), 0o644); err != nil {
		restoreFiles()
		return fmt.Errorf("write renewed cert %s: %w", certSetting, err)
	}
	if issuerSetting != "" && !strings.Contains(issuerSetting, "-----BEGIN ") && strings.TrimSpace(resp.IssuerCertPEM) != "" {
		if err := atomicWriteFileMode(issuerSetting, []byte(resp.IssuerCertPEM), 0o644); err != nil {
			restoreFiles()
			return fmt.Errorf("write renewed issuer_cert %s: %w", issuerSetting, err)
		}
	}

	res := c.ReloadConfig()
	if res.Err != nil || res.Failed {
		restoreFiles()
		if res.Err != nil {
			return fmt.Errorf("reload renewed certificate: %w", res.Err)
		}
		return errors.New("reload renewed certificate failed; restored previous key/cert")
	}

	l.Info("Reloaded renewed node certificate into active PKI state via ReloadConfig")
	return nil
}

func currentNodeCertNotAfter(ifce *Interface) time.Time {
	if ifce == nil || ifce.pki == nil {
		return time.Time{}
	}
	cs := ifce.pki.getCertState()
	if cs == nil {
		return time.Time{}
	}
	dc := cs.GetDefaultCertificate()
	if dc == nil {
		return time.Time{}
	}
	return dc.NotAfter().UTC()
}

func buildSyncConnectivityProbe(httpClient *http.Client, baseURL, nodeID string) controlplane.ConnectivityProbeFunc {
	probeURL := fmt.Sprintf("%s/api/cp/sync/bundle?node_id=%s&current_rev=18446744073709551615", baseURL, url.QueryEscape(nodeID))
	return func(ctx context.Context) error {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, probeURL, nil)
		if err != nil {
			return err
		}
		resp, err := httpClient.Do(req)
		if err != nil {
			return err
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusNotModified {
			return fmt.Errorf("control plane probe returned HTTP %d", resp.StatusCode)
		}
		return nil
	}
}

func buildSyncHotApply(l *slog.Logger, c *config.C, ifce *Interface, meshDNS *MeshDNS) controlplane.HotApplyFunc {
	return func(_ context.Context, bundle *controlplane.SignedConfigBundle) error {
		if bundle == nil {
			return nil
		}

		// When FullConfigYAML is present, reload through Nebula's native ReloadConfigString
		// so lighthouses, relays, firewall rules, exit_client, mesh_dns, and pki.blocklist
		// are all atomically reloaded under reloadLock without dropping tunnels.
		if c != nil && bundle.Restart != nil && strings.TrimSpace(bundle.Restart.FullConfigYAML) != "" {
			res := c.ReloadConfigString(bundle.Restart.FullConfigYAML)
			if res.Err != nil {
				return fmt.Errorf("hot reload config string: %w", res.Err)
			}
			if res.Failed {
				return errors.New("hot reload config callback reported failure")
			}
			if ifce != nil && ifce.pki != nil && ifce.pki.DynamicBlocklist() != nil {
				ifce.pki.DynamicBlocklist().Replace(bundle.Hot.PKIBlocklist)
			}
			return nil
		}

		if meshDNS != nil {
			nextCfg := meshDNS.snapshotConfig()

			hosts := make(map[string][]netip.Addr, len(bundle.Hot.DNSHosts))
			for name, rawIPs := range bundle.Hot.DNSHosts {
				var addrs []netip.Addr
				for _, part := range strings.Split(rawIPs, ",") {
					s := strings.TrimSpace(part)
					if s == "" {
						continue
					}
					ip, err := netip.ParseAddr(s)
					if err != nil {
						return fmt.Errorf("invalid hot dns_hosts IP %q for %q: %w", s, name, err)
					}
					addrs = append(addrs, ip.Unmap())
				}
				if len(addrs) > 0 {
					hosts[name] = addrs
				}
			}

			exitGroups := make(map[string][]netip.Addr, len(bundle.Hot.ExitGroups))
			for grpName, eg := range bundle.Hot.ExitGroups {
				var addrs []netip.Addr
				for _, rawIP := range eg.Exits {
					s := strings.TrimSpace(rawIP)
					if s == "" {
						continue
					}
					ip, err := netip.ParseAddr(s)
					if err != nil {
						return fmt.Errorf("invalid hot exit_group %q IP %q: %w", grpName, s, err)
					}
					addrs = append(addrs, ip.Unmap())
				}
				if len(addrs) > 0 {
					exitGroups[grpName] = addrs
				}
			}

			routes := make([]MeshDomainRoute, 0, len(bundle.Hot.DomainRoutes))
			for i, dr := range bundle.Hot.DomainRoutes {
				mr := MeshDomainRoute{
					Pattern:   dr.Pattern,
					ExitGroup: dr.ExitGroup,
					Action:    dr.Action,
				}
				if strings.TrimSpace(dr.ExitIP) != "" {
					ip, err := netip.ParseAddr(strings.TrimSpace(dr.ExitIP))
					if err != nil {
						return fmt.Errorf("invalid hot domain_routes[%d] exit_ip %q: %w", i, dr.ExitIP, err)
					}
					mr.ExitIP = ip.Unmap()
				}
				routes = append(routes, mr)
			}

			nextCfg.Hosts = hosts
			nextCfg.ExitGroups = exitGroups
			nextCfg.DomainRoutes = routes
			if err := meshDNS.ReloadConfig(nextCfg); err != nil {
				return fmt.Errorf("hot apply mesh_dns config: %w", err)
			}
		}

		if ifce != nil && ifce.exitClient != nil {
			exits := make([]netip.Addr, 0, len(bundle.Hot.Exits))
			for _, raw := range bundle.Hot.Exits {
				s := strings.TrimSpace(raw)
				if s == "" {
					continue
				}
				ip, err := netip.ParseAddr(s)
				if err != nil || !ip.IsValid() {
					return fmt.Errorf("invalid hot exit_client IP %q", raw)
				}
				exits = append(exits, ip.Unmap())
			}
			if err := ifce.exitClient.Configure(ExitClientUpdate{Exits: &exits}); err != nil {
				return fmt.Errorf("hot apply exit_client exits: %w", err)
			}
			var pool []netip.Addr
			if bundle.Hot.DefaultExitGroup != "" {
				if eg, ok := bundle.Hot.ExitGroups[bundle.Hot.DefaultExitGroup]; ok {
					for _, raw := range eg.Exits {
						if ip, err := netip.ParseAddr(strings.TrimSpace(raw)); err == nil && ip.IsValid() {
							pool = append(pool, ip.Unmap())
						}
					}
				}
			}
			ifce.exitClient.SetExitPool(pool)
		}

		if ifce != nil && ifce.pki != nil && ifce.pki.DynamicBlocklist() != nil {
			ifce.pki.DynamicBlocklist().Replace(bundle.Hot.PKIBlocklist)
		}

		return nil
	}
}

func atomicWriteFileMode(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".dabula-tmp-*")
	if err != nil {
		return err
	}
	tmpPath := f.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if err := f.Chmod(mode); err != nil {
		_ = f.Close()
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return err
	}
	cleanup = false
	if err := syncDir(dir); err != nil {
		return err
	}
	return nil
}

func syncDir(dir string) error {
	df, err := os.Open(dir)
	if err != nil {
		return err
	}
	err = df.Sync()
	closeErr := df.Close()
	if err != nil {
		return err
	}
	return closeErr
}
