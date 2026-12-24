package controlplane

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const bundleSignDomain = "dabula-bundle-v1\n"

// Sentinel errors returned during bundle signing and verification.
var (
	ErrInvalidPublicKey   = errors.New("invalid Ed25519 public key")
	ErrInvalidPrivateKey  = errors.New("invalid Ed25519 private key")
	ErrInvalidSignature   = errors.New("bundle signature verification failed")
	ErrBundleExpired      = errors.New("bundle has expired")
	ErrBundleStaleRev     = errors.New("bundle revision must be strictly greater than current revision")
	ErrBundleWrongNetwork = errors.New("bundle network_id does not match expected network")
	ErrBundleWrongNode    = errors.New("bundle node_id does not match expected node")
)

// GenerateSigningKeyPair generates a new Ed25519 key pair for signing SignedConfigBundles.
func GenerateSigningKeyPair() (ed25519.PublicKey, ed25519.PrivateKey, error) {
	return ed25519.GenerateKey(rand.Reader)
}

// SaveSigningKey persists an Ed25519 private key as PKCS#8 PEM with 0600 permissions
// using an atomic temp-file + fsync + rename + parent-dir fsync sequence.
func SaveSigningKey(path string, priv ed25519.PrivateKey) error {
	if len(priv) != ed25519.PrivateKeySize {
		return ErrInvalidPrivateKey
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return fmt.Errorf("marshal Ed25519 private key: %w", err)
	}
	block := pem.EncodeToMemory(&pem.Block{
		Type:  "PRIVATE KEY",
		Bytes: der,
	})
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return fmt.Errorf("create signing key directory: %w", err)
	}
	f, err := os.CreateTemp(dir, ".dabula-key-*.tmp")
	if err != nil {
		return fmt.Errorf("create temp signing key file: %w", err)
	}
	tmpPath := f.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if err := f.Chmod(0600); err != nil {
		_ = f.Close()
		return fmt.Errorf("chmod signing key: %w", err)
	}
	if _, err := f.Write(block); err != nil {
		_ = f.Close()
		return fmt.Errorf("write signing key: %w", err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return fmt.Errorf("sync signing key: %w", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("close signing key: %w", err)
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return fmt.Errorf("rename signing key: %w", err)
	}
	cleanup = false

	if err := syncDir(dir); err != nil {
		return fmt.Errorf("sync signing key directory: %w", err)
	}
	return nil
}

// LoadSigningKey reads an Ed25519 private key from PKCS#8 PEM (or raw base64) at path.
func LoadSigningKey(path string) (ed25519.PrivateKey, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read signing key %s: %w", path, err)
	}
	if block, _ := pem.Decode(raw); block != nil {
		parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("parse PKCS#8 signing key %s: %w", path, err)
		}
		priv, ok := parsed.(ed25519.PrivateKey)
		if !ok || len(priv) != ed25519.PrivateKeySize {
			return nil, fmt.Errorf("signing key %s is not an Ed25519 private key", path)
		}
		return priv, nil
	}
	dec, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(raw)))
	if err != nil {
		return nil, fmt.Errorf("decode signing key %s: %w", path, err)
	}
	switch len(dec) {
	case ed25519.SeedSize:
		return ed25519.NewKeyFromSeed(dec), nil
	case ed25519.PrivateKeySize:
		return ed25519.PrivateKey(dec), nil
	default:
		return nil, ErrInvalidPrivateKey
	}
}

// EncodePublicKey encodes an Ed25519 public key as standard base64.
func EncodePublicKey(pub ed25519.PublicKey) string {
	return base64.StdEncoding.EncodeToString(pub)
}

// DecodePublicKey decodes a standard base64 Ed25519 public key.
func DecodePublicKey(encoded string) (ed25519.PublicKey, error) {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(encoded))
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidPublicKey, err)
	}
	if len(raw) != ed25519.PublicKeySize {
		return nil, ErrInvalidPublicKey
	}
	return ed25519.PublicKey(raw), nil
}

// LighthouseEndpoint represents one lighthouse's VPN IP and underlay endpoints.
type LighthouseEndpoint struct {
	VPNIP string   `json:"vpn_ip" yaml:"vpn_ip"`
	Addrs []string `json:"addrs" yaml:"addrs"`
}

// TunRoute represents one per-destination TUN MTU route entry.
type TunRoute struct {
	MTU   int    `json:"mtu" yaml:"mtu"`
	Route string `json:"route" yaml:"route"`
}

// HotConfigPatch carries fields that a running node can reload without restarting.
type HotConfigPatch struct {
	Lighthouses      []LighthouseEndpoint `json:"lighthouses,omitempty"`
	Relays           []string             `json:"relays,omitempty"`
	Exits            []string             `json:"exits,omitempty"`
	ExitGroups       map[string]ExitGroup `json:"exit_groups,omitempty"`
	DefaultExitGroup string               `json:"default_exit_group,omitempty"`
	DomainRoutes     []DomainRoute        `json:"domain_routes,omitempty"`
	FirewallInbound  []FirewallRule       `json:"firewall_inbound,omitempty"`
	FirewallOutbound []FirewallRule       `json:"firewall_outbound,omitempty"`
	DNSHosts         map[string]string    `json:"dns_hosts,omitempty"`
	PKIBlocklist     []string             `json:"pki_blocklist,omitempty"`
}

// RestartConfigPatch carries structural settings that require a process restart to apply.
type RestartConfigPatch struct {
	MTU            int           `json:"mtu,omitempty"`
	TunRoutes      []TunRoute    `json:"tun_routes,omitempty"`
	Timers         *TimersConfig `json:"timers,omitempty"`
	FullConfigYAML string        `json:"full_config_yaml,omitempty"`
}

// BinaryTarget describes an optional signed/verified binary rollout target.
type BinaryTarget struct {
	Version string `json:"version"`
	SHA256  string `json:"sha256"`
	URL     string `json:"url"`
}

// SignedConfigBundle is the Ed25519-authenticated wire bundle delivered to mesh nodes.
//
// Canonical signing format:
//   - Domain separation prefix: "dabula-bundle-v1\n"
//   - Followed by compact UTF-8 JSON (SetEscapeHTML(false), no trailing newline)
//     of SignedConfigBundle with Signature cleared, IssuedAt normalized to UTC,
//     and ExpiresAt omitted when zero or normalized to UTC when non-zero.
type SignedConfigBundle struct {
	Rev          uint64              `json:"rev"`
	NetworkID    string              `json:"network_id"`
	NodeID       string              `json:"node_id"`
	IssuedAt     time.Time           `json:"issued_at"`
	ExpiresAt    time.Time           `json:"expires_at,omitzero"`
	Hot          HotConfigPatch      `json:"hot"`
	Restart      *RestartConfigPatch `json:"restart,omitempty"`
	BinaryTarget *BinaryTarget       `json:"binary_target,omitempty"`
	Signature    []byte              `json:"signature,omitempty"`
}

// CanonicalPayload produces the deterministic, domain-separated bytes signed by Ed25519.
func (b *SignedConfigBundle) CanonicalPayload() ([]byte, error) {
	if b == nil {
		return nil, errors.New("bundle is nil")
	}
	unsigned := *b
	unsigned.Signature = nil
	unsigned.IssuedAt = unsigned.IssuedAt.UTC()
	if !unsigned.ExpiresAt.IsZero() {
		unsigned.ExpiresAt = unsigned.ExpiresAt.UTC()
	} else {
		unsigned.ExpiresAt = time.Time{}
	}

	var buf bytes.Buffer
	buf.WriteString(bundleSignDomain)
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(unsigned); err != nil {
		return nil, fmt.Errorf("marshal canonical bundle payload: %w", err)
	}
	raw := buf.Bytes()
	// json.Encoder.Encode always appends a trailing '\n'; strip it for canonical form.
	if len(raw) > 0 && raw[len(raw)-1] == '\n' {
		raw = raw[:len(raw)-1]
	}
	return raw, nil
}

// Sign computes and attaches an Ed25519 signature over the bundle's canonical payload.
func (b *SignedConfigBundle) Sign(priv ed25519.PrivateKey) error {
	if len(priv) != ed25519.PrivateKeySize {
		return ErrInvalidPrivateKey
	}
	payload, err := b.CanonicalPayload()
	if err != nil {
		return err
	}
	b.Signature = ed25519.Sign(priv, payload)
	return nil
}

// Verify checks the Ed25519 signature and optional ExpiresAt timestamp against time.Now().
func (b *SignedConfigBundle) Verify(pub ed25519.PublicKey) error {
	return b.VerifyAt(pub, time.Now().UTC())
}

// VerifyAt checks the Ed25519 signature and optional ExpiresAt timestamp against now.
func (b *SignedConfigBundle) VerifyAt(pub ed25519.PublicKey, now time.Time) error {
	if b == nil {
		return errors.New("bundle is nil")
	}
	if len(pub) != ed25519.PublicKeySize {
		return ErrInvalidPublicKey
	}
	if len(b.Signature) != ed25519.SignatureSize {
		return ErrInvalidSignature
	}
	payload, err := b.CanonicalPayload()
	if err != nil {
		return err
	}
	if !ed25519.Verify(pub, payload, b.Signature) {
		return ErrInvalidSignature
	}
	if !b.ExpiresAt.IsZero() && now.After(b.ExpiresAt) {
		return fmt.Errorf("%w: expired at %s", ErrBundleExpired, b.ExpiresAt.UTC().Format(time.RFC3339))
	}
	return nil
}

// VerifyAgainstRev verifies the bundle signature/expiry and enforces strictly monotonic Rev > currentRev.
func (b *SignedConfigBundle) VerifyAgainstRev(pub ed25519.PublicKey, currentRev uint64) error {
	if err := b.Verify(pub); err != nil {
		return err
	}
	if b.Rev <= currentRev {
		return fmt.Errorf("%w: got rev %d, current rev %d", ErrBundleStaleRev, b.Rev, currentRev)
	}
	return nil
}

// VerifyForNode verifies the bundle signature, optional expiry against time.Now(),
// exact networkID and nodeID binding (preventing cross-node / cross-network replay),
// and strictly monotonic Rev > currentRev.
func (b *SignedConfigBundle) VerifyForNode(pub ed25519.PublicKey, networkID, nodeID string, currentRev uint64) error {
	return b.VerifyForNodeAt(pub, networkID, nodeID, currentRev, time.Now().UTC())
}

// VerifyForNodeAt verifies the bundle signature, optional expiry against now,
// exact networkID and nodeID binding, and strictly monotonic Rev > currentRev.
func (b *SignedConfigBundle) VerifyForNodeAt(pub ed25519.PublicKey, networkID, nodeID string, currentRev uint64, now time.Time) error {
	if err := b.VerifyAt(pub, now); err != nil {
		return err
	}
	if b.NetworkID != networkID {
		return fmt.Errorf("%w: got %q, want %q", ErrBundleWrongNetwork, b.NetworkID, networkID)
	}
	if b.NodeID != nodeID {
		return fmt.Errorf("%w: got %q, want %q", ErrBundleWrongNode, b.NodeID, nodeID)
	}
	if b.Rev <= currentRev {
		return fmt.Errorf("%w: got rev %d, current rev %d", ErrBundleStaleRev, b.Rev, currentRev)
	}
	return nil
}

// EnrollRequest is submitted by a new node with a one-time token and its locally generated public key.
type EnrollRequest struct {
	Token        string `json:"token"`
	NodeID       string `json:"node_id,omitempty"`
	PublicKeyPEM string `json:"public_key_pem"`
	Curve        string `json:"curve,omitempty"`
	Platform     string `json:"platform,omitempty"`
	Hostname     string `json:"hostname,omitempty"`
}

// EnrollResponse returns the signed certificate, CA material, initial YAML, and initial signed bundle.
type EnrollResponse struct {
	NodeID                string              `json:"node_id"`
	VPNIP                 string              `json:"vpn_ip"`
	CertPEM               string              `json:"cert_pem"`
	CACertPEM             string              `json:"ca_cert_pem"`
	IssuerCertPEM         string              `json:"issuer_cert_pem,omitempty"`
	InitialConfigYAML     string              `json:"initial_config_yaml"`
	ControlPlanePublicKey string              `json:"control_plane_public_key"`
	InitialBundle         *SignedConfigBundle `json:"initial_bundle,omitempty"`
}

// RenewRequest proves possession of the current key and requests signing of a fresh locally generated public key.
type RenewRequest struct {
	NodeID          string    `json:"node_id"`
	CurrentCertPEM  string    `json:"current_cert_pem,omitempty"`
	NewPublicKeyPEM string    `json:"new_public_key_pem"`
	Curve           string    `json:"curve,omitempty"`
	Timestamp       time.Time `json:"timestamp"`
	Nonce           string    `json:"nonce"`
	Signature       []byte    `json:"signature"`
}

// RenewResponse returns the newly signed leaf certificate without the private key ever leaving the node.
type RenewResponse struct {
	NodeID        string    `json:"node_id"`
	CertPEM       string    `json:"cert_pem"`
	IssuerCertPEM string    `json:"issuer_cert_pem,omitempty"`
	NotBefore     time.Time `json:"not_before"`
	NotAfter      time.Time `json:"not_after"`
}

func syncDir(dir string) error {
	df, err := os.Open(dir)
	if err != nil {
		return err
	}
	syncErr := df.Sync()
	closeErr := df.Close()
	if syncErr != nil {
		return syncErr
	}
	return closeErr
}
