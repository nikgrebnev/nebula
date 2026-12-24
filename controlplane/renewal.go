package controlplane

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	renewSignDomain    = "dabula-renew-v1\n"
	renewDHKeyDomain   = "dabula-renew-dh-v1\n"
	renewDHKDFLabel    = "dabula-renew-x25519-v1"

	DefaultRenewMaxClockSkew  = 5 * time.Minute
	DefaultRenewNonceTTL      = 11 * time.Minute
	DefaultRenewPruneInterval = 30 * time.Second
	DefaultMaxNoncesPerNode   = 64
	DefaultRenewCheckInterval = 6 * time.Hour
	DefaultRenewBefore        = 14 * 24 * time.Hour
	DefaultRenewBackoffMin    = 5 * time.Second
	DefaultRenewBackoffMax    = 30 * time.Minute

	maxRenewPublicKeyBytes = 8 << 10   // 8 KiB
	maxRenewNonceLen       = 128
	maxRenewResponseBytes  = 256 << 10 // 256 KiB
	maxRenewErrorSnippet   = 4 << 10   // 4 KiB
	maxTrackedRenewNonces  = 100000
)

// Sentinel errors returned by in-mesh certificate renewal server and client components.
var (
	ErrRenewalNotConfigured = errors.New("certificate renewal unavailable")
	ErrRenewalUnavailable   = ErrRenewalNotConfigured
	ErrRenewalRevoked       = errors.New("node revoked or offline")
	ErrRenewalUnauthorized  = errors.New("renewal request unauthorized")
	ErrRenewalProofFailed   = errors.New("proof-of-possession verification failed")
	ErrRenewalReplay        = errors.New("renewal nonce already used")
	ErrRenewalTimestampSkew = errors.New("renewal timestamp outside allowed clock skew")
	ErrRenewalRateLimited   = errors.New("too many renewal requests")
	ErrRenewalInvalidReq    = errors.New("invalid renewal request")
)

// CertRenewer mints a renewed leaf certificate for an active node from its locally
// generated public key without introducing a Go import cycle with root package nebula.
type CertRenewer func(ctx context.Context, topo *Topology, node *NodeSpec, newPubKeyPEM string) (certPEM, caPEM, issuerPEM string, notAfter time.Time, err error)

// ProofVerifier verifies cryptographic proof-of-possession for a RenewRequest
// against payload (produced by CanonicalRenewPayload).
type ProofVerifier func(ctx context.Context, node *NodeSpec, req RenewRequest, payload []byte) error

// KeyPairGeneratorFunc generates a fresh asymmetric key pair locally on the device.
// Only pubKeyPEM is sent in RenewRequest; privKeyPEM never leaves the device.
type KeyPairGeneratorFunc func() (pubKeyPEM, privKeyPEM string, err error)

// SignCurrentKeyFunc signs a canonical renewal payload using the node's current private key.
type SignCurrentKeyFunc func(payload []byte) ([]byte, error)

// CertApplyFunc atomically persists and activates a renewed private key and certificate.
type CertApplyFunc func(ctx context.Context, newPrivKeyPEM string, resp *RenewResponse) error

// CanonicalRenewPayload constructs the domain-separated, deterministic payload
// signed by a node to prove possession of its current private key during renewal.
func CanonicalRenewPayload(nodeID, newPubKeyPEM string, timestamp time.Time, nonce string) []byte {
	type canonicalRenew struct {
		NodeID          string    `json:"node_id"`
		NewPublicKeyPEM string    `json:"new_public_key_pem"`
		Timestamp       time.Time `json:"timestamp"`
		Nonce           string    `json:"nonce"`
	}
	payload := canonicalRenew{
		NodeID:          strings.TrimSpace(nodeID),
		NewPublicKeyPEM: strings.TrimSpace(newPubKeyPEM),
		Timestamp:       timestamp.UTC(),
		Nonce:           strings.TrimSpace(nonce),
	}
	var buf bytes.Buffer
	buf.WriteString(renewSignDomain)
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(payload)
	raw := buf.Bytes()
	if len(raw) > 0 && raw[len(raw)-1] == '\n' {
		raw = raw[:len(raw)-1]
	}
	return raw
}

// Ed25519ProofVerifier returns a ProofVerifier that checks req.Signature as an Ed25519
// signature over payload using the current Ed25519 public key resolved by lookupPubKey.
func Ed25519ProofVerifier(lookupPubKey func(ctx context.Context, node *NodeSpec) (ed25519.PublicKey, error)) ProofVerifier {
	return func(ctx context.Context, node *NodeSpec, req RenewRequest, payload []byte) error {
		if lookupPubKey == nil {
			return fmt.Errorf("%w: public key lookup not configured", ErrRenewalProofFailed)
		}
		if node == nil {
			return fmt.Errorf("%w: node is nil", ErrRenewalProofFailed)
		}
		if len(req.Signature) != ed25519.SignatureSize {
			return fmt.Errorf("%w: invalid Ed25519 signature size", ErrRenewalProofFailed)
		}
		pub, err := lookupPubKey(ctx, node)
		if err != nil {
			return fmt.Errorf("%w: %v", ErrRenewalProofFailed, err)
		}
		if len(pub) != ed25519.PublicKeySize {
			return fmt.Errorf("%w: invalid Ed25519 public key size", ErrRenewalProofFailed)
		}
		if !ed25519.Verify(pub, payload, req.Signature) {
			return fmt.Errorf("%w: Ed25519 signature verification failed", ErrRenewalProofFailed)
		}
		return nil
	}
}

// GenerateEd25519KeyPairPEM generates an Ed25519 key pair encoded as PKIX/PKCS#8 PEM.
func GenerateEd25519KeyPairPEM() (pubPEM, privPEM string, err error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", "", fmt.Errorf("generate Ed25519 key pair: %w", err)
	}
	pubDER, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return "", "", fmt.Errorf("marshal Ed25519 public key: %w", err)
	}
	privDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return "", "", fmt.Errorf("marshal Ed25519 private key: %w", err)
	}
	pubBlock := pem.EncodeToMemory(&pem.Block{
		Type:  "PUBLIC KEY",
		Bytes: pubDER,
	})
	privBlock := pem.EncodeToMemory(&pem.Block{
		Type:  "PRIVATE KEY",
		Bytes: privDER,
	})
	return string(pubBlock), string(privBlock), nil
}

// ParseEd25519PublicKeyPEM parses a PKIX PEM-encoded Ed25519 public key.
func ParseEd25519PublicKeyPEM(rawPEM string) (ed25519.PublicKey, error) {
	block, _ := pem.Decode([]byte(rawPEM))
	if block == nil {
		return nil, ErrInvalidPublicKey
	}
	parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidPublicKey, err)
	}
	pub, ok := parsed.(ed25519.PublicKey)
	if !ok || len(pub) != ed25519.PublicKeySize {
		return nil, ErrInvalidPublicKey
	}
	return pub, nil
}

// ParseEd25519PrivateKeyPEM parses a PKCS#8 PEM-encoded Ed25519 private key.
func ParseEd25519PrivateKeyPEM(rawPEM string) (ed25519.PrivateKey, error) {
	block, _ := pem.Decode([]byte(rawPEM))
	if block == nil {
		return nil, ErrInvalidPrivateKey
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidPrivateKey, err)
	}
	priv, ok := parsed.(ed25519.PrivateKey)
	if !ok || len(priv) != ed25519.PrivateKeySize {
		return nil, ErrInvalidPrivateKey
	}
	return priv, nil
}

// DeriveRenewalDHKey deterministically derives a constant-time X25519 key from
// signingKey.Seed() when non-empty, or generates a fresh ephemeral X25519 key.
func DeriveRenewalDHKey(signingKey ed25519.PrivateKey) (*ecdh.PrivateKey, error) {
	if len(signingKey) == ed25519.PrivateKeySize {
		h := sha256.New()
		_, _ = h.Write(signingKey.Seed())
		_, _ = h.Write([]byte(renewDHKDFLabel))
		sum := h.Sum(nil)
		return ecdh.X25519().NewPrivateKey(sum)
	}
	return ecdh.X25519().GenerateKey(rand.Reader)
}

// SignDHPublicKey signs a 32-byte X25519 public key using the Control Plane's Ed25519 signing key.
func SignDHPublicKey(signingKey ed25519.PrivateKey, dhPub []byte) ([]byte, error) {
	if len(signingKey) != ed25519.PrivateKeySize {
		return nil, ErrInvalidPrivateKey
	}
	if _, err := ecdh.X25519().NewPublicKey(dhPub); err != nil {
		return nil, fmt.Errorf("invalid X25519 public key: %w", err)
	}
	msg := make([]byte, 0, len(renewDHKeyDomain)+len(dhPub))
	msg = append(msg, renewDHKeyDomain...)
	msg = append(msg, dhPub...)
	return ed25519.Sign(signingKey, msg), nil
}

// VerifySignedDHPublicKey verifies the Ed25519 signature over a Control Plane X25519 public key.
func VerifySignedDHPublicKey(pub ed25519.PublicKey, dhPub, sig []byte) error {
	if len(pub) != ed25519.PublicKeySize {
		return ErrInvalidPublicKey
	}
	if _, err := ecdh.X25519().NewPublicKey(dhPub); err != nil {
		return fmt.Errorf("%w: invalid X25519 public key: %v", ErrRenewalProofFailed, err)
	}
	if len(sig) != ed25519.SignatureSize {
		return fmt.Errorf("%w: invalid DH key signature length", ErrRenewalProofFailed)
	}
	msg := make([]byte, 0, len(renewDHKeyDomain)+len(dhPub))
	msg = append(msg, renewDHKeyDomain...)
	msg = append(msg, dhPub...)
	if !ed25519.Verify(pub, msg, sig) {
		return fmt.Errorf("%w: DH public key signature verification failed", ErrRenewalProofFailed)
	}
	return nil
}

// ComputeX25519RenewalProof derives a constant-time X25519 shared secret with cpDHPub32
// and computes HMAC-SHA256(shared, canonicalPayload).
func ComputeX25519RenewalProof(nodePrivRaw32, cpDHPub32, canonicalPayload []byte) ([]byte, error) {
	nodePriv, err := ecdh.X25519().NewPrivateKey(nodePrivRaw32)
	if err != nil {
		return nil, fmt.Errorf("invalid node X25519 private key: %w", err)
	}
	cpPub, err := ecdh.X25519().NewPublicKey(cpDHPub32)
	if err != nil {
		return nil, fmt.Errorf("invalid control plane X25519 public key: %w", err)
	}
	shared, err := nodePriv.ECDH(cpPub)
	if err != nil {
		return nil, fmt.Errorf("X25519 key agreement failed: %w", err)
	}
	mac := hmac.New(sha256.New, shared)
	_, _ = mac.Write(canonicalPayload)
	return mac.Sum(nil), nil
}

// VerifyX25519RenewalProof verifies an HMAC-SHA256 proof derived from X25519 ECDH
// in constant time.
func VerifyX25519RenewalProof(cpDHPriv *ecdh.PrivateKey, nodePubRaw32, canonicalPayload, sig []byte) error {
	if cpDHPriv == nil {
		return fmt.Errorf("%w: control plane DH key unavailable", ErrRenewalProofFailed)
	}
	if len(sig) != sha256.Size {
		return fmt.Errorf("%w: invalid X25519 renewal proof size", ErrRenewalProofFailed)
	}
	nodePub, err := ecdh.X25519().NewPublicKey(nodePubRaw32)
	if err != nil {
		return fmt.Errorf("%w: invalid node X25519 public key: %v", ErrRenewalProofFailed, err)
	}
	shared, err := cpDHPriv.ECDH(nodePub)
	if err != nil {
		return fmt.Errorf("%w: X25519 key agreement failed: %v", ErrRenewalProofFailed, err)
	}
	mac := hmac.New(sha256.New, shared)
	_, _ = mac.Write(canonicalPayload)
	expected := mac.Sum(nil)
	if subtle.ConstantTimeCompare(expected, sig) != 1 {
		return fmt.Errorf("%w: X25519 proof verification failed", ErrRenewalProofFailed)
	}
	return nil
}

// RenewalServiceConfig configures Control Plane in-mesh certificate renewal verification and signing.
type RenewalServiceConfig struct {
	Store            *Store
	Renewer          CertRenewer
	ProofVerifier    ProofVerifier
	SigningKey       ed25519.PrivateKey
	DHPrivateKey     *ecdh.PrivateKey
	MaxClockSkew     time.Duration // default 5m
	NonceTTL         time.Duration // minimum 2*MaxClockSkew + 1m (default 11m)
	PruneInterval    time.Duration // default 30s
	MaxNoncesPerNode int           // default 64
	MaxTotalNonces   int           // default 100000
	Now              func() time.Time
}

// RenewalService handles Control Plane verification, replay protection, and signing
// for in-mesh POST /api/cp/renew requests.
type RenewalService struct {
	store         *Store
	renewer       CertRenewer
	proofVerifier ProofVerifier
	dhPriv        *ecdh.PrivateKey
	maxClockSkew  time.Duration
	nonceTTL      time.Duration
	pruneInterval time.Duration
	maxPerNode    int
	maxTotal      int
	nowFn         func() time.Time

	mu          sync.Mutex
	seenByNode  map[string]map[string]time.Time
	totalNonces int
	lastPruneAt time.Time
}

// NewRenewalService constructs a RenewalService with replay protection and clock-skew enforcement.
func NewRenewalService(cfg RenewalServiceConfig) *RenewalService {
	maxSkew := cfg.MaxClockSkew
	if maxSkew <= 0 {
		maxSkew = DefaultRenewMaxClockSkew
	}
	minNonceTTL := 2*maxSkew + time.Minute
	nonceTTL := cfg.NonceTTL
	if nonceTTL <= 0 {
		nonceTTL = DefaultRenewNonceTTL
	}
	if nonceTTL < minNonceTTL {
		nonceTTL = minNonceTTL
	}
	pruneInterval := cfg.PruneInterval
	if pruneInterval <= 0 {
		pruneInterval = DefaultRenewPruneInterval
	}
	maxPerNode := cfg.MaxNoncesPerNode
	if maxPerNode <= 0 {
		maxPerNode = DefaultMaxNoncesPerNode
	}
	maxTotal := cfg.MaxTotalNonces
	if maxTotal <= 0 {
		maxTotal = maxTrackedRenewNonces
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	dhPriv := cfg.DHPrivateKey
	if dhPriv == nil {
		var err error
		dhPriv, err = DeriveRenewalDHKey(cfg.SigningKey)
		if err != nil {
			dhPriv, _ = ecdh.X25519().GenerateKey(rand.Reader)
		}
	}
	return &RenewalService{
		store:         cfg.Store,
		renewer:       cfg.Renewer,
		proofVerifier: cfg.ProofVerifier,
		dhPriv:        dhPriv,
		maxClockSkew:  maxSkew,
		nonceTTL:      nonceTTL,
		pruneInterval: pruneInterval,
		maxPerNode:    maxPerNode,
		maxTotal:      maxTotal,
		nowFn:         nowFn,
		seenByNode:    make(map[string]map[string]time.Time),
	}
}

// DHPrivateKey returns the server's X25519 private key used for constant-time renewal proofs.
func (s *RenewalService) DHPrivateKey() *ecdh.PrivateKey {
	if s == nil {
		return nil
	}
	return s.dhPriv
}

// DHPublicKey returns a copy of the server's 32-byte X25519 public key.
func (s *RenewalService) DHPublicKey() []byte {
	if s == nil || s.dhPriv == nil {
		return nil
	}
	return slices.Clone(s.dhPriv.PublicKey().Bytes())
}

// SignedDHPublicKey returns the server's 32-byte X25519 public key signed by signingKey.
func (s *RenewalService) SignedDHPublicKey(signingKey ed25519.PrivateKey) (dhPub, sig []byte, err error) {
	dhPub = s.DHPublicKey()
	if len(dhPub) == 0 {
		return nil, nil, ErrRenewalNotConfigured
	}
	sig, err = SignDHPublicKey(signingKey, dhPub)
	if err != nil {
		return nil, nil, err
	}
	return dhPub, sig, nil
}

// Renew loads the topology from Store, validates the node and request, enforces
// clock skew, replay protection, and proof-of-possession, and invokes CertRenewer.
func (s *RenewalService) Renew(ctx context.Context, req RenewRequest) (*RenewResponse, int, error) {
	if s == nil || s.store == nil || s.renewer == nil || s.proofVerifier == nil {
		return nil, http.StatusServiceUnavailable, ErrRenewalNotConfigured
	}
	req.NodeID = strings.TrimSpace(req.NodeID)
	if req.NodeID == "" {
		return nil, http.StatusBadRequest, fmt.Errorf("%w: node_id is required", ErrRenewalInvalidReq)
	}
	topo, err := s.store.Load()
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, http.StatusNotFound, errors.New("topology not initialized")
		}
		return nil, http.StatusInternalServerError, fmt.Errorf("load topology: %w", err)
	}
	node, ok := topo.NodeByID(req.NodeID)
	if !ok {
		return nil, http.StatusNotFound, fmt.Errorf("unknown node %q", req.NodeID)
	}
	return s.RenewWithTopology(ctx, topo, node, req)
}

// RenewWithTopology validates and processes a RenewRequest against an already loaded
// topology and resolved NodeSpec (used by handleSyncRenew after mesh peer-IP binding).
func (s *RenewalService) RenewWithTopology(ctx context.Context, topo *Topology, node *NodeSpec, req RenewRequest) (*RenewResponse, int, error) {
	if s == nil || s.renewer == nil || s.proofVerifier == nil {
		return nil, http.StatusServiceUnavailable, ErrRenewalNotConfigured
	}
	if topo == nil || node == nil {
		return nil, http.StatusNotFound, errors.New("unknown node")
	}

	req.NodeID = strings.TrimSpace(req.NodeID)
	req.NewPublicKeyPEM = strings.TrimSpace(req.NewPublicKeyPEM)
	req.Nonce = strings.TrimSpace(req.Nonce)
	req.Curve = strings.TrimSpace(req.Curve)

	if req.NodeID == "" || req.NodeID != node.ID {
		return nil, http.StatusBadRequest, fmt.Errorf("%w: node_id mismatch", ErrRenewalInvalidReq)
	}
	if !node.IsActive() {
		return nil, http.StatusForbidden, ErrRenewalRevoked
	}
	if req.NewPublicKeyPEM == "" || len(req.NewPublicKeyPEM) > maxRenewPublicKeyBytes {
		return nil, http.StatusBadRequest, fmt.Errorf("%w: invalid new_public_key_pem", ErrRenewalInvalidReq)
	}
	block, rest := pem.Decode([]byte(req.NewPublicKeyPEM))
	if block == nil || len(bytes.TrimSpace(rest)) > 0 {
		return nil, http.StatusBadRequest, fmt.Errorf("%w: new_public_key_pem must be a single valid PEM block", ErrRenewalInvalidReq)
	}
	if strings.Contains(strings.ToUpper(block.Type), "PRIVATE") {
		return nil, http.StatusBadRequest, fmt.Errorf("%w: private keys are rejected", ErrRenewalInvalidReq)
	}
	if req.Nonce == "" || len(req.Nonce) > maxRenewNonceLen {
		return nil, http.StatusBadRequest, fmt.Errorf("%w: invalid nonce", ErrRenewalInvalidReq)
	}
	if req.Timestamp.IsZero() {
		return nil, http.StatusBadRequest, fmt.Errorf("%w: timestamp is required", ErrRenewalInvalidReq)
	}
	if len(req.Signature) == 0 {
		return nil, http.StatusUnauthorized, fmt.Errorf("%w: signature is required", ErrRenewalProofFailed)
	}

	now := s.nowFn().UTC()
	tsUTC := req.Timestamp.UTC()
	delta := now.Sub(tsUTC)
	if delta < 0 {
		delta = -delta
	}
	if delta > s.maxClockSkew {
		return nil, http.StatusUnauthorized, fmt.Errorf("%w: skew %s exceeds %s", ErrRenewalTimestampSkew, delta.Round(time.Second), s.maxClockSkew)
	}

	if s.isNonceSeen(node.ID, req.Nonce, now) {
		return nil, http.StatusUnauthorized, ErrRenewalReplay
	}

	payload := CanonicalRenewPayload(node.ID, req.NewPublicKeyPEM, req.Timestamp, req.Nonce)
	if err := s.proofVerifier(ctx, node, req, payload); err != nil {
		return nil, http.StatusUnauthorized, fmt.Errorf("%w: %v", ErrRenewalProofFailed, err)
	}

	nonceExpiry := now.Add(s.nonceTTL)
	if skewEnd := tsUTC.Add(s.maxClockSkew + time.Second); skewEnd.After(nonceExpiry) {
		nonceExpiry = skewEnd
	}
	if err := s.recordNonce(node.ID, req.Nonce, now, nonceExpiry); err != nil {
		if errors.Is(err, ErrRenewalRateLimited) {
			return nil, http.StatusTooManyRequests, err
		}
		return nil, http.StatusUnauthorized, err
	}

	certPEM, _, issuerPEM, notAfter, err := s.renewer(ctx, topo, node, req.NewPublicKeyPEM)
	if err != nil {
		if errors.Is(err, ErrRenewalInvalidReq) {
			return nil, http.StatusBadRequest, err
		}
		return nil, http.StatusInternalServerError, fmt.Errorf("renew certificate for %q: %w", node.ID, err)
	}
	certPEM = strings.TrimSpace(certPEM)
	if certPEM == "" || notAfter.IsZero() {
		return nil, http.StatusInternalServerError, errors.New("certificate renewer returned empty certificate or zero not_after")
	}

	return &RenewResponse{
		NodeID:        node.ID,
		CertPEM:       certPEM,
		IssuerCertPEM: strings.TrimSpace(issuerPEM),
		NotBefore:     now,
		NotAfter:      notAfter.UTC(),
	}, http.StatusOK, nil
}

// sanitizeRenewalHTTPError maps RenewalService errors to static public HTTP status
// codes and messages so internal filesystem paths or CA errors are never echoed.
func sanitizeRenewalHTTPError(status int, err error) (int, string) {
	switch {
	case errors.Is(err, ErrRenewalRevoked):
		return http.StatusForbidden, "node revoked or offline"
	case errors.Is(err, ErrRenewalReplay):
		return http.StatusUnauthorized, "renewal request unauthorized: replay detected"
	case errors.Is(err, ErrRenewalTimestampSkew):
		return http.StatusUnauthorized, "renewal request unauthorized: timestamp outside allowed skew"
	case errors.Is(err, ErrRenewalProofFailed), errors.Is(err, ErrRenewalUnauthorized):
		return http.StatusUnauthorized, "renewal request unauthorized"
	case errors.Is(err, ErrRenewalRateLimited):
		return http.StatusTooManyRequests, "too many renewal requests"
	case errors.Is(err, ErrRenewalNotConfigured):
		return http.StatusServiceUnavailable, "certificate renewal unavailable"
	case errors.Is(err, ErrRenewalInvalidReq):
		return http.StatusBadRequest, "invalid renewal request"
	case status == http.StatusNotFound:
		return http.StatusNotFound, "node not found"
	default:
		return http.StatusInternalServerError, "certificate renewal failed"
	}
}

func (s *RenewalService) isNonceSeen(nodeID, nonce string, now time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	bucket, ok := s.seenByNode[nodeID]
	if !ok {
		return false
	}
	exp, exists := bucket[nonce]
	if !exists {
		return false
	}
	if now.Before(exp) {
		return true
	}
	delete(bucket, nonce)
	s.totalNonces--
	if len(bucket) == 0 {
		delete(s.seenByNode, nodeID)
	}
	return false
}

func (s *RenewalService) recordNonce(nodeID, nonce string, now, exp time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.lastPruneAt.IsZero() || now.Sub(s.lastPruneAt) >= s.pruneInterval {
		s.pruneExpiredAllLocked(now)
	}

	bucket := s.seenByNode[nodeID]
	if bucket != nil {
		if existingExp, exists := bucket[nonce]; exists {
			if now.Before(existingExp) {
				return ErrRenewalReplay
			}
			delete(bucket, nonce)
			s.totalNonces--
		}
		if len(bucket) >= s.maxPerNode {
			s.pruneNodeLocked(nodeID, now)
			bucket = s.seenByNode[nodeID]
			if len(bucket) >= s.maxPerNode {
				return ErrRenewalRateLimited
			}
		}
	}

	if s.totalNonces >= s.maxTotal {
		s.pruneExpiredAllLocked(now)
		if s.totalNonces >= s.maxTotal {
			return ErrRenewalRateLimited
		}
		bucket = s.seenByNode[nodeID]
	}

	if bucket == nil {
		bucket = make(map[string]time.Time)
		s.seenByNode[nodeID] = bucket
	}
	bucket[nonce] = exp
	s.totalNonces++
	return nil
}

func (s *RenewalService) pruneNodeLocked(nodeID string, now time.Time) {
	bucket, ok := s.seenByNode[nodeID]
	if !ok {
		return
	}
	for n, exp := range bucket {
		if !now.Before(exp) {
			delete(bucket, n)
			s.totalNonces--
		}
	}
	if len(bucket) == 0 {
		delete(s.seenByNode, nodeID)
	}
}

func (s *RenewalService) pruneExpiredAllLocked(now time.Time) {
	for nodeID := range s.seenByNode {
		s.pruneNodeLocked(nodeID, now)
	}
	s.lastPruneAt = now
}

// RenewalAgentConfig configures the client-side in-mesh certificate auto-renewal agent.
type RenewalAgentConfig struct {
	ControlPlaneURL    string
	NodeID             string
	Curve              string
	CheckInterval      time.Duration // default 6h
	RenewBefore        time.Duration // default 14d
	BackoffMin         time.Duration // default 5s
	BackoffMax         time.Duration // default 30m
	HTTPClient         *http.Client
	CertNotAfter       func() time.Time
	CurrentCertPEM     func() string
	GenerateKeyPair    KeyPairGeneratorFunc
	SignWithCurrentKey SignCurrentKeyFunc
	ApplyRenewedCert   CertApplyFunc
	OnRenewed          func(resp *RenewResponse)
	OnError            func(err error)
	Now                func() time.Time
}

// RenewResult summarizes one RenewalAgent check or renewal attempt.
type RenewResult struct {
	Renewed     bool           `json:"renewed"`
	Forced      bool           `json:"forced,omitempty"`
	OldNotAfter time.Time      `json:"old_not_after,omitzero"`
	NewNotAfter time.Time      `json:"new_not_after,omitzero"`
	Response    *RenewResponse `json:"response,omitempty"`
}

// RenewalAgentStatus exposes JSON-serializable runtime status of RenewalAgent.
type RenewalAgentStatus struct {
	NodeID            string    `json:"node_id"`
	Running           bool      `json:"running"`
	ForceRotateQueued bool      `json:"force_rotate_queued"`
	ConsecutiveErrors int       `json:"consecutive_errors"`
	LastCheckAt       time.Time `json:"last_check_at,omitzero"`
	LastRenewedAt     time.Time `json:"last_renewed_at,omitzero"`
	LastNotAfter      time.Time `json:"last_not_after,omitzero"`
	LastError         string    `json:"last_error,omitempty"`
}

// RenewalAgent monitors certificate expiry and performs in-mesh private-key-local
// certificate renewal with proof-of-possession and exponential backoff.
type RenewalAgent struct {
	cfg        RenewalAgentConfig
	baseURL    string
	httpClient *http.Client
	nowFn      func() time.Time

	opMu      sync.Mutex
	triggerCh chan struct{}

	mu                sync.RWMutex
	forceSeq          uint64
	handledForceSeq   uint64
	consecutiveErrors int
	lastCheckAt       time.Time
	lastRenewedAt     time.Time
	lastNotAfter      time.Time
	lastError         string

	runMu   sync.Mutex
	started bool
	running bool
	closed  bool
	cancel  context.CancelFunc
	wg      sync.WaitGroup
}

// NewRenewalAgent validates cfg and constructs a RenewalAgent.
func NewRenewalAgent(cfg RenewalAgentConfig) (*RenewalAgent, error) {
	baseURL, err := normalizeControlPlaneURL(cfg.ControlPlaneURL)
	if err != nil {
		return nil, fmt.Errorf("invalid ControlPlaneURL: %w", err)
	}
	cfg.NodeID = strings.TrimSpace(cfg.NodeID)
	if cfg.NodeID == "" {
		return nil, errors.New("NodeID is required")
	}
	if cfg.CertNotAfter == nil {
		return nil, errors.New("CertNotAfter callback is required")
	}
	if cfg.GenerateKeyPair == nil {
		return nil, errors.New("GenerateKeyPair callback is required")
	}
	if cfg.SignWithCurrentKey == nil {
		return nil, errors.New("SignWithCurrentKey callback is required")
	}
	if cfg.ApplyRenewedCert == nil {
		return nil, errors.New("ApplyRenewedCert callback is required")
	}

	if cfg.CheckInterval <= 0 {
		cfg.CheckInterval = DefaultRenewCheckInterval
	}
	if cfg.RenewBefore <= 0 {
		cfg.RenewBefore = DefaultRenewBefore
	}
	if cfg.BackoffMin <= 0 {
		cfg.BackoffMin = DefaultRenewBackoffMin
	}
	if cfg.BackoffMax <= 0 {
		cfg.BackoffMax = DefaultRenewBackoffMax
	}
	if cfg.BackoffMax < cfg.BackoffMin {
		cfg.BackoffMax = cfg.BackoffMin
	}

	httpClient := cfg.HTTPClient
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 15 * time.Second}
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	return &RenewalAgent{
		cfg:        cfg,
		baseURL:    baseURL,
		httpClient: httpClient,
		nowFn:      nowFn,
		triggerCh:  make(chan struct{}, 1),
	}, nil
}

// TriggerForceRotate queues an immediate renewal regardless of remaining certificate TTL
// (designed to be wired directly from SyncAgentConfig.OnForceRotate).
func (a *RenewalAgent) TriggerForceRotate() {
	a.mu.Lock()
	a.forceSeq++
	a.mu.Unlock()

	select {
	case a.triggerCh <- struct{}{}:
	default:
	}
}

// Status returns a JSON-serializable snapshot of the renewal agent state.
func (a *RenewalAgent) Status() RenewalAgentStatus {
	a.runMu.Lock()
	running := a.running
	a.runMu.Unlock()

	a.mu.RLock()
	defer a.mu.RUnlock()
	return RenewalAgentStatus{
		NodeID:            a.cfg.NodeID,
		Running:           running,
		ForceRotateQueued: a.forceSeq > a.handledForceSeq,
		ConsecutiveErrors: a.consecutiveErrors,
		LastCheckAt:       a.lastCheckAt,
		LastRenewedAt:     a.lastRenewedAt,
		LastNotAfter:      a.lastNotAfter,
		LastError:         a.lastError,
	}
}

// CheckOnce evaluates certificate expiry (or a queued force-rotate) and renews if needed.
func (a *RenewalAgent) CheckOnce(ctx context.Context) (*RenewResult, error) {
	return a.checkOnce(ctx, false)
}

// ForceRenew immediately executes a certificate renewal regardless of current expiry.
func (a *RenewalAgent) ForceRenew(ctx context.Context) (*RenewResult, error) {
	return a.checkOnce(ctx, true)
}

func (a *RenewalAgent) checkOnce(ctx context.Context, explicitForce bool) (*RenewResult, error) {
	a.opMu.Lock()
	defer a.opMu.Unlock()

	now := a.nowFn().UTC()
	a.mu.Lock()
	targetForceSeq := a.forceSeq
	queuedForce := a.forceSeq > a.handledForceSeq
	a.lastCheckAt = now
	a.mu.Unlock()

	forced := explicitForce || queuedForce
	currentNotAfter := a.cfg.CertNotAfter()
	if !currentNotAfter.IsZero() {
		currentNotAfter = currentNotAfter.UTC()
	}

	needsRenew := forced || currentNotAfter.IsZero() || currentNotAfter.Sub(now) < a.cfg.RenewBefore
	if !needsRenew {
		a.mu.Lock()
		a.lastNotAfter = currentNotAfter
		a.lastError = ""
		a.mu.Unlock()
		return &RenewResult{
			Renewed:     false,
			OldNotAfter: currentNotAfter,
		}, nil
	}

	pubKeyPEM, privKeyPEM, err := a.cfg.GenerateKeyPair()
	if err != nil {
		return nil, a.recordError(ctx, fmt.Errorf("generate renewal key pair: %w", err))
	}
	pubKeyPEM = strings.TrimSpace(pubKeyPEM)
	if pubKeyPEM == "" || strings.TrimSpace(privKeyPEM) == "" {
		return nil, a.recordError(ctx, errors.New("key pair generator returned empty public or private key"))
	}

	nonceRaw := make([]byte, 16)
	if _, err := rand.Read(nonceRaw); err != nil {
		return nil, a.recordError(ctx, fmt.Errorf("generate renewal nonce: %w", err))
	}
	nonce := hex.EncodeToString(nonceRaw)
	ts := a.nowFn().UTC()

	payload := CanonicalRenewPayload(a.cfg.NodeID, pubKeyPEM, ts, nonce)
	sig, err := a.cfg.SignWithCurrentKey(payload)
	if err != nil {
		return nil, a.recordError(ctx, fmt.Errorf("sign renewal payload: %w", err))
	}
	if len(sig) == 0 {
		return nil, a.recordError(ctx, errors.New("renewal signer returned empty signature"))
	}

	var currentCertPEM string
	if a.cfg.CurrentCertPEM != nil {
		currentCertPEM = strings.TrimSpace(a.cfg.CurrentCertPEM())
	}

	reqBody := RenewRequest{
		NodeID:          a.cfg.NodeID,
		CurrentCertPEM:  currentCertPEM,
		NewPublicKeyPEM: pubKeyPEM,
		Curve:           strings.TrimSpace(a.cfg.Curve),
		Timestamp:       ts,
		Nonce:           nonce,
		Signature:       sig,
	}
	rawReq, err := json.Marshal(reqBody)
	if err != nil {
		return nil, a.recordError(ctx, fmt.Errorf("marshal renew request: %w", err))
	}

	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, a.baseURL+"/api/cp/renew", bytes.NewReader(rawReq))
	if err != nil {
		return nil, a.recordError(ctx, fmt.Errorf("build renew request: %w", err))
	}
	httpReq.Header.Set("Content-Type", "application/json")

	httpResp, err := a.httpClient.Do(httpReq)
	if err != nil {
		return nil, a.recordError(ctx, fmt.Errorf("post /api/cp/renew: %w", err))
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(httpResp.Body, maxRenewErrorSnippet))
		_ = httpResp.Body.Close()
	}()

	if httpResp.StatusCode == http.StatusForbidden {
		return nil, a.recordError(ctx, ErrNodeRevoked)
	}
	if httpResp.StatusCode == http.StatusUnauthorized {
		snippet, _ := io.ReadAll(io.LimitReader(httpResp.Body, maxRenewErrorSnippet))
		return nil, a.recordError(ctx, fmt.Errorf("%w: %s", ErrRenewalUnauthorized, strings.TrimSpace(string(snippet))))
	}
	if httpResp.StatusCode == http.StatusTooManyRequests {
		snippet, _ := io.ReadAll(io.LimitReader(httpResp.Body, maxRenewErrorSnippet))
		return nil, a.recordError(ctx, fmt.Errorf("%w: %s", ErrRenewalRateLimited, strings.TrimSpace(string(snippet))))
	}
	if httpResp.StatusCode != http.StatusOK {
		snippet, _ := io.ReadAll(io.LimitReader(httpResp.Body, maxRenewErrorSnippet))
		return nil, a.recordError(ctx, fmt.Errorf("renew failed with status %d: %s", httpResp.StatusCode, strings.TrimSpace(string(snippet))))
	}

	bodyBytes, err := readBoundedBody(httpResp.Body, maxRenewResponseBytes)
	if err != nil {
		return nil, a.recordError(ctx, fmt.Errorf("read renew response: %w", err))
	}

	var resp RenewResponse
	if err := json.Unmarshal(bodyBytes, &resp); err != nil {
		return nil, a.recordError(ctx, fmt.Errorf("decode renew response: %w", err))
	}
	resp.CertPEM = strings.TrimSpace(resp.CertPEM)
	if resp.CertPEM == "" {
		return nil, a.recordError(ctx, errors.New("renew response contains empty cert_pem"))
	}
	if resp.NodeID != "" && resp.NodeID != a.cfg.NodeID {
		return nil, a.recordError(ctx, fmt.Errorf("renew response node_id %q does not match %q", resp.NodeID, a.cfg.NodeID))
	}
	if resp.NotAfter.IsZero() {
		return nil, a.recordError(ctx, errors.New("renew response missing not_after"))
	}
	resp.NotAfter = resp.NotAfter.UTC()
	if !resp.NotAfter.After(a.nowFn().UTC()) {
		return nil, a.recordError(ctx, fmt.Errorf("renew response certificate already expired at %s", resp.NotAfter.Format(time.RFC3339)))
	}
	if !forced && !currentNotAfter.IsZero() && !resp.NotAfter.After(currentNotAfter) {
		return nil, a.recordError(ctx, fmt.Errorf("renew response not_after %s does not advance beyond current %s",
			resp.NotAfter.Format(time.RFC3339), currentNotAfter.Format(time.RFC3339)))
	}

	if err := a.cfg.ApplyRenewedCert(ctx, privKeyPEM, &resp); err != nil {
		return nil, a.recordError(ctx, fmt.Errorf("apply renewed certificate: %w", err))
	}

	a.mu.Lock()
	if targetForceSeq > a.handledForceSeq {
		a.handledForceSeq = targetForceSeq
	}
	a.consecutiveErrors = 0
	a.lastRenewedAt = a.nowFn().UTC()
	a.lastNotAfter = resp.NotAfter
	a.lastError = ""
	a.mu.Unlock()

	if a.cfg.OnRenewed != nil {
		a.cfg.OnRenewed(&resp)
	}

	return &RenewResult{
		Renewed:     true,
		Forced:      forced,
		OldNotAfter: currentNotAfter,
		NewNotAfter: resp.NotAfter,
		Response:    &resp,
	}, nil
}

func (a *RenewalAgent) recordError(ctx context.Context, err error) error {
	if errors.Is(err, context.Canceled) || (ctx != nil && errors.Is(ctx.Err(), context.Canceled)) {
		return err
	}
	a.mu.Lock()
	a.consecutiveErrors++
	a.lastError = err.Error()
	a.mu.Unlock()
	if a.cfg.OnError != nil {
		a.cfg.OnError(err)
	}
	return err
}

// Start launches the background renewal loop (initial check at startup + periodic
// CheckInterval + immediate TriggerForceRotate wakeups + exponential backoff on errors).
func (a *RenewalAgent) Start(ctx context.Context) error {
	a.runMu.Lock()
	if a.started {
		a.runMu.Unlock()
		return errors.New("renewal agent already started")
	}
	if a.closed {
		a.runMu.Unlock()
		return errors.New("renewal agent is closed")
	}
	runCtx, cancel := context.WithCancel(ctx)
	a.started = true
	a.running = true
	a.cancel = cancel
	a.wg.Add(1)
	a.runMu.Unlock()

	go a.runLoop(runCtx)
	return nil
}

// Close cancels the background loop and waits for all goroutines to exit cleanly.
func (a *RenewalAgent) Close() error {
	a.runMu.Lock()
	if a.closed {
		a.runMu.Unlock()
		a.wg.Wait()
		return nil
	}
	a.closed = true
	cancel := a.cancel
	a.runMu.Unlock()

	if cancel != nil {
		cancel()
	}
	a.wg.Wait()
	return nil
}

func (a *RenewalAgent) runLoop(ctx context.Context) {
	defer a.wg.Done()
	defer func() {
		a.runMu.Lock()
		a.running = false
		a.runMu.Unlock()
	}()

	checkTicker := time.NewTicker(a.cfg.CheckInterval)
	defer checkTicker.Stop()

	var backoffTimer *time.Timer
	var backoffCh <-chan time.Time
	stopBackoff := func() {
		if backoffTimer != nil {
			if !backoffTimer.Stop() {
				select {
				case <-backoffTimer.C:
				default:
				}
			}
			backoffTimer = nil
			backoffCh = nil
		}
	}
	defer stopBackoff()

	scheduleBackoff := func(errCount int) {
		delay := computeExponentialBackoff(a.cfg.BackoffMin, a.cfg.BackoffMax, errCount)
		stopBackoff()
		backoffTimer = time.NewTimer(delay)
		backoffCh = backoffTimer.C
	}

	runCheck := func() {
		if ctx.Err() != nil {
			return
		}
		_, err := a.CheckOnce(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			a.mu.RLock()
			errCount := a.consecutiveErrors
			a.mu.RUnlock()
			scheduleBackoff(errCount)
			return
		}
		stopBackoff()
	}

	// Perform initial expiry/force-rotate check immediately on startup.
	runCheck()

	for {
		select {
		case <-ctx.Done():
			return
		case <-checkTicker.C:
			runCheck()
		case <-a.triggerCh:
			runCheck()
		case <-backoffCh:
			backoffTimer = nil
			backoffCh = nil
			runCheck()
		}
	}
}

func computeExponentialBackoff(minDelay, maxDelay time.Duration, attempt int) time.Duration {
	if attempt <= 1 {
		return minDelay
	}
	delay := minDelay
	for i := 1; i < attempt; i++ {
		if delay >= maxDelay/2 {
			return maxDelay
		}
		delay *= 2
	}
	if delay > maxDelay {
		return maxDelay
	}
	return delay
}

func normalizeControlPlaneURL(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", errors.New("empty URL")
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return "", err
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return "", fmt.Errorf("unsupported scheme %q (want http or https)", u.Scheme)
	}
	if u.Host == "" {
		return "", errors.New("URL host is required")
	}
	return strings.TrimRight(u.String(), "/"), nil
}

func readBoundedBody(r io.Reader, limit int64) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("response body exceeds %d bytes", limit)
	}
	return data, nil
}
