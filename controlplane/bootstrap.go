package controlplane

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	defaultBootstrapTokenTTL = 30 * time.Minute
	minBootstrapTokenTTL     = 1 * time.Minute
	maxBootstrapTokenTTL     = 24 * time.Hour
	maxEnrollBodyBytes       = 64 << 10
	maxEnrollPublicKeyBytes  = 8 << 10
	maxAdminBodyBytes        = 16 << 10
)

// Sentinel errors returned by BootstrapManager.
var (
	ErrSignerNotConfigured  = errors.New("certificate signer is not configured")
	ErrTokenNotFound        = errors.New("bootstrap token not found")
	ErrTokenExpired         = errors.New("bootstrap token expired")
	ErrTokenAlreadyUsed     = errors.New("bootstrap token already used")
	ErrInvalidEnrollRequest = errors.New("invalid enroll request")
)

// CertSigner mints a node certificate without introducing a Go import cycle
// between package controlplane and root package nebula.
type CertSigner func(ctx context.Context, topo *Topology, node *NodeSpec, pubKeyPEM []byte) (certPEM, caPEM, issuerPEM string, err error)

// BootstrapConfig configures the 1-command enrollment token manager and HTTP surfaces.
type BootstrapConfig struct {
	Store           *Store
	SigningKey      ed25519.PrivateKey
	Mirror          *BinaryMirror
	Signer          CertSigner
	PublicBaseURL   string
	CompileOptions  CompileOptions
	DefaultTokenTTL time.Duration
	Now             func() time.Time
}

// BootstrapToken represents a one-time enrollment token. The raw secret Token is
// returned ONLY upon creation and is never stored in memory afterwards.
type BootstrapToken struct {
	ID        string     `json:"id"`
	Token     string     `json:"token,omitempty"`
	NodeID    string     `json:"node_id"`
	Platform  string     `json:"platform,omitempty"`
	CreatedAt time.Time  `json:"created_at"`
	ExpiresAt time.Time  `json:"expires_at"`
	UsedAt    *time.Time `json:"used_at,omitempty"`
	Used      bool       `json:"used"`
}

// BootstrapTokenSummary describes a token without exposing any secret material.
type BootstrapTokenSummary struct {
	ID        string     `json:"id"`
	NodeID    string     `json:"node_id"`
	Platform  string     `json:"platform,omitempty"`
	CreatedAt time.Time  `json:"created_at"`
	ExpiresAt time.Time  `json:"expires_at"`
	UsedAt    *time.Time `json:"used_at,omitempty"`
	Used      bool       `json:"used"`
}

// CreatedBootstrapToken is returned when a new one-time enrollment token is created.
type CreatedBootstrapToken struct {
	BootstrapToken
	Commands BootstrapCommands `json:"commands"`
}

type storedBootstrapToken struct {
	id        string
	hash      [32]byte
	nodeID    string
	platform  string
	createdAt time.Time
	expiresAt time.Time
	usedAt    *time.Time
	used      bool
}

func (r *storedBootstrapToken) summary() BootstrapTokenSummary {
	var usedAtCopy *time.Time
	if r.usedAt != nil {
		t := *r.usedAt
		usedAtCopy = &t
	}
	return BootstrapTokenSummary{
		ID:        r.id,
		NodeID:    r.nodeID,
		Platform:  r.platform,
		CreatedAt: r.createdAt,
		ExpiresAt: r.expiresAt,
		UsedAt:    usedAtCopy,
		Used:      r.used,
	}
}

// BootstrapManager manages one-time enrollment tokens, enrollment execution,
// and the separated public/admin HTTP handlers.
type BootstrapManager struct {
	cfg           BootstrapConfig
	publicBaseURL string
	nowFn         func() time.Time

	mu     sync.Mutex
	byHash map[[32]byte]*storedBootstrapToken
	byID   map[string]*storedBootstrapToken
}

// NewBootstrapManager validates config and initializes a BootstrapManager.
func NewBootstrapManager(cfg BootstrapConfig) (*BootstrapManager, error) {
	if cfg.Store == nil {
		return nil, errors.New("bootstrap store must not be nil")
	}
	cleanURL, err := ValidatePublicBaseURL(cfg.PublicBaseURL)
	if err != nil {
		return nil, err
	}
	if len(cfg.SigningKey) != 0 && len(cfg.SigningKey) != ed25519.PrivateKeySize {
		return nil, ErrInvalidPrivateKey
	}
	if len(cfg.CompileOptions.SigningKey) != 0 && len(cfg.CompileOptions.SigningKey) != ed25519.PrivateKeySize {
		return nil, ErrInvalidPrivateKey
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}
	if cfg.DefaultTokenTTL <= 0 {
		cfg.DefaultTokenTTL = defaultBootstrapTokenTTL
	} else {
		cfg.DefaultTokenTTL = clampTokenTTL(cfg.DefaultTokenTTL)
	}

	return &BootstrapManager{
		cfg:           cfg,
		publicBaseURL: cleanURL,
		nowFn:         nowFn,
		byHash:        make(map[[32]byte]*storedBootstrapToken),
		byID:          make(map[string]*storedBootstrapToken),
	}, nil
}

func clampTokenTTL(ttl time.Duration) time.Duration {
	if ttl < minBootstrapTokenTTL {
		return minBootstrapTokenTTL
	}
	if ttl > maxBootstrapTokenTTL {
		return maxBootstrapTokenTTL
	}
	return ttl
}

func normalizeBootstrapPlatform(raw string) (string, error) {
	p := strings.ToLower(strings.TrimSpace(raw))
	switch p {
	case "", "linux", "macos", "darwin", "windows", "docker", "android":
		return p, nil
	default:
		return "", fmt.Errorf("unsupported bootstrap platform %q", raw)
	}
}

// CreateToken generates a 256-bit random one-time enrollment token for an active node,
// stores only its SHA-256 hash in memory, and returns the raw secret once with copyable commands.
func (m *BootstrapManager) CreateToken(nodeID, platform string, ttl time.Duration) (*CreatedBootstrapToken, error) {
	nodeID = strings.TrimSpace(nodeID)
	if nodeID == "" {
		return nil, errors.New("node_id is required")
	}
	plat, err := normalizeBootstrapPlatform(platform)
	if err != nil {
		return nil, err
	}

	topo, err := m.cfg.Store.Load()
	if err != nil {
		return nil, fmt.Errorf("load topology: %w", err)
	}
	node, ok := topo.NodeByID(nodeID)
	if !ok {
		return nil, fmt.Errorf("node %q not found in topology", nodeID)
	}
	if !node.IsActive() {
		return nil, fmt.Errorf("node %q is offline or revoked", nodeID)
	}
	if plat == "" {
		if rn, err := resolveNode(topo, node); err == nil && rn.Platform != "" {
			if norm, err := normalizeBootstrapPlatform(rn.Platform); err == nil && norm != "" {
				plat = norm
			}
		}
		if plat == "" {
			plat = "linux"
		}
	}

	if ttl <= 0 {
		ttl = m.cfg.DefaultTokenTTL
	}
	ttl = clampTokenTTL(ttl)

	var secretBytes [32]byte
	if _, err := rand.Read(secretBytes[:]); err != nil {
		return nil, fmt.Errorf("generate bootstrap token: %w", err)
	}
	rawToken := base64.RawURLEncoding.EncodeToString(secretBytes[:])
	tokenHash := sha256.Sum256([]byte(rawToken))

	var idBytes [6]byte
	if _, err := rand.Read(idBytes[:]); err != nil {
		return nil, fmt.Errorf("generate bootstrap token ID: %w", err)
	}
	tokenID := "tok_" + hex.EncodeToString(idBytes[:])

	cmds, err := BuildBootstrapCommands(m.publicBaseURL, rawToken)
	if err != nil {
		return nil, err
	}

	now := m.nowFn().UTC()
	exp := now.Add(ttl)

	rec := &storedBootstrapToken{
		id:        tokenID,
		hash:      tokenHash,
		nodeID:    node.ID,
		platform:  plat,
		createdAt: now,
		expiresAt: exp,
	}

	m.mu.Lock()
	m.pruneExpiredLocked(now)
	m.byHash[tokenHash] = rec
	m.byID[tokenID] = rec
	m.mu.Unlock()

	return &CreatedBootstrapToken{
		BootstrapToken: BootstrapToken{
			ID:        tokenID,
			Token:     rawToken,
			NodeID:    node.ID,
			Platform:  plat,
			CreatedAt: now,
			ExpiresAt: exp,
		},
		Commands: cmds,
	}, nil
}

// ListTokens returns summaries for all active non-expired tokens without raw secrets.
func (m *BootstrapManager) ListTokens() []BootstrapTokenSummary {
	now := m.nowFn().UTC()
	m.mu.Lock()
	defer m.mu.Unlock()

	out := make([]BootstrapTokenSummary, 0, len(m.byID))
	for _, rec := range m.byID {
		if !now.Before(rec.expiresAt) {
			continue
		}
		out = append(out, rec.summary())
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].CreatedAt.Equal(out[j].CreatedAt) {
			return out[i].CreatedAt.Before(out[j].CreatedAt)
		}
		return out[i].ID < out[j].ID
	})
	return out
}

// RevokeToken deletes a token by ID so it can no longer be used for enrollment.
func (m *BootstrapManager) RevokeToken(id string) bool {
	id = strings.TrimSpace(id)
	if id == "" {
		return false
	}
	m.mu.Lock()
	defer m.mu.Unlock()

	rec, ok := m.byID[id]
	if !ok {
		return false
	}
	delete(m.byID, id)
	delete(m.byHash, rec.hash)
	return true
}

// PruneExpired removes all expired tokens from memory and returns the count removed.
func (m *BootstrapManager) PruneExpired() int {
	now := m.nowFn().UTC()
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.pruneExpiredLocked(now)
}

func (m *BootstrapManager) pruneExpiredLocked(now time.Time) int {
	removed := 0
	for id, rec := range m.byID {
		if !now.Before(rec.expiresAt) {
			delete(m.byID, id)
			delete(m.byHash, rec.hash)
			removed++
		}
	}
	return removed
}

// Enroll atomically consumes a one-time token, signs the node's locally generated public key
// via CertSigner, compiles its initial config YAML and SignedConfigBundle, and returns both.
func (m *BootstrapManager) Enroll(ctx context.Context, req EnrollRequest) (*EnrollResponse, error) {
	if m.cfg.Signer == nil {
		return nil, ErrSignerNotConfigured
	}
	token := strings.TrimSpace(req.Token)
	if token == "" {
		return nil, fmt.Errorf("%w: token is required", ErrInvalidEnrollRequest)
	}
	if len(req.PublicKeyPEM) == 0 || len(req.PublicKeyPEM) > maxEnrollPublicKeyBytes || strings.TrimSpace(req.PublicKeyPEM) == "" {
		return nil, fmt.Errorf("%w: public_key_pem must be non-empty and <= %d bytes", ErrInvalidEnrollRequest, maxEnrollPublicKeyBytes)
	}
	reqNodeID := strings.TrimSpace(req.NodeID)

	tokenHash := sha256.Sum256([]byte(token))
	now := m.nowFn().UTC()

	m.mu.Lock()
	rec, ok := m.byHash[tokenHash]
	if !ok {
		m.mu.Unlock()
		return nil, ErrTokenNotFound
	}
	if !now.Before(rec.expiresAt) {
		m.mu.Unlock()
		return nil, ErrTokenExpired
	}
	if rec.used {
		m.mu.Unlock()
		return nil, ErrTokenAlreadyUsed
	}
	if reqNodeID != "" && reqNodeID != rec.nodeID {
		m.mu.Unlock()
		return nil, fmt.Errorf("%w: node_id does not match token", ErrInvalidEnrollRequest)
	}
	// Burn immediately under lock so concurrent requests with the same token can never both succeed.
	rec.used = true
	usedAt := now
	rec.usedAt = &usedAt
	nodeID := rec.nodeID
	m.mu.Unlock()

	topo, err := m.cfg.Store.Load()
	if err != nil {
		return nil, fmt.Errorf("load topology: %w", err)
	}
	node, ok := topo.NodeByID(nodeID)
	if !ok {
		return nil, fmt.Errorf("node %q not found in topology", nodeID)
	}
	if !node.IsActive() {
		return nil, fmt.Errorf("node %q is offline or revoked", nodeID)
	}

	certPEM, caPEM, issuerPEM, err := m.cfg.Signer(ctx, topo, node, []byte(req.PublicKeyPEM))
	if err != nil {
		return nil, fmt.Errorf("sign node certificate: %w", err)
	}

	compileOpts := m.cfg.CompileOptions
	if len(compileOpts.SigningKey) == 0 && len(m.cfg.SigningKey) > 0 {
		compileOpts.SigningKey = m.cfg.SigningKey
	}
	if compileOpts.IssuedAt.IsZero() {
		compileOpts.IssuedAt = now
	}
	if compileOpts.InlinePKI == nil && compileOpts.InlinePKIByNode == nil {
		compileOpts.InlinePKI = &InlinePKIMaterial{
			CA:         caPEM,
			Cert:       certPEM,
			IssuerCert: issuerPEM,
		}
	}

	compiled, err := CompileNode(topo, node.ID, compileOpts)
	if err != nil {
		return nil, fmt.Errorf("compile node config: %w", err)
	}

	var cpPubKey string
	if len(compileOpts.SigningKey) == ed25519.PrivateKeySize {
		pub := compileOpts.SigningKey.Public().(ed25519.PublicKey)
		cpPubKey = EncodePublicKey(pub)
	}

	return &EnrollResponse{
		NodeID:                node.ID,
		VPNIP:                 compiled.Meta.VPNIP,
		CertPEM:               certPEM,
		CACertPEM:             caPEM,
		IssuerCertPEM:         issuerPEM,
		InitialConfigYAML:     compiled.NebulaYAML,
		ControlPlanePublicKey: cpPubKey,
		InitialBundle:         compiled.Bundle,
	}, nil
}

// BootstrapHandler returns the external/public HTTP contour for node enrollment
// and script/binary distribution. Admin endpoints are strictly NOT mounted here.
func (m *BootstrapManager) BootstrapHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/cp/enroll", m.handlePublicEnroll)
	mux.HandleFunc("GET /bootstrap/install.sh", m.handleInstallSH)
	mux.HandleFunc("GET /bootstrap/install.ps1", m.handleInstallPS1)
	mux.HandleFunc("GET /bootstrap/docker-compose.yml", m.handleDockerCompose)
	mux.HandleFunc("/bootstrap/bin/", m.handleMirror)
	return mux
}

// RegisterAdminRoutes mounts authenticated admin bootstrap token endpoints onto mux.
func (m *BootstrapManager) RegisterAdminRoutes(mux *http.ServeMux) {
	mux.HandleFunc("POST /api/cp/bootstrap/token", m.handleAdminCreateToken)
	mux.HandleFunc("GET /api/cp/bootstrap/tokens", m.handleAdminListTokens)
	mux.HandleFunc("DELETE /api/cp/bootstrap/tokens/{id}", m.handleAdminRevokeToken)
}

func (m *BootstrapManager) handlePublicEnroll(w http.ResponseWriter, r *http.Request) {
	var req EnrollRequest
	if err := decodeBootstrapJSON(w, r, &req, maxEnrollBodyBytes); err != nil {
		writeBootstrapError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	resp, err := m.Enroll(r.Context(), req)
	if err != nil {
		switch {
		case errors.Is(err, ErrSignerNotConfigured):
			writeBootstrapError(w, http.StatusServiceUnavailable, "enrollment signer unavailable")
		case errors.Is(err, ErrInvalidEnrollRequest), errors.Is(err, ErrRenewalInvalidReq):
			writeBootstrapError(w, http.StatusBadRequest, "invalid enrollment request")
		case errors.Is(err, ErrTokenNotFound), errors.Is(err, ErrTokenExpired), errors.Is(err, ErrTokenAlreadyUsed):
			writeBootstrapError(w, http.StatusUnauthorized, "invalid or expired enrollment token")
		default:
			writeBootstrapError(w, http.StatusInternalServerError, "enrollment failed")
		}
		return
	}
	writeBootstrapJSON(w, http.StatusOK, resp)
}

func (m *BootstrapManager) handleInstallSH(w http.ResponseWriter, r *http.Request) {
	script, err := RenderInstallScript(m.publicBaseURL)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/x-shellscript; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = io.WriteString(w, script)
	}
}

func (m *BootstrapManager) handleInstallPS1(w http.ResponseWriter, r *http.Request) {
	script, err := RenderPowerShellInstallScript(m.publicBaseURL)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = io.WriteString(w, script)
	}
}

func (m *BootstrapManager) handleDockerCompose(w http.ResponseWriter, r *http.Request) {
	doc, err := RenderDockerComposeYAML(m.publicBaseURL)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/yaml; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = io.WriteString(w, doc)
	}
}

func (m *BootstrapManager) handleMirror(w http.ResponseWriter, r *http.Request) {
	if m.cfg.Mirror == nil {
		http.NotFound(w, r)
		return
	}
	m.cfg.Mirror.ServeHTTP(w, r)
}

type adminCreateTokenRequest struct {
	NodeID     string `json:"node_id"`
	Platform   string `json:"platform,omitempty"`
	TTLSeconds int64  `json:"ttl_seconds,omitempty"`
	TTL        string `json:"ttl,omitempty"`
}

func (m *BootstrapManager) handleAdminCreateToken(w http.ResponseWriter, r *http.Request) {
	var req adminCreateTokenRequest
	if err := decodeBootstrapJSON(w, r, &req, maxAdminBodyBytes); err != nil {
		writeBootstrapError(w, http.StatusBadRequest, err.Error())
		return
	}
	var ttl time.Duration
	if strings.TrimSpace(req.TTL) != "" {
		parsed, err := time.ParseDuration(strings.TrimSpace(req.TTL))
		if err != nil {
			writeBootstrapError(w, http.StatusBadRequest, "invalid ttl duration")
			return
		}
		ttl = parsed
	} else if req.TTLSeconds > 0 {
		ttl = time.Duration(req.TTLSeconds) * time.Second
	}

	created, err := m.CreateToken(req.NodeID, req.Platform, ttl)
	if err != nil {
		writeBootstrapError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeBootstrapJSON(w, http.StatusCreated, created)
}

func (m *BootstrapManager) handleAdminListTokens(w http.ResponseWriter, r *http.Request) {
	tokens := m.ListTokens()
	writeBootstrapJSON(w, http.StatusOK, map[string]any{
		"tokens": tokens,
	})
}

func (m *BootstrapManager) handleAdminRevokeToken(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !m.RevokeToken(id) {
		writeBootstrapError(w, http.StatusNotFound, "bootstrap token not found")
		return
	}
	writeBootstrapJSON(w, http.StatusOK, map[string]any{
		"revoked": true,
		"id":      id,
	})
}

func decodeBootstrapJSON(w http.ResponseWriter, r *http.Request, dst any, maxBytes int64) error {
	r.Body = http.MaxBytesReader(w, r.Body, maxBytes)
	dec := json.NewDecoder(r.Body)
	if err := dec.Decode(dst); err != nil {
		return fmt.Errorf("invalid JSON request body: %w", err)
	}
	return nil
}

func writeBootstrapJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(v)
}

func writeBootstrapError(w http.ResponseWriter, status int, msg string) {
	writeBootstrapJSON(w, status, map[string]string{"error": msg})
}
