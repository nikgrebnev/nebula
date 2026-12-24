package controlplane

import (
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	adminTokenHeader      = "X-Dabula-Admin-Token"
	defaultAdminListen    = "127.0.0.1:4299"
	maxTopologyBodyBytes  = 2 << 20  // 2 MiB
	maxSmallBodyBytes     = 64 << 10 // 64 KiB
	fleetOnlineWindow     = 3 * time.Minute
	uiContentSecurityPol  = "default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'"
)

// ServerConfig configures the Dabula Control Plane HTTP server(s).
type ServerConfig struct {
	// Listen is the Admin Web UI + Mesh Sync API listener (loopback or mesh IP, e.g. "127.0.0.1:4299").
	Listen string
	// BootstrapListen is an optional separate listener for the external bootstrap/enroll contour.
	BootstrapListen string
	// BootstrapHandler serves external bootstrap/enroll routes on BootstrapListen.
	BootstrapHandler http.Handler
	// BootstrapAdminRoutes registers optional bootstrap admin routes behind admin auth middleware.
	BootstrapAdminRoutes func(mux *http.ServeMux)

	// CertRenewer mints renewed node certificates for in-mesh POST /api/cp/renew requests.
	CertRenewer CertRenewer
	// RenewalProofVerifier verifies proof-of-possession on POST /api/cp/renew requests.
	RenewalProofVerifier ProofVerifier
	// RenewalProofVerifierWithDH constructs a ProofVerifier bound to the server's X25519 DH key.
	RenewalProofVerifierWithDH func(cpDHPriv *ecdh.PrivateKey) ProofVerifier
	// RenewalService optionally overrides the RenewalService created from CertRenewer + RenewalProofVerifier.
	RenewalService *RenewalService
	// RenewalHandler optionally overrides the POST /api/cp/renew HTTP handler on the mesh sync contour.
	RenewalHandler http.Handler

	Store          *Store
	SigningKey     ed25519.PrivateKey
	SigningKeyPath string
	AdminToken     string

	CompileOptions        CompileOptions
	Validator             ConfigValidator
	AllowNonLoopbackAdmin bool
	Now                   func() time.Time
}

// Server hosts the Admin Web UI, Admin REST API, Mesh Sync endpoints, and an
// optional isolated Bootstrap contour listener.
type Server struct {
	cfg         ServerConfig
	store       *Store
	signingKey  ed25519.PrivateKey
	pubKey      ed25519.PublicKey
	adminToken  string
	compileOpts CompileOptions
	validator   ConfigValidator
	now         func() time.Time

	adminHandler http.Handler
	renewalSvc   *RenewalService

	topoMu  sync.Mutex
	fleetMu sync.RWMutex
	fleet   map[string]*fleetEntry

	mu             sync.Mutex
	started        bool
	closed         bool
	adminSrv       *http.Server
	bootSrv        *http.Server
	adminBoundAddr string
	bootBoundAddr  string
	cancel         context.CancelFunc
	doneCh         chan struct{}
	shutOnce       sync.Once
	shutErr        error
}

// NewServer constructs a configured control-plane Server without binding sockets yet.
func NewServer(cfg ServerConfig) (*Server, error) {
	if cfg.Store == nil {
		return nil, errors.New("store is required")
	}
	if strings.TrimSpace(cfg.BootstrapListen) != "" && cfg.BootstrapHandler == nil {
		return nil, errors.New("BootstrapHandler is required when BootstrapListen is set")
	}
	if err := ValidateAdminListen(cfg.Listen, cfg.AllowNonLoopbackAdmin, cfg.Store); err != nil {
		return nil, err
	}

	privKey, err := resolveServerSigningKey(cfg.SigningKey, cfg.SigningKeyPath)
	if err != nil {
		return nil, err
	}
	pubKey, ok := privKey.Public().(ed25519.PublicKey)
	if !ok || len(pubKey) != ed25519.PublicKeySize {
		return nil, ErrInvalidPrivateKey
	}

	adminToken := strings.TrimSpace(cfg.AdminToken)
	if adminToken == "" {
		raw := make([]byte, 32)
		if _, err := rand.Read(raw); err != nil {
			return nil, fmt.Errorf("generate admin token: %w", err)
		}
		adminToken = hex.EncodeToString(raw)
	}

	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	validator := cfg.Validator
	if validator == nil {
		validator = cfg.CompileOptions.Validator
	}
	co := cfg.CompileOptions
	co.Validator = validator

	renewalSvc := cfg.RenewalService
	if renewalSvc == nil && (cfg.CertRenewer != nil || cfg.RenewalProofVerifier != nil || cfg.RenewalProofVerifierWithDH != nil) {
		dhPriv, dhErr := DeriveRenewalDHKey(privKey)
		if dhErr != nil {
			return nil, fmt.Errorf("derive renewal DH key: %w", dhErr)
		}
		proofVerifier := cfg.RenewalProofVerifier
		if proofVerifier == nil && cfg.RenewalProofVerifierWithDH != nil {
			proofVerifier = cfg.RenewalProofVerifierWithDH(dhPriv)
		}
		renewalSvc = NewRenewalService(RenewalServiceConfig{
			Store:         cfg.Store,
			Renewer:       cfg.CertRenewer,
			ProofVerifier: proofVerifier,
			SigningKey:    privKey,
			DHPrivateKey:  dhPriv,
			Now:           nowFn,
		})
	}

	s := &Server{
		cfg:         cfg,
		store:       cfg.Store,
		signingKey:  privKey,
		pubKey:      pubKey,
		adminToken:  adminToken,
		compileOpts: co,
		validator:   validator,
		now:         nowFn,
		renewalSvc:  renewalSvc,
		fleet:       make(map[string]*fleetEntry),
	}
	s.adminHandler = s.buildAdminHandler()
	return s, nil
}

// ValidateAdminListen verifies that listen is either loopback, a mesh IP inside the
// stored topology CIDR, or explicitly permitted via allowNonLoopback.
func ValidateAdminListen(listen string, allowNonLoopback bool, store *Store) error {
	listen = strings.TrimSpace(listen)
	if listen == "" {
		return nil
	}
	host, _, err := net.SplitHostPort(listen)
	if err != nil {
		return fmt.Errorf("invalid listen address %q: %w", listen, err)
	}
	if isLoopbackHost(host) || allowNonLoopback {
		return nil
	}
	if store != nil {
		if addr, err := netip.ParseAddr(strings.Trim(host, "[]")); err == nil && addr.IsValid() && !addr.IsUnspecified() {
			if topo, loadErr := store.Load(); loadErr == nil {
				if netPrefix, pErr := netip.ParsePrefix(strings.TrimSpace(topo.Network.CIDR)); pErr == nil {
					if netPrefix.Contains(addr.Unmap()) {
						return nil
					}
				}
			}
		}
	}
	return fmt.Errorf("refusing non-loopback admin listen %q without AllowNonLoopbackAdmin=true or mesh IP", listen)
}

func resolveServerSigningKey(explicit ed25519.PrivateKey, keyPath string) (ed25519.PrivateKey, error) {
	if len(explicit) > 0 {
		if len(explicit) != ed25519.PrivateKeySize {
			return nil, ErrInvalidPrivateKey
		}
		return slices.Clone(explicit), nil
	}
	keyPath = strings.TrimSpace(keyPath)
	if keyPath != "" {
		priv, err := LoadSigningKey(keyPath)
		if err == nil {
			return priv, nil
		}
		if !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
		_, priv, err = GenerateSigningKeyPair()
		if err != nil {
			return nil, fmt.Errorf("generate signing key: %w", err)
		}
		if err := SaveSigningKey(keyPath, priv); err != nil {
			return nil, fmt.Errorf("save generated signing key: %w", err)
		}
		return priv, nil
	}
	_, priv, err := GenerateSigningKeyPair()
	if err != nil {
		return nil, fmt.Errorf("generate ephemeral signing key: %w", err)
	}
	return priv, nil
}

func (s *Server) buildAdminHandler() http.Handler {
	adminMux := http.NewServeMux()
	adminMux.HandleFunc("GET /api/cp/topology", s.handleGetTopology)
	adminMux.HandleFunc("POST /api/cp/topology/validate", s.handleValidateTopology)
	adminMux.HandleFunc("PUT /api/cp/topology", s.handlePutTopology)
	adminMux.HandleFunc("GET /api/cp/history", s.handleListHistory)
	adminMux.HandleFunc("GET /api/cp/history/{rev}", s.handleGetHistoryRevision)
	adminMux.HandleFunc("POST /api/cp/rollback/{rev}", s.handleRollback)
	adminMux.HandleFunc("GET /api/cp/nodes/{id}/compile", s.handleCompileNode)
	adminMux.HandleFunc("GET /api/cp/fleet", s.handleGetFleet)
	adminMux.HandleFunc("POST /api/cp/nodes/{id}/force-rotate", s.handleForceRotate)
	if s.cfg.BootstrapAdminRoutes != nil {
		s.cfg.BootstrapAdminRoutes(adminMux)
	}

	topMux := http.NewServeMux()
	topMux.HandleFunc("GET /{$}", s.handleUI)
	topMux.HandleFunc("/api/cp/sync/bundle", s.handleSyncBundle)
	topMux.HandleFunc("/api/cp/sync/ack", s.handleSyncAck)
	topMux.HandleFunc("/api/cp/renew/key", s.handleSyncRenewKey)
	topMux.HandleFunc("/api/cp/renew", s.handleSyncRenew)
	topMux.Handle("/api/cp/", s.adminAuthMiddleware(adminMux))
	return topMux
}

// AdminHandler returns the HTTP handler for the Admin Web UI, Admin REST API, and Mesh Sync endpoints.
func (s *Server) AdminHandler() http.Handler {
	return s.adminHandler
}

// AdminToken returns the configured or auto-generated admin bearer token.
func (s *Server) AdminToken() string {
	return s.adminToken
}

// PublicKey returns the Ed25519 public key corresponding to the server's signing key.
func (s *Server) PublicKey() ed25519.PublicKey {
	return slices.Clone(s.pubKey)
}

// AdminBoundAddr returns the actual bound host:port of the admin listener once started.
func (s *Server) AdminBoundAddr() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.adminBoundAddr
}

// BootstrapBoundAddr returns the actual bound host:port of the bootstrap listener once started.
func (s *Server) BootstrapBoundAddr() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.bootBoundAddr
}

// Start binds the admin listener (and optional bootstrap listener) and serves until ctx is
// canceled or Close is called.
func (s *Server) Start(ctx context.Context) error {
	listenAddr := strings.TrimSpace(s.cfg.Listen)
	if listenAddr == "" {
		listenAddr = defaultAdminListen
	}

	s.mu.Lock()
	if s.started {
		s.mu.Unlock()
		return errors.New("server already started")
	}
	if s.closed {
		s.mu.Unlock()
		return errors.New("server is closed")
	}

	adminLn, err := net.Listen("tcp", listenAddr)
	if err != nil {
		s.mu.Unlock()
		return fmt.Errorf("listen admin %s: %w", listenAddr, err)
	}

	var bootLn net.Listener
	bootAddr := strings.TrimSpace(s.cfg.BootstrapListen)
	if bootAddr != "" && s.cfg.BootstrapHandler != nil {
		bootLn, err = net.Listen("tcp", bootAddr)
		if err != nil {
			_ = adminLn.Close()
			s.mu.Unlock()
			return fmt.Errorf("listen bootstrap %s: %w", bootAddr, err)
		}
	}

	runCtx, cancel := context.WithCancel(ctx)
	doneCh := make(chan struct{})
	adminSrv := &http.Server{
		Handler:           s.adminHandler,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	var bootSrv *http.Server
	if bootLn != nil {
		bootSrv = &http.Server{
			Handler:           s.cfg.BootstrapHandler,
			ReadHeaderTimeout: 10 * time.Second,
			ReadTimeout:       30 * time.Second,
			WriteTimeout:      30 * time.Second,
			IdleTimeout:       60 * time.Second,
		}
		s.bootBoundAddr = bootLn.Addr().String()
	}

	s.started = true
	s.adminSrv = adminSrv
	s.bootSrv = bootSrv
	s.adminBoundAddr = adminLn.Addr().String()
	s.cancel = cancel
	s.doneCh = doneCh
	s.mu.Unlock()

	defer close(doneCh)
	defer cancel()

	errCh := make(chan error, 2)
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		if err := adminSrv.Serve(adminLn); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- fmt.Errorf("admin server: %w", err)
		}
	}()

	if bootLn != nil && bootSrv != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := bootSrv.Serve(bootLn); err != nil && !errors.Is(err, http.ErrServerClosed) {
				errCh <- fmt.Errorf("bootstrap server: %w", err)
			}
		}()
	}

	var serveErr error
	select {
	case <-runCtx.Done():
	case serveErr = <-errCh:
	}

	_ = s.shutdownServers()
	wg.Wait()
	return serveErr
}

func (s *Server) shutdownServers() error {
	s.shutOnce.Do(func() {
		shutCtx, shutCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer shutCancel()
		s.mu.Lock()
		adminSrv := s.adminSrv
		bootSrv := s.bootSrv
		s.mu.Unlock()
		var errs []error
		if adminSrv != nil {
			if err := adminSrv.Shutdown(shutCtx); err != nil && !errors.Is(err, http.ErrServerClosed) {
				errs = append(errs, err)
			}
		}
		if bootSrv != nil {
			if err := bootSrv.Shutdown(shutCtx); err != nil && !errors.Is(err, http.ErrServerClosed) {
				errs = append(errs, err)
			}
		}
		s.shutErr = errors.Join(errs...)
	})
	return s.shutErr
}

// Close gracefully shuts down any running HTTP servers and waits for them to stop.
func (s *Server) Close() error {
	s.mu.Lock()
	if s.closed {
		doneCh := s.doneCh
		s.mu.Unlock()
		if doneCh != nil {
			<-doneCh
		}
		return s.shutErr
	}
	s.closed = true
	cancel := s.cancel
	doneCh := s.doneCh
	s.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	shutErr := s.shutdownServers()
	if doneCh != nil {
		<-doneCh
	}
	return shutErr
}

func (s *Server) adminAuthMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got := r.Header.Get(adminTokenHeader)
		if subtle.ConstantTimeCompare([]byte(got), []byte(s.adminToken)) != 1 {
			writeJSONError(w, http.StatusUnauthorized, "unauthorized: missing or invalid admin token")
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			if origin := strings.TrimSpace(r.Header.Get("Origin")); origin != "" {
				if !originMatchesHost(origin, r.Host) {
					writeJSONError(w, http.StatusForbidden, "forbidden: origin does not match host")
					return
				}
			}
		}
		next.ServeHTTP(w, r)
	})
}

func originMatchesHost(origin, reqHost string) bool {
	u, err := url.Parse(origin)
	if err != nil {
		return false
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return false
	}
	if u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" {
		return false
	}
	if u.Host == "" || reqHost == "" {
		return false
	}
	return strings.EqualFold(u.Host, reqHost)
}

func isLoopbackRequest(r *http.Request) bool {
	if r.Header.Get("X-Forwarded-For") != "" || r.Header.Get("X-Real-IP") != "" || r.Header.Get("Forwarded") != "" {
		return false
	}
	return isLoopbackRemoteAddr(r.RemoteAddr) && isLoopbackHostHeader(r.Host)
}

func stripSingleBrackets(h string) string {
	if strings.HasPrefix(h, "[") && strings.HasSuffix(h, "]") && len(h) >= 2 {
		return h[1 : len(h)-1]
	}
	return h
}

func extractRemoteIP(remoteAddr string) (netip.Addr, bool) {
	host := strings.TrimSpace(remoteAddr)
	if host == "" {
		return netip.Addr{}, false
	}
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = stripSingleBrackets(host)
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return netip.Addr{}, false
	}
	return addr.Unmap(), true
}

func isLoopbackRemoteAddr(remoteAddr string) bool {
	addr, ok := extractRemoteIP(remoteAddr)
	return ok && addr.IsLoopback()
}

func isLoopbackHostHeader(hostHeader string) bool {
	h := strings.TrimSpace(hostHeader)
	if h == "" {
		return false
	}
	if splitHost, _, err := net.SplitHostPort(h); err == nil {
		h = splitHost
	}
	return isLoopbackHost(h)
}

func isLoopbackHost(host string) bool {
	h := stripSingleBrackets(strings.TrimSpace(host))
	if strings.EqualFold(h, "localhost") {
		return true
	}
	addr, err := netip.ParseAddr(h)
	if err != nil {
		return false
	}
	return addr.Unmap().IsLoopback()
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(payload)
}

func writeJSONError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]any{
		"error": msg,
	})
}
