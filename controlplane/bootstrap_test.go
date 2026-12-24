package controlplane

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"go.yaml.in/yaml/v3"
)

func makeBootstrapTestTopology() *Topology {
	amLH := true
	portLH := 4242
	portZero := 0
	return &Topology{
		Version: SchemaVersion,
		Rev:     0,
		Network: NetworkConfig{
			Name:      "example-mesh",
			CIDR:      "10.100.0.0/24",
			DNSDomain: "mesh.example.org",
			Cipher:    "chachapoly",
		},
		Defaults: DefaultsConfig{
			PKILayout: "linux",
			TunDev:    "nebula1",
		},
		Nodes: []NodeSpec{
			{
				ID:              "lh-01",
				Name:            "Lighthouse 01",
				VPNIP:           "10.100.0.1",
				Role:            "lighthouse",
				AmLighthouse:    &amLH,
				Port:            &portLH,
				PublicEndpoints: []string{"198.51.100.10:4242"},
			},
			{
				ID:       "desktop-01",
				Name:     "Desktop 01",
				VPNIP:    "10.100.0.40",
				Role:     "desktop",
				Platform: "macos",
				Port:     &portZero,
			},
			{
				ID:      "gw-eu-2",
				Name:    "Offline Gateway",
				VPNIP:   "10.100.0.12",
				Role:    "exit",
				Offline: true,
			},
			{
				ID:      "phone-revoked",
				Name:    "Revoked Phone",
				VPNIP:   "10.100.0.41",
				Role:    "phone",
				Revoked: true,
			},
		},
	}
}

func setupBootstrapTestStore(t *testing.T) (*Store, ed25519.PrivateKey) {
	t.Helper()
	dir := t.TempDir()
	store := NewStore(dir)
	topo := makeBootstrapTestTopology()
	_, err := store.Save(topo)
	if err != nil {
		t.Fatalf("save topology: %v", err)
	}
	_, priv, err := GenerateSigningKeyPair()
	if err != nil {
		t.Fatalf("generate signing key: %v", err)
	}
	return store, priv
}

func TestBinaryMirror_LocalFirstAndAllowlist(t *testing.T) {
	relDir := t.TempDir()

	linuxBin := []byte("#!/bin/sh\necho linux-amd64\n")
	darwinBin := []byte("macho-arm64-binary-payload")
	winBin := []byte("MZ-windows-amd64")

	if err := os.WriteFile(filepath.Join(relDir, "dabula-linux-amd64"), linuxBin, 0755); err != nil {
		t.Fatalf("write linux bin: %v", err)
	}
	if err := os.MkdirAll(filepath.Join(relDir, "darwin", "arm64"), 0755); err != nil {
		t.Fatalf("mkdir darwin/arm64: %v", err)
	}
	if err := os.WriteFile(filepath.Join(relDir, "darwin", "arm64", "dabula"), darwinBin, 0755); err != nil {
		t.Fatalf("write darwin bin: %v", err)
	}
	if err := os.WriteFile(filepath.Join(relDir, "dabula-windows-amd64.exe"), winBin, 0755); err != nil {
		t.Fatalf("write windows bin: %v", err)
	}

	mirror, err := NewBinaryMirror(BinaryMirrorConfig{
		ReleasesDir: relDir,
		Version:     "v0.4.0",
	})
	if err != nil {
		t.Fatalf("NewBinaryMirror: %v", err)
	}

	// Serve linux/amd64 from flat naming.
	req := httptest.NewRequest(http.MethodGet, "/bootstrap/bin/linux/amd64", nil)
	rec := httptest.NewRecorder()
	mirror.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("linux/amd64 status = %d, want 200 (%s)", rec.Code, rec.Body.String())
	}
	if !bytes.Equal(rec.Body.Bytes(), linuxBin) {
		t.Fatalf("linux/amd64 body mismatch")
	}
	wantSum := sha256.Sum256(linuxBin)
	if got := rec.Header().Get("X-Dabula-SHA256"); got != hex.EncodeToString(wantSum[:]) {
		t.Fatalf("X-Dabula-SHA256 = %q, want %x", got, wantSum)
	}
	if got := rec.Header().Get("Content-Type"); got != "application/octet-stream" {
		t.Fatalf("Content-Type = %q", got)
	}
	if got := rec.Header().Get("X-Content-Type-Options"); got != "nosniff" {
		t.Fatalf("X-Content-Type-Options = %q", got)
	}
	if got := rec.Header().Get("Content-Disposition"); !strings.Contains(got, `filename="dabula"`) {
		t.Fatalf("Content-Disposition = %q", got)
	}

	// Serve darwin/arm64 from nested <os>/<arch>/dabula naming.
	rec = httptest.NewRecorder()
	mirror.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/bootstrap/bin/darwin/arm64", nil))
	if rec.Code != http.StatusOK || !bytes.Equal(rec.Body.Bytes(), darwinBin) {
		t.Fatalf("darwin/arm64 failed: code=%d", rec.Code)
	}

	// Serve windows/amd64 with dabula.exe disposition.
	rec = httptest.NewRecorder()
	mirror.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/bootstrap/bin/windows/amd64", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Header().Get("Content-Disposition"), `filename="dabula.exe"`) {
		t.Fatalf("windows/amd64 failed: code=%d disp=%q", rec.Code, rec.Header().Get("Content-Disposition"))
	}

	// Missing allowed target with no upstream -> 404.
	rec = httptest.NewRecorder()
	mirror.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/bootstrap/bin/linux/arm64", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("missing local target status = %d, want 404", rec.Code)
	}

	// SHA256SUMS contains all 3 present binaries.
	rec = httptest.NewRecorder()
	mirror.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/bootstrap/bin/SHA256SUMS", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("SHA256SUMS status = %d", rec.Code)
	}
	sumsBody := rec.Body.String()
	for _, wantName := range []string{"dabula-linux-amd64", "dabula-darwin-arm64", "dabula-windows-amd64.exe"} {
		if !strings.Contains(sumsBody, wantName) {
			t.Fatalf("SHA256SUMS missing %s:\n%s", wantName, sumsBody)
		}
	}

	// Reject disallowed OS/arch, traversal, extra slashes, null bytes.
	badPaths := []string{
		"/bootstrap/bin/freebsd/amd64",
		"/bootstrap/bin/linux/386",
		"/bootstrap/bin/../amd64",
		"/bootstrap/bin/linux/amd64/extra",
		"/bootstrap/bin/linux/amd64%00",
	}
	for _, p := range badPaths {
		req := httptest.NewRequest(http.MethodGet, "/bootstrap/bin/linux/amd64", nil)
		req.URL.Path = p
		if strings.Contains(p, "%00") {
			req.URL.Path = "/bootstrap/bin/linux/amd64\x00"
		}
		rec := httptest.NewRecorder()
		mirror.ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest && rec.Code != http.StatusNotFound {
			t.Fatalf("path %q status = %d, want 400 or 404", p, rec.Code)
		}
	}
}

func TestBinaryMirror_UpstreamHTTPSAndSHA256Verification(t *testing.T) {
	// Reject plain HTTP upstream unless AllowInsecureUpstreamForTest is true.
	if _, err := NewBinaryMirror(BinaryMirrorConfig{
		ReleasesDir:     t.TempDir(),
		UpstreamBaseURL: "http://releases.example.org/v0.4.0",
	}); err == nil {
		t.Fatal("expected error for non-HTTPS upstream without test flag")
	}

	payload := []byte("verified-linux-arm64-binary-content")
	sum := sha256.Sum256(payload)
	sumHex := hex.EncodeToString(sum[:])

	var upstreamHits atomic.Int32
	var serveCorrupt atomic.Bool

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamHits.Add(1)
		switch r.URL.Path {
		case "/SHA256SUMS":
			_, _ = w.Write([]byte(sumHex + "  dabula-linux-arm64\n"))
		case "/dabula-linux-arm64":
			if serveCorrupt.Load() {
				_, _ = w.Write([]byte("tampered-binary"))
				return
			}
			_, _ = w.Write(payload)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	relDir := t.TempDir()
	mirror, err := NewBinaryMirror(BinaryMirrorConfig{
		ReleasesDir:                  relDir,
		UpstreamBaseURL:              srv.URL,
		AllowInsecureUpstreamForTest: true,
	})
	if err != nil {
		t.Fatalf("NewBinaryMirror: %v", err)
	}

	// 1. Tampered binary must fail closed and NOT be cached.
	serveCorrupt.Store(true)
	rec := httptest.NewRecorder()
	mirror.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/bootstrap/bin/linux/arm64", nil))
	if rec.Code != http.StatusBadGateway {
		t.Fatalf("corrupt binary status = %d, want 502", rec.Code)
	}
	if _, err := os.Stat(filepath.Join(relDir, "dabula-linux-arm64")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("corrupt binary must not be cached, stat err=%v", err)
	}

	// 2. Valid binary passes SHA-256 verification and is atomically cached.
	serveCorrupt.Store(false)
	hitsBefore := upstreamHits.Load()
	var wg sync.WaitGroup
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r := httptest.NewRecorder()
			mirror.ServeHTTP(r, httptest.NewRequest(http.MethodGet, "/bootstrap/bin/linux/arm64", nil))
			if r.Code != http.StatusOK || !bytes.Equal(r.Body.Bytes(), payload) {
				t.Errorf("concurrent fetch failed: code=%d len=%d", r.Code, r.Body.Len())
			}
		}()
	}
	wg.Wait()

	// Singleflight/per-target lock should ensure upstream was only fetched once (SHA256SUMS + bin = 2 hits).
	if got := upstreamHits.Load() - hitsBefore; got != 2 {
		t.Fatalf("expected 2 upstream requests across concurrent callers, got %d", got)
	}

	// 3. Subsequent request hits local cache with 0 upstream requests.
	hitsBefore = upstreamHits.Load()
	rec = httptest.NewRecorder()
	mirror.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/bootstrap/bin/linux/arm64", nil))
	if rec.Code != http.StatusOK || upstreamHits.Load() != hitsBefore {
		t.Fatalf("expected cache hit with 0 upstream hits, got code=%d delta=%d", rec.Code, upstreamHits.Load()-hitsBefore)
	}

	// 4. HTTPS redirect validator rejects downgrade from HTTPS -> HTTP.
	strictMirror, err := NewBinaryMirror(BinaryMirrorConfig{
		ReleasesDir:     t.TempDir(),
		UpstreamBaseURL: "https://releases.example.org",
	})
	if err != nil {
		t.Fatalf("strict mirror: %v", err)
	}
	redirectReq := httptest.NewRequest(http.MethodGet, "http://127.0.0.1/downgrade", nil)
	if err := strictMirror.cfg.HTTPClient.CheckRedirect(redirectReq, []*http.Request{httptest.NewRequest(http.MethodGet, "https://releases.example.org", nil)}); err == nil {
		t.Fatal("expected HTTPS-only redirect validator to reject http:// redirect")
	}
}

func TestBinaryMirror_ColdCacheSHA256SUMSBeforeBinary(t *testing.T) {
	amd64Bin := []byte("cold-cache-linux-amd64-binary")
	amd64Sum := sha256.Sum256(amd64Bin)
	amd64Hex := hex.EncodeToString(amd64Sum[:])

	winBin := []byte("cold-cache-windows-amd64-binary")
	winSum := sha256.Sum256(winBin)
	winHex := hex.EncodeToString(winSum[:])

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/SHA256SUMS":
			_, _ = w.Write([]byte(amd64Hex + "  dabula-linux-amd64\n" + winHex + "  dabula-windows-amd64.exe\n"))
		case "/dabula-linux-amd64":
			_, _ = w.Write(amd64Bin)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	relDir := t.TempDir()
	// Pre-populate darwin/arm64 locally to confirm local takes precedence over upstream.
	localDarwin := []byte("local-darwin-arm64")
	localDarwinSum := sha256.Sum256(localDarwin)
	localDarwinHex := hex.EncodeToString(localDarwinSum[:])
	if err := os.WriteFile(filepath.Join(relDir, "dabula-darwin-arm64"), localDarwin, 0755); err != nil {
		t.Fatal(err)
	}

	mirror, err := NewBinaryMirror(BinaryMirrorConfig{
		ReleasesDir:                  relDir,
		UpstreamBaseURL:              srv.URL,
		AllowInsecureUpstreamForTest: true,
	})
	if err != nil {
		t.Fatalf("NewBinaryMirror: %v", err)
	}

	// Step 1: Cold-cache GET /bootstrap/bin/SHA256SUMS returns both local and upstream hashes.
	rec := httptest.NewRecorder()
	mirror.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/bootstrap/bin/SHA256SUMS", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("cold SHA256SUMS status = %d: %s", rec.Code, rec.Body.String())
	}
	sumsBody := rec.Body.String()
	if !strings.Contains(sumsBody, amd64Hex+"  dabula-linux-amd64") {
		t.Fatalf("cold SHA256SUMS missing linux/amd64:\n%s", sumsBody)
	}
	if !strings.Contains(sumsBody, winHex+"  dabula-windows-amd64.exe") {
		t.Fatalf("cold SHA256SUMS missing windows/amd64:\n%s", sumsBody)
	}
	if !strings.Contains(sumsBody, localDarwinHex+"  dabula-darwin-arm64") {
		t.Fatalf("cold SHA256SUMS missing local darwin/arm64:\n%s", sumsBody)
	}

	// Step 2: Subsequent GET /bootstrap/bin/linux/amd64 fetches, verifies, caches, and matches SHA256SUMS.
	rec = httptest.NewRecorder()
	mirror.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/bootstrap/bin/linux/amd64", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("cold linux/amd64 status = %d: %s", rec.Code, rec.Body.String())
	}
	if !bytes.Equal(rec.Body.Bytes(), amd64Bin) {
		t.Fatal("cold linux/amd64 body mismatch")
	}
	if got := rec.Header().Get("X-Dabula-SHA256"); got != amd64Hex {
		t.Fatalf("X-Dabula-SHA256 = %q, want %q", got, amd64Hex)
	}
}

func TestBootstrap_TokenLifecycleAndSecurity(t *testing.T) {
	store, priv := setupBootstrapTestStore(t)
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)

	mgr, err := NewBootstrapManager(BootstrapConfig{
		Store:           store,
		SigningKey:      priv,
		PublicBaseURL:   "https://cp.example.org:8443",
		DefaultTokenTTL: 30 * time.Minute,
		Now:             func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewBootstrapManager: %v", err)
	}

	// Reject unknown, offline, or revoked nodes.
	if _, err := mgr.CreateToken("does-not-exist", "linux", 0); err == nil {
		t.Fatal("expected error for unknown node")
	}
	if _, err := mgr.CreateToken("gw-eu-2", "linux", 0); err == nil {
		t.Fatal("expected error for offline node gw-eu-2")
	}
	if _, err := mgr.CreateToken("phone-revoked", "linux", 0); err == nil {
		t.Fatal("expected error for revoked node phone-revoked")
	}

	// Create valid token with clamped TTL (<1m -> 1m).
	created, err := mgr.CreateToken("desktop-01", "macos", 5*time.Second)
	if err != nil {
		t.Fatalf("CreateToken: %v", err)
	}
	if created.Token == "" || created.ID == "" {
		t.Fatalf("expected non-empty token and ID")
	}
	if created.ExpiresAt.Sub(created.CreatedAt) != minBootstrapTokenTTL {
		t.Fatalf("TTL = %v, want %v", created.ExpiresAt.Sub(created.CreatedAt), minBootstrapTokenTTL)
	}
	if !strings.Contains(created.Commands.Linux, created.Token) ||
		!strings.Contains(created.Commands.Windows, created.Token) ||
		!strings.Contains(created.Commands.Docker, created.Token) ||
		!strings.Contains(created.Commands.Android, "dabula://import") {
		t.Fatalf("commands missing expected payloads: %+v", created.Commands)
	}

	// ListTokens never exposes raw token secret.
	summaries := mgr.ListTokens()
	if len(summaries) != 1 || summaries[0].ID != created.ID {
		t.Fatalf("unexpected summaries: %+v", summaries)
	}
	rawJSON, _ := json.Marshal(summaries)
	if strings.Contains(string(rawJSON), created.Token) {
		t.Fatal("ListTokens JSON leaked raw secret token")
	}

	// RevokeToken removes token.
	if !mgr.RevokeToken(created.ID) {
		t.Fatal("expected RevokeToken to return true")
	}
	if mgr.RevokeToken(created.ID) {
		t.Fatal("expected second RevokeToken to return false")
	}
	if len(mgr.ListTokens()) != 0 {
		t.Fatal("expected 0 tokens after revoke")
	}

	// Expiry & PruneExpired.
	tok2, err := mgr.CreateToken("desktop-01", "linux", 2*time.Minute)
	if err != nil {
		t.Fatalf("CreateToken 2: %v", err)
	}
	now = now.Add(3 * time.Minute)
	if len(mgr.ListTokens()) != 0 {
		t.Fatal("expected expired token to be omitted from ListTokens")
	}
	if pruned := mgr.PruneExpired(); pruned != 1 {
		t.Fatalf("PruneExpired = %d, want 1", pruned)
	}
	_ = tok2
}

func TestBootstrap_AtomicOneTimeEnrollAndRace(t *testing.T) {
	store, priv := setupBootstrapTestStore(t)
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)

	var signerCalls atomic.Int32
	var failSigner atomic.Bool
	mgr, err := NewBootstrapManager(BootstrapConfig{
		Store:         store,
		SigningKey:    priv,
		PublicBaseURL: "https://cp.example.org",
		Now:           func() time.Time { return now },
		Signer: func(ctx context.Context, topo *Topology, node *NodeSpec, pubKeyPEM []byte) (string, string, string, error) {
			signerCalls.Add(1)
			if failSigner.Load() {
				return "", "", "", errors.New("transient CA error")
			}
			return "-----BEGIN NEBULA CERTIFICATE-----\nCERT\n-----END NEBULA CERTIFICATE-----\n",
				"-----BEGIN NEBULA CERTIFICATE-----\nCA\n-----END NEBULA CERTIFICATE-----\n",
				"-----BEGIN NEBULA CERTIFICATE-----\nISSUER\n-----END NEBULA CERTIFICATE-----\n",
				nil
		},
	})
	if err != nil {
		t.Fatalf("NewBootstrapManager: %v", err)
	}

	// 1. Concurrent Enroll race on a single one-time token: strictly 1 wins!
	created, err := mgr.CreateToken("desktop-01", "linux", 10*time.Minute)
	if err != nil {
		t.Fatalf("CreateToken: %v", err)
	}

	const workers = 12
	var wg sync.WaitGroup
	var okCount atomic.Int32
	var usedErrCount atomic.Int32
	var firstResp *EnrollResponse
	var respMu sync.Mutex

	startCh := make(chan struct{})
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-startCh
			resp, err := mgr.Enroll(context.Background(), EnrollRequest{
				Token:        created.Token,
				PublicKeyPEM: "-----BEGIN NEBULA X25519 PUBLIC KEY-----\nTEST\n-----END NEBULA X25519 PUBLIC KEY-----\n",
			})
			if err == nil {
				okCount.Add(1)
				respMu.Lock()
				firstResp = resp
				respMu.Unlock()
			} else if errors.Is(err, ErrTokenAlreadyUsed) {
				usedErrCount.Add(1)
			} else {
				t.Errorf("unexpected error: %v", err)
			}
		}()
	}
	close(startCh)
	wg.Wait()

	if okCount.Load() != 1 || usedErrCount.Load() != workers-1 {
		t.Fatalf("race result ok=%d alreadyUsed=%d", okCount.Load(), usedErrCount.Load())
	}
	if signerCalls.Load() != 1 {
		t.Fatalf("signer called %d times, want 1", signerCalls.Load())
	}
	if firstResp == nil || firstResp.NodeID != "desktop-01" || firstResp.VPNIP != "10.100.0.40" {
		t.Fatalf("unexpected enroll response: %+v", firstResp)
	}
	if firstResp.InitialBundle == nil {
		t.Fatal("expected non-nil InitialBundle")
	}
	pub, err := DecodePublicKey(firstResp.ControlPlanePublicKey)
	if err != nil {
		t.Fatalf("DecodePublicKey: %v", err)
	}
	if err := firstResp.InitialBundle.VerifyForNodeAt(pub, "example-mesh", "desktop-01", 0, now); err != nil {
		t.Fatalf("bundle verification failed: %v", err)
	}
	if strings.Contains(firstResp.InitialConfigYAML, "-----BEGIN NEBULA CERTIFICATE-----") {
		t.Fatal("InitialConfigYAML should reference file paths, not mixed inline PEMs")
	}
	for _, wantPath := range []string{"/etc/nebula/ca.crt", "/etc/nebula/node.crt", "/etc/nebula/node.key"} {
		if !strings.Contains(firstResp.InitialConfigYAML, wantPath) {
			t.Fatalf("InitialConfigYAML missing %s:\n%s", wantPath, firstResp.InitialConfigYAML)
		}
	}
	if !strings.Contains(firstResp.CertPEM, "-----BEGIN NEBULA CERTIFICATE-----") ||
		!strings.Contains(firstResp.CACertPEM, "-----BEGIN NEBULA CERTIFICATE-----") ||
		!strings.Contains(firstResp.IssuerCertPEM, "-----BEGIN NEBULA CERTIFICATE-----") {
		t.Fatal("EnrollResponse missing expected PEM fields")
	}

	// 2. Failed Signer MUST leave token burned (no retry reuse).
	tokFail, err := mgr.CreateToken("desktop-01", "linux", 10*time.Minute)
	if err != nil {
		t.Fatalf("CreateToken fail test: %v", err)
	}
	failSigner.Store(true)
	if _, err := mgr.Enroll(context.Background(), EnrollRequest{
		Token:        tokFail.Token,
		PublicKeyPEM: "-----BEGIN NEBULA X25519 PUBLIC KEY-----\nTEST\n-----END NEBULA X25519 PUBLIC KEY-----\n",
	}); err == nil {
		t.Fatal("expected error from failing signer")
	}
	failSigner.Store(false)
	if _, err := mgr.Enroll(context.Background(), EnrollRequest{
		Token:        tokFail.Token,
		PublicKeyPEM: "-----BEGIN NEBULA X25519 PUBLIC KEY-----\nTEST\n-----END NEBULA X25519 PUBLIC KEY-----\n",
	}); !errors.Is(err, ErrTokenAlreadyUsed) {
		t.Fatalf("expected ErrTokenAlreadyUsed after failed signer, got %v", err)
	}

	// 3. Oversized PublicKeyPEM (> 8 KiB) rejected.
	if _, err := mgr.Enroll(context.Background(), EnrollRequest{
		Token:        tokFail.Token,
		PublicKeyPEM: strings.Repeat("A", maxEnrollPublicKeyBytes+1),
	}); !errors.Is(err, ErrInvalidEnrollRequest) {
		t.Fatalf("expected ErrInvalidEnrollRequest for oversized public key, got %v", err)
	}
}

func TestBootstrap_DualContourHTTPAndScripts(t *testing.T) {
	store, priv := setupBootstrapTestStore(t)

	// Reject shell metacharacters and non-ASCII characters in PublicBaseURL.
	badURLs := []string{
		"https://cp.example.org;rm -rf /",
		"https://cp.example.org/$(whoami)",
		"https://cp.example.org/`id`",
		"https://cp.example.org/'test'",
		"https://cp.example.org/\u2018test\u2019",
		"https://cp.example.org/\u2028id",
		"ftp://cp.example.org",
		"https://user:pass@cp.example.org",
	}
	for _, u := range badURLs {
		if _, err := ValidatePublicBaseURL(u); err == nil {
			t.Fatalf("expected ValidatePublicBaseURL to reject %q", u)
		}
	}

	relDir := t.TempDir()
	mirror, err := NewBinaryMirror(BinaryMirrorConfig{ReleasesDir: relDir})
	if err != nil {
		t.Fatalf("NewBinaryMirror: %v", err)
	}

	// Test 503 when Signer is nil.
	mgrNoSigner, err := NewBootstrapManager(BootstrapConfig{
		Store:         store,
		SigningKey:    priv,
		Mirror:        mirror,
		PublicBaseURL: "https://cp.example.org:8443",
	})
	if err != nil {
		t.Fatalf("NewBootstrapManager: %v", err)
	}

	pubH := mgrNoSigner.BootstrapHandler()
	// Admin endpoints MUST NOT be exposed on public BootstrapHandler.
	for _, adminCall := range []struct{ method, path string }{
		{http.MethodPost, "/api/cp/bootstrap/token"},
		{http.MethodGet, "/api/cp/bootstrap/tokens"},
		{http.MethodDelete, "/api/cp/bootstrap/tokens/tok_123"},
	} {
		rec := httptest.NewRecorder()
		pubH.ServeHTTP(rec, httptest.NewRequest(adminCall.method, adminCall.path, nil))
		if rec.Code != http.StatusNotFound && rec.Code != http.StatusMethodNotAllowed {
			t.Fatalf("public contour exposed admin route %s %s with status %d", adminCall.method, adminCall.path, rec.Code)
		}
	}

	// /api/cp/enroll returns 503 when Signer is nil.
	rec := httptest.NewRecorder()
	pubH.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/cp/enroll", strings.NewReader(`{"token":"abc","public_key_pem":"key"}`)))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("enroll without signer status = %d, want 503", rec.Code)
	}

	// GET /bootstrap/install.sh passes sh -n.
	rec = httptest.NewRecorder()
	pubH.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/bootstrap/install.sh", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("install.sh status = %d", rec.Code)
	}
	shBody := rec.Body.String()
	if !strings.Contains(shBody, "https://cp.example.org:8443") || !strings.Contains(shBody, "dabula.service") {
		t.Fatalf("install.sh missing expected content")
	}
	shPath := filepath.Join(t.TempDir(), "install.sh")
	if err := os.WriteFile(shPath, []byte(shBody), 0700); err != nil {
		t.Fatalf("write install.sh: %v", err)
	}
	if out, err := exec.Command("sh", "-n", shPath).CombinedOutput(); err != nil {
		t.Fatalf("sh -n failed: %v\n%s", err, string(out))
	}

	// GET /bootstrap/install.ps1.
	rec = httptest.NewRecorder()
	pubH.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/bootstrap/install.ps1", nil))
	ps1Body := rec.Body.String()
	if rec.Code != http.StatusOK ||
		!strings.HasPrefix(ps1Body, "#Requires -RunAsAdministrator\n") ||
		!strings.Contains(ps1Body, "Get-FileHash") ||
		!strings.Contains(ps1Body, "icacls") ||
		!strings.Contains(ps1Body, "$LASTEXITCODE -ne 0") {
		t.Fatalf("install.ps1 missing hardening checks: code=%d", rec.Code)
	}

	// GET /bootstrap/docker-compose.yml sets ulimits core=0 and is valid YAML.
	rec = httptest.NewRecorder()
	pubH.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/bootstrap/docker-compose.yml", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("docker-compose.yml status = %d", rec.Code)
	}
	var composeDoc struct {
		Services map[string]struct {
			CapAdd      []string          `yaml:"cap_add"`
			NetworkMode string            `yaml:"network_mode"`
			Volumes     []string          `yaml:"volumes"`
			Environment map[string]string `yaml:"environment"`
			Ulimits     struct {
				Core struct {
					Soft int `yaml:"soft"`
					Hard int `yaml:"hard"`
				} `yaml:"core"`
			} `yaml:"ulimits"`
		} `yaml:"services"`
	}
	if err := yaml.Unmarshal(rec.Body.Bytes(), &composeDoc); err != nil {
		t.Fatalf("parse docker-compose.yml: %v", err)
	}
	svc, ok := composeDoc.Services["dabula"]
	if !ok {
		t.Fatal("missing dabula service in docker-compose.yml")
	}
	if svc.Ulimits.Core.Soft != 0 || svc.Ulimits.Core.Hard != 0 {
		t.Fatalf("expected ulimits.core soft=0 hard=0, got %+v", svc.Ulimits.Core)
	}
	// Verify explicit ulimits block presence (not zero-value default).
	if !strings.Contains(rec.Body.String(), "ulimits:") || !strings.Contains(rec.Body.String(), "DABULA_ENROLL_TOKEN") {
		t.Fatal("docker-compose.yml missing ulimits or DABULA_ENROLL_TOKEN")
	}

	// Admin mux routes: create, list (no raw token), revoke.
	adminMux := http.NewServeMux()
	mgrNoSigner.RegisterAdminRoutes(adminMux)

	rec = httptest.NewRecorder()
	adminMux.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/cp/bootstrap/token", strings.NewReader(`{"node_id":"desktop-01","platform":"linux","ttl":"15m"}`)))
	if rec.Code != http.StatusCreated {
		t.Fatalf("admin create token status = %d: %s", rec.Code, rec.Body.String())
	}
	if got := rec.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("Cache-Control = %q, want no-store", got)
	}
	var created CreatedBootstrapToken
	if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil {
		t.Fatalf("unmarshal created token: %v", err)
	}
	if created.Token == "" || created.ID == "" {
		t.Fatal("missing token or id in admin response")
	}

	rec = httptest.NewRecorder()
	adminMux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/cp/bootstrap/tokens", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("admin list tokens status = %d", rec.Code)
	}
	if strings.Contains(rec.Body.String(), created.Token) {
		t.Fatal("admin list tokens leaked raw token")
	}
	if !strings.Contains(rec.Body.String(), created.ID) {
		t.Fatal("admin list tokens missing token ID")
	}

	rec = httptest.NewRecorder()
	adminMux.ServeHTTP(rec, httptest.NewRequest(http.MethodDelete, "/api/cp/bootstrap/tokens/"+created.ID, nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("admin revoke token status = %d: %s", rec.Code, rec.Body.String())
	}

	rec = httptest.NewRecorder()
	adminMux.ServeHTTP(rec, httptest.NewRequest(http.MethodDelete, "/api/cp/bootstrap/tokens/"+created.ID, nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("admin second revoke status = %d, want 404", rec.Code)
	}
}

func TestBootstrap_PublicURLNoRawRandomLeakCheck(t *testing.T) {
	// Ensure 256-bit token entropy is >= 43 base64url chars.
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		t.Fatal(err)
	}
	store, _ := setupBootstrapTestStore(t)
	mgr, err := NewBootstrapManager(BootstrapConfig{
		Store:         store,
		PublicBaseURL: "https://cp.example.org",
	})
	if err != nil {
		t.Fatal(err)
	}
	tok, err := mgr.CreateToken("desktop-01", "linux", 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(tok.Token) < 43 {
		t.Fatalf("token too short: %d", len(tok.Token))
	}
}
