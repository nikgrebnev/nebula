package controlplane

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const (
	defaultMaxBinaryBytes     int64 = 128 << 20
	maxUpstreamSHA256SumsSize int64 = 1 << 20
	binaryMirrorPrefix              = "/bootstrap/bin/"
)

var allowedMirrorTargets = []struct {
	os   string
	arch string
	ext  string
}{
	{os: "linux", arch: "amd64", ext: ""},
	{os: "linux", arch: "arm64", ext: ""},
	{os: "darwin", arch: "amd64", ext: ""},
	{os: "darwin", arch: "arm64", ext: ""},
	{os: "windows", arch: "amd64", ext: ".exe"},
}

// BinaryMirrorConfig configures the local-first binary mirror and SHA-256 verified cache.
type BinaryMirrorConfig struct {
	ReleasesDir                  string
	UpstreamBaseURL              string
	Version                      string
	HTTPClient                   *http.Client
	MaxBinaryBytes               int64
	AllowInsecureUpstreamForTest bool
}

// BinaryMirror serves release binaries from a local directory and optionally
// fetches, SHA-256 verifies, and caches missing targets from an HTTPS upstream.
type BinaryMirror struct {
	cfg             BinaryMirrorConfig
	upstreamBaseURL string

	mu          sync.Mutex
	targetLocks map[string]*sync.Mutex
}

// NewBinaryMirror creates a BinaryMirror with strict target allowlisting and
// HTTPS-only upstream enforcement (unless AllowInsecureUpstreamForTest is set).
func NewBinaryMirror(cfg BinaryMirrorConfig) (*BinaryMirror, error) {
	if cfg.MaxBinaryBytes <= 0 {
		cfg.MaxBinaryBytes = defaultMaxBinaryBytes
	}
	var upstream string
	if raw := strings.TrimSpace(cfg.UpstreamBaseURL); raw != "" {
		validated, err := validateMirrorUpstreamURL(raw, cfg.AllowInsecureUpstreamForTest)
		if err != nil {
			return nil, err
		}
		upstream = validated
	}
	client := cloneMirrorHTTPClient(cfg.HTTPClient, cfg.AllowInsecureUpstreamForTest)
	cfg.HTTPClient = client

	return &BinaryMirror{
		cfg:             cfg,
		upstreamBaseURL: upstream,
		targetLocks:     make(map[string]*sync.Mutex),
	}, nil
}

func validateMirrorUpstreamURL(raw string, allowInsecure bool) (string, error) {
	if strings.ContainsAny(raw, "\r\n\x00 \t") {
		return "", errors.New("upstream base URL contains invalid whitespace or control characters")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", fmt.Errorf("invalid upstream base URL: %w", err)
	}
	scheme := strings.ToLower(u.Scheme)
	if allowInsecure {
		if scheme != "https" && scheme != "http" {
			return "", fmt.Errorf("invalid upstream URL scheme %q", u.Scheme)
		}
	} else if scheme != "https" {
		return "", fmt.Errorf("upstream base URL must use https scheme (got %q)", u.Scheme)
	}
	if u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return "", errors.New("upstream base URL must be a plain base URL without userinfo, query, or fragment")
	}
	return strings.TrimRight(u.String(), "/"), nil
}

func cloneMirrorHTTPClient(in *http.Client, allowInsecure bool) *http.Client {
	var out http.Client
	if in != nil {
		out = *in
	}
	if out.Timeout <= 0 {
		out.Timeout = 60 * time.Second
	}
	prevCheck := out.CheckRedirect
	out.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if len(via) >= 10 {
			return errors.New("too many redirects")
		}
		scheme := strings.ToLower(req.URL.Scheme)
		if !allowInsecure && scheme != "https" {
			return fmt.Errorf("refusing non-https redirect to %q", req.URL.Scheme)
		}
		if allowInsecure && scheme != "https" && scheme != "http" {
			return fmt.Errorf("refusing unsupported redirect scheme %q", req.URL.Scheme)
		}
		if prevCheck != nil {
			return prevCheck(req, via)
		}
		return nil
	}
	return &out
}

// ServeHTTP handles GET/HEAD /bootstrap/bin/SHA256SUMS and /bootstrap/bin/{os}/{arch}.
func (m *BinaryMirror) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !strings.HasPrefix(r.URL.Path, binaryMirrorPrefix) {
		http.NotFound(w, r)
		return
	}
	rel := strings.TrimPrefix(r.URL.Path, binaryMirrorPrefix)
	if rel == "SHA256SUMS" {
		m.serveSHA256SUMS(w, r)
		return
	}
	if hasUnsafePathSegment(rel) {
		http.Error(w, "invalid target path", http.StatusBadRequest)
		return
	}
	parts := strings.Split(rel, "/")
	if len(parts) != 2 {
		http.Error(w, "expected /bootstrap/bin/{os}/{arch}", http.StatusBadRequest)
		return
	}
	osName, archName := parts[0], parts[1]
	ext, ok := lookupAllowedMirrorTarget(osName, archName)
	if !ok {
		http.Error(w, "unsupported target os/arch", http.StatusBadRequest)
		return
	}
	m.serveBinary(w, r, osName, archName, ext)
}

func (m *BinaryMirror) serveSHA256SUMS(w http.ResponseWriter, r *http.Request) {
	localSums, err := m.readLocalSHA256SUMS()
	if err != nil {
		http.Error(w, "checksum list unavailable", http.StatusInternalServerError)
		return
	}

	resolved := make(map[string]string, len(allowedMirrorTargets))
	hasMissingLocal := false
	for _, t := range allowedMirrorTargets {
		p, found := m.findLocalBinary(t.os, t.arch, t.ext)
		if !found {
			hasMissingLocal = true
			continue
		}
		sum, err := hashFileSHA256(p)
		if err != nil {
			http.Error(w, "checksum list unavailable", http.StatusInternalServerError)
			return
		}
		if expected, hasExpected := lookupTargetHashInMap(localSums, t.os, t.arch, t.ext); hasExpected {
			if subtle.ConstantTimeCompare([]byte(sum), []byte(expected)) != 1 {
				http.Error(w, "checksum list unavailable", http.StatusInternalServerError)
				return
			}
		}
		resolved[canonicalBinaryFilename(t.os, t.arch, t.ext)] = sum
	}

	if hasMissingLocal && m.upstreamBaseURL != "" {
		sumsBody, err := m.fetchUpstreamBytes(r.Context(), m.upstreamBaseURL+"/SHA256SUMS", maxUpstreamSHA256SumsSize)
		if err != nil {
			http.Error(w, "checksum list unavailable", http.StatusBadGateway)
			return
		}
		upstreamSums, err := parseSHA256SUMS(string(sumsBody))
		if err != nil {
			http.Error(w, "checksum list unavailable", http.StatusBadGateway)
			return
		}
		for _, t := range allowedMirrorTargets {
			name := canonicalBinaryFilename(t.os, t.arch, t.ext)
			if _, ok := resolved[name]; ok {
				continue
			}
			if expected, ok := lookupTargetHashInMap(upstreamSums, t.os, t.arch, t.ext); ok {
				resolved[name] = expected
			}
		}
	}

	var out strings.Builder
	for _, t := range allowedMirrorTargets {
		name := canonicalBinaryFilename(t.os, t.arch, t.ext)
		sum, ok := resolved[name]
		if !ok {
			continue
		}
		out.WriteString(sum)
		out.WriteString("  ")
		out.WriteString(name)
		out.WriteByte('\n')
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = io.WriteString(w, out.String())
	}
}

func (m *BinaryMirror) serveBinary(w http.ResponseWriter, r *http.Request, osName, archName, ext string) {
	localPath, sumHex, err := m.resolveTargetBinary(r.Context(), osName, archName, ext)
	if err != nil {
		if errors.Is(err, errMirrorNotFound) {
			http.NotFound(w, r)
			return
		}
		http.Error(w, "binary unavailable", http.StatusBadGateway)
		return
	}

	f, err := os.Open(localPath)
	if err != nil {
		http.Error(w, "failed to open cached binary", http.StatusInternalServerError)
		return
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil {
		http.Error(w, "failed to stat cached binary", http.StatusInternalServerError)
		return
	}

	downloadName := "dabula" + ext
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Dabula-SHA256", sumHex)
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", downloadName))
	http.ServeContent(w, r, downloadName, info.ModTime(), f)
}

var (
	errMirrorNotFound         = errors.New("binary not found in local releases directory")
	errMirrorChecksumMismatch = errors.New("upstream SHA-256 verification failed")
)

func (m *BinaryMirror) resolveTargetBinary(ctx context.Context, osName, archName, ext string) (string, string, error) {
	if localPath, found := m.findLocalBinary(osName, archName, ext); found {
		sum, err := m.verifyLocalBinary(localPath, osName, archName, ext)
		if err != nil {
			return "", "", err
		}
		return localPath, sum, nil
	}
	if m.upstreamBaseURL == "" {
		return "", "", errMirrorNotFound
	}

	lock := m.lockForTarget(osName, archName)
	lock.Lock()
	defer lock.Unlock()

	if localPath, found := m.findLocalBinary(osName, archName, ext); found {
		sum, err := m.verifyLocalBinary(localPath, osName, archName, ext)
		if err != nil {
			return "", "", err
		}
		return localPath, sum, nil
	}
	return m.fetchVerifyAndCache(ctx, osName, archName, ext)
}

func (m *BinaryMirror) verifyLocalBinary(localPath, osName, archName, ext string) (string, error) {
	sum, err := hashFileSHA256(localPath)
	if err != nil {
		return "", fmt.Errorf("hash local binary: %w", err)
	}
	localSums, err := m.readLocalSHA256SUMS()
	if err != nil {
		return "", err
	}
	if expected, ok := lookupTargetHashInMap(localSums, osName, archName, ext); ok {
		if subtle.ConstantTimeCompare([]byte(sum), []byte(expected)) != 1 {
			return "", fmt.Errorf("%w: local binary does not match SHA256SUMS", errMirrorChecksumMismatch)
		}
	}
	return sum, nil
}

func (m *BinaryMirror) fetchVerifyAndCache(ctx context.Context, osName, archName, ext string) (string, string, error) {
	if strings.TrimSpace(m.cfg.ReleasesDir) == "" {
		return "", "", errors.New("releases directory is not configured for caching")
	}

	sumsBody, err := m.fetchUpstreamBytes(ctx, m.upstreamBaseURL+"/SHA256SUMS", maxUpstreamSHA256SumsSize)
	if err != nil {
		return "", "", fmt.Errorf("fetch upstream SHA256SUMS: %w", err)
	}
	sumsMap, err := parseSHA256SUMS(string(sumsBody))
	if err != nil {
		return "", "", fmt.Errorf("parse upstream SHA256SUMS: %w", err)
	}
	expectedHex, ok := lookupTargetHashInMap(sumsMap, osName, archName, ext)
	if !ok {
		return "", "", fmt.Errorf("%w: missing SHA256SUMS entry for %s/%s", errMirrorChecksumMismatch, osName, archName)
	}

	binURL := m.upstreamBaseURL + "/" + canonicalBinaryFilename(osName, archName, ext)
	if relName, foundName := lookupTargetFilenameInMap(sumsMap, osName, archName, ext); foundName && !hasUnsafePathSegment(relName) {
		binURL = m.upstreamBaseURL + "/" + strings.TrimLeft(relName, "./")
	}

	binData, err := m.fetchUpstreamBytes(ctx, binURL, m.cfg.MaxBinaryBytes)
	if err != nil {
		return "", "", fmt.Errorf("fetch upstream binary: %w", err)
	}

	actualSum := sha256.Sum256(binData)
	actualHex := hex.EncodeToString(actualSum[:])
	if subtle.ConstantTimeCompare([]byte(actualHex), []byte(expectedHex)) != 1 {
		return "", "", fmt.Errorf("%w: expected %s, got %s", errMirrorChecksumMismatch, expectedHex, actualHex)
	}

	destPath := filepath.Join(m.cfg.ReleasesDir, canonicalBinaryFilename(osName, archName, ext))
	if err := atomicWriteFile(destPath, binData, 0755); err != nil {
		return "", "", fmt.Errorf("cache verified binary: %w", err)
	}
	return destPath, actualHex, nil
}

func (m *BinaryMirror) fetchUpstreamBytes(ctx context.Context, rawURL string, maxBytes int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	resp, err := m.cfg.HTTPClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("unexpected HTTP status %d from %s", resp.StatusCode, rawURL)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("upstream response exceeds max allowed bytes (%d)", maxBytes)
	}
	return data, nil
}

func (m *BinaryMirror) findLocalBinary(osName, archName, ext string) (string, bool) {
	dir := strings.TrimSpace(m.cfg.ReleasesDir)
	if dir == "" {
		return "", false
	}
	candidates := []string{
		filepath.Join(dir, canonicalBinaryFilename(osName, archName, ext)),
		filepath.Join(dir, osName, archName, "dabula"+ext),
		filepath.Join(dir, osName+"-"+archName, "dabula"+ext),
	}
	for _, p := range candidates {
		info, err := os.Stat(p)
		if err == nil && !info.IsDir() {
			return p, true
		}
	}
	return "", false
}

func (m *BinaryMirror) readLocalSHA256SUMS() (map[string]string, error) {
	dir := strings.TrimSpace(m.cfg.ReleasesDir)
	if dir == "" {
		return nil, nil
	}
	raw, err := os.ReadFile(filepath.Join(dir, "SHA256SUMS"))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	return parseSHA256SUMS(string(raw))
}

func (m *BinaryMirror) lockForTarget(osName, archName string) *sync.Mutex {
	key := osName + "/" + archName
	m.mu.Lock()
	defer m.mu.Unlock()
	if lk, ok := m.targetLocks[key]; ok {
		return lk
	}
	lk := &sync.Mutex{}
	m.targetLocks[key] = lk
	return lk
}

func lookupAllowedMirrorTarget(osName, archName string) (string, bool) {
	for _, t := range allowedMirrorTargets {
		if t.os == osName && t.arch == archName {
			return t.ext, true
		}
	}
	return "", false
}

func canonicalBinaryFilename(osName, archName, ext string) string {
	return "dabula-" + osName + "-" + archName + ext
}

func targetCandidateNames(osName, archName, ext string) []string {
	return []string{
		canonicalBinaryFilename(osName, archName, ext),
		path.Join(osName, archName, "dabula"+ext),
		path.Join(osName+"-"+archName, "dabula"+ext),
	}
}

func lookupTargetHashInMap(sums map[string]string, osName, archName, ext string) (string, bool) {
	if len(sums) == 0 {
		return "", false
	}
	for _, name := range targetCandidateNames(osName, archName, ext) {
		if h, ok := sums[name]; ok {
			return h, true
		}
	}
	return "", false
}

func lookupTargetFilenameInMap(sums map[string]string, osName, archName, ext string) (string, bool) {
	if len(sums) == 0 {
		return "", false
	}
	for _, name := range targetCandidateNames(osName, archName, ext) {
		if _, ok := sums[name]; ok {
			return name, true
		}
	}
	return "", false
}

func parseSHA256SUMS(raw string) (map[string]string, error) {
	out := make(map[string]string)
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			return nil, fmt.Errorf("malformed SHA256SUMS line %q", line)
		}
		sumHex := strings.ToLower(fields[0])
		if !isValidSHA256Hex(sumHex) {
			return nil, fmt.Errorf("invalid SHA-256 hex %q", fields[0])
		}
		name := strings.TrimPrefix(fields[1], "*")
		name = strings.TrimPrefix(name, "./")
		name = filepath.ToSlash(name)
		if hasUnsafePathSegment(name) {
			return nil, fmt.Errorf("unsafe filename %q in SHA256SUMS", fields[1])
		}
		out[name] = sumHex
	}
	return out, nil
}

func isValidSHA256Hex(s string) bool {
	if len(s) != 64 {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

func hasUnsafePathSegment(s string) bool {
	if s == "" || strings.ContainsRune(s, '\x00') || strings.Contains(s, "\\") {
		return true
	}
	if strings.ContainsAny(s, "\r\n \t") {
		return true
	}
	for _, seg := range strings.Split(s, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return true
		}
	}
	return false
}

func hashFileSHA256(p string) (string, error) {
	f, err := os.Open(p)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
