package controlplane

import (
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"go.yaml.in/yaml/v3"
)

var (
	// ErrRevConflict is returned by Store.SaveIfRev when the stored revision does not match expectedRev.
	ErrRevConflict = errors.New("topology revision conflict")
	// ErrValidation indicates topology schema or compiled config validation failed.
	ErrValidation = errors.New("topology validation failed")
)

const (
	topologyFileName = "topology.yaml"
	historyDirName   = "history"
)

// RevisionInfo describes one historical revision snapshot stored under history/.
type RevisionInfo struct {
	Rev     uint64    `json:"rev"`
	Path    string    `json:"path"`
	ModTime time.Time `json:"mod_time"`
	Size    int64     `json:"size"`
}

// StoreOption configures a Store instance.
type StoreOption func(*Store)

// WithValidator configures an optional ConfigValidator invoked over every active
// compiled node before Save or Rollback writes to disk.
func WithValidator(fn ConfigValidator) StoreOption {
	return func(s *Store) {
		s.validator = fn
	}
}

// WithCompileOptions configures base CompileOptions used when validating nodes on Save.
func WithCompileOptions(opts CompileOptions) StoreOption {
	return func(s *Store) {
		s.compileOpts = opts
	}
}

// Store manages atomic persistence and monotonic revision history for topology.yaml.
type Store struct {
	mu           sync.RWMutex
	dir          string
	topologyPath string
	historyDir   string
	validator    ConfigValidator
	compileOpts  CompileOptions
}

// NewStore creates a Store backed by dir/topology.yaml and dir/history/rev-NNNN.yaml.
// If path ends in .yaml/.yml (without a trailing separator) or refers to an existing
// non-directory file, it uses filepath.Dir(path) as the store directory, path's basename
// as the topology file, and keeps history/ alongside it in filepath.Dir(path).
func NewStore(path string, opts ...StoreOption) *Store {
	dir, topologyPath := resolveStorePaths(path)
	s := &Store{
		dir:          dir,
		topologyPath: topologyPath,
		historyDir:   filepath.Join(dir, historyDirName),
	}
	for _, opt := range opts {
		if opt != nil {
			opt(s)
		}
	}
	return s
}

func resolveStorePaths(path string) (string, string) {
	if isTopologyFilePath(path) {
		clean := filepath.Clean(path)
		dir := filepath.Dir(clean)
		return dir, filepath.Join(dir, filepath.Base(clean))
	}
	return path, filepath.Join(path, topologyFileName)
}

func isTopologyFilePath(path string) bool {
	if path == "" || strings.HasSuffix(path, string(filepath.Separator)) || strings.HasSuffix(path, "/") {
		return false
	}
	if info, err := os.Stat(path); err == nil {
		return !info.IsDir()
	}
	ext := strings.ToLower(filepath.Ext(filepath.Clean(path)))
	return ext == ".yaml" || ext == ".yml"
}

// TopologyPath returns the absolute or configured path to topology.yaml.
func (s *Store) TopologyPath() string {
	return s.topologyPath
}

// HistoryDir returns the path to the revision history directory.
func (s *Store) HistoryDir() string {
	return s.historyDir
}

// ParseTopology parses raw YAML bytes into a Topology without mutating disk state.
func ParseTopology(data []byte) (*Topology, error) {
	var topo Topology
	if err := yaml.Unmarshal(data, &topo); err != nil {
		return nil, fmt.Errorf("parse topology YAML: %w", err)
	}
	return &topo, nil
}

// Load reads, parses, and validates topology.yaml from disk.
func (s *Store) Load() (*Topology, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.loadFileLocked(s.topologyPath)
}

// LoadWithRaw reads, parses, and validates topology.yaml along with its exact raw bytes
// under a single read lock so callers receive a consistent snapshot.
func (s *Store) LoadWithRaw() (*Topology, []byte, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	data, err := os.ReadFile(s.topologyPath)
	if err != nil {
		return nil, nil, fmt.Errorf("read %s: %w", s.topologyPath, err)
	}
	topo, err := ParseTopology(data)
	if err != nil {
		return nil, nil, fmt.Errorf("parse %s: %w", s.topologyPath, err)
	}
	if err := topo.Validate(); err != nil {
		return nil, nil, fmt.Errorf("validate %s: %w", s.topologyPath, err)
	}
	return topo, data, nil
}

// Save validates topo, assigns a strictly monotonic revision, optionally validates
// every active node via the configured ConfigValidator, writes an atomic snapshot
// into history/rev-NNNN.yaml, and atomically replaces topology.yaml.
func (s *Store) Save(topo *Topology) (uint64, error) {
	return s.SaveIfRev(topo, nil)
}

// SaveIfRev atomically verifies expectedRev (when non-nil) against the current max
// revision under the store write lock before validating and persisting topo.
func (s *Store) SaveIfRev(topo *Topology, expectedRev *uint64) (uint64, error) {
	if topo == nil {
		return 0, fmt.Errorf("%w: topology is nil", ErrValidation)
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	oldRev, err := s.currentMaxRevLocked()
	if err != nil {
		return 0, err
	}
	if expectedRev != nil && *expectedRev != oldRev {
		return oldRev, fmt.Errorf("%w: expected rev %d, current is %d", ErrRevConflict, *expectedRev, oldRev)
	}

	return s.saveLockedWithOldRev(topo, oldRev)
}

// ListRevisions returns metadata for all historical revisions sorted ascending by Rev.
func (s *Store) ListRevisions() ([]RevisionInfo, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.listRevisionsLocked()
}

// LoadRevision loads and parses a specific historical revision snapshot.
func (s *Store) LoadRevision(rev uint64) (*Topology, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.loadRevisionLocked(rev)
}

// Rollback loads historical revision targetRev and saves its contents as a NEW
// strictly monotonic revision (currentRev + 1) so clients never observe a downgrade.
func (s *Store) Rollback(targetRev uint64) (*Topology, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	target, err := s.loadRevisionLocked(targetRev)
	if err != nil {
		return nil, fmt.Errorf("load rollback target rev %d: %w", targetRev, err)
	}
	// Force Save to assign currentRev + 1 rather than keeping the older rev number.
	target.Rev = 0
	if _, err := s.saveLocked(target); err != nil {
		return nil, fmt.Errorf("save rollback from rev %d: %w", targetRev, err)
	}
	return target, nil
}

func (s *Store) saveLocked(topo *Topology) (uint64, error) {
	oldRev, err := s.currentMaxRevLocked()
	if err != nil {
		return 0, err
	}
	return s.saveLockedWithOldRev(topo, oldRev)
}

func (s *Store) saveLockedWithOldRev(topo *Topology, oldRev uint64) (uint64, error) {
	var nextRev uint64
	if topo.Rev > oldRev {
		nextRev = topo.Rev
	} else {
		if oldRev == math.MaxUint64 {
			return 0, errors.New("topology revision overflow")
		}
		nextRev = oldRev + 1
	}

	// Copy top-level struct with candidate rev so failed validation does not mutate caller's rev.
	candidate := *topo
	candidate.Rev = nextRev

	if err := candidate.Validate(); err != nil {
		return 0, fmt.Errorf("%w: %v", ErrValidation, err)
	}

	if s.validator != nil {
		co := s.compileOpts
		co.Validator = s.validator
		if _, err := CompileAll(&candidate, co); err != nil {
			return 0, fmt.Errorf("%w: compiled node configs: %v", ErrValidation, err)
		}
	}

	data, err := yaml.Marshal(&candidate)
	if err != nil {
		return 0, fmt.Errorf("marshal topology YAML: %w", err)
	}

	if err := os.MkdirAll(s.historyDir, 0700); err != nil {
		return 0, fmt.Errorf("create history directory: %w", err)
	}

	histPath := filepath.Join(s.historyDir, formatRevisionFileName(nextRev))
	if err := atomicWriteFile(histPath, data, 0600); err != nil {
		return 0, fmt.Errorf("write revision snapshot %s: %w", histPath, err)
	}
	if err := atomicWriteFile(s.topologyPath, data, 0600); err != nil {
		_ = os.Remove(histPath)
		return 0, fmt.Errorf("write %s: %w", s.topologyPath, err)
	}

	topo.Rev = nextRev
	return nextRev, nil
}

func (s *Store) currentMaxRevLocked() (uint64, error) {
	var maxRev uint64

	if data, err := os.ReadFile(s.topologyPath); err == nil {
		var hdr struct {
			Rev uint64 `yaml:"rev"`
		}
		if err := yaml.Unmarshal(data, &hdr); err != nil {
			return 0, fmt.Errorf("parse existing %s: %w", s.topologyPath, err)
		}
		if hdr.Rev > maxRev {
			maxRev = hdr.Rev
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return 0, fmt.Errorf("read existing %s: %w", s.topologyPath, err)
	}

	revs, err := s.listRevisionsLocked()
	if err != nil {
		return 0, err
	}
	for _, r := range revs {
		if r.Rev > maxRev {
			maxRev = r.Rev
		}
	}
	return maxRev, nil
}

func (s *Store) listRevisionsLocked() ([]RevisionInfo, error) {
	entries, err := os.ReadDir(s.historyDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("read history dir %s: %w", s.historyDir, err)
	}
	out := make([]RevisionInfo, 0, len(entries))
	for _, ent := range entries {
		if ent.IsDir() {
			continue
		}
		rev, ok := parseRevisionFileName(ent.Name())
		if !ok {
			continue
		}
		info, err := ent.Info()
		if err != nil {
			return nil, fmt.Errorf("stat revision %s: %w", ent.Name(), err)
		}
		out = append(out, RevisionInfo{
			Rev:     rev,
			Path:    filepath.Join(s.historyDir, ent.Name()),
			ModTime: info.ModTime(),
			Size:    info.Size(),
		})
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].Rev < out[j].Rev
	})
	return out, nil
}

func (s *Store) loadRevisionLocked(rev uint64) (*Topology, error) {
	path := filepath.Join(s.historyDir, formatRevisionFileName(rev))
	if _, err := os.Stat(path); err == nil {
		return s.loadFileLocked(path)
	}
	// Fallback scan in case a revision file uses different zero-padding width.
	revs, err := s.listRevisionsLocked()
	if err != nil {
		return nil, err
	}
	for _, info := range revs {
		if info.Rev == rev {
			return s.loadFileLocked(info.Path)
		}
	}
	return nil, fmt.Errorf("revision %d: %w", rev, os.ErrNotExist)
}

func (s *Store) loadFileLocked(path string) (*Topology, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	topo, err := ParseTopology(data)
	if err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	if err := topo.Validate(); err != nil {
		return nil, fmt.Errorf("validate %s: %w", path, err)
	}
	return topo, nil
}

func formatRevisionFileName(rev uint64) string {
	return fmt.Sprintf("rev-%04d.yaml", rev)
}

func parseRevisionFileName(name string) (uint64, bool) {
	if !strings.HasPrefix(name, "rev-") || !strings.HasSuffix(name, ".yaml") {
		return 0, false
	}
	numStr := strings.TrimSuffix(strings.TrimPrefix(name, "rev-"), ".yaml")
	if numStr == "" {
		return 0, false
	}
	v, err := strconv.ParseUint(numStr, 10, 64)
	if err != nil {
		return 0, false
	}
	return v, true
}

// atomicWriteFile writes data to a unique temp file in the target directory,
// sets permissions, fsyncs the file, atomically renames it onto path, and fsyncs
// the parent directory.
func atomicWriteFile(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return fmt.Errorf("mkdir %s: %w", dir, err)
	}
	f, err := os.CreateTemp(dir, ".dabula-*.tmp")
	if err != nil {
		return fmt.Errorf("create temp file in %s: %w", dir, err)
	}
	tmpPath := f.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if err := f.Chmod(perm); err != nil {
		_ = f.Close()
		return fmt.Errorf("chmod temp file %s: %w", tmpPath, err)
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return fmt.Errorf("write temp file %s: %w", tmpPath, err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return fmt.Errorf("sync temp file %s: %w", tmpPath, err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("close temp file %s: %w", tmpPath, err)
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return fmt.Errorf("rename %s -> %s: %w", tmpPath, path, err)
	}
	cleanup = false

	if err := syncDir(dir); err != nil {
		return fmt.Errorf("sync dir %s: %w", dir, err)
	}
	return nil
}
