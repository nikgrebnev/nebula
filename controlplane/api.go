package controlplane

import (
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"go.yaml.in/yaml/v3"
)

const (
	maxBinaryVersionBytes  = 128
	maxRollbackReasonBytes = 1024
)

// NodeStatusReport holds live telemetry reported by a mesh node via sync endpoints.
type NodeStatusReport struct {
	NodeID         string    `json:"node_id"`
	Rev            uint64    `json:"rev"`
	BinaryVersion  string    `json:"binary_version,omitempty"`
	CertNotAfter   time.Time `json:"cert_not_after,omitzero"`
	LastSeen       time.Time `json:"last_seen"`
	LastAckAt      time.Time `json:"last_ack_at,omitzero"`
	RollbackReason string    `json:"rollback_reason,omitempty"`
	ForceRotate    bool      `json:"force_rotate"`
}

// IsOnline reports whether the node was seen within the online freshness window.
func (r NodeStatusReport) IsOnline(now time.Time) bool {
	if r.LastSeen.IsZero() {
		return false
	}
	return now.Sub(r.LastSeen) < fleetOnlineWindow
}

type fleetEntry struct {
	report                      NodeStatusReport
	forceRotateBaseline         time.Time
	forceRotateBaselineObserved bool
}

// FleetNodeStatus merges declarative Topology node metadata with live NodeStatusReport telemetry.
type FleetNodeStatus struct {
	NodeID         string    `json:"node_id"`
	Name           string    `json:"name"`
	VPNIP          string    `json:"vpn_ip"`
	Role           string    `json:"role,omitempty"`
	DC             string    `json:"dc,omitempty"`
	Active         bool      `json:"active"`
	Offline        bool      `json:"offline"`
	Revoked        bool      `json:"revoked"`
	Online         bool      `json:"online"`
	Rev            uint64    `json:"rev"`
	TargetRev      uint64    `json:"target_rev"`
	BinaryVersion  string    `json:"binary_version,omitempty"`
	CertNotAfter   time.Time `json:"cert_not_after,omitzero"`
	LastSeen       time.Time `json:"last_seen,omitzero"`
	LastAckAt      time.Time `json:"last_ack_at,omitzero"`
	RollbackReason string    `json:"rollback_reason,omitempty"`
	ForceRotate    bool      `json:"force_rotate"`
}

type topologySubmitRequest struct {
	RawYAML     string    `json:"raw_yaml,omitempty"`
	Topology    *Topology `json:"topology,omitempty"`
	ExpectedRev *uint64   `json:"expected_rev,omitempty"`
}

// SyncAckRequest is sent by mesh nodes after applying (or rolling back) a SignedConfigBundle.
type SyncAckRequest struct {
	NodeID         string    `json:"node_id"`
	Rev            uint64    `json:"rev"`
	BinaryVersion  string    `json:"binary_version,omitempty"`
	CertNotAfter   time.Time `json:"cert_not_after,omitzero"`
	RollbackReason string    `json:"rollback_reason,omitempty"`
}

func (s *Server) handleGetTopology(w http.ResponseWriter, r *http.Request) {
	topo, rawBytes, err := s.store.LoadWithRaw()
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			writeJSONError(w, http.StatusNotFound, "topology not initialized")
			return
		}
		writeJSONError(w, http.StatusInternalServerError, fmt.Sprintf("load topology: %v", err))
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"rev":        topo.Rev,
		"topology":   topo,
		"raw_yaml":   string(rawBytes),
		"public_key": EncodePublicKey(s.pubKey),
	})
}

func (s *Server) handleValidateTopology(w http.ResponseWriter, r *http.Request) {
	var req topologySubmitRequest
	if status, err := decodeJSONBounded(w, r, maxTopologyBodyBytes, &req); err != nil {
		writeJSONError(w, status, err.Error())
		return
	}

	candidate, err := parseSubmittedTopology(&req)
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{
			"valid":          false,
			"errors":         []string{err.Error()},
			"affected_nodes": []string{},
		})
		return
	}

	if err := candidate.Validate(); err != nil {
		writeJSON(w, http.StatusOK, map[string]any{
			"valid":          false,
			"errors":         []string{err.Error()},
			"affected_nodes": []string{},
		})
		return
	}

	var currentTopo *Topology
	if loaded, err := s.store.Load(); err == nil {
		currentTopo = loaded
	} else if !errors.Is(err, os.ErrNotExist) {
		writeJSONError(w, http.StatusInternalServerError, fmt.Sprintf("load current topology: %v", err))
		return
	}

	diffCand := *candidate
	diffCand.Rev = previewNextRev(currentTopo, 0)

	co := s.compileOpts
	co.SigningKey = nil
	co.Validator = s.validator

	diff, err := DiffTopologies(currentTopo, &diffCand, co)
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{
			"valid":          false,
			"errors":         []string{err.Error()},
			"affected_nodes": []string{},
		})
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"valid":          true,
		"errors":         []string{},
		"diff":           diff,
		"affected_nodes": diff.AffectedNodes,
		"topology":       candidate,
	})
}

func (s *Server) handlePutTopology(w http.ResponseWriter, r *http.Request) {
	var req topologySubmitRequest
	if status, err := decodeJSONBounded(w, r, maxTopologyBodyBytes, &req); err != nil {
		writeJSONError(w, status, err.Error())
		return
	}

	candidate, err := parseSubmittedTopology(&req)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}

	s.topoMu.Lock()
	defer s.topoMu.Unlock()

	var currentTopo *Topology
	var currentRev uint64
	if loaded, err := s.store.Load(); err == nil {
		currentTopo = loaded
		currentRev = loaded.Rev
	} else if !errors.Is(err, os.ErrNotExist) {
		writeJSONError(w, http.StatusInternalServerError, fmt.Sprintf("load current topology: %v", err))
		return
	}

	if req.ExpectedRev != nil && *req.ExpectedRev != currentRev {
		writeJSON(w, http.StatusConflict, map[string]any{
			"error":       fmt.Sprintf("revision conflict: expected rev %d, current is %d", *req.ExpectedRev, currentRev),
			"current_rev": currentRev,
		})
		return
	}

	// Never let client-supplied rev jump or overflow the monotonic revision counter.
	candidate.Rev = 0

	if err := candidate.Validate(); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{
			"error":  err.Error(),
			"errors": []string{err.Error()},
		})
		return
	}

	diffCand := *candidate
	diffCand.Rev = previewNextRev(currentTopo, 0)

	co := s.compileOpts
	co.SigningKey = nil
	co.Validator = s.validator

	diff, err := DiffTopologies(currentTopo, &diffCand, co)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{
			"error":  err.Error(),
			"errors": []string{err.Error()},
		})
		return
	}

	savedRev, err := s.store.SaveIfRev(candidate, req.ExpectedRev)
	if err != nil {
		if errors.Is(err, ErrRevConflict) {
			writeJSON(w, http.StatusConflict, map[string]any{
				"error":       err.Error(),
				"current_rev": savedRev,
			})
			return
		}
		if errors.Is(err, ErrValidation) {
			writeJSON(w, http.StatusBadRequest, map[string]any{
				"error":  err.Error(),
				"errors": []string{err.Error()},
			})
			return
		}
		writeJSONError(w, http.StatusInternalServerError, fmt.Sprintf("save topology: %v", err))
		return
	}
	diff.ToRev = savedRev
	s.pruneFleet(candidate)

	writeJSON(w, http.StatusOK, map[string]any{
		"rev":            savedRev,
		"diff":           diff,
		"affected_nodes": diff.AffectedNodes,
	})
}

func (s *Server) handleListHistory(w http.ResponseWriter, r *http.Request) {
	revs, err := s.store.ListRevisions()
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, fmt.Sprintf("list revisions: %v", err))
		return
	}
	if revs == nil {
		revs = []RevisionInfo{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"revisions": revs,
	})
}

func (s *Server) handleGetHistoryRevision(w http.ResponseWriter, r *http.Request) {
	rev, err := parseUintPathParam(r.PathValue("rev"))
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid revision number")
		return
	}

	topo, err := s.store.LoadRevision(rev)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			writeJSONError(w, http.StatusNotFound, fmt.Sprintf("revision %d not found", rev))
			return
		}
		writeJSONError(w, http.StatusInternalServerError, fmt.Sprintf("load revision %d: %v", rev, err))
		return
	}

	var rawYAML string
	if revs, err := s.store.ListRevisions(); err == nil {
		for _, info := range revs {
			if info.Rev == rev {
				if b, readErr := os.ReadFile(info.Path); readErr == nil {
					rawYAML = string(b)
				}
				break
			}
		}
	}
	if rawYAML == "" {
		if b, mErr := yaml.Marshal(topo); mErr == nil {
			rawYAML = string(b)
		}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"rev":      rev,
		"raw_yaml": rawYAML,
		"topology": topo,
	})
}

func (s *Server) handleRollback(w http.ResponseWriter, r *http.Request) {
	targetRev, err := parseUintPathParam(r.PathValue("rev"))
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid revision number")
		return
	}

	s.topoMu.Lock()
	defer s.topoMu.Unlock()

	var currentTopo *Topology
	if loaded, err := s.store.Load(); err == nil {
		currentTopo = loaded
	} else if !errors.Is(err, os.ErrNotExist) {
		writeJSONError(w, http.StatusInternalServerError, fmt.Sprintf("load current topology: %v", err))
		return
	}

	target, err := s.store.LoadRevision(targetRev)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			writeJSONError(w, http.StatusNotFound, fmt.Sprintf("revision %d not found", targetRev))
			return
		}
		writeJSONError(w, http.StatusInternalServerError, fmt.Sprintf("load revision %d: %v", targetRev, err))
		return
	}
	if err := target.Validate(); err != nil {
		writeJSONError(w, http.StatusBadRequest, fmt.Sprintf("rollback target rev %d invalid: %v", targetRev, err))
		return
	}

	valOpts := s.compileOpts
	valOpts.SigningKey = nil
	valOpts.Validator = s.validator
	if _, err := CompileAll(target, valOpts); err != nil {
		writeJSONError(w, http.StatusBadRequest, fmt.Sprintf("rollback target rev %d failed validation: %v", targetRev, err))
		return
	}

	rolled, err := s.store.Rollback(targetRev)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			writeJSONError(w, http.StatusNotFound, fmt.Sprintf("revision %d not found", targetRev))
			return
		}
		if errors.Is(err, ErrValidation) {
			writeJSONError(w, http.StatusBadRequest, fmt.Sprintf("rollback to rev %d: %v", targetRev, err))
			return
		}
		writeJSONError(w, http.StatusInternalServerError, fmt.Sprintf("rollback to rev %d: %v", targetRev, err))
		return
	}

	co := s.compileOpts
	co.SigningKey = nil
	co.Validator = nil
	diff, err := DiffTopologies(currentTopo, rolled, co)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, fmt.Sprintf("compute rollback diff: %v", err))
		return
	}
	s.pruneFleet(rolled)

	writeJSON(w, http.StatusOK, map[string]any{
		"rev":            rolled.Rev,
		"rolled_back_to": targetRev,
		"diff":           diff,
		"affected_nodes": diff.AffectedNodes,
	})
}

func (s *Server) handleCompileNode(w http.ResponseWriter, r *http.Request) {
	nodeID := strings.TrimSpace(r.PathValue("id"))
	if nodeID == "" {
		writeJSONError(w, http.StatusBadRequest, "node id is required")
		return
	}

	topo, err := s.store.Load()
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			writeJSONError(w, http.StatusNotFound, "topology not initialized")
			return
		}
		writeJSONError(w, http.StatusInternalServerError, fmt.Sprintf("load topology: %v", err))
		return
	}

	node, ok := topo.NodeByID(nodeID)
	if !ok {
		writeJSONError(w, http.StatusNotFound, fmt.Sprintf("node %q not found", nodeID))
		return
	}

	co := s.compileOpts
	if node.IsActive() {
		co.SigningKey = s.signingKey
	} else {
		co.SigningKey = nil
	}
	if co.IssuedAt.IsZero() {
		co.IssuedAt = s.now().UTC()
	}

	compiled, err := CompileNode(topo, nodeID, co)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, fmt.Sprintf("compile node %q: %v", nodeID, err))
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"node_id": compiled.NodeID,
		"rev":     compiled.Rev,
		"yaml":    compiled.NebulaYAML,
		"bundle":  compiled.Bundle,
		"meta":    compiled.Meta,
	})
}

func (s *Server) handleGetFleet(w http.ResponseWriter, r *http.Request) {
	topo, err := s.store.Load()
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			writeJSON(w, http.StatusOK, map[string]any{
				"rev":   uint64(0),
				"nodes": []FleetNodeStatus{},
			})
			return
		}
		writeJSONError(w, http.StatusInternalServerError, fmt.Sprintf("load topology: %v", err))
		return
	}

	now := s.now().UTC()
	s.fleetMu.RLock()
	reports := make(map[string]NodeStatusReport, len(s.fleet))
	for id, entry := range s.fleet {
		reports[id] = entry.report
	}
	s.fleetMu.RUnlock()

	nodes := make([]FleetNodeStatus, 0, len(topo.Nodes))
	for i := range topo.Nodes {
		n := &topo.Nodes[i]
		role := n.Role
		if role == "" {
			for _, profName := range n.ProfileNames() {
				if prof, ok := topo.Profiles[profName]; ok && prof.Role != "" {
					role = prof.Role
				}
			}
		}
		dc := n.DC
		if dc == "" {
			for _, profName := range n.ProfileNames() {
				if prof, ok := topo.Profiles[profName]; ok && prof.DC != "" {
					dc = prof.DC
				}
			}
		}

		item := FleetNodeStatus{
			NodeID:    n.ID,
			Name:      n.Name,
			VPNIP:     n.VPNIP,
			Role:      role,
			DC:        dc,
			Active:    n.IsActive(),
			Offline:   n.Offline,
			Revoked:   n.Revoked,
			TargetRev: topo.Rev,
		}
		if rep, ok := reports[n.ID]; ok {
			item.Online = rep.IsOnline(now)
			item.Rev = rep.Rev
			item.BinaryVersion = rep.BinaryVersion
			item.CertNotAfter = rep.CertNotAfter
			item.LastSeen = rep.LastSeen
			item.LastAckAt = rep.LastAckAt
			item.RollbackReason = rep.RollbackReason
			item.ForceRotate = rep.ForceRotate
		}
		nodes = append(nodes, item)
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"rev":   topo.Rev,
		"nodes": nodes,
	})
}

func (s *Server) handleForceRotate(w http.ResponseWriter, r *http.Request) {
	nodeID := strings.TrimSpace(r.PathValue("id"))
	if nodeID == "" {
		writeJSONError(w, http.StatusBadRequest, "node id is required")
		return
	}

	topo, err := s.store.Load()
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			writeJSONError(w, http.StatusNotFound, "topology not initialized")
			return
		}
		writeJSONError(w, http.StatusInternalServerError, fmt.Sprintf("load topology: %v", err))
		return
	}
	if _, ok := topo.NodeByID(nodeID); !ok {
		writeJSONError(w, http.StatusNotFound, fmt.Sprintf("node %q not found", nodeID))
		return
	}

	s.fleetMu.Lock()
	entry, ok := s.fleet[nodeID]
	if !ok {
		entry = &fleetEntry{
			report: NodeStatusReport{NodeID: nodeID},
		}
		s.fleet[nodeID] = entry
	}
	entry.report.ForceRotate = true
	entry.forceRotateBaseline = entry.report.CertNotAfter
	entry.forceRotateBaselineObserved = !entry.report.CertNotAfter.IsZero()
	s.fleetMu.Unlock()

	writeJSON(w, http.StatusOK, map[string]any{
		"ok":           true,
		"node_id":      nodeID,
		"force_rotate": true,
	})
}

func (s *Server) handleSyncBundle(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}

	nodeID := strings.TrimSpace(r.URL.Query().Get("node_id"))
	if nodeID == "" {
		writeJSONError(w, http.StatusBadRequest, "node_id query parameter is required")
		return
	}

	var currentRev uint64
	rawRev := strings.TrimSpace(r.URL.Query().Get("current_rev"))
	hasCurrentRev := rawRev != ""
	if hasCurrentRev {
		v, err := strconv.ParseUint(rawRev, 10, 64)
		if err != nil {
			writeJSONError(w, http.StatusBadRequest, "invalid current_rev")
			return
		}
		currentRev = v
	}

	topo, err := s.store.Load()
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			writeJSONError(w, http.StatusNotFound, "topology not initialized")
			return
		}
		writeJSONError(w, http.StatusInternalServerError, fmt.Sprintf("load topology: %v", err))
		return
	}

	node, ok := topo.NodeByID(nodeID)
	if !ok {
		writeJSONError(w, http.StatusNotFound, fmt.Sprintf("unknown node %q", nodeID))
		return
	}
	if !node.IsActive() {
		writeJSONError(w, http.StatusForbidden, fmt.Sprintf("node %q is offline or revoked", nodeID))
		return
	}
	if err := verifyMeshPeerIP(r, node); err != nil {
		writeJSONError(w, http.StatusForbidden, err.Error())
		return
	}

	now := s.now().UTC()
	s.fleetMu.Lock()
	entry, ok := s.fleet[nodeID]
	if !ok {
		entry = &fleetEntry{report: NodeStatusReport{NodeID: nodeID}}
		s.fleet[nodeID] = entry
	}
	entry.report.LastSeen = now
	s.fleetMu.Unlock()

	if hasCurrentRev && topo.Rev > 0 && currentRev >= topo.Rev {
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusNotModified)
		return
	}

	co := s.compileOpts
	co.SigningKey = s.signingKey
	if co.IssuedAt.IsZero() {
		co.IssuedAt = now
	}

	compiled, err := CompileNode(topo, nodeID, co)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, fmt.Sprintf("compile bundle for %q: %v", nodeID, err))
		return
	}

	writeJSON(w, http.StatusOK, compiled.Bundle)
}

func (s *Server) handleSyncAck(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}

	if origin := strings.TrimSpace(r.Header.Get("Origin")); origin != "" {
		gotTok := r.Header.Get(adminTokenHeader)
		if !originMatchesHost(origin, r.Host) || subtle.ConstantTimeCompare([]byte(gotTok), []byte(s.adminToken)) != 1 {
			writeJSONError(w, http.StatusForbidden, "forbidden: browser cross-origin sync ack rejected")
			return
		}
	}

	mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/json" {
		writeJSONError(w, http.StatusUnsupportedMediaType, "Content-Type must be application/json")
		return
	}

	var req SyncAckRequest
	if status, err := decodeJSONBounded(w, r, maxSmallBodyBytes, &req); err != nil {
		writeJSONError(w, status, err.Error())
		return
	}
	req.NodeID = strings.TrimSpace(req.NodeID)
	if req.NodeID == "" {
		writeJSONError(w, http.StatusBadRequest, "node_id is required")
		return
	}
	req.BinaryVersion = truncateUTF8(strings.TrimSpace(req.BinaryVersion), maxBinaryVersionBytes)
	req.RollbackReason = truncateUTF8(strings.TrimSpace(req.RollbackReason), maxRollbackReasonBytes)

	topo, err := s.store.Load()
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			writeJSONError(w, http.StatusNotFound, "topology not initialized")
			return
		}
		writeJSONError(w, http.StatusInternalServerError, fmt.Sprintf("load topology: %v", err))
		return
	}

	node, ok := topo.NodeByID(req.NodeID)
	if !ok {
		writeJSONError(w, http.StatusNotFound, fmt.Sprintf("unknown node %q", req.NodeID))
		return
	}
	if !node.IsActive() {
		writeJSONError(w, http.StatusForbidden, fmt.Sprintf("node %q is offline or revoked", req.NodeID))
		return
	}
	if err := verifyMeshPeerIP(r, node); err != nil {
		writeJSONError(w, http.StatusForbidden, err.Error())
		return
	}

	now := s.now().UTC()
	s.fleetMu.Lock()
	entry, ok := s.fleet[req.NodeID]
	if !ok {
		entry = &fleetEntry{report: NodeStatusReport{NodeID: req.NodeID}}
		s.fleet[req.NodeID] = entry
	}
	entry.report.Rev = req.Rev
	if req.BinaryVersion != "" {
		entry.report.BinaryVersion = req.BinaryVersion
	}
	if !req.CertNotAfter.IsZero() {
		entry.report.CertNotAfter = req.CertNotAfter.UTC()
	}
	entry.report.RollbackReason = req.RollbackReason
	entry.report.LastSeen = now
	entry.report.LastAckAt = now

	if entry.report.ForceRotate && !req.CertNotAfter.IsZero() {
		if !entry.forceRotateBaselineObserved {
			entry.forceRotateBaseline = req.CertNotAfter.UTC()
			entry.forceRotateBaselineObserved = true
		} else if req.CertNotAfter.After(entry.forceRotateBaseline) {
			entry.report.ForceRotate = false
			entry.forceRotateBaseline = time.Time{}
			entry.forceRotateBaselineObserved = false
		}
	}
	forceRotate := entry.report.ForceRotate
	s.fleetMu.Unlock()

	writeJSON(w, http.StatusOK, map[string]any{
		"ok":           true,
		"current_rev":  topo.Rev,
		"force_rotate": forceRotate,
	})
}

func (s *Server) handleSyncRenewKey(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if s.renewalSvc == nil {
		writeJSONError(w, http.StatusServiceUnavailable, "certificate renewal unavailable")
		return
	}
	dhPub, sig, err := s.renewalSvc.SignedDHPublicKey(s.signingKey)
	if err != nil {
		writeJSONError(w, http.StatusServiceUnavailable, "certificate renewal key unavailable")
		return
	}
	if r.Method == http.MethodHead {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusOK)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{
		"dh_public_key": base64.StdEncoding.EncodeToString(dhPub),
		"signature":     base64.StdEncoding.EncodeToString(sig),
	})
}

func (s *Server) handleSyncRenew(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}

	if origin := strings.TrimSpace(r.Header.Get("Origin")); origin != "" {
		gotTok := r.Header.Get(adminTokenHeader)
		if !originMatchesHost(origin, r.Host) || subtle.ConstantTimeCompare([]byte(gotTok), []byte(s.adminToken)) != 1 {
			writeJSONError(w, http.StatusForbidden, "forbidden: browser cross-origin renew rejected")
			return
		}
	}

	mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/json" {
		writeJSONError(w, http.StatusUnsupportedMediaType, "Content-Type must be application/json")
		return
	}

	if s.cfg.RenewalHandler != nil {
		s.cfg.RenewalHandler.ServeHTTP(w, r)
		return
	}

	if s.renewalSvc == nil {
		writeJSONError(w, http.StatusServiceUnavailable, "certificate renewal unavailable")
		return
	}

	var req RenewRequest
	if status, err := decodeJSONBounded(w, r, maxSmallBodyBytes, &req); err != nil {
		writeJSONError(w, status, "invalid renewal request")
		return
	}
	req.NodeID = strings.TrimSpace(req.NodeID)
	if req.NodeID == "" {
		writeJSONError(w, http.StatusBadRequest, "invalid renewal request")
		return
	}

	topo, err := s.store.Load()
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			writeJSONError(w, http.StatusNotFound, "node not found")
			return
		}
		writeJSONError(w, http.StatusInternalServerError, "certificate renewal failed")
		return
	}

	node, ok := topo.NodeByID(req.NodeID)
	if !ok {
		writeJSONError(w, http.StatusNotFound, "node not found")
		return
	}
	if !node.IsActive() {
		writeJSONError(w, http.StatusForbidden, "node revoked or offline")
		return
	}
	if err := verifyMeshPeerIP(r, node); err != nil {
		writeJSONError(w, http.StatusForbidden, "forbidden: peer IP does not match node VPN IP")
		return
	}

	resp, status, err := s.renewalSvc.RenewWithTopology(r.Context(), topo, node, req)
	if err != nil {
		code, msg := sanitizeRenewalHTTPError(status, err)
		writeJSONError(w, code, msg)
		return
	}

	now := s.now().UTC()
	s.fleetMu.Lock()
	entry, ok := s.fleet[node.ID]
	if !ok {
		entry = &fleetEntry{report: NodeStatusReport{NodeID: node.ID}}
		s.fleet[node.ID] = entry
	}
	entry.report.LastSeen = now
	s.fleetMu.Unlock()

	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) pruneFleet(topo *Topology) {
	if topo == nil {
		return
	}
	keep := make(map[string]struct{}, len(topo.Nodes))
	for i := range topo.Nodes {
		keep[topo.Nodes[i].ID] = struct{}{}
	}
	s.fleetMu.Lock()
	for id := range s.fleet {
		if _, ok := keep[id]; !ok {
			delete(s.fleet, id)
		}
	}
	s.fleetMu.Unlock()
}

func verifyMeshPeerIP(r *http.Request, node *NodeSpec) error {
	addr, ok := extractRemoteIP(r.RemoteAddr)
	if !ok {
		return errors.New("forbidden: unparseable peer address")
	}
	if addr.IsLoopback() {
		if r.Header.Get("X-Forwarded-For") != "" || r.Header.Get("X-Real-IP") != "" || r.Header.Get("Forwarded") != "" {
			return errors.New("forbidden: reverse-proxy headers rejected on mesh sync contour")
		}
		return nil
	}
	nodeIP, err := netip.ParseAddr(strings.TrimSpace(node.VPNIP))
	if err != nil || addr.Unmap() != nodeIP.Unmap() {
		return fmt.Errorf("forbidden: peer IP %s does not match node %q VPN IP", addr.String(), node.ID)
	}
	return nil
}

func truncateUTF8(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	for maxBytes > 0 && !utf8.RuneStart(s[maxBytes]) {
		maxBytes--
	}
	return s[:maxBytes]
}

func parseSubmittedTopology(req *topologySubmitRequest) (*Topology, error) {
	if req == nil {
		return nil, errors.New("request is empty")
	}
	if strings.TrimSpace(req.RawYAML) != "" {
		return ParseTopology([]byte(req.RawYAML))
	}
	if req.Topology != nil {
		return req.Topology, nil
	}
	return nil, errors.New("either raw_yaml or topology is required")
}

func previewNextRev(currentTopo *Topology, candidateRev uint64) uint64 {
	var oldRev uint64
	if currentTopo != nil {
		oldRev = currentTopo.Rev
	}
	if candidateRev > oldRev {
		return candidateRev
	}
	return oldRev + 1
}

func parseUintPathParam(raw string) (uint64, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return 0, errors.New("empty parameter")
	}
	return strconv.ParseUint(s, 10, 64)
}

func decodeJSONBounded(w http.ResponseWriter, r *http.Request, maxBytes int64, dst any) (int, error) {
	r.Body = http.MaxBytesReader(w, r.Body, maxBytes)
	dec := json.NewDecoder(r.Body)
	if err := dec.Decode(dst); err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			return http.StatusRequestEntityTooLarge, fmt.Errorf("request body exceeds %d bytes", maxBytes)
		}
		if errors.Is(err, io.EOF) {
			return http.StatusBadRequest, errors.New("request body is empty")
		}
		return http.StatusBadRequest, fmt.Errorf("invalid JSON body: %v", err)
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return http.StatusBadRequest, errors.New("unexpected trailing data after JSON body")
	}
	return http.StatusOK, nil
}
