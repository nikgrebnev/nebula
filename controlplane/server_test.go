package controlplane

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"go.yaml.in/yaml/v3"
)

func newTestServerWithTopo(t *testing.T, opts ...func(*ServerConfig)) (*Server, *Store, func(time.Duration)) {
	t.Helper()
	dir := t.TempDir()
	store := NewStore(dir)
	topo := makeRealisticTopology()
	if _, err := store.Save(topo); err != nil {
		t.Fatalf("seed store: %v", err)
	}

	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	var nowMu sync.Mutex
	cfg := ServerConfig{
		Store: store,
		Now: func() time.Time {
			nowMu.Lock()
			defer nowMu.Unlock()
			return now
		},
	}
	for _, fn := range opts {
		fn(&cfg)
	}
	srv, err := NewServer(cfg)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	advance := func(d time.Duration) {
		nowMu.Lock()
		now = now.Add(d)
		nowMu.Unlock()
	}
	return srv, store, advance
}

func doAdminReq(t *testing.T, h http.Handler, method, target, token string, body any) *httptest.ResponseRecorder {
	t.Helper()
	var rdr io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			t.Fatalf("marshal request body: %v", err)
		}
		rdr = bytes.NewReader(b)
	}
	req := httptest.NewRequest(method, target, rdr)
	if token != "" {
		req.Header.Set(adminTokenHeader, token)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	return rr
}

func TestServerSecurityAuthCSRFAndUI(t *testing.T) {
	var bootAdminCalled bool
	srv, _, _ := newTestServerWithTopo(t, func(cfg *ServerConfig) {
		cfg.AdminToken = "test-secret-admin-token"
		cfg.BootstrapAdminRoutes = func(mux *http.ServeMux) {
			mux.HandleFunc("POST /api/cp/bootstrap/tokens", func(w http.ResponseWriter, r *http.Request) {
				bootAdminCalled = true
				writeJSON(w, http.StatusOK, map[string]any{"created": true})
			})
		}
	})
	h := srv.AdminHandler()

	// All admin endpoints must reject missing/invalid token with 401.
	protected := []struct {
		method string
		path   string
	}{
		{http.MethodGet, "/api/cp/topology"},
		{http.MethodPost, "/api/cp/topology/validate"},
		{http.MethodPut, "/api/cp/topology"},
		{http.MethodGet, "/api/cp/history"},
		{http.MethodGet, "/api/cp/history/1"},
		{http.MethodPost, "/api/cp/rollback/1"},
		{http.MethodGet, "/api/cp/nodes/gw-eu-1/compile"},
		{http.MethodGet, "/api/cp/fleet"},
		{http.MethodPost, "/api/cp/nodes/gw-eu-1/force-rotate"},
		{http.MethodPost, "/api/cp/bootstrap/tokens"},
	}
	for _, ep := range protected {
		rr := doAdminReq(t, h, ep.method, ep.path, "", nil)
		if rr.Code != http.StatusUnauthorized {
			t.Fatalf("%s %s without token: got %d, want 401", ep.method, ep.path, rr.Code)
		}
		rrBad := doAdminReq(t, h, ep.method, ep.path, "wrong-token", nil)
		if rrBad.Code != http.StatusUnauthorized {
			t.Fatalf("%s %s with wrong token: got %d, want 401", ep.method, ep.path, rrBad.Code)
		}
	}

	// Custom BootstrapAdminRoutes works when authenticated.
	rrBoot := doAdminReq(t, h, http.MethodPost, "/api/cp/bootstrap/tokens", srv.AdminToken(), nil)
	if rrBoot.Code != http.StatusOK || !bootAdminCalled {
		t.Fatalf("authenticated bootstrap admin route failed: code=%d called=%v", rrBoot.Code, bootAdminCalled)
	}

	// CSRF Origin mismatch on non-GET/HEAD must return 403.
	reqCSRF := httptest.NewRequest(http.MethodPost, "/api/cp/nodes/gw-eu-1/force-rotate", nil)
	reqCSRF.Host = "127.0.0.1:4299"
	reqCSRF.Header.Set(adminTokenHeader, srv.AdminToken())
	reqCSRF.Header.Set("Origin", "https://evil.example.net")
	rrCSRF := httptest.NewRecorder()
	h.ServeHTTP(rrCSRF, reqCSRF)
	if rrCSRF.Code != http.StatusForbidden {
		t.Fatalf("Origin mismatch CSRF check: got %d, want 403", rrCSRF.Code)
	}

	// Matching Origin succeeds.
	reqSameOrigin := httptest.NewRequest(http.MethodPost, "/api/cp/nodes/gw-eu-1/force-rotate", nil)
	reqSameOrigin.Host = "127.0.0.1:4299"
	reqSameOrigin.Header.Set(adminTokenHeader, srv.AdminToken())
	reqSameOrigin.Header.Set("Origin", "http://127.0.0.1:4299")
	rrSameOrigin := httptest.NewRecorder()
	h.ServeHTTP(rrSameOrigin, reqSameOrigin)
	if rrSameOrigin.Code != http.StatusOK {
		t.Fatalf("matching Origin failed: got %d", rrSameOrigin.Code)
	}

	// UI GET / from loopback embeds token and sets strict CSP + security headers.
	reqLoop := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:4299/", nil)
	reqLoop.RemoteAddr = "127.0.0.1:51234"
	rrLoop := httptest.NewRecorder()
	h.ServeHTTP(rrLoop, reqLoop)
	if rrLoop.Code != http.StatusOK {
		t.Fatalf("GET / loopback status=%d", rrLoop.Code)
	}
	if csp := rrLoop.Header().Get("Content-Security-Policy"); csp != uiContentSecurityPol {
		t.Fatalf("unexpected CSP header: %q", csp)
	}
	if rrLoop.Header().Get("X-Content-Type-Options") != "nosniff" ||
		rrLoop.Header().Get("X-Frame-Options") != "DENY" ||
		rrLoop.Header().Get("Referrer-Policy") != "no-referrer" {
		t.Fatalf("missing security headers on GET /: %+v", rrLoop.Header())
	}
	wantMeta := fmt.Sprintf(`<meta name="dabula-admin-token" content="%s">`, srv.AdminToken())
	if !strings.Contains(rrLoop.Body.String(), wantMeta) {
		t.Fatalf("expected loopback UI response to embed admin token meta")
	}

	// UI GET / from non-loopback remote, non-loopback Host, or reverse-proxy headers must NOT embed admin token.
	for _, tc := range []struct {
		name       string
		host       string
		remoteAddr string
		extraHdr   map[string]string
	}{
		{"non-loopback remote", "127.0.0.1:4299", "10.100.0.5:51234", nil},
		{"non-loopback host", "10.100.0.1:4299", "127.0.0.1:51234", nil},
		{"x-forwarded-for proxy header", "127.0.0.1:4299", "127.0.0.1:51234", map[string]string{"X-Forwarded-For": "198.51.100.9"}},
		{"x-real-ip proxy header", "127.0.0.1:4299", "127.0.0.1:51234", map[string]string{"X-Real-IP": "198.51.100.9"}},
		{"forwarded proxy header", "127.0.0.1:4299", "127.0.0.1:51234", map[string]string{"Forwarded": "for=198.51.100.9"}},
	} {
		reqMesh := httptest.NewRequest(http.MethodGet, "http://"+tc.host+"/", nil)
		reqMesh.Host = tc.host
		reqMesh.RemoteAddr = tc.remoteAddr
		for k, v := range tc.extraHdr {
			reqMesh.Header.Set(k, v)
		}
		rrMesh := httptest.NewRecorder()
		h.ServeHTTP(rrMesh, reqMesh)
		if rrMesh.Code != http.StatusOK {
			t.Fatalf("%s status=%d", tc.name, rrMesh.Code)
		}
		if strings.Contains(rrMesh.Body.String(), srv.AdminToken()) {
			t.Fatalf("%s leaked admin token in HTML", tc.name)
		}
		if !strings.Contains(rrMesh.Body.String(), `<meta name="dabula-admin-token" content="">`) {
			t.Fatalf("%s missing empty token meta", tc.name)
		}
	}

	// BootstrapListen without BootstrapHandler must be rejected.
	if _, err := NewServer(ServerConfig{
		Store:           NewStore(t.TempDir()),
		BootstrapListen: "127.0.0.1:0",
	}); err == nil {
		t.Fatalf("expected error when BootstrapListen is set without BootstrapHandler")
	}

	// Unknown path does not fall back to UI.
	rr404 := httptest.NewRecorder()
	h.ServeHTTP(rr404, httptest.NewRequest(http.MethodGet, "/does-not-exist", nil))
	if rr404.Code != http.StatusNotFound {
		t.Fatalf("unknown path status=%d, want 404", rr404.Code)
	}
}

func TestServerAdminListenPolicyAndSigningKeyPersistence(t *testing.T) {
	dir := t.TempDir()
	store := NewStore(dir)
	topo := makeRealisticTopology()
	if _, err := store.Save(topo); err != nil {
		t.Fatalf("Save: %v", err)
	}

	// Refuses arbitrary external non-loopback listen unless AllowNonLoopbackAdmin=true.
	if _, err := NewServer(ServerConfig{
		Listen: "203.0.113.5:4299",
		Store:  store,
	}); err == nil {
		t.Fatalf("expected error for non-loopback listen without AllowNonLoopbackAdmin")
	}

	// Allows mesh IP from topology CIDR even when AllowNonLoopbackAdmin is false.
	if _, err := NewServer(ServerConfig{
		Listen: "10.100.0.1:4299",
		Store:  store,
	}); err != nil {
		t.Fatalf("expected mesh IP listen to be allowed: %v", err)
	}

	// Auto-generates SigningKeyPath with 0600 permissions and reloads same key on restart.
	keyPath := filepath.Join(dir, "cp-signing.key")
	srv1, err := NewServer(ServerConfig{
		Listen:         "0.0.0.0:4299",
		Store:          store,
		SigningKeyPath: keyPath,
		AllowNonLoopbackAdmin: true,
	})
	if err != nil {
		t.Fatalf("NewServer with SigningKeyPath: %v", err)
	}
	info, err := os.Stat(keyPath)
	if err != nil {
		t.Fatalf("stat keyPath: %v", err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("key permissions = %o, want 0600", info.Mode().Perm())
	}

	srv2, err := NewServer(ServerConfig{
		Listen:         "127.0.0.1:4299",
		Store:          store,
		SigningKeyPath: keyPath,
	})
	if err != nil {
		t.Fatalf("reload SigningKeyPath: %v", err)
	}
	if !bytes.Equal(srv1.PublicKey(), srv2.PublicKey()) {
		t.Fatalf("reloaded public key differs from initial generated key")
	}
}

func TestDiffTopologiesAndTopologyLifecycle(t *testing.T) {
	// Initial diff with oldTopo == nil.
	base := makeRealisticTopology()
	base.Rev = 1
	initDiff, err := DiffTopologies(nil, base, CompileOptions{})
	if err != nil {
		t.Fatalf("DiffTopologies(nil, base): %v", err)
	}
	if initDiff.FromRev != 0 || initDiff.ToRev != 1 || !initDiff.NetworkChanged {
		t.Fatalf("unexpected initial diff header: %+v", initDiff)
	}
	if len(initDiff.AddedNodes) != len(base.Nodes) || len(initDiff.AffectedNodes) != len(base.Nodes) {
		t.Fatalf("expected all nodes in AddedNodes/AffectedNodes, got added=%d affected=%d", len(initDiff.AddedNodes), len(initDiff.AffectedNodes))
	}

	// Update a single node's groups/name vs global change.
	mod := makeRealisticTopology()
	mod.Rev = 2
	mod.Nodes = append(mod.Nodes, NodeSpec{
		ID:      "srv-new-1",
		Name:    "srv-new-1",
		VPNIP:   "10.100.0.55",
		Profile: "server",
		DC:      "dc1",
		Groups:  []string{"servers"},
	})

	d2, err := DiffTopologies(base, mod, CompileOptions{})
	if err != nil {
		t.Fatalf("DiffTopologies(base, mod): %v", err)
	}
	if len(d2.AddedNodes) != 1 || d2.AddedNodes[0] != "srv-new-1" {
		t.Fatalf("AddedNodes = %v, want [srv-new-1]", d2.AddedNodes)
	}
	if d2.NodeYAMLDiffs["srv-new-1"] == "" {
		t.Fatalf("expected NodeYAMLDiffs for added active node srv-new-1")
	}

	// Start server with validator configured only via CompileOptions.Validator (must be preserved).
	srv, store, _ := newTestServerWithTopo(t, func(cfg *ServerConfig) {
		cfg.CompileOptions.Validator = func(rawYAML string) error {
			if strings.Contains(rawYAML, "port: 9999") {
				return fmt.Errorf("forbidden port 9999")
			}
			return nil
		}
	})
	h := srv.AdminHandler()
	tok := srv.AdminToken()

	// GET /api/cp/topology
	rrGet := doAdminReq(t, h, http.MethodGet, "/api/cp/topology", tok, nil)
	if rrGet.Code != http.StatusOK {
		t.Fatalf("GET topology: %d %s", rrGet.Code, rrGet.Body.String())
	}
	var getResp struct {
		Rev       uint64    `json:"rev"`
		Topology  *Topology `json:"topology"`
		RawYAML   string    `json:"raw_yaml"`
		PublicKey string    `json:"public_key"`
	}
	if err := json.Unmarshal(rrGet.Body.Bytes(), &getResp); err != nil {
		t.Fatalf("decode GET topology: %v", err)
	}
	if getResp.Rev != 1 || getResp.Topology == nil || getResp.RawYAML == "" {
		t.Fatalf("unexpected GET topology payload: rev=%d", getResp.Rev)
	}

	// Validate valid change without mutating stored file.
	cand := getResp.Topology
	cand.DomainRoutes = append(cand.DomainRoutes, DomainRoute{Pattern: "extra.example.org", ExitGroup: "eu-exits"})
	rrVal := doAdminReq(t, h, http.MethodPost, "/api/cp/topology/validate", tok, map[string]any{"topology": cand})
	if rrVal.Code != http.StatusOK {
		t.Fatalf("POST validate: %d %s", rrVal.Code, rrVal.Body.String())
	}
	var valResp struct {
		Valid         bool          `json:"valid"`
		Errors        []string      `json:"errors"`
		Diff          *TopologyDiff `json:"diff"`
		AffectedNodes []string      `json:"affected_nodes"`
	}
	if err := json.Unmarshal(rrVal.Body.Bytes(), &valResp); err != nil {
		t.Fatalf("decode validate resp: %v", err)
	}
	if !valResp.Valid || valResp.Diff == nil || !valResp.Diff.ChangedDomainRoutes {
		t.Fatalf("expected valid diff with ChangedDomainRoutes=true, got %+v", valResp)
	}
	// Stored revision must still be 1.
	if cur, err := store.Load(); err != nil || cur.Rev != 1 {
		t.Fatalf("validate mutated stored topology: rev=%v err=%v", cur, err)
	}

	// Validate invalid YAML (validator rejects port 9999) returns valid:false.
	badCand := makeRealisticTopology()
	badCand.Nodes[2].Uplinks[0].Port = 9999
	badBytes, _ := yaml.Marshal(badCand)
	rrValBad := doAdminReq(t, h, http.MethodPost, "/api/cp/topology/validate", tok, map[string]any{"raw_yaml": string(badBytes)})
	if rrValBad.Code != http.StatusOK {
		t.Fatalf("POST validate invalid: %d", rrValBad.Code)
	}
	var valBadResp struct {
		Valid  bool     `json:"valid"`
		Errors []string `json:"errors"`
	}
	_ = json.Unmarshal(rrValBad.Body.Bytes(), &valBadResp)
	if valBadResp.Valid || len(valBadResp.Errors) == 0 || !strings.Contains(valBadResp.Errors[0], "9999") {
		t.Fatalf("expected validator error in validate resp, got %+v", valBadResp)
	}

	// PUT invalid topology returns 400 and does NOT mutate stored file.
	rrPutBad := doAdminReq(t, h, http.MethodPut, "/api/cp/topology", tok, map[string]any{"raw_yaml": string(badBytes)})
	if rrPutBad.Code != http.StatusBadRequest {
		t.Fatalf("PUT invalid topology: got %d, want 400", rrPutBad.Code)
	}
	if cur, err := store.Load(); err != nil || cur.Rev != 1 {
		t.Fatalf("failed PUT mutated stored topology: rev=%v err=%v", cur, err)
	}

	// PUT with stale expected_rev returns 409 Conflict.
	rrConflict := doAdminReq(t, h, http.MethodPut, "/api/cp/topology", tok, map[string]any{
		"topology":     cand,
		"expected_rev": 99,
	})
	if rrConflict.Code != http.StatusConflict {
		t.Fatalf("PUT stale expected_rev: got %d, want 409", rrConflict.Code)
	}

	// PUT with rev=MaxUint64 is neutralized to monotonic rev 2 (never bricks store).
	cand.Rev = math.MaxUint64
	rrPutOK := doAdminReq(t, h, http.MethodPut, "/api/cp/topology", tok, map[string]any{
		"topology":     cand,
		"expected_rev": 1,
	})
	if rrPutOK.Code != http.StatusOK {
		t.Fatalf("PUT valid: got %d %s", rrPutOK.Code, rrPutOK.Body.String())
	}
	var putResp struct {
		Rev           uint64        `json:"rev"`
		Diff          *TopologyDiff `json:"diff"`
		AffectedNodes []string      `json:"affected_nodes"`
	}
	_ = json.Unmarshal(rrPutOK.Body.Bytes(), &putResp)
	if putResp.Rev != 2 || putResp.Diff == nil || !putResp.Diff.ChangedDomainRoutes {
		t.Fatalf("unexpected PUT resp: %+v", putResp)
	}

	// Rollback validation failure (via tightened server validator) must NOT persist a new revision.
	srvStrict, err := NewServer(ServerConfig{
		Store: store,
		Validator: func(rawYAML string) error {
			if strings.Contains(rawYAML, "pin.example.org") && !strings.Contains(rawYAML, "extra.example.org") {
				return fmt.Errorf("rev 1 disallowed by new validator")
			}
			return nil
		},
	})
	if err != nil {
		t.Fatalf("NewServer strict: %v", err)
	}
	rrStrictRB := doAdminReq(t, srvStrict.AdminHandler(), http.MethodPost, "/api/cp/rollback/1", srvStrict.AdminToken(), nil)
	if rrStrictRB.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 when rollback target fails validator, got %d %s", rrStrictRB.Code, rrStrictRB.Body.String())
	}
	if cur, err := store.Load(); err != nil || cur.Rev != 2 {
		t.Fatalf("failed rollback mutated stored rev: %d err=%v", cur.Rev, err)
	}

	// History & Rollback -> rev 3 restoring rev 1 state.
	rrHist := doAdminReq(t, h, http.MethodGet, "/api/cp/history", tok, nil)
	if rrHist.Code != http.StatusOK {
		t.Fatalf("GET history: %d", rrHist.Code)
	}
	var histList struct {
		Revisions []RevisionInfo `json:"revisions"`
	}
	_ = json.Unmarshal(rrHist.Body.Bytes(), &histList)
	if len(histList.Revisions) != 2 {
		t.Fatalf("expected 2 revisions in history, got %d", len(histList.Revisions))
	}

	rrHist1 := doAdminReq(t, h, http.MethodGet, "/api/cp/history/1", tok, nil)
	if rrHist1.Code != http.StatusOK {
		t.Fatalf("GET history/1: %d", rrHist1.Code)
	}

	rrRB := doAdminReq(t, h, http.MethodPost, "/api/cp/rollback/1", tok, nil)
	if rrRB.Code != http.StatusOK {
		t.Fatalf("POST rollback/1: %d %s", rrRB.Code, rrRB.Body.String())
	}
	var rbResp struct {
		Rev          uint64 `json:"rev"`
		RolledBackTo uint64 `json:"rolled_back_to"`
	}
	_ = json.Unmarshal(rrRB.Body.Bytes(), &rbResp)
	if rbResp.Rev != 3 || rbResp.RolledBackTo != 1 {
		t.Fatalf("unexpected rollback response: %+v", rbResp)
	}
	if cur, err := store.Load(); err != nil || cur.Rev != 3 || len(cur.DomainRoutes) != 3 {
		t.Fatalf("unexpected topology after rollback: rev=%d domain_routes=%d err=%v", cur.Rev, len(cur.DomainRoutes), err)
	}
}

func TestSyncBundleAckFleetAndForceRotate(t *testing.T) {
	srv, store, advanceNow := newTestServerWithTopo(t)
	h := srv.AdminHandler()
	tok := srv.AdminToken()

	// Mark one node offline/revoked in rev 2 so we can test 403.
	topo, err := store.Load()
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	offlineID := "srv-dc1-1"
	srvNode, ok := topo.NodeByID(offlineID)
	if !ok {
		t.Fatalf("missing %s", offlineID)
	}
	srvVPNIP := srvNode.VPNIP
	topo.Nodes = append(topo.Nodes, NodeSpec{
		ID:      "revoked-1",
		Name:    "revoked-1",
		VPNIP:   "10.100.0.199",
		Profile: "desktop",
		Revoked: true,
	})
	if _, err := store.Save(topo); err != nil {
		t.Fatalf("save rev 2: %v", err)
	}

	// Admin compile node endpoint returns valid signed bundle + YAML for active, unsigned for revoked.
	rrComp := doAdminReq(t, h, http.MethodGet, "/api/cp/nodes/"+offlineID+"/compile", tok, nil)
	if rrComp.Code != http.StatusOK {
		t.Fatalf("compile node: %d %s", rrComp.Code, rrComp.Body.String())
	}
	var compResp struct {
		NodeID string              `json:"node_id"`
		Rev    uint64              `json:"rev"`
		YAML   string              `json:"yaml"`
		Bundle *SignedConfigBundle `json:"bundle"`
	}
	if err := json.Unmarshal(rrComp.Body.Bytes(), &compResp); err != nil {
		t.Fatalf("decode compile resp: %v", err)
	}
	if compResp.Bundle == nil || compResp.YAML == "" {
		t.Fatalf("missing bundle or yaml in compile response")
	}
	if err := compResp.Bundle.VerifyForNode(srv.PublicKey(), topo.Network.Name, offlineID, 0); err != nil {
		t.Fatalf("VerifyForNode on compiled bundle failed: %v", err)
	}

	rrCompRevoked := doAdminReq(t, h, http.MethodGet, "/api/cp/nodes/revoked-1/compile", tok, nil)
	if rrCompRevoked.Code != http.StatusOK {
		t.Fatalf("compile revoked node: %d", rrCompRevoked.Code)
	}
	var compRevokedResp struct {
		Bundle *SignedConfigBundle `json:"bundle"`
	}
	_ = json.Unmarshal(rrCompRevoked.Body.Bytes(), &compRevokedResp)
	if compRevokedResp.Bundle == nil || len(compRevokedResp.Bundle.Signature) != 0 {
		t.Fatalf("expected unsigned bundle for revoked node, got sig len=%d", len(compRevokedResp.Bundle.Signature))
	}

	// Mesh peer-IP binding: spoofed non-loopback peer IP rejected with 403; matching node VPNIP allowed.
	reqSpoof := httptest.NewRequest(http.MethodGet, "/api/cp/sync/bundle?node_id="+offlineID+"&current_rev=0", nil)
	reqSpoof.RemoteAddr = "10.100.0.99:4444"
	rrSpoof := httptest.NewRecorder()
	h.ServeHTTP(rrSpoof, reqSpoof)
	if rrSpoof.Code != http.StatusForbidden {
		t.Fatalf("spoofed peer IP sync/bundle: got %d, want 403", rrSpoof.Code)
	}

	// Mesh sync bundle from matching node VPNIP returns 200 signed bundle, then 304 for matching current_rev.
	reqBundle := httptest.NewRequest(http.MethodGet, "/api/cp/sync/bundle?node_id="+offlineID+"&current_rev=0", nil)
	reqBundle.RemoteAddr = srvVPNIP + ":4444"
	rrSync := httptest.NewRecorder()
	h.ServeHTTP(rrSync, reqBundle)
	if rrSync.Code != http.StatusOK {
		t.Fatalf("sync/bundle rev 0: got %d %s", rrSync.Code, rrSync.Body.String())
	}
	var wireBundle SignedConfigBundle
	if err := json.Unmarshal(rrSync.Body.Bytes(), &wireBundle); err != nil {
		t.Fatalf("decode wire bundle: %v", err)
	}
	if err := wireBundle.VerifyForNode(srv.PublicKey(), topo.Network.Name, offlineID, 0); err != nil {
		t.Fatalf("VerifyForNode on sync bundle failed: %v", err)
	}

	req304 := httptest.NewRequest(http.MethodGet, "/api/cp/sync/bundle?node_id="+offlineID+"&current_rev=2", nil)
	req304.RemoteAddr = "127.0.0.1:4444"
	rr304 := httptest.NewRecorder()
	h.ServeHTTP(rr304, req304)
	if rr304.Code != http.StatusNotModified {
		t.Fatalf("sync/bundle current_rev=2: got %d, want 304", rr304.Code)
	}

	// Revoked/offline node receives 403; unknown node receives 404.
	reqRevoked := httptest.NewRequest(http.MethodGet, "/api/cp/sync/bundle?node_id=revoked-1&current_rev=0", nil)
	reqRevoked.RemoteAddr = "127.0.0.1:4444"
	rrRevoked := httptest.NewRecorder()
	h.ServeHTTP(rrRevoked, reqRevoked)
	if rrRevoked.Code != http.StatusForbidden {
		t.Fatalf("revoked node sync/bundle: got %d, want 403", rrRevoked.Code)
	}
	reqUnknown := httptest.NewRequest(http.MethodGet, "/api/cp/sync/bundle?node_id=missing-node", nil)
	reqUnknown.RemoteAddr = "127.0.0.1:4444"
	rrUnknown := httptest.NewRecorder()
	h.ServeHTTP(rrUnknown, reqUnknown)
	if rrUnknown.Code != http.StatusNotFound {
		t.Fatalf("unknown node sync/bundle: got %d, want 404", rrUnknown.Code)
	}

	// /api/cp/sync/ack CSRF protections: reject browser Origin without admin token (403) and non-JSON Content-Type (415).
	reqAckOrigin := httptest.NewRequest(http.MethodPost, "/api/cp/sync/ack", strings.NewReader(`{"node_id":"`+offlineID+`"}`))
	reqAckOrigin.RemoteAddr = "127.0.0.1:4444"
	reqAckOrigin.Header.Set("Origin", "https://evil.example.net")
	reqAckOrigin.Header.Set("Content-Type", "application/json")
	rrAckOrigin := httptest.NewRecorder()
	h.ServeHTTP(rrAckOrigin, reqAckOrigin)
	if rrAckOrigin.Code != http.StatusForbidden {
		t.Fatalf("sync/ack with Origin and no admin token: got %d, want 403", rrAckOrigin.Code)
	}

	reqAckCT := httptest.NewRequest(http.MethodPost, "/api/cp/sync/ack", strings.NewReader(`{"node_id":"`+offlineID+`"}`))
	reqAckCT.RemoteAddr = "127.0.0.1:4444"
	reqAckCT.Header.Set("Content-Type", "text/plain")
	rrAckCT := httptest.NewRecorder()
	h.ServeHTTP(rrAckCT, reqAckCT)
	if rrAckCT.Code != http.StatusUnsupportedMediaType {
		t.Fatalf("sync/ack text/plain: got %d, want 415", rrAckCT.Code)
	}

	// Spoofed non-loopback peer IP on sync/ack rejected with 403.
	reqAckSpoof := httptest.NewRequest(http.MethodPost, "/api/cp/sync/ack", strings.NewReader(`{"node_id":"`+offlineID+`","rev":2}`))
	reqAckSpoof.RemoteAddr = "10.100.0.99:4444"
	reqAckSpoof.Header.Set("Content-Type", "application/json")
	rrAckSpoof := httptest.NewRecorder()
	h.ServeHTTP(rrAckSpoof, reqAckSpoof)
	if rrAckSpoof.Code != http.StatusForbidden {
		t.Fatalf("spoofed peer IP sync/ack: got %d, want 403", rrAckSpoof.Code)
	}

	// Oversized ACK body rejected with 413.
	bigAck := `{"node_id":"` + offlineID + `","rollback_reason":"` + strings.Repeat("x", 70*1024) + `"}`
	reqBig := httptest.NewRequest(http.MethodPost, "/api/cp/sync/ack", strings.NewReader(bigAck))
	reqBig.RemoteAddr = "127.0.0.1:4444"
	reqBig.Header.Set("Content-Type", "application/json")
	rrBig := httptest.NewRecorder()
	h.ServeHTTP(rrBig, reqBig)
	if rrBig.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized sync/ack: got %d, want 413", rrBig.Code)
	}

	// Force-rotate BEFORE first ACK: 1st ACK records baseline while keeping force_rotate=true; 2nd ACK with newer cert clears it.
	rrRotPre := doAdminReq(t, h, http.MethodPost, "/api/cp/nodes/gw-eu-1/force-rotate", tok, nil)
	if rrRotPre.Code != http.StatusOK {
		t.Fatalf("pre-ACK force-rotate: %d", rrRotPre.Code)
	}
	gwExp1 := time.Date(2027, 3, 1, 0, 0, 0, 0, time.UTC)
	gwAckBody1, _ := json.Marshal(SyncAckRequest{NodeID: "gw-eu-1", Rev: 2, CertNotAfter: gwExp1})
	reqGW1 := httptest.NewRequest(http.MethodPost, "/api/cp/sync/ack", bytes.NewReader(gwAckBody1))
	reqGW1.RemoteAddr = "127.0.0.1:4444"
	reqGW1.Header.Set("Content-Type", "application/json")
	rrGW1 := httptest.NewRecorder()
	h.ServeHTTP(rrGW1, reqGW1)
	var gwResp1 struct {
		OK          bool `json:"ok"`
		ForceRotate bool `json:"force_rotate"`
	}
	_ = json.Unmarshal(rrGW1.Body.Bytes(), &gwResp1)
	if !gwResp1.OK || !gwResp1.ForceRotate {
		t.Fatalf("1st ACK after pre-ACK force-rotate must preserve force_rotate=true, got %+v", gwResp1)
	}
	gwAckBody2, _ := json.Marshal(SyncAckRequest{NodeID: "gw-eu-1", Rev: 2, CertNotAfter: gwExp1.Add(24 * time.Hour)})
	reqGW2 := httptest.NewRequest(http.MethodPost, "/api/cp/sync/ack", bytes.NewReader(gwAckBody2))
	reqGW2.RemoteAddr = "127.0.0.1:4444"
	reqGW2.Header.Set("Content-Type", "application/json")
	rrGW2 := httptest.NewRecorder()
	h.ServeHTTP(rrGW2, reqGW2)
	var gwResp2 struct {
		OK          bool `json:"ok"`
		ForceRotate bool `json:"force_rotate"`
	}
	_ = json.Unmarshal(rrGW2.Body.Bytes(), &gwResp2)
	if !gwResp2.OK || gwResp2.ForceRotate {
		t.Fatalf("subsequent ACK with advanced cert must clear force_rotate, got %+v", gwResp2)
	}

	// Standard ACK -> force-rotate -> unchanged ACK -> advanced ACK lifecycle.
	certExp1 := time.Date(2027, 6, 1, 0, 0, 0, 0, time.UTC)
	ack1 := SyncAckRequest{
		NodeID:        offlineID,
		Rev:           2,
		BinaryVersion: "v1.9.0",
		CertNotAfter:  certExp1,
	}
	ackBody1, _ := json.Marshal(ack1)
	reqAck1 := httptest.NewRequest(http.MethodPost, "/api/cp/sync/ack", bytes.NewReader(ackBody1))
	reqAck1.RemoteAddr = srvVPNIP + ":4444"
	reqAck1.Header.Set("Content-Type", "application/json")
	rrAck1 := httptest.NewRecorder()
	h.ServeHTTP(rrAck1, reqAck1)
	if rrAck1.Code != http.StatusOK {
		t.Fatalf("sync/ack 1: got %d %s", rrAck1.Code, rrAck1.Body.String())
	}

	// Trigger force-rotate.
	rrRot := doAdminReq(t, h, http.MethodPost, "/api/cp/nodes/"+offlineID+"/force-rotate", tok, nil)
	if rrRot.Code != http.StatusOK {
		t.Fatalf("force-rotate: %d", rrRot.Code)
	}

	// ACK with unchanged cert expiry keeps force_rotate=true.
	reqAck2 := httptest.NewRequest(http.MethodPost, "/api/cp/sync/ack", bytes.NewReader(ackBody1))
	reqAck2.RemoteAddr = srvVPNIP + ":4444"
	reqAck2.Header.Set("Content-Type", "application/json")
	rrAck2 := httptest.NewRecorder()
	h.ServeHTTP(rrAck2, reqAck2)
	var ackResp2 struct {
		OK          bool   `json:"ok"`
		CurrentRev  uint64 `json:"current_rev"`
		ForceRotate bool   `json:"force_rotate"`
	}
	_ = json.Unmarshal(rrAck2.Body.Bytes(), &ackResp2)
	if !ackResp2.OK || !ackResp2.ForceRotate || ackResp2.CurrentRev != 2 {
		t.Fatalf("expected force_rotate=true on unchanged cert expiry, got %+v", ackResp2)
	}

	// ACK with advanced cert expiry clears force_rotate=false.
	ack3 := SyncAckRequest{
		NodeID:        offlineID,
		Rev:           2,
		BinaryVersion: "v1.9.0",
		CertNotAfter:  certExp1.Add(365 * 24 * time.Hour),
	}
	ackBody3, _ := json.Marshal(ack3)
	reqAck3 := httptest.NewRequest(http.MethodPost, "/api/cp/sync/ack", bytes.NewReader(ackBody3))
	reqAck3.RemoteAddr = srvVPNIP + ":4444"
	reqAck3.Header.Set("Content-Type", "application/json")
	rrAck3 := httptest.NewRecorder()
	h.ServeHTTP(rrAck3, reqAck3)
	var ackResp3 struct {
		OK          bool `json:"ok"`
		ForceRotate bool `json:"force_rotate"`
	}
	_ = json.Unmarshal(rrAck3.Body.Bytes(), &ackResp3)
	if !ackResp3.OK || ackResp3.ForceRotate {
		t.Fatalf("expected force_rotate cleared after cert expiry advanced, got %+v", ackResp3)
	}

	// Fleet view reports node online now, and stale/offline after advancing clock > 3m.
	rrFleet := doAdminReq(t, h, http.MethodGet, "/api/cp/fleet", tok, nil)
	if rrFleet.Code != http.StatusOK {
		t.Fatalf("GET fleet: %d", rrFleet.Code)
	}
	var fleetResp struct {
		Rev   uint64            `json:"rev"`
		Nodes []FleetNodeStatus `json:"nodes"`
	}
	_ = json.Unmarshal(rrFleet.Body.Bytes(), &fleetResp)
	var found bool
	for _, fn := range fleetResp.Nodes {
		if fn.NodeID == offlineID {
			found = true
			if !fn.Online || fn.Rev != 2 || fn.BinaryVersion != "v1.9.0" || fn.ForceRotate {
				t.Fatalf("unexpected fleet status while online: %+v", fn)
			}
		}
	}
	if !found {
		t.Fatalf("node %s missing from fleet response", offlineID)
	}

	advanceNow(4 * time.Minute)
	rrFleetStale := doAdminReq(t, h, http.MethodGet, "/api/cp/fleet", tok, nil)
	_ = json.Unmarshal(rrFleetStale.Body.Bytes(), &fleetResp)
	for _, fn := range fleetResp.Nodes {
		if fn.NodeID == offlineID && fn.Online {
			t.Fatalf("expected node %s to become offline after 4m", offlineID)
		}
	}
}

func TestServerLiveStartCloseAndBootstrapContour(t *testing.T) {
	bootHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/cp/bootstrap/enroll" {
			writeJSON(w, http.StatusOK, map[string]any{"contour": "bootstrap"})
			return
		}
		http.NotFound(w, r)
	})

	srv, _, _ := newTestServerWithTopo(t, func(cfg *ServerConfig) {
		cfg.Listen = "127.0.0.1:0"
		cfg.BootstrapListen = "127.0.0.1:0"
		cfg.BootstrapHandler = bootHandler
	})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	errCh := make(chan error, 1)
	go func() {
		errCh <- srv.Start(ctx)
	}()

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if srv.AdminBoundAddr() != "" && srv.BootstrapBoundAddr() != "" {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	adminAddr := srv.AdminBoundAddr()
	bootAddr := srv.BootstrapBoundAddr()
	if adminAddr == "" || bootAddr == "" || adminAddr == bootAddr {
		t.Fatalf("invalid bound addresses: admin=%q boot=%q", adminAddr, bootAddr)
	}

	client := &http.Client{Timeout: 2 * time.Second}

	// Admin listener serves UI and Admin API, NOT external bootstrap handler.
	respUI, err := client.Get("http://" + adminAddr + "/")
	if err != nil {
		t.Fatalf("GET admin UI: %v", err)
	}
	_, _ = io.Copy(io.Discard, respUI.Body)
	_ = respUI.Body.Close()
	if respUI.StatusCode != http.StatusOK {
		t.Fatalf("live GET / status=%d", respUI.StatusCode)
	}

	// Bootstrap listener serves BootstrapHandler, NOT Admin UI.
	respBoot, err := client.Get("http://" + bootAddr + "/api/cp/bootstrap/enroll")
	if err != nil {
		t.Fatalf("GET bootstrap endpoint: %v", err)
	}
	_, _ = io.Copy(io.Discard, respBoot.Body)
	_ = respBoot.Body.Close()
	if respBoot.StatusCode != http.StatusOK {
		t.Fatalf("live bootstrap status=%d", respBoot.StatusCode)
	}

	respBootAdmin, err := client.Get("http://" + bootAddr + "/api/cp/topology")
	if err != nil {
		t.Fatalf("GET admin route on bootstrap listener: %v", err)
	}
	_, _ = io.Copy(io.Discard, respBootAdmin.Body)
	_ = respBootAdmin.Body.Close()
	if respBootAdmin.StatusCode != http.StatusNotFound {
		t.Fatalf("bootstrap listener must not expose admin routes, got %d", respBootAdmin.StatusCode)
	}

	if err := srv.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	select {
	case startErr := <-errCh:
		if startErr != nil {
			t.Fatalf("Start returned error: %v", startErr)
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("timed out waiting for Start to exit after Close")
	}
}
