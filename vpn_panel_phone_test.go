package nebula

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/slackhq/nebula/cert"
	"github.com/slackhq/nebula/config"
	"github.com/slackhq/nebula/test"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func newTestVpnPanelWithPhones(t *testing.T, withIssuer bool) (*vpnPanel, *PhoneRegistry, *PhoneIssuer) {
	t.Helper()
	l := test.NewLogger()
	now := time.Now().UTC().Truncate(time.Second)

	root, rootPriv, subCA, subPriv, nodeCert, nodePriv, pool := makePhoneIssuerTestMaterials(t, cert.Curve_CURVE25519, now)
	cs, err := newCertState(cert.Version2, nil, nodeCert, false, nodeCert.Curve(), nodePriv, "aes")
	require.NoError(t, err)
	pki := &PKI{l: l, dynamicBlocklist: cert.NewDynamicBlocklist()}
	pki.cs.Store(cs)
	pki.caPool.Store(pool)

	cfg := config.NewC(l)
	hm := NewHostMapFromConfig(l, cfg)
	lh := &LightHouse{
		addrMap: make(map[netip.Addr]*RemoteList),
		nodeMap: newNodeLinkMap(),
		l:       l,
	}
	lhIP := netip.MustParseAddr("10.99.0.100")
	lhAddrs := []netip.Addr{lhIP}
	staticList := map[netip.Addr]struct{}{lhIP: {}}
	rl := NewRemoteList([]netip.Addr{lhIP}, nil)
	rl.LearnRemote(lhIP, netip.MustParseAddrPort("198.51.100.10:4242"))
	lh.addrMap[lhIP] = rl
	lh.lighthouses.Store(&lhAddrs)
	lh.staticList.Store(&staticList)

	lhLeaf := signRootLeafCert(t, root, rootPriv, "lh-01", lhIP, []string{"lighthouses"}, now)
	lhCC, err := pool.VerifyCertificateChain(now, lhLeaf, nil)
	require.NoError(t, err)
	hm.Lock()
	hm.Hosts[lhIP] = &HostInfo{
		vpnAddrs:        []netip.Addr{lhIP},
		ConnectionState: &ConnectionState{peerCert: lhCC},
	}
	hm.Unlock()

	rootPEM, err := root.MarshalPEM()
	require.NoError(t, err)
	subPEM, err := subCA.MarshalPEM()
	require.NoError(t, err)
	subKeyPEM := cert.MarshalSigningPrivateKeyToPEM(subCA.Curve(), subPriv)

	phoneCfg := PhoneVpnConfig{
		Enabled:    true,
		StateFile:  filepath.Join(t.TempDir(), "phones.json"),
		PoolCIDR:   netip.MustParsePrefix("10.99.0.160/27"),
		DefaultTTL: 24 * time.Hour,
		Exits:      []netip.Addr{netip.MustParseAddr("10.99.2.10")},
	}
	if withIssuer {
		phoneCfg.IssuerCert = string(subPEM)
		phoneCfg.IssuerKey = string(subKeyPEM)
		phoneCfg.RootCACert = string(rootPEM)
	}

	ifce := &Interface{
		hostMap:       hm,
		lightHouse:    lh,
		pki:           pki,
		myVpnAddrs:    []netip.Addr{netip.MustParseAddr("10.99.0.10")},
		myVpnNetworks: []netip.Prefix{netip.MustParsePrefix("10.99.0.0/16")},
		l:             l,
	}

	reg, err := newPhoneRegistry(l, phoneCfg, ifce, lh)
	require.NoError(t, err)
	reg.nowFn = func() time.Time { return now }
	ifce.phoneRegistry = reg

	var issuer *PhoneIssuer
	if withIssuer {
		issuer, err = newPhoneIssuerFromConfig(phoneCfg)
		require.NoError(t, err)
		ifce.phoneIssuer = issuer
	}

	ctrl := &Control{f: ifce, l: l}
	panelCfg := defaultVpnPanelConfig()
	panelCfg.Enabled = true
	panelCfg.Listen = "127.0.0.1:0"
	panelCfg.StateDir = t.TempDir()

	p, err := newVpnPanelFromConfig(context.Background(), l, config.NewC(l), ctrl, panelCfg, newMockVpnOSDriver())
	require.NoError(t, err)
	return p, reg, issuer
}

func doPanelJSONReq(h http.Handler, method, path, token string, body any) *httptest.ResponseRecorder {
	var rdr *bytes.Reader
	if body != nil {
		raw, _ := json.Marshal(body)
		rdr = bytes.NewReader(raw)
	} else {
		rdr = bytes.NewReader(nil)
	}
	req := httptest.NewRequest(method, "http://127.0.0.1:4288"+path, rdr)
	if token != "" {
		req.Header.Set("X-Nebula-Token", token)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestVpnPanel_PhonesDisabled(t *testing.T) {
	p, _ := newTestVpnPanel(t, newMockVpnOSDriver())
	h := p.handler()

	// GET /api/state reports phoneVpn.enabled = false
	rec := doPanelJSONReq(h, http.MethodGet, "/api/state", "", nil)
	require.Equal(t, http.StatusOK, rec.Code)
	var st vpnPanelState
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &st))
	require.NotNil(t, st.PhoneVpn)
	assert.False(t, st.PhoneVpn.Enabled)
	assert.False(t, st.PhoneVpn.CanIssue)

	// GET /api/phones -> 404
	rec = doPanelJSONReq(h, http.MethodGet, "/api/phones", "", nil)
	assert.Equal(t, http.StatusNotFound, rec.Code)
	assert.Contains(t, rec.Body.String(), "phone_vpn not enabled")

	// POST /api/phones/issue -> 404 with valid CSRF
	rec = doPanelJSONReq(h, http.MethodPost, "/api/phones/issue", p.csrfToken, map[string]any{"name": "test"})
	assert.Equal(t, http.StatusNotFound, rec.Code)

	// POST /api/phones/reissue -> 404 with valid CSRF
	rec = doPanelJSONReq(h, http.MethodPost, "/api/phones/reissue", p.csrfToken, map[string]any{"fingerprint": strings.Repeat("a", 64)})
	assert.Equal(t, http.StatusNotFound, rec.Code)

	// POST /api/phones/revoke -> 404 with valid CSRF
	rec = doPanelJSONReq(h, http.MethodPost, "/api/phones/revoke", p.csrfToken, map[string]any{"scope": "all"})
	assert.Equal(t, http.StatusNotFound, rec.Code)

	// POST /api/phones/sync -> 404 with valid CSRF
	rec = doPanelJSONReq(h, http.MethodPost, "/api/phones/sync", p.csrfToken, map[string]any{})
	assert.Equal(t, http.StatusNotFound, rec.Code)

	// POST /api/phones/rename -> 503 with valid CSRF when phone registry disabled
	rec = doPanelJSONReq(h, http.MethodPost, "/api/phones/rename", p.csrfToken, map[string]any{
		"fingerprint": strings.Repeat("a", 64),
		"name":        "New Name",
	})
	assert.Equal(t, http.StatusServiceUnavailable, rec.Code)
}

func TestVpnPanel_PhonesAPI_IssueListRevokeSync(t *testing.T) {
	p, reg, _ := newTestVpnPanelWithPhones(t, true)
	h := p.handler()

	// 1. Initial GET /api/phones
	rec := doPanelJSONReq(h, http.MethodGet, "/api/phones", "", nil)
	require.Equal(t, http.StatusOK, rec.Code)
	var listResp vpnPanelPhonesResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &listResp))
	assert.True(t, listResp.Enabled)
	assert.True(t, listResp.CanIssue)
	assert.Equal(t, "10.99.0.160/27", listResp.PoolCIDR)
	assert.Equal(t, int64(0), listResp.RevokeAllBefore)
	assert.Empty(t, listResp.Phones)

	// 2. CSRF rejected without X-Nebula-Token on issue/revoke/sync
	rec = doPanelJSONReq(h, http.MethodPost, "/api/phones/issue", "", map[string]any{"name": "pixel"})
	assert.Equal(t, http.StatusForbidden, rec.Code)
	rec = doPanelJSONReq(h, http.MethodPost, "/api/phones/revoke", "", map[string]any{"scope": "all"})
	assert.Equal(t, http.StatusForbidden, rec.Code)
	rec = doPanelJSONReq(h, http.MethodPost, "/api/phones/sync", "", map[string]any{})
	assert.Equal(t, http.StatusForbidden, rec.Code)

	// 3. Body size limit (4 KiB) enforced on issue
	oversized := map[string]string{"name": strings.Repeat("a", 5000)}
	rec = doPanelJSONReq(h, http.MethodPost, "/api/phones/issue", p.csrfToken, oversized)
	assert.Equal(t, http.StatusBadRequest, rec.Code)

	// 4. Issue phone #1 with valid CSRF
	rec = doPanelJSONReq(h, http.MethodPost, "/api/phones/issue", p.csrfToken, map[string]any{
		"name":     "Pixel 9",
		"ttlHours": 48,
	})
	require.Equal(t, http.StatusOK, rec.Code)
	assert.Equal(t, "no-store", rec.Header().Get("Cache-Control"))

	var issued1 IssuedPhone
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &issued1))
	assert.Equal(t, "Pixel 9", issued1.Record.Name)
	assert.NotEmpty(t, issued1.Record.Fingerprint)
	assert.NotEmpty(t, issued1.Record.IP)
	assert.True(t, strings.HasPrefix(issued1.QRPngDataURL, "data:image/png;base64,"))
	assert.True(t, strings.HasPrefix(issued1.QRText, "dabula1:"))

	prof, err := DecodePhoneProfileQR(issued1.QRText)
	require.NoError(t, err)
	assert.Equal(t, "Pixel 9", prof.Name)
	assert.NotEmpty(t, prof.PhoneCert)
	assert.NotEmpty(t, prof.PhoneKey)
	assert.NotEmpty(t, prof.RootCACert)
	assert.NotEmpty(t, prof.IssuerCert)

	// 5. Issue phone #2
	rec = doPanelJSONReq(h, http.MethodPost, "/api/phones/issue", p.csrfToken, map[string]any{
		"name": "iPhone 16",
	})
	require.Equal(t, http.StatusOK, rec.Code)
	var issued2 IssuedPhone
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &issued2))
	assert.NotEqual(t, issued1.Record.Fingerprint, issued2.Record.Fingerprint)

	// 5b. POST /api/phones/rename validation and success
	rec = doPanelJSONReq(h, http.MethodGet, "/api/phones/rename", "", nil)
	assert.Equal(t, http.StatusMethodNotAllowed, rec.Code)

	rec = doPanelJSONReq(h, http.MethodPost, "/api/phones/rename", "", map[string]any{
		"fingerprint": issued1.Record.Fingerprint,
		"name":        "Pixel 9 Pro",
	})
	assert.Equal(t, http.StatusForbidden, rec.Code)

	rec = doPanelJSONReq(h, http.MethodPost, "/api/phones/rename", p.csrfToken, map[string]any{
		"fingerprint": "bad",
		"name":        "Pixel 9 Pro",
	})
	assert.Equal(t, http.StatusBadRequest, rec.Code)

	rec = doPanelJSONReq(h, http.MethodPost, "/api/phones/rename", p.csrfToken, map[string]any{
		"fingerprint": issued1.Record.Fingerprint,
		"name":        "   ",
	})
	assert.Equal(t, http.StatusBadRequest, rec.Code)

	rec = doPanelJSONReq(h, http.MethodPost, "/api/phones/rename", p.csrfToken, map[string]any{
		"fingerprint": strings.Repeat("f", 64),
		"name":        "Missing Phone",
	})
	assert.Equal(t, http.StatusNotFound, rec.Code)

	rec = doPanelJSONReq(h, http.MethodPost, "/api/phones/rename", p.csrfToken, map[string]any{
		"fingerprint": issued1.Record.Fingerprint,
		"name":        "Pixel 9 Pro",
	})
	require.Equal(t, http.StatusOK, rec.Code)
	var renResp vpnPanelPhoneRenameResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &renResp))
	assert.True(t, renResp.OK)
	assert.Equal(t, "Pixel 9 Pro", renResp.Phone.Name)
	assert.Greater(t, renResp.Phone.NameUpdatedAt, int64(0))
	assert.Equal(t, "Pixel 9 Pro", reg.DisplayNameForIP(netip.MustParseAddr(issued1.Record.IP)))

	// 6. GET /api/state reflects activeCount = 2, totalCount = 2
	rec = doPanelJSONReq(h, http.MethodGet, "/api/state", "", nil)
	require.Equal(t, http.StatusOK, rec.Code)
	var st vpnPanelState
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &st))
	require.NotNil(t, st.PhoneVpn)
	assert.True(t, st.PhoneVpn.Enabled)
	assert.True(t, st.PhoneVpn.CanIssue)
	assert.Equal(t, 2, st.PhoneVpn.ActiveCount)
	assert.Equal(t, 2, st.PhoneVpn.TotalCount)
	assert.Equal(t, "10.99.0.160/27", st.PhoneVpn.PoolCIDR)

	// 7. POST /api/phones/sync
	rec = doPanelJSONReq(h, http.MethodPost, "/api/phones/sync", p.csrfToken, map[string]any{})
	require.Equal(t, http.StatusOK, rec.Code)
	assert.Contains(t, rec.Body.String(), `"ok": true`)

	// 8. Revoke scope=phone
	rec = doPanelJSONReq(h, http.MethodPost, "/api/phones/revoke", p.csrfToken, map[string]any{
		"scope":  "phone",
		"target": issued1.Record.Fingerprint,
	})
	require.Equal(t, http.StatusOK, rec.Code)
	var revResp vpnPanelPhoneRevokeResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &revResp))
	assert.True(t, revResp.OK)
	require.Len(t, revResp.Phones, 2)

	for _, ph := range reg.ListPhones() {
		if ph.Fingerprint == issued1.Record.Fingerprint {
			assert.True(t, ph.Revoked)
			assert.False(t, ph.Active)
			assert.Equal(t, "gateway-node-a", ph.RevokedBy)
		} else {
			assert.False(t, ph.Revoked)
			assert.True(t, ph.Active)
		}
	}

	// 8b. Rename on revoked phone returns 409 Conflict
	rec = doPanelJSONReq(h, http.MethodPost, "/api/phones/rename", p.csrfToken, map[string]any{
		"fingerprint": issued1.Record.Fingerprint,
		"name":        "Should Fail",
	})
	assert.Equal(t, http.StatusConflict, rec.Code)

	// 9. Register a phone from a second issuer and test scope=issuer
	otherIssuerFP := strings.Repeat("b", 64)
	err = reg.RegisterPhone(PhoneRecord{
		Fingerprint:       strings.Repeat("c", 64),
		Name:              "Other Phone",
		IP:                "10.99.0.180",
		IssuerFingerprint: otherIssuerFP,
		IssuerName:        "issuer-node-b",
		CreatedAt:         reg.now().Unix(),
		ExpiresAt:         reg.now().Add(24 * time.Hour).Unix(),
	})
	require.NoError(t, err)

	rec = doPanelJSONReq(h, http.MethodPost, "/api/phones/revoke", p.csrfToken, map[string]any{
		"scope":  "issuer",
		"target": otherIssuerFP,
	})
	require.Equal(t, http.StatusOK, rec.Code)
	for _, ph := range reg.ListPhones() {
		if ph.IssuerFingerprint == otherIssuerFP {
			assert.True(t, ph.Revoked)
		}
		if ph.Fingerprint == issued2.Record.Fingerprint {
			assert.True(t, ph.Active)
		}
	}

	// 10. Revoke scope=all
	rec = doPanelJSONReq(h, http.MethodPost, "/api/phones/revoke", p.csrfToken, map[string]any{
		"scope": "all",
	})
	require.Equal(t, http.StatusOK, rec.Code)
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &revResp))
	assert.True(t, revResp.OK)
	assert.Greater(t, revResp.RevokeAllBefore, int64(0))
	for _, ph := range reg.ListPhones() {
		assert.True(t, ph.Revoked)
		assert.False(t, ph.Active)
	}
}

func TestVpnPanel_PhonesAPI_RegistryWithoutIssuer(t *testing.T) {
	p, _, _ := newTestVpnPanelWithPhones(t, false)
	h := p.handler()

	rec := doPanelJSONReq(h, http.MethodGet, "/api/phones", "", nil)
	require.Equal(t, http.StatusOK, rec.Code)
	var listResp vpnPanelPhonesResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &listResp))
	assert.True(t, listResp.Enabled)
	assert.False(t, listResp.CanIssue)

	rec = doPanelJSONReq(h, http.MethodPost, "/api/phones/issue", p.csrfToken, map[string]any{"name": "nope"})
	assert.Equal(t, http.StatusBadRequest, rec.Code)

	rec = doPanelJSONReq(h, http.MethodPost, "/api/phones/reissue", p.csrfToken, map[string]any{"fingerprint": strings.Repeat("a", 64)})
	assert.Equal(t, http.StatusBadRequest, rec.Code)
}

func TestVpnPanel_PhonesAPI_Reissue(t *testing.T) {
	p, reg, _ := newTestVpnPanelWithPhones(t, true)
	h := p.handler()

	rec := doPanelJSONReq(h, http.MethodPost, "/api/phones/issue", p.csrfToken, map[string]any{
		"name":     "iPhone 16",
		"ttlHours": 24,
	})
	require.Equal(t, http.StatusOK, rec.Code)
	var issued IssuedPhone
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &issued))

	// Method, CSRF, and input validation
	rec = doPanelJSONReq(h, http.MethodGet, "/api/phones/reissue", "", nil)
	assert.Equal(t, http.StatusMethodNotAllowed, rec.Code)

	rec = doPanelJSONReq(h, http.MethodPost, "/api/phones/reissue", "", map[string]any{
		"fingerprint": issued.Record.Fingerprint,
	})
	assert.Equal(t, http.StatusForbidden, rec.Code)

	rec = doPanelJSONReq(h, http.MethodPost, "/api/phones/reissue", p.csrfToken, map[string]any{
		"fingerprint": "bad",
	})
	assert.Equal(t, http.StatusBadRequest, rec.Code)

	rec = doPanelJSONReq(h, http.MethodPost, "/api/phones/reissue", p.csrfToken, map[string]any{
		"fingerprint": strings.Repeat("f", 64),
	})
	assert.Equal(t, http.StatusNotFound, rec.Code)

	// Reissue active phone preserves IP & Name, returns Cache-Control: no-store + QR PNG
	rec = doPanelJSONReq(h, http.MethodPost, "/api/phones/reissue", p.csrfToken, map[string]any{
		"fingerprint": issued.Record.Fingerprint,
		"ttl_hours":   12,
	})
	require.Equal(t, http.StatusOK, rec.Code)
	assert.Equal(t, "no-store", rec.Header().Get("Cache-Control"))
	var reissued IssuedPhone
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &reissued))
	assert.Equal(t, issued.Record.IP, reissued.Record.IP)
	assert.Equal(t, issued.Record.Name, reissued.Record.Name)
	assert.NotEqual(t, issued.Record.Fingerprint, reissued.Record.Fingerprint)
	assert.True(t, strings.HasPrefix(reissued.QRPngDataURL, "data:image/png;base64,"))
	reissuedProf, err := DecodePhoneProfileQR(reissued.QRText)
	require.NoError(t, err)
	assert.Equal(t, issued.Record.IP, reissuedProf.VpnPrefix.Addr().String())
	assert.Equal(t, issued.Record.Name, reissuedProf.Name)

	// Old fingerprint is now revoked -> 409 Conflict
	rec = doPanelJSONReq(h, http.MethodPost, "/api/phones/reissue", p.csrfToken, map[string]any{
		"fingerprint": issued.Record.Fingerprint,
	})
	assert.Equal(t, http.StatusConflict, rec.Code)

	// Expired record -> 409 Conflict
	expiredFP := strings.Repeat("d", 64)
	require.NoError(t, reg.RegisterPhone(PhoneRecord{
		Fingerprint:       expiredFP,
		Name:              "Expired Phone",
		IP:                "10.99.0.181",
		IssuerFingerprint: issued.Record.IssuerFingerprint,
		IssuerName:        issued.Record.IssuerName,
		CreatedAt:         reg.now().Add(-48 * time.Hour).Unix(),
		ExpiresAt:         reg.now().Add(-time.Hour).Unix(),
	}))
	rec = doPanelJSONReq(h, http.MethodPost, "/api/phones/reissue", p.csrfToken, map[string]any{
		"fingerprint": expiredFP,
	})
	assert.Equal(t, http.StatusConflict, rec.Code)
}

func TestVpnPanel_And_Map_MobileUIContracts(t *testing.T) {
	p, _, _ := newTestVpnPanelWithPhones(t, true)
	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:4288/", nil)
	rec := httptest.NewRecorder()
	p.handler().ServeHTTP(rec, req)
	require.Equal(t, http.StatusOK, rec.Code)

	csp := rec.Header().Get("Content-Security-Policy")
	assert.Contains(t, csp, "img-src 'self' data:")

	body := rec.Body.String()
	for _, want := range []string{
		`id="phonesCard"`,
		`id="phonesBadge"`,
		`id="phonesSyncBtn"`,
		`id="killAllPhonesBtn"`,
		`id="phoneIssueBar"`,
		`id="issuePhoneBtn"`,
		`id="phoneNameDialog"`,
		`id="phoneNameDialogInput"`,
		`aria-label="Phone name"`,
		`placeholder="e.g. Pixel 9, Work phone"`,
		`id="phoneNameDialogErr"`,
		`id="phoneQrBox"`,
		`id="phoneQrImg"`,
		`id="phoneQrMeta"`,
		`id="phoneQrText"`,
		`id="renamePhoneQrBtn"`,
		`id="hidePhoneQrBtn"`,
		`id="phoneIssuersBar"`,
		`id="phonesTable"`,
		`activePhoneQrFp`,
		`activePhoneQrIssuerFp`,
		`activePhoneQrRec`,
		`fmtValidUntil`,
		`fmtDurationShort`,
		`/api/phones/rename`,
		`data-rename-phone`,
		`fp.slice(0, 8)`,
		`.table-wrap{overflow-x:auto;-webkit-overflow-scrolling:touch;max-width:100%}`,
		`@media(max-width:720px)`,
		`min-height:44px`,
	} {
		assert.Contains(t, body, want)
	}

	// Verify /map mobile rules as well
	mapReq := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080/map", nil)
	mapRec := httptest.NewRecorder()
	mapUIHandler().ServeHTTP(mapRec, mapReq)
	require.Equal(t, http.StatusOK, mapRec.Code)
	mapBody := mapRec.Body.String()
	for _, want := range []string{
		`@media(max-width:1100px){main{grid-template-columns:minmax(0,1fr)}}`,
		`@media(max-width:720px)`,
		`.table-wrap{overflow-x:auto;-webkit-overflow-scrolling:touch;max-width:100%}`,
		`min-height:44px`,
		`height:min(68vw,380px);min-height:260px`,
	} {
		assert.Contains(t, mapBody, want)
	}
}
