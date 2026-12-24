package nebula

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/slackhq/nebula/cert"
	"github.com/slackhq/nebula/config"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestVpnPanel_DesktopImport_ExtractAndDeepLink(t *testing.T) {
	prof := buildTestPhoneProfile(t, cert.Curve_CURVE25519, 2, 1)
	qrText, err := EncodePhoneProfileQR(prof)
	require.NoError(t, err)

	deepLink := BuildDabulaDeepLink(qrText)
	assert.True(t, strings.HasPrefix(deepLink, "dabula://import?p="))

	// 1. Raw dabula1:...
	got, err := ExtractDabulaPayload(qrText)
	require.NoError(t, err)
	assert.Equal(t, qrText, got)

	// 2. dabula://import?p=...
	got, err = ExtractDabulaPayload(deepLink)
	require.NoError(t, err)
	assert.Equal(t, qrText, got)

	// 3. dabula://enroll?p=...
	enrollLink := strings.Replace(deepLink, "dabula://import?", "dabula://enroll?", 1)
	got, err = ExtractDabulaPayload(enrollLink)
	require.NoError(t, err)
	assert.Equal(t, qrText, got)

	// 4. Pasted chat/email snippet containing dabula1:...
	pasted := "Here is your profile:\n" + qrText + "\nEnjoy!"
	got, err = ExtractDabulaPayload(pasted)
	require.NoError(t, err)
	assert.Equal(t, qrText, got)

	// 4b. Prose containing URL-encoded dabula://import?p=dabula1%3A... mid-sentence.
	proseDeepLink := "Tap this link: " + deepLink + " to enroll on desktop."
	got, err = ExtractDabulaPayload(proseDeepLink)
	require.NoError(t, err)
	assert.Equal(t, qrText, got)

	// 5. Invalid inputs rejected.
	for _, bad := range []string{"", "hello world", "dabula://unknown?p=" + qrText, "dabula://import"} {
		_, err := ExtractDabulaPayload(bad)
		require.Error(t, err, "expected error for %q", bad)
	}
}

func TestVpnPanel_DesktopImport_InspectSaveAndUI(t *testing.T) {
	p, _, _ := newTestVpnPanelWithPhones(t, false)
	h := p.handler()

	prof := buildTestPhoneProfile(t, cert.Curve_CURVE25519, 2, 1)
	qrText, err := EncodePhoneProfileQR(prof)
	require.NoError(t, err)
	deepLink := BuildDabulaDeepLink(qrText)

	// 1. UI HTML includes copyPhoneLinkBtn and desktop import controls.
	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:4288/", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	require.Equal(t, http.StatusOK, rec.Code)
	htmlBody := rec.Body.String()
	assert.Contains(t, htmlBody, `id="copyPhoneLinkBtn"`)
	assert.Contains(t, htmlBody, `id="desktopImportCard"`)
	assert.Contains(t, htmlBody, `id="desktopImportInspectBtn"`)
	assert.Contains(t, htmlBody, `id="desktopImportConfirmBtn"`)

	// 2. CSRF enforced on inspect & save.
	rec = doPanelJSONReq(h, http.MethodPost, "/api/desktop/import/inspect", "", map[string]any{"payload": qrText})
	assert.Equal(t, http.StatusForbidden, rec.Code)
	rec = doPanelJSONReq(h, http.MethodPost, "/api/desktop/import/save", "", map[string]any{"payload": qrText, "confirm": true})
	assert.Equal(t, http.StatusForbidden, rec.Code)

	// 3. Inspect succeeds from deepLink and NEVER writes to disk.
	rec = doPanelJSONReq(h, http.MethodPost, "/api/desktop/import/inspect", p.csrfToken, map[string]any{
		"payload": deepLink,
	})
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var inspectResp desktopImportInspectResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &inspectResp))
	assert.Equal(t, "phone-alice", inspectResp.Name)
	assert.Equal(t, "10.99.100.42", inspectResp.VPNIP)
	assert.Equal(t, "10.99.100.42/16", inspectResp.CIDR)
	assert.NotEmpty(t, inspectResp.CertNotAfter)
	assert.Len(t, inspectResp.Lighthouses, 2)
	assert.Len(t, inspectResp.Exits, 1)
	assert.NotEmpty(t, inspectResp.Relays)
	assert.Contains(t, inspectResp.ConfigYAML, "static_host_map:")
	assert.Equal(t, deepLink, inspectResp.DeepLink)

	importedDir := filepath.Join(p.cfg.StateDir, "imported")
	_, statErr := os.Stat(importedDir)
	assert.True(t, os.IsNotExist(statErr), "inspect must not create imported directory or files")

	// 4. Save without confirm=true rejected.
	rec = doPanelJSONReq(h, http.MethodPost, "/api/desktop/import/save", p.csrfToken, map[string]any{
		"payload": qrText,
		"name":    "laptop-01",
		"confirm": false,
	})
	assert.Equal(t, http.StatusBadRequest, rec.Code)

	// 5. Path traversal / unsafe names rejected.
	for _, badName := range []string{"../evil", "a/b", "a..b", ".hidden", "has space"} {
		rec = doPanelJSONReq(h, http.MethodPost, "/api/desktop/import/save", p.csrfToken, map[string]any{
			"payload": qrText,
			"name":    badName,
			"confirm": true,
		})
		assert.Equal(t, http.StatusBadRequest, rec.Code, "expected 400 for name %q", badName)
	}

	// 6. Valid save writes 0600 YAML that parses cleanly.
	rec = doPanelJSONReq(h, http.MethodPost, "/api/desktop/import/save", p.csrfToken, map[string]any{
		"payload": deepLink,
		"name":    "laptop-01",
		"confirm": true,
	})
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var saveResp desktopImportSaveResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &saveResp))
	wantPath := filepath.Join(importedDir, "laptop-01.yml")
	assert.Equal(t, wantPath, saveResp.SavedPath)
	assert.Equal(t, "laptop-01", saveResp.Name)
	assert.Equal(t, "10.99.100.42", saveResp.VPNIP)
	assert.Contains(t, saveResp.LaunchCommand, wantPath)

	info, err := os.Stat(wantPath)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o600), info.Mode().Perm())

	savedBytes, err := os.ReadFile(wantPath)
	require.NoError(t, err)
	cfgCheck := config.NewC(p.l)
	require.NoError(t, cfgCheck.LoadString(string(savedBytes)))
	assert.Equal(t, false, cfgCheck.GetBool("tun.disabled", true))
}
