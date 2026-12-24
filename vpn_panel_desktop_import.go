package nebula

import (
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/slackhq/nebula/cert"
	"github.com/slackhq/nebula/config"
	"github.com/slackhq/nebula/overlay"
)

const (
	maxDesktopImportBodyBytes = 160 << 10
)

var (
	desktopImportDeepLinkRe = regexp.MustCompile(`(?i)dabula://(?:import|enroll)\?[^\s<>"'()]+`)
	desktopImportTokenRe    = regexp.MustCompile(`dabula1:[A-Za-z0-9_-]+`)
	desktopImportNameRe     = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,47}$`)
)

// ExtractDabulaPayload extracts a "dabula1:..." payload from raw QR text,
// a "dabula://import?p=..." or "dabula://enroll?p=..." deep link, or pasted text.
func ExtractDabulaPayload(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", errors.New("empty dabula payload")
	}

	if !strings.HasPrefix(strings.ToLower(s), "dabula://") {
		if link := desktopImportDeepLinkRe.FindString(s); link != "" {
			s = link
		}
	}

	if strings.HasPrefix(strings.ToLower(s), "dabula://") {
		u, err := url.Parse(s)
		if err != nil {
			return "", fmt.Errorf("invalid dabula:// URI: %w", err)
		}
		action := strings.ToLower(strings.TrimSpace(u.Host))
		if action == "" {
			action = strings.ToLower(strings.Trim(u.Path, "/"))
		}
		if action != "import" && action != "enroll" {
			return "", fmt.Errorf("unsupported dabula:// action %q", action)
		}
		q := u.Query()
		candidate := strings.TrimSpace(q.Get("p"))
		if candidate == "" {
			candidate = strings.TrimSpace(q.Get("payload"))
		}
		if candidate == "" {
			return "", errors.New("dabula:// URI missing p payload parameter")
		}
		s = candidate
	}

	if !strings.HasPrefix(s, phoneProfileQRPrefix) {
		if match := desktopImportTokenRe.FindString(s); match != "" {
			s = match
		}
	}

	if !strings.HasPrefix(s, phoneProfileQRPrefix) {
		return "", errors.New("payload does not contain a dabula1: profile")
	}
	if len(s) > phoneProfileMaxEncodedLen {
		return "", fmt.Errorf("dabula1 payload exceeds max length (%d)", phoneProfileMaxEncodedLen)
	}
	if !desktopImportTokenRe.MatchString(s) || desktopImportTokenRe.FindString(s) != s {
		return "", errors.New("dabula1 payload contains invalid characters")
	}
	return s, nil
}

// BuildDabulaDeepLink wraps a dabula1: QR payload into a dabula://import deep link.
func BuildDabulaDeepLink(qrText string) string {
	return "dabula://import?p=" + url.QueryEscape(strings.TrimSpace(qrText))
}

type desktopImportInspectRequest struct {
	Payload string `json:"payload"`
}

type desktopImportLighthouseView struct {
	Name      string   `json:"name,omitempty"`
	VPNIP     string   `json:"vpn_ip"`
	Endpoints []string `json:"endpoints"`
}

type desktopImportExitView struct {
	Name  string `json:"name,omitempty"`
	VPNIP string `json:"vpn_ip"`
}

type desktopImportInspectResponse struct {
	Name         string                        `json:"name"`
	VPNIP        string                        `json:"vpn_ip"`
	CIDR         string                        `json:"cidr"`
	CertNotAfter string                        `json:"cert_not_after"`
	Lighthouses  []desktopImportLighthouseView `json:"lighthouses"`
	Exits        []desktopImportExitView       `json:"exits"`
	Relays       []string                      `json:"relays"`
	ConfigYAML   string                        `json:"config_yaml"`
	DeepLink     string                        `json:"deep_link"`
}

type desktopImportSaveRequest struct {
	Payload string `json:"payload"`
	Name    string `json:"name,omitempty"`
	Confirm bool   `json:"confirm"`
}

type desktopImportSaveResponse struct {
	SavedPath     string `json:"saved_path"`
	Name          string `json:"name"`
	VPNIP         string `json:"vpn_ip"`
	LaunchCommand string `json:"launch_command"`
}

func sanitizeDesktopProfileName(raw string) (string, error) {
	name := strings.TrimSpace(raw)
	if name == "" {
		return "", errors.New("profile name must not be empty")
	}
	if strings.Contains(name, "..") || strings.ContainsAny(name, `/\`) {
		return "", errors.New("profile name contains invalid path characters")
	}
	if !desktopImportNameRe.MatchString(name) {
		return "", errors.New("profile name must match ^[a-zA-Z0-9][a-zA-Z0-9._-]{0,47}$")
	}
	return name, nil
}

func (p *vpnPanel) serveDesktopImportInspect(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writePanelError(w, r, http.StatusMethodNotAllowed, "method not allowed")
		return
	}

	var req desktopImportInspectRequest
	if err := decodePanelJSONLimit(w, r, &req, maxDesktopImportBodyBytes); err != nil {
		writePanelError(w, r, http.StatusBadRequest, err.Error())
		return
	}

	payload, err := ExtractDabulaPayload(req.Payload)
	if err != nil {
		writePanelError(w, r, http.StatusBadRequest, err.Error())
		return
	}

	prof, err := DecodePhoneProfileQR(payload)
	if err != nil {
		writePanelError(w, r, http.StatusBadRequest, err.Error())
		return
	}

	phoneCert, err := cert.UnmarshalCertificate(prof.PhoneCertVersion, prof.PhoneCert)
	if err != nil {
		writePanelError(w, r, http.StatusBadRequest, fmt.Sprintf("invalid certificate in profile: %v", err))
		return
	}

	stateDir := resolvedVpnPanelStateDir(p.cfg.StateDir)
	yamlStr, err := RenderPhoneProfileConfigYAML(prof, PhoneConfigOptions{
		StateDir: stateDir,
	})
	if err != nil {
		writePanelError(w, r, http.StatusBadRequest, err.Error())
		return
	}

	lhs := make([]desktopImportLighthouseView, 0, len(prof.Lighthouses))
	for _, lh := range prof.Lighthouses {
		eps := make([]string, 0, len(lh.Endpoints))
		for _, ep := range lh.Endpoints {
			eps = append(eps, ep.String())
		}
		lhs = append(lhs, desktopImportLighthouseView{
			Name:      lh.Name,
			VPNIP:     lh.VpnIP.String(),
			Endpoints: eps,
		})
	}

	exits := make([]desktopImportExitView, 0, len(prof.Exits))
	for _, ex := range prof.Exits {
		exits = append(exits, desktopImportExitView{
			Name:  ex.Name,
			VPNIP: ex.VpnIP.String(),
		})
	}

	relays := make([]string, 0, len(prof.Relays))
	for _, relayIP := range prof.Relays {
		relays = append(relays, relayIP.String())
	}

	writePanelJSON(w, http.StatusOK, desktopImportInspectResponse{
		Name:         prof.Name,
		VPNIP:        prof.VpnPrefix.Addr().String(),
		CIDR:         prof.VpnPrefix.String(),
		CertNotAfter: phoneCert.NotAfter().UTC().Format(time.RFC3339),
		Lighthouses:  lhs,
		Exits:        exits,
		Relays:       relays,
		ConfigYAML:   yamlStr,
		DeepLink:     BuildDabulaDeepLink(payload),
	})
}

func (p *vpnPanel) serveDesktopImportSave(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writePanelError(w, r, http.StatusMethodNotAllowed, "method not allowed")
		return
	}

	var req desktopImportSaveRequest
	if err := decodePanelJSONLimit(w, r, &req, maxDesktopImportBodyBytes); err != nil {
		writePanelError(w, r, http.StatusBadRequest, err.Error())
		return
	}
	if !req.Confirm {
		writePanelError(w, r, http.StatusBadRequest, "confirm must be true before saving desktop config")
		return
	}

	payload, err := ExtractDabulaPayload(req.Payload)
	if err != nil {
		writePanelError(w, r, http.StatusBadRequest, err.Error())
		return
	}

	prof, err := DecodePhoneProfileQR(payload)
	if err != nil {
		writePanelError(w, r, http.StatusBadRequest, err.Error())
		return
	}

	rawName := req.Name
	if strings.TrimSpace(rawName) == "" {
		rawName = prof.Name
	}
	safeName, err := sanitizeDesktopProfileName(rawName)
	if err != nil {
		writePanelError(w, r, http.StatusBadRequest, err.Error())
		return
	}

	stateDir := resolvedVpnPanelStateDir(p.cfg.StateDir)
	yamlStr, err := RenderPhoneProfileConfigYAML(prof, PhoneConfigOptions{
		StateDir: stateDir,
	})
	if err != nil {
		writePanelError(w, r, http.StatusBadRequest, err.Error())
		return
	}

	c := config.NewC(p.l)
	if err := c.LoadString(yamlStr); err != nil {
		writePanelError(w, r, http.StatusBadRequest, fmt.Sprintf("invalid rendered YAML: %v", err))
		return
	}
	if _, err := Main(c, true, "vpn-panel", p.l, overlay.NewDeviceFromConfig); err != nil {
		writePanelError(w, r, http.StatusBadRequest, fmt.Sprintf("config validation failed: %v", err))
		return
	}

	importedDir := filepath.Join(stateDir, "imported")
	if err := os.MkdirAll(importedDir, 0o700); err != nil {
		writePanelError(w, r, http.StatusInternalServerError, fmt.Sprintf("create imported dir: %v", err))
		return
	}
	if err := os.Chmod(importedDir, 0o700); err != nil {
		writePanelError(w, r, http.StatusInternalServerError, fmt.Sprintf("chmod imported dir: %v", err))
		return
	}

	destPath := filepath.Join(importedDir, safeName+".yml")
	if err := atomicWriteDesktopConfigFile(destPath, []byte(yamlStr), 0o600); err != nil {
		writePanelError(w, r, http.StatusInternalServerError, fmt.Sprintf("save desktop config: %v", err))
		return
	}

	writePanelJSON(w, http.StatusOK, desktopImportSaveResponse{
		SavedPath:     destPath,
		Name:          safeName,
		VPNIP:         prof.VpnPrefix.Addr().String(),
		LaunchCommand: fmt.Sprintf("sudo nebula -config %q", destPath),
	})
}

func atomicWriteDesktopConfigFile(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".import-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}
