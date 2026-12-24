package main

import (
	"crypto/fips140"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"runtime/debug"
	"strings"

	"github.com/slackhq/nebula"
	"github.com/slackhq/nebula/cert"
	"github.com/slackhq/nebula/cmd/internal/ctl"
	"github.com/slackhq/nebula/config"
	"github.com/slackhq/nebula/controlplane"
	"github.com/slackhq/nebula/localapi"
	"github.com/slackhq/nebula/logging"
	"github.com/slackhq/nebula/util"
	"go.yaml.in/yaml/v3"
)

// A version string that can be set with
//
//	-ldflags "-X main.Build=SOMEVERSION"
//
// at compile-time.
var Build string

func init() {
	if Build == "" {
		info, ok := debug.ReadBuildInfo()
		if !ok {
			return
		}

		Build = strings.TrimPrefix(info.Main.Version, "v")
	}
}

func main() {
	// commands are either `nebula ctl ...` or `nebula -<flag> ...`
	if code, done := ctl.Subcommand(os.Args); done {
		os.Exit(code)
	}

	configPath := flag.String("config", "", "Path to either a file or directory to load configuration from")
	configTest := flag.Bool("test", false, "Test the config and print the end result. Non zero exit indicates a faulty config")
	vpnRestore := flag.Bool("vpn-restore", false, "Restore host routing, PF killswitch, DNS, and remove persisted vpn_panel Always-On state, then exit")
	keygenMode := flag.Bool("keygen", false, "Generate a Nebula keypair (-out-key, -out-pub) and exit")
	outKey := flag.String("out-key", "", "Path to write generated private key (used with -keygen)")
	outPub := flag.String("out-pub", "", "Path to write generated public key (used with -keygen)")
	keygenCurve := flag.String("curve", "25519", "ECDH curve to use with -keygen")
	enrollApply := flag.String("enroll-apply", "", "Apply an EnrollResponse JSON file (or '-' for stdin) into -config-dir and exit")
	configDir := flag.String("config-dir", "/etc/nebula", "Target configuration directory for -enroll-apply")
	outDir := flag.String("out-dir", "", "Alias for -config-dir (used with -enroll-apply)")
	enrollIn := flag.String("in", "", "Input EnrollResponse JSON file when -enroll-apply=true")
	printVersion := flag.Bool("version", false, "Print version")
	printUsage := flag.Bool("help", false, "Print command line usage")

	flag.Parse()

	// A word after the daemon's flags is `ctl` in the other place an operator puts it,
	// or a mistyped subcommand, and either way not a daemon to start; see Trailing.
	if code, done := ctl.Trailing(flag.Args(), *configPath); done {
		os.Exit(code)
	}

	if *printVersion {
		fmt.Printf("Version: %s\n", Build)
		os.Exit(0)
	}

	if *printUsage {
		flag.Usage()
		os.Exit(0)
	}

	if *keygenMode {
		os.Exit(runKeygen(*outKey, *outPub, *keygenCurve))
	}

	if *enrollApply != "" {
		targetDir := *configDir
		if strings.TrimSpace(*outDir) != "" {
			targetDir = *outDir
		}
		inputPath := *enrollApply
		if inputPath == "true" && strings.TrimSpace(*enrollIn) != "" {
			inputPath = *enrollIn
		}
		os.Exit(runEnrollApply(inputPath, targetDir))
	}

	if *vpnRestore {
		os.Exit(runVpnRestore(*configPath))
	}

	if *configPath == "" {
		p, err := config.DefaultPath()
		if err != nil {
			fmt.Println(err)
			os.Exit(1)
		}
		*configPath = p
	}

	l := logging.NewLogger(os.Stdout)

	if !*configTest {
		if recovered, rErr := recoverPendingRollbackIfBootFails(l, *configPath, Build); rErr != nil {
			l.Warn("Pre-boot pending rollback recovery check failed", "error", rErr)
		} else if recovered {
			l.Warn("Restored last_known_good config from pending rollback before startup", "config", *configPath)
		}
	}

	c := config.NewC(l)
	err := c.Load(*configPath)
	if err != nil {
		fmt.Printf("failed to load config: %s", err)
		os.Exit(1)
	}

	if err := logging.ApplyConfig(l, c); err != nil {
		fmt.Printf("failed to apply logging config: %s", err)
		os.Exit(1)
	}
	c.RegisterReloadCallback(func(c *config.C, r *config.Reload) {
		if err := logging.ApplyConfig(l, c); err != nil {
			l.Error("Failed to reconfigure logger on reload", "error", err)
			r.Failed()
		}
	})

	ctrl, err := nebula.Main(c, *configTest, Build, l, nil)
	if err != nil {
		util.LogWithContextIfNeeded("Failed to start", err, l)
		os.Exit(1)
	}

	if !*configTest {
		if err := ctrl.Start(); err != nil {
			util.LogWithContextIfNeeded("Error while running", err, l)
			os.Exit(1)
		}

		local := localapi.Wire(ctrl.Context(), l, c, ctrl.Commands(), ctrl.InfoHandler())

		go ctrl.ShutdownBlock()
		notifyReady(l)

		err := ctrl.Wait()

		// os.Exit skips deferred calls, so the sockets are removed here, before either
		// exit below, rather than left to a deferred Stop that would never run.
		local.Stop()

		if err != nil {
			l.Error("Nebula stopped due to fatal error", "error", err)
			os.Exit(2)
		}

		l.Info("Goodbye")
	}

	os.Exit(0)
}

func runVpnRestore(configPath string) int {
	l := logging.NewLogger(os.Stdout)
	return runVpnRestoreWith(l, configPath, config.DefaultPath, nebula.RestoreVpnPanelState)
}

func runVpnRestoreWith(
	l *slog.Logger,
	configPath string,
	defaultPathFn func() (string, error),
	restoreFn func(*slog.Logger, string) error,
) int {
	if configPath == "" && defaultPathFn != nil {
		if p, err := defaultPathFn(); err == nil {
			configPath = p
		}
	}
	stateDir := ""
	if configPath != "" {
		c := config.NewC(l)
		if err := c.Load(configPath); err != nil {
			l.Warn("Failed to load config during -vpn-restore; falling back to default vpn_panel state_dir",
				"config", configPath, "error", err)
		} else {
			stateDir = strings.TrimSpace(c.GetString("vpn_panel.state_dir", ""))
		}
	}
	if err := restoreFn(l, stateDir); err != nil {
		fmt.Fprintf(os.Stderr, "failed to restore vpn_panel state: %s\n", err)
		return 1
	}
	l.Info("Restored vpn_panel OS state and cleared Always-On desired state")
	return 0
}

func runKeygen(outKeyPath, outPubPath, curveName string) int {
	if err := runKeygenWith(outKeyPath, outPubPath, curveName); err != nil {
		fmt.Fprintf(os.Stderr, "keygen failed: %s\n", err)
		return 1
	}
	return 0
}

func runKeygenWith(outKeyPath, outPubPath, curveName string) error {
	outKeyPath = strings.TrimSpace(outKeyPath)
	outPubPath = strings.TrimSpace(outPubPath)
	if outKeyPath == "" {
		return fmt.Errorf("-out-key is required")
	}
	if outPubPath == "" {
		return fmt.Errorf("-out-pub is required")
	}
	curve, ok := cert.CurveByName(strings.TrimSpace(curveName))
	if !ok {
		return fmt.Errorf("invalid curve: %s", curveName)
	}
	if fips140.Enforced() && !curve.FIPSApproved() {
		return fmt.Errorf("use of %s is not allowed in FIPS 140-only mode", curve)
	}
	pub, priv, err := cert.GenerateKeypair(curve)
	if err != nil {
		return fmt.Errorf("generate %s keypair: %w", curve, err)
	}
	if err := writeAtomicMode(outKeyPath, cert.MarshalPrivateKeyToPEM(curve, priv), 0o600); err != nil {
		return fmt.Errorf("write private key: %w", err)
	}
	if err := writeAtomicMode(outPubPath, cert.MarshalPublicKeyToPEM(curve, pub), 0o644); err != nil {
		return fmt.Errorf("write public key: %w", err)
	}
	return nil
}

func runEnrollApply(inputPath, configDir string) int {
	var r io.Reader
	if strings.TrimSpace(inputPath) == "-" {
		r = os.Stdin
	} else {
		f, err := os.Open(strings.TrimSpace(inputPath))
		if err != nil {
			fmt.Fprintf(os.Stderr, "enroll-apply failed: open %s: %s\n", inputPath, err)
			return 1
		}
		defer f.Close()
		r = f
	}
	if err := applyEnrollResponse(r, configDir); err != nil {
		fmt.Fprintf(os.Stderr, "enroll-apply failed: %s\n", err)
		return 1
	}
	return 0
}

const maxEnrollResponseBytes = 8 << 20

func applyEnrollResponse(r io.Reader, configDir string) error {
	configDir = strings.TrimSpace(configDir)
	if configDir == "" {
		return fmt.Errorf("-config-dir must not be empty")
	}

	raw, err := io.ReadAll(io.LimitReader(r, maxEnrollResponseBytes+1))
	if err != nil {
		return fmt.Errorf("read enroll response: %w", err)
	}
	if len(raw) > maxEnrollResponseBytes {
		return fmt.Errorf("enroll response exceeds %d bytes", maxEnrollResponseBytes)
	}
	var resp controlplane.EnrollResponse
	if err := json.Unmarshal(raw, &resp); err != nil {
		return fmt.Errorf("decode enroll response JSON: %w", err)
	}
	if strings.TrimSpace(resp.CACertPEM) == "" {
		return fmt.Errorf("enroll response missing ca_cert_pem")
	}
	if strings.TrimSpace(resp.CertPEM) == "" {
		return fmt.Errorf("enroll response missing cert_pem")
	}
	if strings.TrimSpace(resp.InitialConfigYAML) == "" {
		return fmt.Errorf("enroll response missing initial_config_yaml")
	}

	if err := validateEnrollCertificates(&resp); err != nil {
		return err
	}

	// Validate InitialConfigYAML BEFORE writing any files into configDir.
	if err := validateEnrollConfigYAML(resp.InitialConfigYAML, &resp); err != nil {
		return err
	}

	if err := os.MkdirAll(configDir, 0o700); err != nil {
		return fmt.Errorf("create config directory %s: %w", configDir, err)
	}

	caPath := filepath.Join(configDir, "ca.crt")
	if err := writeAtomicMode(caPath, []byte(resp.CACertPEM), 0o644); err != nil {
		return fmt.Errorf("write %s: %w", caPath, err)
	}
	if strings.TrimSpace(resp.IssuerCertPEM) != "" {
		issuerPath := filepath.Join(configDir, "issuer.crt")
		if err := writeAtomicMode(issuerPath, []byte(resp.IssuerCertPEM), 0o644); err != nil {
			return fmt.Errorf("write %s: %w", issuerPath, err)
		}
	}
	certPath := filepath.Join(configDir, "node.crt")
	if err := writeAtomicMode(certPath, []byte(resp.CertPEM), 0o644); err != nil {
		return fmt.Errorf("write %s: %w", certPath, err)
	}

	cfgPath := filepath.Join(configDir, "config.yaml")
	if err := writeAtomicMode(cfgPath, []byte(resp.InitialConfigYAML), 0o600); err != nil {
		return fmt.Errorf("write %s: %w", cfgPath, err)
	}
	return nil
}

func validateEnrollCertificates(resp *controlplane.EnrollResponse) error {
	if strings.Contains(strings.ToUpper(resp.CACertPEM), "PRIVATE") ||
		strings.Contains(strings.ToUpper(resp.CertPEM), "PRIVATE") ||
		strings.Contains(strings.ToUpper(resp.IssuerCertPEM), "PRIVATE") {
		return fmt.Errorf("enroll response certificates must not contain private keys")
	}

	caCert, caRest, err := cert.UnmarshalCertificateFromPEM([]byte(resp.CACertPEM))
	if err != nil || len(strings.TrimSpace(string(caRest))) > 0 {
		return fmt.Errorf("invalid ca_cert_pem: %v", err)
	}
	if !caCert.IsCA() {
		return fmt.Errorf("ca_cert_pem is not a CA certificate")
	}

	if strings.TrimSpace(resp.IssuerCertPEM) != "" {
		issuerCert, icRest, err := cert.UnmarshalCertificateFromPEM([]byte(resp.IssuerCertPEM))
		if err != nil || len(strings.TrimSpace(string(icRest))) > 0 {
			return fmt.Errorf("invalid issuer_cert_pem: %v", err)
		}
		if !issuerCert.IsCA() {
			return fmt.Errorf("issuer_cert_pem is not a CA certificate")
		}
	}

	leafCert, leafRest, err := cert.UnmarshalCertificateFromPEM([]byte(resp.CertPEM))
	if err != nil || len(strings.TrimSpace(string(leafRest))) > 0 {
		return fmt.Errorf("invalid cert_pem: %v", err)
	}
	if leafCert.IsCA() {
		return fmt.Errorf("cert_pem must be a host certificate, not a CA")
	}
	return nil
}

func validateEnrollConfigYAML(rawYAML string, resp *controlplane.EnrollResponse) error {
	var doc map[string]any
	if err := yaml.Unmarshal([]byte(rawYAML), &doc); err != nil {
		return fmt.Errorf("parse initial_config_yaml: %w", err)
	}
	if doc == nil {
		doc = make(map[string]any)
	}
	if pkiMap, ok := doc["pki"].(map[string]any); ok {
		if caVal, _ := pkiMap["ca"].(string); caVal != "" && !strings.Contains(caVal, "-----BEGIN ") {
			pkiMap["ca"] = resp.CACertPEM
		}
		if certVal, _ := pkiMap["cert"].(string); certVal != "" && !strings.Contains(certVal, "-----BEGIN ") {
			pkiMap["cert"] = resp.CertPEM
		}
		if icVal, _ := pkiMap["issuer_cert"].(string); icVal != "" && !strings.Contains(icVal, "-----BEGIN ") && strings.TrimSpace(resp.IssuerCertPEM) != "" {
			pkiMap["issuer_cert"] = resp.IssuerCertPEM
		}
	}
	stagedYAML, err := yaml.Marshal(doc)
	if err != nil {
		return fmt.Errorf("marshal staged initial_config_yaml: %w", err)
	}

	discardLogger := slog.New(slog.NewTextHandler(io.Discard, nil))
	vc := config.NewC(discardLogger)
	if err := vc.LoadString(string(stagedYAML)); err != nil {
		return fmt.Errorf("parse initial_config_yaml: %w", err)
	}
	if _, err := nebula.Main(vc, true, Build, discardLogger, nil); err != nil {
		return fmt.Errorf("validate initial_config_yaml: %w", err)
	}
	return nil
}

func recoverPendingRollbackIfBootFails(l *slog.Logger, configPath, buildVersion string) (bool, error) {
	configPath = strings.TrimSpace(configPath)
	if configPath == "" {
		return false, nil
	}

	discardLogger := slog.New(slog.NewTextHandler(io.Discard, nil))
	c := config.NewC(discardLogger)
	var bootErr error
	var configuredStateDir string
	if err := c.Load(configPath); err != nil {
		bootErr = err
	} else {
		configuredStateDir = strings.TrimSpace(c.GetString("sync_agent.state_dir", ""))
		if _, err := nebula.Main(c, true, buildVersion, discardLogger, nil); err != nil {
			bootErr = err
		}
	}
	if bootErr == nil {
		return false, nil
	}

	candidateDirs := make([]string, 0, 3)
	if configuredStateDir != "" {
		candidateDirs = append(candidateDirs, configuredStateDir)
	}
	cfgDir := filepath.Dir(configPath)
	candidateDirs = append(candidateDirs, cfgDir, filepath.Join(cfgDir, "state"))

	var (
		pendingPath string
		stateDir    string
		pending     controlplane.PendingRollbackState
		found       bool
	)
	cleanCfgPath := filepath.Clean(configPath)
	for _, dir := range candidateDirs {
		if dir == "" {
			continue
		}
		p := filepath.Join(dir, controlplane.PendingRollbackFileName)
		raw, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		var cand controlplane.PendingRollbackState
		if err := json.Unmarshal(raw, &cand); err != nil {
			continue
		}
		if cand.ConfigPath != "" && filepath.Clean(cand.ConfigPath) != cleanCfgPath {
			continue
		}
		pendingPath = p
		stateDir = dir
		pending = cand
		found = true
		break
	}
	if !found {
		return false, nil
	}

	backupPath := strings.TrimSpace(pending.BackupPath)
	if backupPath == "" {
		backupPath = filepath.Join(stateDir, controlplane.LastKnownGoodFileName)
	}
	goodBytes, err := os.ReadFile(backupPath)
	if err != nil || len(goodBytes) == 0 {
		return false, fmt.Errorf("read backup config %s: %w (original boot error: %v)", backupPath, err, bootErr)
	}

	reason := fmt.Sprintf("pre-boot config validation failed: %v", bootErr)
	statePath := filepath.Join(stateDir, controlplane.SyncStateFileName)
	var st controlplane.SyncState
	if existing, err := os.ReadFile(statePath); err == nil {
		_ = json.Unmarshal(existing, &st)
	}
	st.CurrentRev = pending.PreviousRev
	st.LastGoodRev = pending.PreviousRev
	st.FailedRev = pending.TargetRev
	st.LastRollbackReason = reason
	stateBytes, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return false, err
	}
	stateBytes = append(stateBytes, '\n')
	if err := writeAtomicMode(statePath, stateBytes, 0o600); err != nil {
		return false, fmt.Errorf("persist rollback sync_state.json: %w", err)
	}

	if err := writeAtomicMode(configPath, goodBytes, 0o600); err != nil {
		return false, fmt.Errorf("restore %s from %s: %w", configPath, backupPath, err)
	}

	if err := os.Remove(pendingPath); err != nil && !os.IsNotExist(err) {
		return false, fmt.Errorf("remove %s: %w", pendingPath, err)
	}
	_ = syncDir(stateDir)
	return true, nil
}

func writeAtomicMode(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".dabula-cli-*.tmp")
	if err != nil {
		return err
	}
	tmp := f.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmp)
		}
	}()
	if err := f.Chmod(mode); err != nil {
		_ = f.Close()
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	cleanup = false
	if err := syncDir(dir); err != nil {
		return err
	}
	return nil
}

func syncDir(dir string) error {
	df, err := os.Open(dir)
	if err != nil {
		return err
	}
	err = df.Sync()
	closeErr := df.Close()
	if err != nil {
		return err
	}
	return closeErr
}
