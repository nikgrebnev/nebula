package mobile

import (
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"log/slog"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/slackhq/nebula"
	"github.com/slackhq/nebula/cert"
	"github.com/slackhq/nebula/config"
	"github.com/slackhq/nebula/overlay"
	"github.com/slackhq/nebula/test"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func buildTestPhoneQR(t *testing.T, curve cert.Curve) (string, *nebula.PhoneProfile) {
	t.Helper()
	now := time.Now().UTC().Truncate(time.Second)

	caPub, caPriv, err := cert.GenerateSigningKeypair(curve)
	require.NoError(t, err)
	rootCA, err := (&cert.TBSCertificate{
		Version:   cert.Version2,
		Name:      "test-root-ca",
		Networks:  []netip.Prefix{netip.MustParsePrefix("10.99.0.0/16")},
		NotBefore: now.Add(-24 * time.Hour),
		NotAfter:  now.Add(3650 * 24 * time.Hour),
		PublicKey: caPub,
		IsCA:      true,
		Curve:     curve,
	}).Sign(nil, curve, caPriv)
	require.NoError(t, err)

	subPub, subPriv, err := cert.GenerateSigningKeypair(curve)
	require.NoError(t, err)
	issuerCert, err := (&cert.TBSCertificate{
		Version:   cert.Version2,
		Name:      "issuer-node-01",
		Groups:    []string{"phones"},
		Networks:  []netip.Prefix{netip.MustParsePrefix("10.99.100.0/24")},
		NotBefore: now.Add(-1 * time.Hour),
		NotAfter:  now.Add(365 * 24 * time.Hour),
		PublicKey: subPub,
		IsCA:      true,
		Curve:     curve,
	}).Sign(rootCA, curve, caPriv)
	require.NoError(t, err)

	phonePub, phonePriv, err := cert.GenerateKeypair(curve)
	require.NoError(t, err)
	phonePfx := netip.MustParsePrefix("10.99.100.42/16")
	phoneCert, err := (&cert.TBSCertificate{
		Version:   cert.Version2,
		Name:      "phone-test",
		Groups:    []string{"phones"},
		Networks:  []netip.Prefix{phonePfx},
		NotBefore: now.Add(-1 * time.Minute),
		NotAfter:  now.Add(180 * 24 * time.Hour),
		PublicKey: phonePub,
		IsCA:      false,
		Curve:     curve,
	}).Sign(issuerCert, curve, subPriv)
	require.NoError(t, err)

	rootRaw, err := rootCA.Marshal()
	require.NoError(t, err)
	issuerRaw, err := issuerCert.Marshal()
	require.NoError(t, err)
	phoneRaw, err := phoneCert.Marshal()
	require.NoError(t, err)

	prof := &nebula.PhoneProfile{
		Version:           1,
		Name:              "phone-test",
		VpnPrefix:         phonePfx,
		RootCACert:        rootRaw,
		RootCACertVersion: rootCA.Version(),
		IssuerCert:        issuerRaw,
		IssuerCertVersion: issuerCert.Version(),
		PhoneCert:         phoneRaw,
		PhoneCertVersion:  phoneCert.Version(),
		PhoneKey:          phonePriv,
		Curve:             curve,
		Lighthouses: []nebula.PhoneProfileLighthouse{
			{
				VpnIP:     netip.MustParseAddr("10.99.0.1"),
				Endpoints: []netip.AddrPort{netip.MustParseAddrPort("198.51.100.10:4242")},
				Name:      "lh-01",
			},
		},
		Exits: []nebula.PhoneProfileExit{
			{VpnIP: netip.MustParseAddr("10.99.1.10"), Name: "exit-01"},
			{VpnIP: netip.MustParseAddr("10.99.1.11"), Name: "exit-02"},
		},
		Relays: []netip.Addr{netip.MustParseAddr("10.99.0.1")},
	}

	qr, err := nebula.EncodePhoneProfileQR(prof)
	require.NoError(t, err)
	return qr, prof
}

func TestInspectQR_ValidAndRedacted(t *testing.T) {
	qr, prof := buildTestPhoneQR(t, cert.Curve_CURVE25519)

	metaJSON, err := InspectQR(qr)
	require.NoError(t, err)
	assert.NotContains(t, metaJSON, "PRIVATE KEY")

	keyPEM := string(cert.MarshalPrivateKeyToPEM(prof.Curve, prof.PhoneKey))
	assert.NotContains(t, metaJSON, strings.TrimSpace(keyPEM))

	var meta struct {
		Version     int             `json:"version"`
		Name        string          `json:"name"`
		VpnIP       string          `json:"vpn_ip"`
		Issuer      string          `json:"issuer"`
		NotBefore   int64           `json:"not_before"`
		NotAfter    int64           `json:"not_after"`
		Lighthouses []string        `json:"lighthouses"`
		Exits       []inspectQRExit `json:"exits"`
	}
	require.NoError(t, json.Unmarshal([]byte(metaJSON), &meta))
	assert.Equal(t, 1, meta.Version)
	assert.Equal(t, "phone-test", meta.Name)
	assert.Equal(t, "10.99.100.42", meta.VpnIP)
	assert.Equal(t, "issuer-node-01", meta.Issuer)
	assert.Greater(t, meta.NotAfter, meta.NotBefore)
	assert.Equal(t, []string{"10.99.0.1"}, meta.Lighthouses)
	assert.Equal(t, []inspectQRExit{
		{IP: "10.99.1.10", Name: "exit-01"},
		{IP: "10.99.1.11", Name: "exit-02"},
	}, meta.Exits)
}

func TestInspectQR_RejectsMalformedTamperedWrongChain(t *testing.T) {
	qr, prof := buildTestPhoneQR(t, cert.Curve_CURVE25519)

	_, err := InspectQR("")
	require.Error(t, err)

	_, err = InspectQR("dabula1:invalid-payload")
	require.Error(t, err)

	// Tamper compressed payload
	raw := []byte(qr)
	raw[len(raw)-3] ^= 0x05
	_, err = InspectQR(string(raw))
	require.Error(t, err)

	// Wrong-chain QR: re-sign phone cert with a different unrelated CA
	otherPub, otherPriv, err := cert.GenerateSigningKeypair(cert.Curve_CURVE25519)
	require.NoError(t, err)
	otherCA, err := (&cert.TBSCertificate{
		Version:   cert.Version2,
		Name:      "rogue-ca",
		Networks:  []netip.Prefix{netip.MustParsePrefix("10.99.0.0/16")},
		NotBefore: time.Now().Add(-time.Hour),
		NotAfter:  time.Now().Add(24 * time.Hour),
		PublicKey: otherPub,
		IsCA:      true,
		Curve:     cert.Curve_CURVE25519,
	}).Sign(nil, cert.Curve_CURVE25519, otherPriv)
	require.NoError(t, err)
	otherRaw, err := otherCA.Marshal()
	require.NoError(t, err)

	wrongChain := *prof
	wrongChain.RootCACert = otherRaw
	wrongChain.RootCACertVersion = otherCA.Version()
	_, err = nebula.EncodePhoneProfileQR(&wrongChain)
	require.Error(t, err)
}

func TestRenderAndroidConfigYAML_PassesNebulaMainConfigTest(t *testing.T) {
	qr, _ := buildTestPhoneQR(t, cert.Curve_CURVE25519)

	yamlStr, err := renderAndroidConfigYAML(qr, t.TempDir())
	require.NoError(t, err)

	l := test.NewLogger()
	c := config.NewC(l)
	require.NoError(t, c.LoadString(yamlStr))

	ctrl, err := nebula.Main(c, true, buildVersion, l, overlay.NewDeviceFromConfig)
	require.NoError(t, err)
	assert.Nil(t, ctrl)

	assert.True(t, c.GetBool("vpn_panel.enabled", false))
	assert.Equal(t, "127.0.0.1:4288", c.GetString("vpn_panel.listen", ""))
	assert.Equal(t, "127.0.0.1:4280", c.GetString("status.listen", ""))
	assert.True(t, c.GetBool("exit_client.enabled", false))
	assert.True(t, c.GetBool("exit_client.default_enabled", false))
	assert.Equal(t, 1280, c.GetInt("tun.mtu", 0))
	assert.False(t, c.GetBool("tun.disabled", true))
	assert.False(t, c.IsSet("tun.dev"))
	assert.False(t, c.IsSet("phone_vpn"))
	assert.False(t, c.IsSet("phone_vpn.issuer_cert"))
}

func TestParseAppExitRulesJSON_Validation(t *testing.T) {
	rules, err := parseAppExitRulesJSON(`[{"uid":10042,"exits":["10.99.1.10","10.99.1.11"]}]`)
	require.NoError(t, err)
	require.Len(t, rules, 1)
	assert.Equal(t, int32(10042), rules[0].UID)
	assert.Equal(t, []netip.Addr{
		netip.MustParseAddr("10.99.1.10"),
		netip.MustParseAddr("10.99.1.11"),
	}, rules[0].Exits)

	// Empty array clears rules cleanly
	cleared, err := parseAppExitRulesJSON(`[]`)
	require.NoError(t, err)
	assert.Empty(t, cleared)

	// Invalid inputs rejected
	for _, bad := range []string{
		``,
		`{}`,
		`null`,
		`[{"uid":-1,"exits":["10.99.1.10"]}]`,
		`[{"exits":["10.99.1.10"]}]`,
		`[{"uid":10042,"exits":["not-an-ip"]}]`,
		`[{"uid":10042,"exits":["0.0.0.0"]}]`,
		`[{"uid":10042,"unknown":1}]`,
		`[] {}`,
		`[{"uid":10042,"exits":["10.99.1.10"]}] trailing`,
	} {
		_, err := parseAppExitRulesJSON(bad)
		require.Error(t, err, "expected error for %s", bad)
	}
}

func TestCallbackLogHandler_LevelAndNilSafety(t *testing.T) {
	h := &callbackLogHandler{}
	assert.False(t, h.Enabled(t.Context(), slog.LevelInfo))
	require.NoError(t, h.Handle(t.Context(), slog.Record{}))

	var lines []string
	cb := &testCallback{onLog: func(level, line string) {
		lines = append(lines, level+":"+line)
	}}
	logger := newCallbackLogger(cb)
	logger.Debug("debug-dropped")
	logger.Info("info-kept", "k", "v")
	require.Len(t, lines, 1)
	assert.Contains(t, lines[0], "info:")
	assert.Contains(t, lines[0], "info-kept")
}

type testCallback struct {
	onLog func(level, line string)
}

func (c *testCallback) ProtectSocket(int) bool                                    { return true }
func (c *testCallback) ResolveConnectionUID(int, string, int, string, int) int    { return -1 }
func (c *testCallback) OnLog(level string, line string)                           { c.onLog(level, line) }
func (c *testCallback) OnStateChanged(string)                                     {}
func (c *testCallback) OnConfigSynced(string, string)                             {}
func (c *testCallback) OnCertRenewed(string, string, int64)                       {}
func (c *testCallback) OnSyncPendingApproval(string, string)                      {}

func TestNode_NilAndStoppedSafety(t *testing.T) {
	var nilNode *Node
	require.NoError(t, nilNode.Stop())
	assert.Equal(t, `{"running":false,"exits":[]}`, nilNode.GetStatusJSON())
	assert.Equal(t, "", nilNode.PanelURL())
	assert.Equal(t, "", nilNode.MapURL())
	require.Error(t, nilNode.Rebind())
	require.Error(t, nilNode.SelectExit("10.99.1.10"))
	require.Error(t, nilNode.SetAppExitRules("[]"))

	stopped := &Node{stopped: true}
	require.NoError(t, stopped.Stop())
	require.NoError(t, stopped.Stop())
	assert.Equal(t, `{"running":false,"exits":[]}`, stopped.GetStatusJSON())
	assert.Equal(t, "", stopped.PanelURL())
	assert.Equal(t, "", stopped.MapURL())
	require.Error(t, stopped.Rebind())
	require.Error(t, stopped.SelectExit("10.99.1.10"))
	require.Error(t, stopped.SetAppExitRules("[]"))
}

func TestGomobileExportedAPICompatibility(t *testing.T) {
	fset := token.NewFileSet()
	pkgs, err := parser.ParseDir(fset, ".", func(info fs.FileInfo) bool {
		return !strings.HasSuffix(info.Name(), "_test.go")
	}, 0)
	require.NoError(t, err)
	pkg, ok := pkgs["mobile"]
	require.True(t, ok, "mobile package not found")

	exportedStructs := map[string]bool{}
	exportedIfaces := map[string]bool{}
	for _, file := range pkg.Files {
		for _, decl := range file.Decls {
			gd, ok := decl.(*ast.GenDecl)
			if !ok || gd.Tok != token.TYPE {
				continue
			}
			for _, spec := range gd.Specs {
				ts := spec.(*ast.TypeSpec)
				if !ts.Name.IsExported() {
					continue
				}
				switch ts.Type.(type) {
				case *ast.StructType:
					exportedStructs[ts.Name.Name] = true
				case *ast.InterfaceType:
					exportedIfaces[ts.Name.Name] = true
				default:
					t.Fatalf("unsupported exported type definition %s", ts.Name.Name)
				}
			}
		}
	}

	isSupportedType := func(expr ast.Expr, isReturn bool, isLastReturn bool) bool {
		switch typ := expr.(type) {
		case *ast.Ident:
			switch typ.Name {
			case "int", "int32", "int64", "float32", "float64", "string", "bool":
				return true
			case "error":
				return isReturn && isLastReturn
			default:
				return exportedIfaces[typ.Name]
			}
		case *ast.ArrayType:
			if typ.Len != nil {
				return false
			}
			elem, ok := typ.Elt.(*ast.Ident)
			return ok && elem.Name == "byte"
		case *ast.StarExpr:
			id, ok := typ.X.(*ast.Ident)
			return ok && exportedStructs[id.Name]
		default:
			return false
		}
	}

	checkFuncType := func(name string, ft *ast.FuncType) {
		if ft.Params != nil {
			for _, f := range ft.Params.List {
				assert.True(t, isSupportedType(f.Type, false, false), "%s has unsupported param type", name)
			}
		}
		if ft.Results != nil {
			n := len(ft.Results.List)
			assert.LessOrEqual(t, n, 2, "%s has >2 return values", name)
			for i, f := range ft.Results.List {
				assert.True(t, isSupportedType(f.Type, true, i == n-1), "%s has unsupported return type", name)
			}
		}
	}

	isExportedReceiver := func(recv *ast.FieldList) bool {
		if recv == nil || len(recv.List) == 0 {
			return true
		}
		expr := recv.List[0].Type
		if ptr, ok := expr.(*ast.StarExpr); ok {
			expr = ptr.X
		}
		id, ok := expr.(*ast.Ident)
		return ok && id.IsExported()
	}

	for _, file := range pkg.Files {
		for _, decl := range file.Decls {
			switch d := decl.(type) {
			case *ast.FuncDecl:
				if d.Name.IsExported() && isExportedReceiver(d.Recv) {
					checkFuncType(d.Name.Name, d.Type)
				}
			case *ast.GenDecl:
				if d.Tok != token.TYPE {
					continue
				}
				for _, spec := range d.Specs {
					ts := spec.(*ast.TypeSpec)
					if !ts.Name.IsExported() {
						continue
					}
					switch typ := ts.Type.(type) {
					case *ast.StructType:
						for _, f := range typ.Fields.List {
							for _, nm := range f.Names {
								assert.False(t, nm.IsExported(), "struct %s field %s must not be exported or must be gomobile-safe", ts.Name.Name, nm.Name)
							}
						}
					case *ast.InterfaceType:
						for _, m := range typ.Methods.List {
							ft, ok := m.Type.(*ast.FuncType)
							require.True(t, ok)
							checkFuncType(ts.Name.Name+"."+m.Names[0].Name, ft)
						}
					}
				}
			}
		}
	}
}
