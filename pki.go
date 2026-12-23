package nebula

import (
	"bytes"
	"crypto/fips140"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/flynn/noise"
	"github.com/gaissmai/bart"
	"github.com/slackhq/nebula/cert"
	"github.com/slackhq/nebula/config"
	"github.com/slackhq/nebula/handshake"
	"github.com/slackhq/nebula/noiseutil"
	"github.com/slackhq/nebula/util"
)

type PKI struct {
	cs               atomic.Pointer[CertState]
	caPool           atomic.Pointer[cert.CAPool]
	dynamicBlocklist *cert.DynamicBlocklist
	l                *slog.Logger
}

type CertState struct {
	v1Cert       cert.Certificate
	v1Credential *handshake.Credential

	v2Cert       cert.Certificate
	v2Credential *handshake.Credential

	initiatingVersion cert.Version
	privateKey        []byte
	pkcs11Backed      bool
	cipher            string

	myVpnNetworks            []netip.Prefix
	myVpnNetworksTable       *bart.Lite
	myVpnAddrs               []netip.Addr
	myVpnAddrsTable          *bart.Lite
	myVpnBroadcastAddrsTable *bart.Lite
}

// errCertNeedsRestart marks a new cert that is refused on reload because only a restart can apply it
var errCertNeedsRestart = errors.New("a restart is required to use the new cert")

func NewPKIFromConfig(l *slog.Logger, c *config.C) (*PKI, error) {
	pki := &PKI{
		l:                l,
		dynamicBlocklist: cert.NewDynamicBlocklist(),
	}
	err := pki.reload(c, true, nil)
	if err != nil {
		return nil, err
	}

	c.RegisterReloadCallback(func(c *config.C, r *config.Reload) {
		// Compare with the running cipher, not the last config. A restart with one we can't run would fail, so say that
		// now rather than ask for one, and going back to the running one after a bad reload needs no restart
		if cipher := c.GetString("cipher", "aes"); !validCipher(cipher) {
			l.Error("Unknown cipher, a restart with it would fail", "cipher", cipher)
			r.Failed()
		} else if cipher == "chachapoly" && fipsOnly() {
			// cipherFunc refuses it at startup
			l.Error("ChaChaPoly is not allowed in FIPS 140-only mode, a restart with it would fail", "cipher", cipher)
			r.Failed()
		} else if cipher != pki.getCertState().cipher {
			r.RestartRequiredIfChanged("cipher")
		}
		rErr := pki.reload(c, false, r)
		if rErr != nil {
			util.LogWithContextIfNeeded("Failed to reload PKI from config", rErr, l)
		}
	})

	return pki, nil
}

func (p *PKI) GetCAPool() *cert.CAPool {
	return p.caPool.Load()
}

// DynamicBlocklist returns the thread-safe runtime blocklist attached to every loaded CAPool.
func (p *PKI) DynamicBlocklist() *cert.DynamicBlocklist {
	return p.dynamicBlocklist
}

func (p *PKI) getCertState() *CertState {
	return p.cs.Load()
}

// r is nil on the initial load
func (p *PKI) reload(c *config.C, initial bool, r *config.Reload) error {
	before := p.cs.Load()
	err := p.reloadCerts(c, initial)
	if err != nil {
		if initial {
			return err
		}
		err.Log(p.l)
		if errors.Is(err, errCertNeedsRestart) {
			r.RestartRequired()
		} else {
			r.Failed()
		}
	} else if !initial {
		// A cert for a version we weren't running is accepted without comparing its networks to ours. The tun and the
		// lighthouse keep the networks they started with
		after := p.cs.Load()
		if !slices.Equal(before.myVpnNetworks, after.myVpnNetworks) {
			p.l.Warn("The new cert changes our networks, a restart is required to use them",
				"oldNetworks", before.myVpnNetworks, "newNetworks", after.myVpnNetworks)
			r.RestartRequired()
		}
	}

	err = p.reloadCAPool(c)
	if err != nil {
		if initial {
			return err
		}
		err.Log(p.l)
		r.Failed()
	}

	return nil
}

// fipsOnly is fips140.Enforced, a variable so a test can run the FIPS 140-only reload check without GODEBUG
var fipsOnly = fips140.Enforced

// validCipher is true for the ciphers nebula can run. Each post-handshake CipherState in noiseutil hardcodes its own
// nonce endianness, so there's nothing to set up for either.
func validCipher(cipher string) bool {
	return cipher == "aes" || cipher == "chachapoly"
}

func (p *PKI) reloadCerts(c *config.C, initial bool) *util.ContextualError {
	var cipher string
	var currentState *CertState
	if initial {
		cipher = c.GetString("cipher", "aes")
		if !validCipher(cipher) {
			return util.NewContextualError(
				"unknown cipher",
				m{"cipher": cipher},
				nil,
			)
		}
	} else {
		// Cipher cant be hot swapped so just leave it at what it was before
		currentState = p.cs.Load()
		cipher = currentState.cipher
	}

	newState, err := newCertStateFromConfig(p.l, c, cipher)
	if err != nil {
		return util.NewContextualError("Could not load client cert", nil, err)
	}

	if currentState != nil {
		// A node's certificates share one curve, and the handshakes it makes follow from it.
		if oldCurve, newCurve := currentState.GetDefaultCertificate().Curve(), newState.GetDefaultCertificate().Curve(); oldCurve != newCurve {
			return util.NewContextualError(
				"Curve in new cert was different from old",
				m{"newCurve": newCurve, "oldCurve": oldCurve},
				errCertNeedsRestart,
			)
		}

		if newState.v1Cert != nil {
			if currentState.v1Cert == nil {
				//adding certs is fine, actually. Networks-in-common confirmed in newCertState().
			} else {
				// did IP in cert change? if so, don't set
				if !slices.Equal(currentState.v1Cert.Networks(), newState.v1Cert.Networks()) {
					return util.NewContextualError(
						"Networks in new cert was different from old",
						m{"newNetworks": newState.v1Cert.Networks(), "oldNetworks": currentState.v1Cert.Networks(), "certVersion": cert.Version1},
						errCertNeedsRestart,
					)
				}
			}
		}

		if newState.v2Cert != nil {
			if currentState.v2Cert == nil {
				//adding certs is fine, actually
			} else {
				// did IP in cert change? if so, don't set
				if !slices.Equal(currentState.v2Cert.Networks(), newState.v2Cert.Networks()) {
					return util.NewContextualError(
						"Networks in new cert was different from old",
						m{"newNetworks": newState.v2Cert.Networks(), "oldNetworks": currentState.v2Cert.Networks(), "certVersion": cert.Version2},
						errCertNeedsRestart,
					)
				}
			}

		} else if currentState.v2Cert != nil {
			//newState.v1Cert is non-nil bc empty certstates aren't permitted
			if newState.v1Cert == nil {
				return util.NewContextualError("v1 and v2 certs are nil, this should be impossible", nil, err)
			}
			//if we're going to v1-only, we need to make sure we didn't orphan any v2-cert vpnaddrs
			if !slices.Equal(currentState.v2Cert.Networks(), newState.v1Cert.Networks()) {
				return util.NewContextualError(
					"Removing a V2 cert is not permitted unless it has identical networks to the new V1 cert",
					m{"newV1Networks": newState.v1Cert.Networks(), "oldV2Networks": currentState.v2Cert.Networks()},
					errCertNeedsRestart,
				)
			}
		}
	}

	p.cs.Store(newState)

	if initial {
		p.l.Debug("Client nebula certificate(s)", "cert", newState)
	} else {
		p.l.Info("Client certificate(s) refreshed from disk", "cert", newState)
	}
	return nil
}

func (p *PKI) reloadCAPool(c *config.C) *util.ContextualError {
	if p.dynamicBlocklist == nil {
		p.dynamicBlocklist = cert.NewDynamicBlocklist()
	}
	caPool, err := loadCAPoolFromConfig(p.l, c)
	if caPool != nil {
		caPool.SetDynamicBlocklist(p.dynamicBlocklist)
		p.caPool.Store(caPool)
		p.l.Debug("Trusted CA fingerprints", "fingerprints", caPool.GetFingerprints())
	}
	if err != nil {
		return util.NewContextualError("Failed to load ca from config", nil, err)
	}

	return nil
}

func (cs *CertState) GetDefaultCertificate() cert.Certificate {
	c := cs.getCertificate(cs.initiatingVersion)
	if c == nil {
		panic("No default certificate found")
	}
	return c
}

// DefaultVersion returns the preferred cert version for initiating handshakes.
func (cs *CertState) DefaultVersion() cert.Version { return cs.initiatingVersion }

// GetCredential returns the pre-computed handshake credential for the given version, or nil.
func (cs *CertState) GetCredential(v cert.Version) *handshake.Credential {
	switch v {
	case cert.Version1:
		return cs.v1Credential
	case cert.Version2:
		return cs.v2Credential
	}
	return nil
}

func (cs *CertState) getCertificate(v cert.Version) cert.Certificate {
	switch v {
	case cert.Version1:
		return cs.v1Cert
	case cert.Version2:
		return cs.v2Cert
	}
	return nil
}

// cipherFunc validates the curve and cipher against FIPS 140-only mode and returns the corresponding noise.CipherFunc.
// Callers pass fips140.Enforced() for fips140Enforced.
func cipherFunc(curve cert.Curve, cipher string, fips140Enforced bool) (noise.CipherFunc, error) {
	if fips140Enforced && curve.Known() && !curve.FIPSApproved() {
		return nil, fmt.Errorf("pki: use of %s is not allowed in FIPS 140-only mode", curve)
	}
	if cipher == "chachapoly" {
		if fips140Enforced {
			return nil, errors.New("pki: use of ChaChaPoly is not allowed in FIPS 140-only mode")
		}
		return noise.CipherChaChaPoly, nil
	}
	return noiseutil.CipherAESGCM, nil
}

func (cs *CertState) String() string {
	b, err := cs.MarshalJSON()
	if err != nil {
		return fmt.Sprintf("error marshaling certificate state: %v", err)
	}
	return string(b)
}

func (cs *CertState) MarshalJSON() ([]byte, error) {
	msg := []json.RawMessage{}
	if cs.v1Cert != nil {
		b, err := cs.v1Cert.MarshalJSON()
		if err != nil {
			return nil, err
		}
		msg = append(msg, b)
	}

	if cs.v2Cert != nil {
		b, err := cs.v2Cert.MarshalJSON()
		if err != nil {
			return nil, err
		}
		msg = append(msg, b)
	}

	return json.Marshal(msg)
}

func newCertStateFromConfig(l *slog.Logger, c *config.C, cipher string) (*CertState, error) {
	var err error

	privPathOrPEM := c.GetString("pki.key", "")
	if privPathOrPEM == "" {
		return nil, errors.New("no pki.key path or PEM data provided")
	}

	rawKey, curve, isPkcs11, err := loadPrivateKey(privPathOrPEM)
	if err != nil {
		return nil, err
	}

	var rawCert []byte

	pubPathOrPEM := c.GetString("pki.cert", "")
	if pubPathOrPEM == "" {
		return nil, errors.New("no pki.cert path or PEM data provided")
	}

	if strings.Contains(pubPathOrPEM, "-----BEGIN") {
		rawCert = []byte(pubPathOrPEM)
		pubPathOrPEM = "<inline>"

	} else {
		rawCert, err = os.ReadFile(pubPathOrPEM)
		if err != nil {
			return nil, fmt.Errorf("unable to read pki.cert file %s: %s", pubPathOrPEM, err)
		}
	}

	var v1, v2 cert.Certificate
	var bundledIssuers []cert.Certificate
	var skipped []error
	scanner := cert.NewPEMScanner(bytes.NewReader(rawCert))
	for i := 1; scanner.Scan(); i++ {
		// Load the certificate (leaf or bundled subordinate CA issuer)
		crt, isSubCA, err := loadCertificateOrSubCA(scanner.Bytes())
		if errors.Is(err, cert.ErrUnknownVersion) || errors.Is(err, cert.ErrUnknownCurve) {
			err = fmt.Errorf("certificate %d: %w", i, err)
			l.Warn("Skipping a certificate in pki.cert that this version of nebula does not support", "error", err)
			skipped = append(skipped, err)
			continue
		} else if err != nil {
			return nil, err
		}

		if fips140.Enforced() && !crt.Curve().FIPSApproved() {
			return nil, fmt.Errorf("pki: use of %s is not allowed in FIPS 140-only mode", crt.Curve())
		}

		if isSubCA {
			bundledIssuers = append(bundledIssuers, crt)
			continue
		}

		switch crt.Version() {
		case cert.Version1:
			if v1 != nil {
				return nil, fmt.Errorf("v1 certificate already found in pki.cert")
			}
			v1 = crt
		case cert.Version2:
			if v2 != nil {
				return nil, fmt.Errorf("v2 certificate already found in pki.cert")
			}
			v2 = crt
		default:
			return nil, fmt.Errorf("unknown certificate version %v", crt.Version())
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("error while unmarshaling pki.cert: %w: %w", cert.ErrInvalidPEMBlock, err)
	}

	if v1 == nil && v2 == nil {
		if len(bundledIssuers) > 0 {
			return nil, fmt.Errorf("host certificate is a CA certificate")
		}
		if len(skipped) > 0 {
			return nil, fmt.Errorf("no valid certificates found in pki.cert, skipped: %w", errors.Join(skipped...))
		}
		return nil, errors.New("no certificates found in pki.cert")
	}

	var explicitIssuers []cert.Certificate
	if issuerPathOrPEM := c.GetString("pki.issuer_cert", ""); issuerPathOrPEM != "" {
		var rawIssuer []byte
		if strings.Contains(issuerPathOrPEM, "-----BEGIN") {
			rawIssuer = []byte(issuerPathOrPEM)
		} else {
			rawIssuer, err = os.ReadFile(issuerPathOrPEM)
			if err != nil {
				return nil, fmt.Errorf("unable to read pki.issuer_cert file %s: %s", issuerPathOrPEM, err)
			}
		}

		issuerScanner := cert.NewPEMScanner(bytes.NewReader(rawIssuer))
		for issuerScanner.Scan() {
			ic, err := loadIssuerCertificate(issuerScanner.Bytes())
			if err != nil {
				return nil, err
			}
			if fips140.Enforced() && !ic.Curve().FIPSApproved() {
				return nil, fmt.Errorf("pki: use of %s is not allowed in FIPS 140-only mode", ic.Curve())
			}
			explicitIssuers = append(explicitIssuers, ic)
		}
		if err := issuerScanner.Err(); err != nil {
			return nil, fmt.Errorf("error while unmarshaling pki.issuer_cert: %w: %w", cert.ErrInvalidPEMBlock, err)
		}
		if len(explicitIssuers) == 0 {
			return nil, errors.New("no certificates found in pki.issuer_cert")
		}
	}

	issuerByFp := make(map[string]cert.Certificate, len(bundledIssuers)+len(explicitIssuers))
	for _, ic := range bundledIssuers {
		fp, err := ic.Fingerprint()
		if err != nil {
			return nil, fmt.Errorf("error computing issuer certificate fingerprint: %w", err)
		}
		issuerByFp[fp] = ic
	}
	for _, ic := range explicitIssuers {
		fp, err := ic.Fingerprint()
		if err != nil {
			return nil, fmt.Errorf("error computing issuer certificate fingerprint: %w", err)
		}
		issuerByFp[fp] = ic
	}

	usedIssuers := make(map[string]bool, len(issuerByFp))
	matchIssuer := func(leaf cert.Certificate) (cert.Certificate, error) {
		if leaf == nil || len(issuerByFp) == 0 {
			return nil, nil
		}
		ic, ok := issuerByFp[leaf.Issuer()]
		if !ok {
			return nil, nil
		}
		if ic.Curve() != leaf.Curve() {
			return nil, fmt.Errorf("issuer certificate curve does not match host certificate: %w", cert.ErrCurveMismatch)
		}
		if !leaf.CheckSignature(ic.PublicKey()) {
			return nil, fmt.Errorf("host certificate signature does not match issuer certificate: %w", cert.ErrSignatureMismatch)
		}
		usedIssuers[leaf.Issuer()] = true
		return ic, nil
	}

	v1Issuer, err := matchIssuer(v1)
	if err != nil {
		return nil, err
	}
	v2Issuer, err := matchIssuer(v2)
	if err != nil {
		return nil, err
	}
	if len(usedIssuers) != len(issuerByFp) {
		return nil, errors.New("issuer certificate fingerprint does not match host certificate issuer")
	}

	useInitiatingVersion := uint32(1)
	if v1 == nil {
		// The only condition that requires v2 as the default is if only a v2 certificate is present
		// We do this to avoid having to configure it specifically in the config file
		useInitiatingVersion = 2
	}

	rawInitiatingVersion := c.GetUint32("pki.initiating_version", useInitiatingVersion)
	var initiatingVersion cert.Version
	switch rawInitiatingVersion {
	case 1:
		if v1 == nil {
			return nil, fmt.Errorf("can not use pki.initiating_version 1 without a v1 certificate in pki.cert")
		}
		initiatingVersion = cert.Version1
	case 2:
		initiatingVersion = cert.Version2
	default:
		return nil, fmt.Errorf("unknown pki.initiating_version: %v", rawInitiatingVersion)
	}

	return newCertStateWithIssuers(initiatingVersion, v1, v2, v1Issuer, v2Issuer, isPkcs11, curve, rawKey, cipher)
}

func newCertState(dv cert.Version, v1, v2 cert.Certificate, pkcs11backed bool, privateKeyCurve cert.Curve, privateKey []byte, cipher string) (*CertState, error) {
	return newCertStateWithIssuers(dv, v1, v2, nil, nil, pkcs11backed, privateKeyCurve, privateKey, cipher)
}

func newCertStateWithIssuers(dv cert.Version, v1, v2, v1Issuer, v2Issuer cert.Certificate, pkcs11backed bool, privateKeyCurve cert.Curve, privateKey []byte, cipher string) (*CertState, error) {
	cs := CertState{
		privateKey:               privateKey,
		pkcs11Backed:             pkcs11backed,
		cipher:                   cipher,
		myVpnNetworksTable:       new(bart.Lite),
		myVpnAddrsTable:          new(bart.Lite),
		myVpnBroadcastAddrsTable: new(bart.Lite),
	}

	if v1 != nil && v2 != nil {
		if !slices.Equal(v1.PublicKey(), v2.PublicKey()) {
			return nil, util.NewContextualError("v1 and v2 public keys are not the same, ignoring", nil, nil)
		}

		if v1.Curve() != v2.Curve() {
			return nil, util.NewContextualError("v1 and v2 curve are not the same, ignoring", nil, nil)
		}

		if v1.Networks()[0] != v2.Networks()[0] {
			return nil, util.NewContextualError("v1 and v2 networks are not the same", nil, nil)
		}

		cs.initiatingVersion = dv
	}

	crt := v2
	if crt == nil {
		// v2 certificates are a superset, only look at v1 if its all we have
		crt = v1
	}

	cf, err := cipherFunc(crt.Curve(), cipher, fips140.Enforced())
	if err != nil {
		return nil, err
	}

	newCred := handshake.NewCredentialWithIssuer
	if pkcs11backed {
		// NOTE: We do not currently have a method to verify a public private key pair when the private key is in an hsm
		newCred = handshake.NewHardwareCredentialWithIssuer
	} else if err := crt.VerifyPrivateKey(privateKeyCurve, privateKey); err != nil {
		return nil, fmt.Errorf("private key is not a pair with public key in nebula cert: %w", err)
	}

	if v1 != nil {
		cs.v1Cert = v1
		cs.v1Credential, err = newCred(v1, v1Issuer, privateKey, cf)
		if err != nil {
			return nil, err
		}

		if cs.initiatingVersion == 0 {
			cs.initiatingVersion = cert.Version1
		}
	}

	if v2 != nil {
		cs.v2Cert = v2
		cs.v2Credential, err = newCred(v2, v2Issuer, privateKey, cf)
		if err != nil {
			return nil, err
		}

		if cs.initiatingVersion == 0 {
			cs.initiatingVersion = cert.Version2
		}
	}

	for _, network := range crt.Networks() {
		cs.myVpnNetworks = append(cs.myVpnNetworks, network)
		cs.myVpnNetworksTable.Insert(network)

		cs.myVpnAddrs = append(cs.myVpnAddrs, network.Addr())
		cs.myVpnAddrsTable.Insert(netip.PrefixFrom(network.Addr(), network.Addr().BitLen()))

		if network.Addr().Is4() {
			addr := network.Masked().Addr().As4()
			mask := net.CIDRMask(network.Bits(), network.Addr().BitLen())
			binary.BigEndian.PutUint32(addr[:], binary.BigEndian.Uint32(addr[:])|^binary.BigEndian.Uint32(mask))
			cs.myVpnBroadcastAddrsTable.Insert(netip.PrefixFrom(netip.AddrFrom4(addr), network.Addr().BitLen()))
		}
	}

	return &cs, nil
}

func loadPrivateKey(privPathOrPEM string) (rawKey []byte, curve cert.Curve, isPkcs11 bool, err error) {
	var pemPrivateKey []byte
	if strings.Contains(privPathOrPEM, "-----BEGIN") {
		pemPrivateKey = []byte(privPathOrPEM)
		privPathOrPEM = "<inline>"
		rawKey, _, curve, err = cert.UnmarshalPrivateKeyFromPEM(pemPrivateKey)
		if err != nil {
			return nil, curve, false, fmt.Errorf("error while unmarshaling pki.key %s: %s", privPathOrPEM, err)
		}
	} else if strings.HasPrefix(privPathOrPEM, "pkcs11:") {
		rawKey = []byte(privPathOrPEM)
		return rawKey, cert.Curve_P256, true, nil
	} else {
		pemPrivateKey, err = os.ReadFile(privPathOrPEM)
		if err != nil {
			return nil, curve, false, fmt.Errorf("unable to read pki.key file %s: %s", privPathOrPEM, err)
		}
		rawKey, _, curve, err = cert.UnmarshalPrivateKeyFromPEM(pemPrivateKey)
		if err != nil {
			return nil, curve, false, fmt.Errorf("error while unmarshaling pki.key %s: %s", privPathOrPEM, err)
		}
	}

	return
}

func loadCertificate(b []byte) (cert.Certificate, []byte, error) {
	c, rest, err := cert.UnmarshalCertificateFromPEM(b)
	if errors.Is(err, cert.ErrUnknownVersion) {
		return nil, rest, err
	} else if err != nil {
		return nil, rest, fmt.Errorf("error while unmarshaling pki.cert: %w", err)
	}

	if err := cert.CheckKnownCurve(c); err != nil {
		return nil, rest, err
	}

	if c.Expired(time.Now()) {
		return nil, rest, fmt.Errorf("nebula certificate for this host is expired")
	}

	if len(c.Networks()) == 0 {
		return nil, rest, fmt.Errorf("no networks encoded in certificate")
	}

	if c.IsCA() {
		return nil, rest, fmt.Errorf("host certificate is a CA certificate")
	}

	return c, rest, nil
}

func loadCertificateOrSubCA(b []byte) (cert.Certificate, bool, error) {
	c, _, err := cert.UnmarshalCertificateFromPEM(b)
	if errors.Is(err, cert.ErrUnknownVersion) {
		return nil, false, err
	} else if err != nil {
		return nil, false, fmt.Errorf("error while unmarshaling pki.cert: %w", err)
	}

	if err := cert.CheckKnownCurve(c); err != nil {
		return nil, false, err
	}

	if c.IsCA() {
		if c.Issuer() == "" {
			return nil, false, fmt.Errorf("host certificate is a CA certificate")
		}
		if c.Expired(time.Now()) {
			return nil, false, fmt.Errorf("issuer certificate for this host is expired")
		}
		return c, true, nil
	}

	if c.Expired(time.Now()) {
		return nil, false, fmt.Errorf("nebula certificate for this host is expired")
	}

	if len(c.Networks()) == 0 {
		return nil, false, fmt.Errorf("no networks encoded in certificate")
	}

	return c, false, nil
}

func loadIssuerCertificate(b []byte) (cert.Certificate, error) {
	c, _, err := cert.UnmarshalCertificateFromPEM(b)
	if err != nil {
		return nil, fmt.Errorf("error while unmarshaling pki.issuer_cert: %w", err)
	}

	if err := cert.CheckKnownCurve(c); err != nil {
		return nil, err
	}

	if !c.IsCA() {
		return nil, fmt.Errorf("pki.issuer_cert %s: %w", cert.QuoteName(c.Name()), cert.ErrNotCA)
	}

	if c.Issuer() == "" {
		return nil, fmt.Errorf("pki.issuer_cert %s must be a subordinate CA signed by a root CA", cert.QuoteName(c.Name()))
	}

	if c.Expired(time.Now()) {
		return nil, fmt.Errorf("issuer certificate for this host is expired")
	}

	return c, nil
}

func loadCAPoolFromConfig(l *slog.Logger, c *config.C) (*cert.CAPool, error) {
	caPathOrPEM := c.GetString("pki.ca", "")
	if caPathOrPEM == "" {
		return nil, errors.New("no pki.ca path or PEM data provided")
	}

	var caReader io.ReadCloser
	var err error

	if strings.Contains(caPathOrPEM, "-----BEGIN") {
		caReader = io.NopCloser(strings.NewReader(caPathOrPEM))
	} else {
		caReader, err = os.Open(caPathOrPEM)
		if err != nil {
			return nil, fmt.Errorf("unable to read pki.ca file %s: %s", caPathOrPEM, err)
		}
	}
	defer caReader.Close()

	caPool, err := cert.NewCAPoolFromPEMReader(caReader)
	if caPool == nil {
		return nil, fmt.Errorf("error while adding CA certificate to CA trust store: %w", err)
	}

	if err != nil {
		for _, e := range cert.SkippedCertificates(err) {
			l.Warn("Skipping a CA certificate that this version of nebula does not support", "error", e)
		}

		var expired int
		for _, crt := range caPool.CAs {
			if crt.Certificate.Expired(time.Now()) {
				expired++
				l.Warn("expired certificate present in CA pool", "cert", crt)
			}
		}

		if expired >= len(caPool.CAs) {
			return nil, errors.New("no valid CA certificates present")
		}
	}

	bl := c.GetStringSlice("pki.blocklist", []string{})
	if len(bl) > 0 {
		var bad []string
		for i, raw := range bl {
			// Fingerprints are compared as lowercase hex strings, a malformed entry would silently block nothing
			fp := strings.ToLower(strings.TrimSpace(raw))
			if b, err := hex.DecodeString(fp); err != nil || (len(b) != sha256.Size && len(b) != sha512.Size) {
				bad = append(bad, fmt.Sprintf("entry %d %q", i+1, raw))
				continue
			}
			caPool.BlocklistFingerprint(fp)
		}

		l.Info("Blocklisted certificates", "fingerprintCount", len(bl)-len(bad))
		if len(bad) > 0 {
			// The valid entries are still returned so a failed reload blocks them, startup refuses the error
			return caPool, fmt.Errorf("pki.blocklist entries are not hex certificate fingerprints: %s", strings.Join(bad, ", "))
		}
	}

	return caPool, nil
}
