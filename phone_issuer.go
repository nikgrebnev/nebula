package nebula

import (
	"encoding/base64"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/slackhq/nebula/cert"
)

const (
	phoneIssuerMaxLighthouses  = 10
	phoneIssuerQRPNGSizePixels = -6
)

// IssuedPhone holds the persisted PhoneRecord and bootstrap QR artifacts for a newly issued phone.
type IssuedPhone struct {
	Record       PhoneRecord `json:"phone"`
	QRText       string      `json:"qrText"`
	QRPngDataURL string      `json:"qrPngDataUrl"`
}

// PhoneIssuer signs subordinate-CA phone certificates and bundles mesh bootstrap QR profiles.
type PhoneIssuer struct {
	issueMu           sync.Mutex
	issuerCert        cert.Certificate
	issuerKey         []byte
	rootCACert        cert.Certificate
	peerCACertPEM     string
	issuerFingerprint string
	issuerName        string
}

func newPhoneIssuerFromConfig(cfg PhoneVpnConfig) (*PhoneIssuer, error) {
	if cfg.IssuerCert == "" && cfg.IssuerKey == "" && cfg.RootCACert == "" && cfg.PeerCACertPEM == "" {
		return nil, nil
	}

	var missing []string
	if cfg.IssuerCert == "" {
		missing = append(missing, "phone_vpn.issuer_cert")
	}
	if cfg.IssuerKey == "" {
		missing = append(missing, "phone_vpn.issuer_key")
	}
	if cfg.RootCACert == "" {
		missing = append(missing, "phone_vpn.root_ca_cert")
	}
	if len(missing) > 0 {
		return nil, fmt.Errorf("incomplete phone_vpn issuer configuration: missing %s", strings.Join(missing, ", "))
	}

	rootPEM, err := loadPhoneIssuerPEM("phone_vpn.root_ca_cert", cfg.RootCACert)
	if err != nil {
		return nil, err
	}
	rootCA, _, err := cert.UnmarshalCertificateFromPEM(rootPEM)
	if err != nil {
		return nil, fmt.Errorf("error while unmarshaling phone_vpn.root_ca_cert: %w", err)
	}
	if err := cert.CheckKnownCurve(rootCA); err != nil {
		return nil, fmt.Errorf("phone_vpn.root_ca_cert: %w", err)
	}
	if !rootCA.IsCA() || rootCA.Issuer() != "" {
		return nil, errors.New("phone_vpn.root_ca_cert must be a self-signed root CA certificate")
	}

	issuerPEM, err := loadPhoneIssuerPEM("phone_vpn.issuer_cert", cfg.IssuerCert)
	if err != nil {
		return nil, err
	}
	issuerCert, _, err := cert.UnmarshalCertificateFromPEM(issuerPEM)
	if err != nil {
		return nil, fmt.Errorf("error while unmarshaling phone_vpn.issuer_cert: %w", err)
	}
	if err := cert.CheckKnownCurve(issuerCert); err != nil {
		return nil, fmt.Errorf("phone_vpn.issuer_cert: %w", err)
	}
	if !issuerCert.IsCA() || issuerCert.Issuer() == "" {
		return nil, errors.New("phone_vpn.issuer_cert must be a subordinate CA certificate")
	}
	if issuerCert.Curve() != rootCA.Curve() {
		return nil, fmt.Errorf("phone_vpn.issuer_cert curve %s does not match phone_vpn.root_ca_cert curve %s", issuerCert.Curve(), rootCA.Curve())
	}
	if !issuerCert.CheckSignature(rootCA.PublicKey()) {
		return nil, errors.New("phone_vpn.issuer_cert signature does not match phone_vpn.root_ca_cert")
	}

	keyPEM, err := loadPhoneIssuerPEM("phone_vpn.issuer_key", cfg.IssuerKey)
	if err != nil {
		return nil, err
	}
	defer clear(keyPEM)

	issuerKey, _, keyCurve, err := cert.UnmarshalSigningPrivateKeyFromPEM(keyPEM)
	if err != nil {
		return nil, fmt.Errorf("error while unmarshaling phone_vpn.issuer_key: %w", err)
	}
	if keyCurve != issuerCert.Curve() {
		clear(issuerKey)
		return nil, fmt.Errorf("phone_vpn.issuer_key curve %s does not match phone_vpn.issuer_cert curve %s", keyCurve, issuerCert.Curve())
	}
	if err := issuerCert.VerifyPrivateKey(issuerCert.Curve(), issuerKey); err != nil {
		clear(issuerKey)
		return nil, fmt.Errorf("phone_vpn.issuer_key does not match phone_vpn.issuer_cert: %w", err)
	}

	now := time.Now()
	if rootCA.Expired(now) {
		clear(issuerKey)
		return nil, errors.New("phone_vpn.root_ca_cert is expired or not yet valid")
	}
	if issuerCert.Expired(now) {
		clear(issuerKey)
		return nil, errors.New("phone_vpn.issuer_cert is expired or not yet valid")
	}

	fp, err := issuerCert.Fingerprint()
	if err != nil {
		clear(issuerKey)
		return nil, fmt.Errorf("compute issuer certificate fingerprint: %w", err)
	}

	var peerCACertPEM string
	if cfg.PeerCACertPEM != "" {
		rawPeerPEM, err := loadPhoneIssuerPEM("phone_vpn.peer_ca_cert", cfg.PeerCACertPEM)
		if err != nil {
			clear(issuerKey)
			return nil, err
		}
		peerCAs, err := parseAndValidatePeerCACertsPEM(string(rawPeerPEM))
		if err != nil {
			clear(issuerKey)
			return nil, fmt.Errorf("invalid phone_vpn.peer_ca_cert: %w", err)
		}
		var canonical strings.Builder
		seenFP := make(map[string]struct{}, len(peerCAs))
		for _, peerCA := range peerCAs {
			peerFP, err := peerCA.Fingerprint()
			if err != nil {
				clear(issuerKey)
				return nil, fmt.Errorf("compute peer CA fingerprint: %w", err)
			}
			peerFP = strings.ToLower(peerFP)
			if _, dup := seenFP[peerFP]; dup {
				continue
			}
			seenFP[peerFP] = struct{}{}
			b, err := peerCA.MarshalPEM()
			if err != nil {
				clear(issuerKey)
				return nil, fmt.Errorf("marshal peer CA PEM: %w", err)
			}
			canonical.Write(b)
		}
		peerCACertPEM = canonical.String()
	}

	issuer := &PhoneIssuer{
		issuerCert:        issuerCert,
		issuerKey:         issuerKey,
		rootCACert:        rootCA,
		peerCACertPEM:     peerCACertPEM,
		issuerFingerprint: strings.ToLower(fp),
		issuerName:        issuerCert.Name(),
	}
	if cfg.PoolCIDR.IsValid() {
		if _, err := issuer.PoolCIDR(cfg); err != nil {
			clear(issuerKey)
			return nil, err
		}
	}
	return issuer, nil
}

func loadPhoneIssuerPEM(field, pathOrPEM string) ([]byte, error) {
	if strings.HasPrefix(strings.TrimSpace(pathOrPEM), "-----BEGIN ") {
		return []byte(pathOrPEM), nil
	}
	b, err := os.ReadFile(pathOrPEM)
	if err != nil {
		return nil, fmt.Errorf("unable to read %s file %s: %w", field, pathOrPEM, err)
	}
	return b, nil
}

// IssuerFingerprint returns the lowercase hex fingerprint of the subordinate CA certificate.
func (p *PhoneIssuer) IssuerFingerprint() string {
	if p == nil {
		return ""
	}
	return p.issuerFingerprint
}

// IssuerName returns the human-readable name on the subordinate CA certificate.
func (p *PhoneIssuer) IssuerName() string {
	if p == nil {
		return ""
	}
	return p.issuerName
}

func prefixContainedInAny(sub netip.Prefix, allowed []netip.Prefix) bool {
	if !sub.IsValid() {
		return false
	}
	sub = sub.Masked()
	for _, a := range allowed {
		if !a.IsValid() {
			continue
		}
		a = a.Masked()
		if a.Addr().Is4() != sub.Addr().Is4() {
			continue
		}
		if a.Bits() <= sub.Bits() && a.Contains(sub.Addr()) {
			return true
		}
	}
	return false
}

// PoolCIDR resolves the phone IP allocation CIDR from cfg.PoolCIDR or the issuer certificate's first network.
func (p *PhoneIssuer) PoolCIDR(cfg PhoneVpnConfig) (netip.Prefix, error) {
	if p == nil || p.issuerCert == nil {
		return netip.Prefix{}, errors.New("phone issuer is not configured")
	}
	nets := p.issuerCert.Networks()
	if cfg.PoolCIDR.IsValid() {
		if cfg.PoolCIDR.Addr().Is4In6() {
			return netip.Prefix{}, fmt.Errorf("invalid phone_vpn.pool_cidr %q", cfg.PoolCIDR)
		}
		pool := cfg.PoolCIDR.Masked()
		if len(nets) > 0 && !prefixContainedInAny(pool, nets) {
			return netip.Prefix{}, fmt.Errorf("phone_vpn.pool_cidr %s is outside issuer certificate networks", pool)
		}
		return pool, nil
	}
	if len(nets) == 0 || !nets[0].IsValid() {
		return netip.Prefix{}, errors.New("issuer certificate does not specify a pool network and phone_vpn.pool_cidr is unset")
	}
	return nets[0].Masked(), nil
}

// IssuePhone allocates a free VPN IP, signs a 2-level phone leaf certificate, registers it
// in the distributed PhoneRegistry, and returns the record along with its QR payload and PNG data URL.
func (p *PhoneIssuer) IssuePhone(ifce *Interface, name string, ttl time.Duration) (*IssuedPhone, error) {
	if p == nil {
		return nil, errors.New("phone issuer is not configured on this node")
	}
	if ifce == nil || ifce.phoneRegistry == nil {
		return nil, errors.New("phone registry is not enabled on this interface")
	}

	cfg := ifce.phoneRegistry.Config()
	pool, err := p.PoolCIDR(cfg)
	if err != nil {
		return nil, err
	}

	meshBits := resolvePhoneMeshBits(ifce, pool)
	selfName := resolvePhoneIssuerSelfName(ifce, p.issuerName)

	if ttl <= 0 {
		ttl = cfg.DefaultTTL
	}
	if ttl <= 0 {
		ttl = defaultPhoneVpnTTL
	}

	p.issueMu.Lock()
	locked := true
	defer func() {
		if locked {
			p.issueMu.Unlock()
		}
	}()

	now := ifce.phoneRegistry.now().UTC()
	if p.rootCACert.Expired(now) {
		return nil, errors.New("phone_vpn root CA certificate is expired or not yet valid")
	}
	if p.issuerCert.Expired(now) {
		return nil, errors.New("phone_vpn issuer certificate is expired or not yet valid")
	}

	ip, err := ifce.phoneRegistry.PickNextFreeIP(pool, selfName)
	if err != nil {
		return nil, err
	}

	cleanName := sanitizePhoneIssueName(name, ip)
	rec, phoneCert, priv, vpnPrefix, err := p.signPhoneCertAndRecord(ifce, selfName, cleanName, ip, meshBits, ttl, now)
	if err != nil {
		return nil, err
	}
	defer clear(priv)

	if err := ifce.phoneRegistry.RegisterPhone(rec); err != nil {
		return nil, err
	}
	p.issueMu.Unlock()
	locked = false

	issued, err := p.buildIssuedPhone(ifce, cfg, rec, phoneCert, priv, vpnPrefix, now)
	if err != nil {
		return nil, err
	}

	if ifce.l != nil {
		ifce.l.Info("Issued phone certificate",
			"name", cleanName,
			"ip", ip.String(),
			"fingerprint", rec.Fingerprint,
			"issuer", selfName,
			"expiresAt", rec.ExpiresAt,
		)
	}

	return issued, nil
}

// ReissuePhone issues a fresh keypair and leaf certificate preserving the exact VPN IP
// and display name of an active phone record, registers the new record first, and then
// revokes oldFingerprint across the distributed registry.
func (p *PhoneIssuer) ReissuePhone(ifce *Interface, oldFingerprint string, ttl time.Duration, revokedBy string) (*IssuedPhone, error) {
	if p == nil {
		return nil, errors.New("phone issuer is not configured on this node")
	}
	if ifce == nil || ifce.phoneRegistry == nil {
		return nil, errors.New("phone registry is not enabled on this interface")
	}

	normOldFp := normalizePhoneFingerprint(oldFingerprint)
	if normOldFp == "" {
		return nil, fmt.Errorf("%w: invalid phone fingerprint", ErrInvalidPhoneRecord)
	}

	cfg := ifce.phoneRegistry.Config()
	pool, err := p.PoolCIDR(cfg)
	if err != nil {
		return nil, err
	}

	meshBits := resolvePhoneMeshBits(ifce, pool)
	selfName := resolvePhoneIssuerSelfName(ifce, p.issuerName)

	if ttl <= 0 {
		ttl = cfg.DefaultTTL
	}
	if ttl <= 0 {
		ttl = defaultPhoneVpnTTL
	}

	p.issueMu.Lock()
	locked := true
	defer func() {
		if locked {
			p.issueMu.Unlock()
		}
	}()

	now := ifce.phoneRegistry.now().UTC()
	if p.rootCACert.Expired(now) {
		return nil, errors.New("phone_vpn root CA certificate is expired or not yet valid")
	}
	if p.issuerCert.Expired(now) {
		return nil, errors.New("phone_vpn issuer certificate is expired or not yet valid")
	}

	existing, err := ifce.phoneRegistry.lookupActiveForReissue(normOldFp, now.Unix())
	if err != nil {
		return nil, err
	}

	ip, err := netip.ParseAddr(strings.TrimSpace(existing.IP))
	if err != nil || !ip.IsValid() || ip.IsUnspecified() || ip.Is4In6() {
		return nil, fmt.Errorf("%w: invalid existing phone IP %q", ErrInvalidPhoneRecord, existing.IP)
	}
	ip = ip.Unmap()
	if ip.Is4() != pool.Addr().Is4() {
		return nil, fmt.Errorf("%w: phone IP %s does not match pool address family", ErrInvalidPhoneRecord, ip)
	}
	if nets := p.issuerCert.Networks(); len(nets) > 0 {
		if !prefixContainedInAny(netip.PrefixFrom(ip, ip.BitLen()), nets) {
			return nil, fmt.Errorf("%w: phone IP %s is outside issuer certificate networks", ErrInvalidPhoneRecord, ip)
		}
	} else if !pool.Contains(ip) {
		return nil, fmt.Errorf("%w: phone IP %s is outside phone_vpn pool", ErrInvalidPhoneRecord, ip)
	}

	cleanName := sanitizePhoneIssueName(existing.Name, ip)
	rec, phoneCert, priv, vpnPrefix, err := p.signPhoneCertAndRecord(ifce, selfName, cleanName, ip, meshBits, ttl, now)
	if err != nil {
		return nil, err
	}
	defer clear(priv)

	if err := ifce.phoneRegistry.RegisterPhone(rec); err != nil {
		return nil, err
	}
	if err := ifce.phoneRegistry.RevokePhone(normOldFp, revokedBy); err != nil {
		return nil, err
	}
	p.issueMu.Unlock()
	locked = false

	issued, err := p.buildIssuedPhone(ifce, cfg, rec, phoneCert, priv, vpnPrefix, now)
	if err != nil {
		return nil, err
	}

	if ifce.l != nil {
		ifce.l.Info("Reissued phone certificate",
			"name", cleanName,
			"ip", ip.String(),
			"oldFingerprint", normOldFp,
			"fingerprint", rec.Fingerprint,
			"issuer", selfName,
			"expiresAt", rec.ExpiresAt,
		)
	}

	return issued, nil
}

func (p *PhoneIssuer) signPhoneCertAndRecord(
	ifce *Interface,
	selfName string,
	cleanName string,
	ip netip.Addr,
	meshBits int,
	ttl time.Duration,
	now time.Time,
) (PhoneRecord, cert.Certificate, []byte, netip.Prefix, error) {
	notAfter := now.Add(ttl)
	if issuerNotAfter := p.issuerCert.NotAfter(); notAfter.After(issuerNotAfter) {
		notAfter = issuerNotAfter
	}
	if !notAfter.After(now) {
		return PhoneRecord{}, nil, nil, netip.Prefix{}, errors.New("issuer certificate expires too soon to issue a phone certificate")
	}

	notBefore := now.Add(-1 * time.Minute)
	if issuerNotBefore := p.issuerCert.NotBefore(); notBefore.Before(issuerNotBefore) {
		notBefore = issuerNotBefore
	}
	if revokeAll := ifce.phoneRegistry.RevokeAllBefore(); revokeAll > 0 && notBefore.Unix() <= revokeAll {
		notBefore = time.Unix(revokeAll+1, 0).UTC()
	}
	if !notAfter.After(notBefore) {
		return PhoneRecord{}, nil, nil, netip.Prefix{}, errors.New("issuer certificate expires too soon to issue a phone certificate")
	}

	curve := p.issuerCert.Curve()
	pub, priv, err := cert.GenerateKeypair(curve)
	if err != nil {
		return PhoneRecord{}, nil, nil, netip.Prefix{}, fmt.Errorf("generate phone keypair: %w", err)
	}

	vpnPrefix := netip.PrefixFrom(ip, meshBits)
	tbs := &cert.TBSCertificate{
		Version:   p.issuerCert.Version(),
		Name:      cleanName,
		Networks:  []netip.Prefix{vpnPrefix},
		Groups:    slices.Clone(p.issuerCert.Groups()),
		IsCA:      false,
		NotBefore: notBefore,
		NotAfter:  notAfter,
		PublicKey: pub,
		Curve:     curve,
	}
	phoneCert, err := tbs.Sign(p.issuerCert, curve, p.issuerKey)
	if err != nil {
		clear(priv)
		return PhoneRecord{}, nil, nil, netip.Prefix{}, fmt.Errorf("sign phone certificate: %w", err)
	}

	fp, err := phoneCert.Fingerprint()
	if err != nil {
		clear(priv)
		return PhoneRecord{}, nil, nil, netip.Prefix{}, fmt.Errorf("compute phone certificate fingerprint: %w", err)
	}
	fp = strings.ToLower(fp)

	createdAt := max(now.Unix(), notBefore.Unix())
	rec := PhoneRecord{
		Fingerprint:       fp,
		Name:              cleanName,
		IP:                ip.String(),
		IssuerFingerprint: p.issuerFingerprint,
		IssuerName:        selfName,
		CreatedAt:         createdAt,
		ExpiresAt:         notAfter.Unix(),
	}
	return rec, phoneCert, priv, vpnPrefix, nil
}

func (p *PhoneIssuer) buildIssuedPhone(
	ifce *Interface,
	cfg PhoneVpnConfig,
	rec PhoneRecord,
	phoneCert cert.Certificate,
	priv []byte,
	vpnPrefix netip.Prefix,
	now time.Time,
) (*IssuedPhone, error) {
	rootRaw, err := p.rootCACert.Marshal()
	if err != nil {
		return nil, fmt.Errorf("marshal root CA certificate: %w", err)
	}
	issuerRaw, err := p.issuerCert.Marshal()
	if err != nil {
		return nil, fmt.Errorf("marshal issuer certificate: %w", err)
	}
	phoneRaw, err := phoneCert.Marshal()
	if err != nil {
		return nil, fmt.Errorf("marshal phone certificate: %w", err)
	}

	lighthouses, relays := collectPhoneProfileLighthouses(ifce, now)
	exits := collectPhoneProfileExits(ifce, cfg, now)

	profile := &PhoneProfile{
		Version:           phoneProfileVersion1,
		Name:              rec.Name,
		VpnPrefix:         vpnPrefix,
		RootCACert:        rootRaw,
		RootCACertVersion: p.rootCACert.Version(),
		IssuerCert:        issuerRaw,
		IssuerCertVersion: p.issuerCert.Version(),
		PhoneCert:         phoneRaw,
		PhoneCertVersion:  phoneCert.Version(),
		PhoneKey:          priv,
		Curve:             phoneCert.Curve(),
		Lighthouses:       lighthouses,
		Exits:             exits,
		Relays:            relays,
		PeerCACertPEM:     p.peerCACertPEM,
	}

	qrText, err := EncodePhoneProfileQR(profile)
	if err != nil {
		return nil, err
	}
	pngBytes, err := EncodePhoneProfileQRPNG(qrText, phoneIssuerQRPNGSizePixels)
	if err != nil {
		return nil, err
	}

	return &IssuedPhone{
		Record:       rec,
		QRText:       qrText,
		QRPngDataURL: "data:image/png;base64," + base64.StdEncoding.EncodeToString(pngBytes),
	}, nil
}

func resolvePhoneMeshBits(ifce *Interface, pool netip.Prefix) int {
	if ifce != nil && len(ifce.myVpnNetworks) > 0 {
		n := ifce.myVpnNetworks[0]
		if n.IsValid() && n.Bits() > 0 && n.Addr().Is4() == pool.Addr().Is4() {
			return n.Bits()
		}
	}
	if pool.Addr().Is6() {
		return 64
	}
	return 24
}

func resolvePhoneIssuerSelfName(ifce *Interface, fallback string) string {
	if ifce != nil && ifce.pki != nil {
		if cs := ifce.pki.getCertState(); cs != nil {
			if crt := cs.getCertificate(cs.initiatingVersion); crt != nil && crt.Name() != "" {
				return crt.Name()
			}
		}
	}
	return fallback
}

func sanitizePhoneIssueName(raw string, ip netip.Addr) string {
	cleaned := sanitizePhoneDisplayName(raw)
	if cleaned == "" {
		rawIP := ip.AsSlice()
		return fmt.Sprintf("phone-%d", rawIP[len(rawIP)-1])
	}
	return cleaned
}

func collectPhoneProfileLighthouses(ifce *Interface, now time.Time) ([]PhoneProfileLighthouse, []netip.Addr) {
	if ifce == nil || ifce.lightHouse == nil {
		return nil, nil
	}
	lh := ifce.lightHouse

	var rawLHs []netip.Addr
	if p := lh.lighthouses.Load(); p != nil {
		rawLHs = *p
	}

	staticList := map[netip.Addr]struct{}{}
	if sl := lh.staticList.Load(); sl != nil {
		staticList = *sl
	}

	out := make([]PhoneProfileLighthouse, 0, min(len(rawLHs), phoneIssuerMaxLighthouses))
	relays := make([]netip.Addr, 0, min(len(rawLHs), phoneIssuerMaxLighthouses))
	seen := make(map[netip.Addr]struct{}, phoneIssuerMaxLighthouses)

	addLH := func(vpnIP netip.Addr, fallbackEPs []netip.AddrPort) {
		if len(out) >= phoneIssuerMaxLighthouses {
			return
		}
		if !vpnIP.IsValid() || vpnIP.IsUnspecified() {
			return
		}
		vpnIP = vpnIP.Unmap()
		if vpnIP.Is4In6() {
			return
		}
		if _, dup := seen[vpnIP]; dup {
			return
		}

		eps := lookupLighthouseEndpoints(ifce, lh, vpnIP, staticList, fallbackEPs)
		seen[vpnIP] = struct{}{}
		out = append(out, PhoneProfileLighthouse{
			VpnIP:     vpnIP,
			Endpoints: eps,
			Name:      lookupMeshPeerName(ifce, vpnIP, now),
		})
		relays = append(relays, vpnIP)
	}

	for _, addr := range rawLHs {
		addLH(addr, nil)
	}

	// If this node is itself a lighthouse not listed in GetLighthouses(), include its advertised endpoints when room remains.
	if lh.amLighthouse && len(out) < phoneIssuerMaxLighthouses && len(ifce.myVpnAddrs) > 0 {
		var adv []netip.AddrPort
		if ap := lh.advertiseAddrs.Load(); ap != nil {
			adv = *ap
		}
		if len(adv) > 0 {
			addLH(ifce.myVpnAddrs[0], adv)
		}
	}

	return out, relays
}

func lookupLighthouseEndpoints(ifce *Interface, lh *LightHouse, vpnIP netip.Addr, staticList map[netip.Addr]struct{}, fallbackEPs []netip.AddrPort) []netip.AddrPort {
	var candidates []netip.AddrPort

	if lh != nil {
		lh.RLock()
		rl := lh.addrMap[vpnIP]
		lh.RUnlock()
		if rl != nil {
			candidates = append(candidates, rl.CopyAddrs(nil)...)
		}
	}

	if _, isStatic := staticList[vpnIP]; len(candidates) == 0 && isStatic && lh != nil {
		lh.RLock()
		rl := lh.addrMap[vpnIP]
		lh.RUnlock()
		if rl != nil {
			candidates = append(candidates, rl.CopyAddrs(nil)...)
		}
	}

	if len(candidates) == 0 && ifce != nil && ifce.hostMap != nil {
		if hi := ifce.hostMap.QueryVpnAddr(vpnIP); hi != nil {
			if rl := hi.GetRemotes(); rl != nil {
				candidates = append(candidates, rl.CopyAddrs(nil)...)
			}
			if len(candidates) == 0 {
				if r := hi.GetRemote(); r.IsValid() {
					candidates = append(candidates, r)
				}
			}
		}
	}

	if len(candidates) == 0 && len(fallbackEPs) > 0 {
		candidates = append(candidates, fallbackEPs...)
	}

	return normalizePhoneEndpoints(candidates)
}

func normalizePhoneEndpoints(raw []netip.AddrPort) []netip.AddrPort {
	if len(raw) == 0 {
		return nil
	}
	eps := make([]netip.AddrPort, 0, min(len(raw), phoneProfileMaxEndpoints))
	seen := make(map[netip.AddrPort]struct{}, len(raw))
	for _, ep := range raw {
		if !ep.IsValid() || ep.Port() == 0 {
			continue
		}
		addr := ep.Addr().Unmap()
		if !addr.IsValid() || addr.Is4In6() || addr.IsUnspecified() {
			continue
		}
		norm := netip.AddrPortFrom(addr, ep.Port())
		if _, dup := seen[norm]; dup {
			continue
		}
		seen[norm] = struct{}{}
		eps = append(eps, norm)
		if len(eps) >= phoneProfileMaxEndpoints {
			break
		}
	}
	return eps
}

func collectPhoneProfileExits(ifce *Interface, cfg PhoneVpnConfig, now time.Time) []PhoneProfileExit {
	exitNames := make(map[netip.Addr]string)
	addExit := func(addr netip.Addr, name string) {
		if !addr.IsValid() || addr.IsUnspecified() {
			return
		}
		ip := addr.Unmap()
		if ip.Is4In6() {
			return
		}
		name = sanitizePhonePeerName(name)
		prev, exists := exitNames[ip]
		if !exists || (prev == "" && name != "") {
			exitNames[ip] = name
		}
	}

	for _, addr := range cfg.Exits {
		addExit(addr, "")
	}

	if ifce != nil && ifce.lightHouse != nil {
		for _, node := range ifce.lightHouse.exitNatMapNodes(now) {
			addExit(node.VPNAddr, node.Name)
		}
	}

	if ifce != nil && ifce.exitClient != nil {
		snap := ifce.exitClient.Snapshot(now)
		for _, addr := range snap.Exits {
			addExit(addr, "")
		}
		for _, av := range snap.AvailableExits {
			addExit(av.VPNIP, av.Name)
		}
	}

	if len(exitNames) == 0 {
		return nil
	}

	addrs := make([]netip.Addr, 0, len(exitNames))
	for ip, name := range exitNames {
		if name == "" {
			exitNames[ip] = lookupMeshPeerName(ifce, ip, now)
		}
		addrs = append(addrs, ip)
	}
	sort.Slice(addrs, func(i, j int) bool {
		return addrs[i].Compare(addrs[j]) < 0
	})
	if len(addrs) > phoneProfileMaxExits {
		addrs = addrs[:phoneProfileMaxExits]
	}

	out := make([]PhoneProfileExit, 0, len(addrs))
	for _, ip := range addrs {
		out = append(out, PhoneProfileExit{
			VpnIP: ip,
			Name:  exitNames[ip],
		})
	}
	return out
}

func lookupMeshPeerName(ifce *Interface, vpnIP netip.Addr, now time.Time) string {
	if ifce == nil || !vpnIP.IsValid() {
		return ""
	}
	vpnIP = vpnIP.Unmap()

	if ifce.hostMap != nil {
		if hi := ifce.hostMap.QueryVpnAddr(vpnIP); hi != nil {
			if cc := hi.GetCert(); cc != nil && cc.Certificate != nil {
				if name := sanitizePhonePeerName(cc.Certificate.Name()); name != "" {
					return name
				}
			}
		}
	}

	if ifce.lightHouse != nil {
		if rm := ifce.lightHouse.routeMap(); rm != nil {
			rm.mu.RLock()
			row := rm.rows[vpnIP]
			var rowName string
			if row != nil && now.Sub(row.updated) <= linkMapTTL {
				rowName = row.name
			}
			rm.mu.RUnlock()
			if name := sanitizePhonePeerName(rowName); name != "" {
				return name
			}
		}
	}

	for _, selfIP := range ifce.myVpnAddrs {
		if selfIP.Unmap() == vpnIP {
			if name := sanitizePhonePeerName(resolvePhoneIssuerSelfName(ifce, "")); name != "" {
				return name
			}
			break
		}
	}

	return ""
}

func sanitizePhonePeerName(name string) string {
	name = strings.TrimSpace(name)
	if name == "" {
		return ""
	}
	if len(name) > phoneProfileMaxNameBytes {
		// Trim cleanly on a UTF-8 rune boundary.
		out := make([]byte, 0, phoneProfileMaxNameBytes)
		for _, r := range name {
			rLen := utf8.RuneLen(r)
			if rLen < 0 || len(out)+rLen > phoneProfileMaxNameBytes {
				break
			}
			out = utf8.AppendRune(out, r)
		}
		return string(out)
	}
	return name
}
