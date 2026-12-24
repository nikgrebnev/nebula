package nebula

import (
	"bytes"
	"compress/flate"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"net/netip"
	"strings"
	"time"

	"github.com/skip2/go-qrcode"
	"github.com/slackhq/nebula/cert"
	"go.yaml.in/yaml/v3"
)

const (
	phoneProfileQRPrefix             = "dabula1:"
	phoneProfileVersion1       uint8 = 1
	phoneProfileMaxEncodedLen        = 128 << 10
	phoneProfileMaxDecompressed      = 64 << 10
	phoneProfileMaxNameBytes         = 255
	phoneProfileMaxLighthouses       = 64
	phoneProfileMaxEndpoints         = 16
	phoneProfileMaxExits             = 64
	phoneProfileMaxRelays            = 64
	phoneProfileMaxPeerCAs           = 4
	phoneProfileMaxKeyBytes          = 4096
	phoneProfileDefaultMTU           = 1280
	phoneProfileDefaultQRSize        = -6
	phoneProfileMaxQRSize            = 4096
)

const (
	ppTagVersion    uint8 = 0x01
	ppTagName       uint8 = 0x02
	ppTagVpnPrefix  uint8 = 0x03
	ppTagRootCACert uint8 = 0x04
	ppTagIssuerCert uint8 = 0x05
	ppTagPhoneCert  uint8 = 0x06
	ppTagPhoneKey   uint8 = 0x07
	ppTagLighthouse uint8 = 0x08
	ppTagExit       uint8 = 0x09
	ppTagRelay      uint8 = 0x0A
	ppTagPeerCA     uint8 = 0x0B
)

// PhoneProfileLighthouse describes one lighthouse entry embedded in a phone QR profile.
type PhoneProfileLighthouse struct {
	VpnIP     netip.Addr
	Endpoints []netip.AddrPort
	Name      string
}

// PhoneProfileExit describes one exit_nat node embedded in a phone QR profile.
type PhoneProfileExit struct {
	VpnIP netip.Addr
	Name  string
}

// PhoneProfile holds the compact phone bootstrap bundle encoded into a dabula1: QR payload.
type PhoneProfile struct {
	Version           uint8
	Name              string
	VpnPrefix         netip.Prefix
	RootCACert        []byte
	RootCACertVersion cert.Version
	IssuerCert        []byte
	IssuerCertVersion cert.Version
	PhoneCert         []byte
	PhoneCertVersion  cert.Version
	PhoneKey          []byte
	Curve             cert.Curve
	Lighthouses       []PhoneProfileLighthouse
	Exits             []PhoneProfileExit
	Relays            []netip.Addr
	PeerCACertPEM     string
}

// PhoneConfigOptions configures how RenderPhoneProfileConfigYAML renders a phone YAML config.
type PhoneConfigOptions struct {
	VpnPanelListen string
	StatusListen   string
	StateDir       string
	MTU            int
	TunDisabled    bool
}

type validatedPhoneProfileCerts struct {
	rootCA  cert.Certificate
	issuer  cert.Certificate
	phone   cert.Certificate
	peerCAs []cert.Certificate
}

func validatePhoneProfile(p *PhoneProfile) (validatedPhoneProfileCerts, error) {
	var out validatedPhoneProfileCerts
	if p == nil {
		return out, errors.New("phone profile is nil")
	}
	if p.Version != phoneProfileVersion1 {
		return out, fmt.Errorf("unsupported phone profile version %d", p.Version)
	}
	if p.Name == "" || len(p.Name) > phoneProfileMaxNameBytes {
		return out, fmt.Errorf("invalid phone profile name length %d", len(p.Name))
	}
	if !p.VpnPrefix.IsValid() || p.VpnPrefix.Addr().Is4In6() || p.VpnPrefix.Bits() <= 0 || p.VpnPrefix.Bits() > p.VpnPrefix.Addr().BitLen() {
		return out, fmt.Errorf("invalid phone profile vpn prefix %v", p.VpnPrefix)
	}
	if !p.Curve.Known() {
		return out, fmt.Errorf("unknown curve %d", p.Curve)
	}
	if len(p.PhoneKey) == 0 || len(p.PhoneKey) > phoneProfileMaxKeyBytes {
		return out, fmt.Errorf("invalid phone private key length %d", len(p.PhoneKey))
	}
	if len(p.Lighthouses) > phoneProfileMaxLighthouses {
		return out, fmt.Errorf("too many lighthouses (%d > %d)", len(p.Lighthouses), phoneProfileMaxLighthouses)
	}
	if len(p.Exits) > phoneProfileMaxExits {
		return out, fmt.Errorf("too many exits (%d > %d)", len(p.Exits), phoneProfileMaxExits)
	}
	if len(p.Relays) > phoneProfileMaxRelays {
		return out, fmt.Errorf("too many relays (%d > %d)", len(p.Relays), phoneProfileMaxRelays)
	}

	rootCA, err := cert.UnmarshalCertificate(p.RootCACertVersion, p.RootCACert)
	if err != nil {
		return out, fmt.Errorf("invalid root CA certificate: %w", err)
	}
	if err := cert.CheckKnownCurve(rootCA); err != nil {
		return out, fmt.Errorf("invalid root CA certificate: %w", err)
	}
	if !rootCA.IsCA() || rootCA.Issuer() != "" {
		return out, errors.New("root CA certificate must be a self-signed root CA")
	}

	issuerCert, err := cert.UnmarshalCertificate(p.IssuerCertVersion, p.IssuerCert)
	if err != nil {
		return out, fmt.Errorf("invalid issuer certificate: %w", err)
	}
	if err := cert.CheckKnownCurve(issuerCert); err != nil {
		return out, fmt.Errorf("invalid issuer certificate: %w", err)
	}
	if !issuerCert.IsCA() || issuerCert.Issuer() == "" {
		return out, errors.New("issuer certificate must be a subordinate CA")
	}
	if issuerCert.Curve() != rootCA.Curve() {
		return out, fmt.Errorf("issuer certificate curve %s does not match root CA curve %s", issuerCert.Curve(), rootCA.Curve())
	}
	rootFp, err := rootCA.Fingerprint()
	if err != nil {
		return out, fmt.Errorf("compute root CA fingerprint: %w", err)
	}
	if !strings.EqualFold(issuerCert.Issuer(), rootFp) {
		return out, errors.New("issuer certificate issuer fingerprint does not match root CA")
	}
	if !issuerCert.CheckSignature(rootCA.PublicKey()) {
		return out, errors.New("issuer certificate signature does not match root CA")
	}

	issuerFp, err := issuerCert.Fingerprint()
	if err != nil {
		return out, fmt.Errorf("compute issuer certificate fingerprint: %w", err)
	}

	phoneCert, err := cert.UnmarshalCertificate(p.PhoneCertVersion, p.PhoneCert)
	if err != nil {
		return out, fmt.Errorf("invalid phone certificate: %w", err)
	}
	if phoneCert.IsCA() {
		return out, errors.New("phone certificate must not be a CA")
	}
	if phoneCert.Curve() != p.Curve {
		return out, fmt.Errorf("phone certificate curve %s does not match profile curve %s", phoneCert.Curve(), p.Curve)
	}
	if !strings.EqualFold(phoneCert.Issuer(), issuerFp) {
		return out, errors.New("phone certificate issuer fingerprint does not match issuer certificate")
	}
	if !phoneCert.CheckSignature(issuerCert.PublicKey()) {
		return out, errors.New("phone certificate signature does not match issuer certificate")
	}
	if p.Name != phoneCert.Name() {
		return out, fmt.Errorf("phone profile name %q does not match phone certificate name %q", p.Name, phoneCert.Name())
	}
	phoneNets := phoneCert.Networks()
	if len(phoneNets) == 0 || p.VpnPrefix != phoneNets[0] {
		return out, fmt.Errorf("phone profile vpn prefix %v does not match phone certificate network", p.VpnPrefix)
	}
	if err := phoneCert.VerifyPrivateKey(p.Curve, p.PhoneKey); err != nil {
		return out, fmt.Errorf("phone private key verification failed: %w", err)
	}

	for i, lh := range p.Lighthouses {
		if !lh.VpnIP.IsValid() || lh.VpnIP.Is4In6() || lh.VpnIP.IsUnspecified() {
			return out, fmt.Errorf("lighthouse[%d] has invalid VPN IP %v", i, lh.VpnIP)
		}
		if len(lh.Name) > phoneProfileMaxNameBytes {
			return out, fmt.Errorf("lighthouse[%d] name too long", i)
		}
		if len(lh.Endpoints) > phoneProfileMaxEndpoints {
			return out, fmt.Errorf("lighthouse[%d] has too many endpoints (%d)", i, len(lh.Endpoints))
		}
		for j, ep := range lh.Endpoints {
			if !ep.IsValid() || ep.Addr().Is4In6() || ep.Addr().IsUnspecified() || ep.Port() == 0 {
				return out, fmt.Errorf("lighthouse[%d].endpoints[%d] invalid: %v", i, j, ep)
			}
		}
	}
	for i, ex := range p.Exits {
		if !ex.VpnIP.IsValid() || ex.VpnIP.Is4In6() || ex.VpnIP.IsUnspecified() {
			return out, fmt.Errorf("exit[%d] has invalid VPN IP %v", i, ex.VpnIP)
		}
		if len(ex.Name) > phoneProfileMaxNameBytes {
			return out, fmt.Errorf("exit[%d] name too long", i)
		}
	}
	for i, r := range p.Relays {
		if !r.IsValid() || r.Is4In6() || r.IsUnspecified() {
			return out, fmt.Errorf("relay[%d] has invalid VPN IP %v", i, r)
		}
	}

	if p.PeerCACertPEM != "" {
		peerCAs, err := parseAndValidatePeerCACertsPEM(p.PeerCACertPEM)
		if err != nil {
			return out, err
		}
		out.peerCAs = peerCAs
	}

	out.rootCA = rootCA
	out.issuer = issuerCert
	out.phone = phoneCert
	return out, nil
}

func parseAndValidatePeerCACertsPEM(rawPEM string) ([]cert.Certificate, error) {
	if strings.TrimSpace(rawPEM) == "" {
		return nil, errors.New("peer CA PEM must not be empty")
	}

	now := time.Now()
	scanner := cert.NewPEMScanner(strings.NewReader(rawPEM))
	var out []cert.Certificate
	for i := 1; scanner.Scan(); i++ {
		if len(out) >= phoneProfileMaxPeerCAs {
			return nil, fmt.Errorf("too many peer CA certificates (> %d)", phoneProfileMaxPeerCAs)
		}
		c, rest, err := cert.UnmarshalCertificateFromPEM(scanner.Bytes())
		if err != nil {
			return nil, fmt.Errorf("invalid peer CA certificate %d: %w", i, err)
		}
		if len(bytes.TrimSpace(rest)) > 0 {
			return nil, fmt.Errorf("invalid peer CA certificate %d: %w", i, cert.ErrInvalidPEMBlock)
		}
		if err := cert.CheckKnownCurve(c); err != nil {
			return nil, fmt.Errorf("invalid peer CA certificate %d: %w", i, err)
		}
		if !c.IsCA() || c.Issuer() != "" {
			return nil, fmt.Errorf("peer CA certificate %d (%s) must be a self-signed root CA", i, cert.QuoteName(c.Name()))
		}
		if !c.CheckSignature(c.PublicKey()) {
			return nil, fmt.Errorf("peer CA certificate %d (%s): %w", i, cert.QuoteName(c.Name()), cert.ErrNotSelfSigned)
		}
		if c.Expired(now) {
			return nil, fmt.Errorf("peer CA certificate %d (%s): %w", i, cert.QuoteName(c.Name()), cert.ErrExpired)
		}
		out = append(out, c)
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("error while unmarshaling peer CA certificates: %w: %w", cert.ErrInvalidPEMBlock, err)
	}
	if len(out) == 0 {
		return nil, errors.New("no CA certificates found in peer CA PEM")
	}
	return out, nil
}

// EncodePhoneProfileQR encodes a PhoneProfile into a compact raw-deflate + base64url TLV payload
// prefixed with "dabula1:".
func EncodePhoneProfileQR(p *PhoneProfile) (string, error) {
	certs, err := validatePhoneProfile(p)
	if err != nil {
		return "", err
	}

	var tlv bytes.Buffer
	tlv.Grow(1024)

	appendTLV(&tlv, ppTagVersion, []byte{p.Version})
	appendTLV(&tlv, ppTagName, []byte(p.Name))

	var pfxBuf [18]byte
	pfxSlice := encodePrefixBinary(pfxBuf[:0], p.VpnPrefix)
	appendTLV(&tlv, ppTagVpnPrefix, pfxSlice)

	appendTLV(&tlv, ppTagRootCACert, append([]byte{uint8(p.RootCACertVersion)}, p.RootCACert...))
	appendTLV(&tlv, ppTagIssuerCert, append([]byte{uint8(p.IssuerCertVersion)}, p.IssuerCert...))
	appendTLV(&tlv, ppTagPhoneCert, append([]byte{uint8(p.PhoneCertVersion)}, p.PhoneCert...))

	var keyBuf bytes.Buffer
	var curveTmp [binary.MaxVarintLen64]byte
	cn := binary.PutUvarint(curveTmp[:], uint64(p.Curve))
	keyBuf.Write(curveTmp[:cn])
	keyBuf.Write(p.PhoneKey)
	appendTLV(&tlv, ppTagPhoneKey, keyBuf.Bytes())

	var itemBuf bytes.Buffer
	for _, lh := range p.Lighthouses {
		itemBuf.Reset()
		writeAddrBinary(&itemBuf, lh.VpnIP)
		itemBuf.WriteByte(uint8(len(lh.Endpoints)))
		for _, ep := range lh.Endpoints {
			writeAddrBinary(&itemBuf, ep.Addr())
			var portBuf [2]byte
			binary.BigEndian.PutUint16(portBuf[:], ep.Port())
			itemBuf.Write(portBuf[:])
		}
		itemBuf.WriteByte(uint8(len(lh.Name)))
		itemBuf.WriteString(lh.Name)
		appendTLV(&tlv, ppTagLighthouse, itemBuf.Bytes())
	}

	for _, ex := range p.Exits {
		itemBuf.Reset()
		writeAddrBinary(&itemBuf, ex.VpnIP)
		itemBuf.WriteByte(uint8(len(ex.Name)))
		itemBuf.WriteString(ex.Name)
		appendTLV(&tlv, ppTagExit, itemBuf.Bytes())
	}

	for _, r := range p.Relays {
		itemBuf.Reset()
		writeAddrBinary(&itemBuf, r)
		appendTLV(&tlv, ppTagRelay, itemBuf.Bytes())
	}

	for _, peerCA := range certs.peerCAs {
		peerRaw, err := peerCA.Marshal()
		if err != nil {
			return "", fmt.Errorf("marshal peer CA certificate: %w", err)
		}
		appendTLV(&tlv, ppTagPeerCA, append([]byte{uint8(peerCA.Version())}, peerRaw...))
	}

	if tlv.Len() > phoneProfileMaxDecompressed {
		return "", fmt.Errorf("encoded phone profile exceeds max size (%d > %d)", tlv.Len(), phoneProfileMaxDecompressed)
	}

	var comp bytes.Buffer
	fw, err := flate.NewWriter(&comp, flate.BestCompression)
	if err != nil {
		return "", err
	}
	if _, err := fw.Write(tlv.Bytes()); err != nil {
		_ = fw.Close()
		return "", err
	}
	if err := fw.Close(); err != nil {
		return "", err
	}

	return phoneProfileQRPrefix + base64.RawURLEncoding.EncodeToString(comp.Bytes()), nil
}

// DecodePhoneProfileQR decodes and cryptographically validates a "dabula1:" QR profile payload.
func DecodePhoneProfileQR(qr string) (*PhoneProfile, error) {
	qr = strings.TrimSpace(qr)
	if !strings.HasPrefix(qr, phoneProfileQRPrefix) {
		return nil, errors.New("phone profile QR missing dabula1: prefix")
	}
	if len(qr) > phoneProfileMaxEncodedLen {
		return nil, fmt.Errorf("phone profile QR exceeds max encoded length (%d)", phoneProfileMaxEncodedLen)
	}

	encoded := strings.TrimPrefix(qr, phoneProfileQRPrefix)
	comp, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil {
		return nil, fmt.Errorf("invalid base64url phone profile payload: %w", err)
	}

	fr := flate.NewReader(bytes.NewReader(comp))
	defer fr.Close()

	raw, err := io.ReadAll(io.LimitReader(fr, phoneProfileMaxDecompressed+1))
	if err != nil {
		return nil, fmt.Errorf("failed to decompress phone profile payload: %w", err)
	}
	if len(raw) > phoneProfileMaxDecompressed {
		return nil, fmt.Errorf("phone profile payload exceeds max decompressed size (%d bytes)", phoneProfileMaxDecompressed)
	}

	p := &PhoneProfile{}
	seenSingleton := make(map[uint8]bool, 7)
	peerCACount := 0
	var peerCABuf strings.Builder

	off := 0
	for off < len(raw) {
		tag := raw[off]
		off++
		valLen, n := binary.Uvarint(raw[off:])
		if n <= 0 {
			return nil, errors.New("corrupt TLV length in phone profile")
		}
		off += n
		if valLen > uint64(len(raw)-off) {
			return nil, errors.New("truncated TLV value in phone profile")
		}
		val := raw[off : off+int(valLen)]
		off += int(valLen)

		switch tag {
		case ppTagVersion, ppTagName, ppTagVpnPrefix, ppTagRootCACert, ppTagIssuerCert, ppTagPhoneCert, ppTagPhoneKey:
			if seenSingleton[tag] {
				return nil, fmt.Errorf("duplicate TLV tag 0x%02x in phone profile", tag)
			}
			seenSingleton[tag] = true
		}

		switch tag {
		case ppTagVersion:
			if len(val) != 1 {
				return nil, errors.New("invalid version TLV length")
			}
			p.Version = val[0]
		case ppTagName:
			if len(val) == 0 || len(val) > phoneProfileMaxNameBytes {
				return nil, errors.New("invalid name TLV length")
			}
			p.Name = string(val)
		case ppTagVpnPrefix:
			pfx, rem, err := decodePrefixBinary(val)
			if err != nil || len(rem) != 0 {
				return nil, errors.New("invalid vpn prefix TLV")
			}
			p.VpnPrefix = pfx
		case ppTagRootCACert:
			if len(val) < 2 || len(val)-1 > cert.MaxCertificateSize {
				return nil, errors.New("invalid root CA cert TLV")
			}
			p.RootCACertVersion = cert.Version(val[0])
			p.RootCACert = append([]byte(nil), val[1:]...)
		case ppTagIssuerCert:
			if len(val) < 2 || len(val)-1 > cert.MaxCertificateSize {
				return nil, errors.New("invalid issuer cert TLV")
			}
			p.IssuerCertVersion = cert.Version(val[0])
			p.IssuerCert = append([]byte(nil), val[1:]...)
		case ppTagPhoneCert:
			if len(val) < 2 || len(val)-1 > cert.MaxCertificateSize {
				return nil, errors.New("invalid phone cert TLV")
			}
			p.PhoneCertVersion = cert.Version(val[0])
			p.PhoneCert = append([]byte(nil), val[1:]...)
		case ppTagPhoneKey:
			cVal, cn := binary.Uvarint(val)
			if cn <= 0 || cn >= len(val) || len(val)-cn > phoneProfileMaxKeyBytes {
				return nil, errors.New("invalid phone key TLV")
			}
			if cVal > math.MaxInt32 || !cert.Curve(cVal).Known() {
				return nil, fmt.Errorf("unknown curve %d in phone key TLV", cVal)
			}
			p.Curve = cert.Curve(cVal)
			p.PhoneKey = append([]byte(nil), val[cn:]...)
		case ppTagLighthouse:
			if len(p.Lighthouses) >= phoneProfileMaxLighthouses {
				return nil, errors.New("too many lighthouses in phone profile")
			}
			lh, err := decodeLighthouseBinary(val)
			if err != nil {
				return nil, err
			}
			p.Lighthouses = append(p.Lighthouses, lh)
		case ppTagExit:
			if len(p.Exits) >= phoneProfileMaxExits {
				return nil, errors.New("too many exits in phone profile")
			}
			ex, err := decodeExitBinary(val)
			if err != nil {
				return nil, err
			}
			p.Exits = append(p.Exits, ex)
		case ppTagRelay:
			if len(p.Relays) >= phoneProfileMaxRelays {
				return nil, errors.New("too many relays in phone profile")
			}
			r, rem, err := decodeAddrBinary(val)
			if err != nil || len(rem) != 0 {
				return nil, errors.New("invalid relay TLV")
			}
			p.Relays = append(p.Relays, r)
		case ppTagPeerCA:
			if peerCACount >= phoneProfileMaxPeerCAs {
				return nil, errors.New("too many peer CA certs in phone profile")
			}
			if len(val) < 2 || len(val)-1 > cert.MaxCertificateSize {
				return nil, errors.New("invalid peer CA cert TLV")
			}
			peerCA, err := cert.UnmarshalCertificate(cert.Version(val[0]), val[1:])
			if err != nil {
				return nil, fmt.Errorf("invalid peer CA cert TLV: %w", err)
			}
			peerPEM, err := peerCA.MarshalPEM()
			if err != nil {
				return nil, fmt.Errorf("marshal peer CA cert TLV: %w", err)
			}
			peerCABuf.Write(peerPEM)
			peerCACount++
		default:
			return nil, fmt.Errorf("unknown TLV tag 0x%02x in phone profile", tag)
		}
	}

	if peerCACount > 0 {
		p.PeerCACertPEM = peerCABuf.String()
	}

	if _, err := validatePhoneProfile(p); err != nil {
		return nil, err
	}
	return p, nil
}

// EncodePhoneProfileQRPNG renders qrText to a PNG QR code image using Low error
// correction and exact integer pixel-per-module scaling (no fractional module jitter).
//
// When size == 0, it defaults to phoneProfileDefaultQRSize (-6, i.e. 6 px/module).
// When size < 0, -size is passed directly as the integer pixels-per-module scale.
// When size > 0, it chooses the integer pixels-per-module scale max(1, size/gridSize).
func EncodePhoneProfileQRPNG(qrText string, size int) ([]byte, error) {
	if qrText == "" {
		return nil, errors.New("qr text must not be empty")
	}
	if size > phoneProfileMaxQRSize {
		return nil, fmt.Errorf("qr image size %d exceeds maximum %d", size, phoneProfileMaxQRSize)
	}

	q, err := qrcode.New(qrText, qrcode.Low)
	if err != nil {
		return nil, fmt.Errorf("failed to encode QR code: %w", err)
	}
	q.DisableBorder = false

	gridSize := len(q.Bitmap())
	if gridSize <= 0 {
		return nil, errors.New("generated QR bitmap is empty")
	}

	if size == 0 {
		size = phoneProfileDefaultQRSize
	}

	var scale int
	if size < 0 {
		scale = -size
	} else {
		scale = size / gridSize
		if scale < 1 {
			scale = 1
		}
	}

	if gridSize*scale > phoneProfileMaxQRSize {
		return nil, fmt.Errorf("qr image size %d exceeds maximum %d", gridSize*scale, phoneProfileMaxQRSize)
	}
	return q.PNG(-scale)
}

// RenderPhoneProfileConfigYAML renders a complete, valid dabula/v1.12 YAML configuration
// for a phone client node with zero inbound firewall exposure and loopback management UIs.
func RenderPhoneProfileConfigYAML(p *PhoneProfile, opts PhoneConfigOptions) (string, error) {
	certs, err := validatePhoneProfile(p)
	if err != nil {
		return "", err
	}

	rootPEM, err := certs.rootCA.MarshalPEM()
	if err != nil {
		return "", fmt.Errorf("marshal root CA PEM: %w", err)
	}
	phonePEM, err := certs.phone.MarshalPEM()
	if err != nil {
		return "", fmt.Errorf("marshal phone cert PEM: %w", err)
	}
	issuerPEM, err := certs.issuer.MarshalPEM()
	if err != nil {
		return "", fmt.Errorf("marshal issuer cert PEM: %w", err)
	}
	keyPEM := cert.MarshalPrivateKeyToPEM(p.Curve, p.PhoneKey)
	if len(keyPEM) == 0 {
		return "", fmt.Errorf("marshal private key PEM for curve %s failed", p.Curve)
	}

	vpnPanelListen := strings.TrimSpace(opts.VpnPanelListen)
	if vpnPanelListen == "" {
		vpnPanelListen = defaultVpnPanelListen
	}
	statusListen := strings.TrimSpace(opts.StatusListen)
	if statusListen == "" {
		statusListen = "127.0.0.1:4280"
	}
	mtuVal := opts.MTU
	if mtuVal <= 0 {
		mtuVal = phoneProfileDefaultMTU
	}

	staticHostMap := make(map[string][]string, len(p.Lighthouses))
	lhHosts := make([]string, 0, len(p.Lighthouses))
	relaySeen := make(map[netip.Addr]struct{}, len(p.Relays)+len(p.Lighthouses))
	relays := make([]string, 0, len(p.Relays)+len(p.Lighthouses))
	addRelay := func(ip netip.Addr) {
		if !ip.IsValid() || ip.IsUnspecified() {
			return
		}
		if _, ok := relaySeen[ip]; ok {
			return
		}
		relaySeen[ip] = struct{}{}
		relays = append(relays, ip.String())
	}

	for _, r := range p.Relays {
		addRelay(r)
	}
	for _, lh := range p.Lighthouses {
		lhIP := lh.VpnIP.String()
		lhHosts = append(lhHosts, lhIP)
		eps := make([]string, 0, len(lh.Endpoints))
		for _, ep := range lh.Endpoints {
			eps = append(eps, ep.String())
		}
		if len(eps) > 0 {
			staticHostMap[lhIP] = eps
		}
		addRelay(lh.VpnIP)
	}

	exits := make([]string, 0, len(p.Exits))
	exitSeen := make(map[netip.Addr]struct{}, len(p.Exits))
	for _, ex := range p.Exits {
		if _, ok := exitSeen[ex.VpnIP]; ok {
			continue
		}
		exitSeen[ex.VpnIP] = struct{}{}
		exits = append(exits, ex.VpnIP.String())
	}

	listenHost := "0.0.0.0"
	if p.VpnPrefix.Addr().Is6() {
		listenHost = "::"
	}

	vpnPanelCfg := map[string]any{
		"enabled": true,
		"listen":  vpnPanelListen,
	}
	if dir := strings.TrimSpace(opts.StateDir); dir != "" {
		vpnPanelCfg["state_dir"] = dir
	}

	var caPEMBuf strings.Builder
	if len(certs.peerCAs) > 0 {
		seenFP := make(map[string]struct{}, len(certs.peerCAs))
		for _, peerCA := range certs.peerCAs {
			fp, err := peerCA.Fingerprint()
			if err != nil {
				return "", fmt.Errorf("compute peer CA fingerprint: %w", err)
			}
			fp = strings.ToLower(fp)
			if _, dup := seenFP[fp]; dup {
				continue
			}
			seenFP[fp] = struct{}{}
			peerPEM, err := peerCA.MarshalPEM()
			if err != nil {
				return "", fmt.Errorf("marshal peer CA PEM: %w", err)
			}
			caPEMBuf.Write(peerPEM)
		}
	} else {
		caPEMBuf.Write(rootPEM)
	}

	doc := map[string]any{
		"pki": map[string]any{
			"ca":   caPEMBuf.String(),
			"cert": string(phonePEM) + string(issuerPEM),
			"key":  string(keyPEM),
		},
		"static_host_map": staticHostMap,
		"lighthouse": map[string]any{
			"am_lighthouse":        false,
			"interval":             60,
			"link_report_interval": "30s",
			"hosts":                lhHosts,
		},
		"listen": map[string]any{
			"host": listenHost,
			"port": 0,
		},
		"punchy": map[string]any{
			"punch":   true,
			"respond": true,
		},
		"relay": map[string]any{
			"am_relay":   false,
			"use_relays": true,
			"use_map":    true,
			"relays":     relays,
		},
		"exit_client": map[string]any{
			"enabled":         true,
			"exits":           exits,
			"default_enabled": true,
			"pin_manual_exit": true,
			"auto_failover":   true,
			"auto_failback":   false,
		},
		"timers": map[string]any{
			"path_probe_interval": "20s",
			"bulk_probe_interval": "0s",
		},
		"vpn_panel": vpnPanelCfg,
		"status": map[string]any{
			"listen": statusListen,
		},
		"tun": map[string]any{
			"disabled": opts.TunDisabled,
			"mtu":      mtuVal,
		},
		"firewall": map[string]any{
			"outbound": []map[string]any{
				{
					"port":  "any",
					"proto": "any",
					"host":  "any",
				},
			},
			"inbound": []any{},
		},
	}

	out, err := yaml.Marshal(doc)
	if err != nil {
		return "", fmt.Errorf("marshal phone config YAML: %w", err)
	}
	return string(out), nil
}

func appendTLV(buf *bytes.Buffer, tag uint8, val []byte) {
	buf.WriteByte(tag)
	var lenBuf [binary.MaxVarintLen64]byte
	n := binary.PutUvarint(lenBuf[:], uint64(len(val)))
	buf.Write(lenBuf[:n])
	buf.Write(val)
}

func writeAddrBinary(buf *bytes.Buffer, addr netip.Addr) {
	if addr.Is4() {
		a4 := addr.As4()
		buf.WriteByte(4)
		buf.Write(a4[:])
		return
	}
	a16 := addr.As16()
	buf.WriteByte(16)
	buf.Write(a16[:])
}

func decodeAddrBinary(b []byte) (netip.Addr, []byte, error) {
	if len(b) < 1 {
		return netip.Addr{}, nil, errors.New("truncated address")
	}
	switch b[0] {
	case 4:
		if len(b) < 5 {
			return netip.Addr{}, nil, errors.New("truncated IPv4 address")
		}
		var a4 [4]byte
		copy(a4[:], b[1:5])
		return netip.AddrFrom4(a4), b[5:], nil
	case 16:
		if len(b) < 17 {
			return netip.Addr{}, nil, errors.New("truncated IPv6 address")
		}
		var a16 [16]byte
		copy(a16[:], b[1:17])
		return netip.AddrFrom16(a16), b[17:], nil
	default:
		return netip.Addr{}, nil, fmt.Errorf("invalid address length %d", b[0])
	}
}

func encodePrefixBinary(dst []byte, p netip.Prefix) []byte {
	addr := p.Addr()
	if addr.Is4() {
		a4 := addr.As4()
		dst = append(dst, 4)
		dst = append(dst, a4[:]...)
	} else {
		a16 := addr.As16()
		dst = append(dst, 16)
		dst = append(dst, a16[:]...)
	}
	dst = append(dst, uint8(p.Bits()))
	return dst
}

func decodePrefixBinary(b []byte) (netip.Prefix, []byte, error) {
	addr, rem, err := decodeAddrBinary(b)
	if err != nil {
		return netip.Prefix{}, nil, err
	}
	if len(rem) < 1 {
		return netip.Prefix{}, nil, errors.New("truncated prefix bits")
	}
	bits := int(rem[0])
	if bits <= 0 || bits > addr.BitLen() {
		return netip.Prefix{}, nil, fmt.Errorf("invalid prefix bits %d", bits)
	}
	return netip.PrefixFrom(addr, bits), rem[1:], nil
}

func decodeLighthouseBinary(b []byte) (PhoneProfileLighthouse, error) {
	var lh PhoneProfileLighthouse
	vpnIP, rem, err := decodeAddrBinary(b)
	if err != nil {
		return lh, fmt.Errorf("invalid lighthouse VPN IP: %w", err)
	}
	lh.VpnIP = vpnIP
	if len(rem) < 1 {
		return lh, errors.New("truncated lighthouse endpoint count")
	}
	epCount := int(rem[0])
	rem = rem[1:]
	if epCount > phoneProfileMaxEndpoints {
		return lh, fmt.Errorf("too many lighthouse endpoints (%d)", epCount)
	}
	if epCount > 0 {
		lh.Endpoints = make([]netip.AddrPort, 0, epCount)
	}
	for i := 0; i < epCount; i++ {
		epIP, next, err := decodeAddrBinary(rem)
		if err != nil || len(next) < 2 {
			return lh, errors.New("invalid lighthouse endpoint")
		}
		port := binary.BigEndian.Uint16(next[:2])
		rem = next[2:]
		lh.Endpoints = append(lh.Endpoints, netip.AddrPortFrom(epIP, port))
	}
	if len(rem) < 1 {
		return lh, errors.New("truncated lighthouse name length")
	}
	nameLen := int(rem[0])
	rem = rem[1:]
	if len(rem) != nameLen {
		return lh, errors.New("invalid lighthouse name length")
	}
	lh.Name = string(rem)
	return lh, nil
}

func decodeExitBinary(b []byte) (PhoneProfileExit, error) {
	var ex PhoneProfileExit
	vpnIP, rem, err := decodeAddrBinary(b)
	if err != nil {
		return ex, fmt.Errorf("invalid exit VPN IP: %w", err)
	}
	ex.VpnIP = vpnIP
	if len(rem) < 1 {
		return ex, errors.New("truncated exit name length")
	}
	nameLen := int(rem[0])
	rem = rem[1:]
	if len(rem) != nameLen {
		return ex, errors.New("invalid exit name length")
	}
	ex.Name = string(rem)
	return ex, nil
}
