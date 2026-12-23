package cert

import (
	"bytes"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"
)

// DynamicBlocklist is a thread-safe runtime certificate blocklist that can be shared
// across CAPool reloads without losing dynamically revoked fingerprints.
type DynamicBlocklist struct {
	mu  sync.RWMutex
	fps map[string]struct{}
}

// NewDynamicBlocklist creates an empty thread-safe DynamicBlocklist.
func NewDynamicBlocklist() *DynamicBlocklist {
	return &DynamicBlocklist{
		fps: make(map[string]struct{}),
	}
}

// Add inserts one or more certificate fingerprints (normalized to lowercase) into the blocklist.
func (d *DynamicBlocklist) Add(fps ...string) {
	if d == nil || len(fps) == 0 {
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.fps == nil {
		d.fps = make(map[string]struct{}, len(fps))
	}
	for _, fp := range fps {
		norm := strings.ToLower(strings.TrimSpace(fp))
		if norm != "" {
			d.fps[norm] = struct{}{}
		}
	}
}

// Remove deletes a certificate fingerprint (normalized to lowercase) from the blocklist.
func (d *DynamicBlocklist) Remove(fp string) {
	if d == nil {
		return
	}
	norm := strings.ToLower(strings.TrimSpace(fp))
	if norm == "" {
		return
	}
	d.mu.Lock()
	delete(d.fps, norm)
	d.mu.Unlock()
}

// Replace atomically replaces the entire set of dynamically blocklisted fingerprints.
func (d *DynamicBlocklist) Replace(fps []string) {
	if d == nil {
		return
	}
	next := make(map[string]struct{}, len(fps))
	for _, fp := range fps {
		norm := strings.ToLower(strings.TrimSpace(fp))
		if norm != "" {
			next[norm] = struct{}{}
		}
	}
	d.mu.Lock()
	d.fps = next
	d.mu.Unlock()
}

// Contains reports whether fp (normalized to lowercase) is present in the dynamic blocklist.
func (d *DynamicBlocklist) Contains(fp string) bool {
	if d == nil {
		return false
	}
	norm := strings.ToLower(strings.TrimSpace(fp))
	if norm == "" {
		return false
	}
	d.mu.RLock()
	_, ok := d.fps[norm]
	d.mu.RUnlock()
	return ok
}

// List returns a sorted snapshot of all fingerprints currently in the dynamic blocklist.
func (d *DynamicBlocklist) List() []string {
	if d == nil {
		return nil
	}
	d.mu.RLock()
	out := make([]string, 0, len(d.fps))
	for fp := range d.fps {
		out = append(out, fp)
	}
	d.mu.RUnlock()
	slices.Sort(out)
	return out
}

type CAPool struct {
	CAs              map[string]*CachedCertificate
	certBlocklist    map[string]struct{}
	dynamicBlocklist *DynamicBlocklist
}

// NewCAPool creates an empty CAPool
func NewCAPool() *CAPool {
	ca := CAPool{
		CAs:           make(map[string]*CachedCertificate),
		certBlocklist: make(map[string]struct{}),
	}

	return &ca
}

// NewCAPoolFromPEM will create a new CA pool from the provided
// input bytes, which must be a PEM-encoded set of nebula certificates.
// If the pool contains any expired certificates, an ErrExpired will be
// returned along with the pool. Certificates this version of nebula does not
// support, an unknown version or curve, are left out and their errors are
// returned along with the pool too, joined with any ErrExpired. A nil pool
// means the input could not be used at all. The caller must handle any such errors.
func NewCAPoolFromPEM(caPEMs []byte) (*CAPool, error) {
	return NewCAPoolFromPEMReader(bytes.NewReader(caPEMs))
}

// NewCAPoolFromPEMReader will create a new CA pool from the provided reader.
// The reader must contain a PEM-encoded set of nebula certificates.
func NewCAPoolFromPEMReader(r io.Reader) (*CAPool, error) {
	pool := NewCAPool()

	var expired bool
	var skipped []error

	scanner := NewPEMScanner(r)

	for i := 1; scanner.Scan(); i++ {
		pemBytes := scanner.Bytes()

		block, rest := pem.Decode(pemBytes)
		if len(bytes.TrimSpace(rest)) > 0 {
			return nil, ErrInvalidPEMBlock
		}
		if block == nil {
			return nil, ErrInvalidPEMBlock
		}

		c, err := unmarshalCertificateBlock(block)
		if errors.Is(err, ErrUnknownVersion) {
			skipped = append(skipped, fmt.Errorf("certificate %d: %w", i, err))
			continue
		} else if err != nil {
			return nil, err
		}

		err = pool.AddCA(c)
		if errors.Is(err, ErrExpired) {
			expired = true
			continue
		} else if errors.Is(err, ErrUnknownCurve) {
			skipped = append(skipped, fmt.Errorf("certificate %d: %w", i, err))
			continue
		} else if err != nil {
			return nil, err
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidPEMBlock, err)
	}

	if expired {
		if len(skipped) == 0 {
			return pool, ErrExpired
		}
		skipped = append(skipped, ErrExpired)
	}

	return pool, errors.Join(skipped...)
}

// SkippedCertificates returns an error for each certificate NewCAPoolFromPEM or NewCAPoolFromPEMReader left out of
// the pool because this version of nebula does not support it.
func SkippedCertificates(err error) []error {
	joined, ok := err.(interface{ Unwrap() []error })
	if !ok {
		return nil
	}

	var skipped []error
	for _, e := range joined.Unwrap() {
		if !errors.Is(e, ErrExpired) {
			skipped = append(skipped, e)
		}
	}
	return skipped
}

// AddCAFromPEM verifies a Nebula CA certificate and adds it to the pool.
// Only the first pem encoded object will be consumed, any remaining bytes are returned.
// Parsed certificates will be verified and must be a CA
func (ncp *CAPool) AddCAFromPEM(pemBytes []byte) ([]byte, error) {
	c, pemBytes, err := UnmarshalCertificateFromPEM(pemBytes)
	if err != nil {
		return pemBytes, err
	}

	err = ncp.AddCA(c)
	if err != nil {
		return pemBytes, err
	}

	return pemBytes, nil
}

// AddCA verifies a Nebula CA certificate and adds it to the pool.
func (ncp *CAPool) AddCA(c Certificate) error {
	if !c.IsCA() {
		return fmt.Errorf("%s: %w", QuoteName(c.Name()), ErrNotCA)
	}

	if err := CheckKnownCurve(c); err != nil {
		return err
	}

	if !c.CheckSignature(c.PublicKey()) {
		return fmt.Errorf("%s: %w", QuoteName(c.Name()), ErrNotSelfSigned)
	}

	sum, err := c.Fingerprint()
	if err != nil {
		return fmt.Errorf("could not calculate fingerprint for provided CA; error: %w; %s", err, QuoteName(c.Name()))
	}

	cc := &CachedCertificate{
		Certificate:    c,
		Fingerprint:    sum,
		InvertedGroups: make(map[string]struct{}),
	}
	if fp2, err := CalculateAlternateFingerprint(c); err == nil {
		cc.fingerprint2 = fp2
	}

	for _, g := range c.Groups() {
		cc.InvertedGroups[g] = struct{}{}
	}

	ncp.CAs[sum] = cc

	if c.Expired(time.Now()) {
		return fmt.Errorf("%s: %w", QuoteName(c.Name()), ErrExpired)
	}

	return nil
}

// SetDynamicBlocklist attaches a shared thread-safe dynamic blocklist checked alongside the static blocklist.
func (ncp *CAPool) SetDynamicBlocklist(db *DynamicBlocklist) {
	ncp.dynamicBlocklist = db
}

// BlocklistFingerprint adds a cert fingerprint to the blocklist
func (ncp *CAPool) BlocklistFingerprint(f string) {
	ncp.certBlocklist[strings.ToLower(strings.TrimSpace(f))] = struct{}{}
}

// ResetCertBlocklist removes all previously blocklisted cert fingerprints
func (ncp *CAPool) ResetCertBlocklist() {
	ncp.certBlocklist = make(map[string]struct{})
}

// IsBlocklisted tests the provided fingerprint against the pools static and dynamic blocklists.
// Returns true if the fingerprint is blocked.
func (ncp *CAPool) IsBlocklisted(fingerprint string) bool {
	fp := strings.ToLower(strings.TrimSpace(fingerprint))
	if _, ok := ncp.certBlocklist[fp]; ok {
		return true
	}
	if ncp.dynamicBlocklist != nil && ncp.dynamicBlocklist.Contains(fp) {
		return true
	}

	return false
}

// VerifyCertificate verifies the certificate is valid and is signed by a trusted CA in the pool.
// If the certificate is valid then the returned CachedCertificate can be used in subsequent verification attempts
// to increase performance.
func (ncp *CAPool) VerifyCertificate(now time.Time, c Certificate) (*CachedCertificate, error) {
	if c == nil {
		return nil, fmt.Errorf("no certificate")
	}
	fp, err := c.Fingerprint()
	if err != nil {
		return nil, fmt.Errorf("could not calculate fingerprint to verify: %w", err)
	}

	signer, err := ncp.verify(c, now, fp, "")
	if err != nil {
		return nil, err
	}

	// Pre nebula v1.10.3 could generate signatures in either high or low s form and validation
	// of signatures allowed for either. Nebula v1.10.3 and beyond clamps signature generation to low-s form
	// but validation still allows for either. Since a change in the signature bytes affects the fingerprint, we
	// need to test both forms until such a time comes that we enforce low-s form on signature validation.
	fp2, err := CalculateAlternateFingerprint(c)
	if err != nil {
		return nil, fmt.Errorf("could not calculate alternate fingerprint to verify: %w", err)
	}
	if fp2 != "" && ncp.IsBlocklisted(fp2) {
		return nil, ErrBlockListed
	}

	cc := CachedCertificate{
		Certificate:       c,
		InvertedGroups:    make(map[string]struct{}),
		Fingerprint:       fp,
		fingerprint2:      fp2,
		signerFingerprint: signer.Fingerprint,
	}

	for _, g := range c.Groups() {
		cc.InvertedGroups[g] = struct{}{}
	}

	return &cc, nil
}

// VerifyCertificateChain verifies a certificate against the CA pool.
// When issuer is nil, it delegates directly to 1-level VerifyCertificate(now, leaf).
// When issuer is non-nil, it validates a 2-level chain: root (trusted in pool) -> issuer (subordinate CA) -> leaf.
// The issuer must be a subordinate CA (IsCA() == true and Issuer() != ""), never a self-signed root pretending to be
// an intermediate; root CAs must be trusted directly in the CAPool and verified with issuer == nil.
func (ncp *CAPool) VerifyCertificateChain(now time.Time, leaf Certificate, issuer Certificate) (*CachedCertificate, error) {
	if issuer == nil {
		return ncp.VerifyCertificate(now, leaf)
	}

	if leaf == nil {
		return nil, fmt.Errorf("no certificate")
	}

	if leaf.IsCA() {
		return nil, fmt.Errorf("leaf certificate %s must not be a CA", QuoteName(leaf.Name()))
	}

	if !issuer.IsCA() {
		return nil, fmt.Errorf("issuer certificate %s: %w", QuoteName(issuer.Name()), ErrNotCA)
	}

	if issuer.Issuer() == "" {
		return nil, fmt.Errorf("issuer certificate %s must be a subordinate CA signed by a trusted root", QuoteName(issuer.Name()))
	}

	if err := CheckKnownCurve(issuer); err != nil {
		return nil, err
	}
	if err := CheckKnownCurve(leaf); err != nil {
		return nil, err
	}

	leafFp, err := leaf.Fingerprint()
	if err != nil {
		return nil, fmt.Errorf("could not calculate leaf fingerprint to verify: %w", err)
	}
	if ncp.IsBlocklisted(leafFp) {
		return nil, ErrBlockListed
	}
	leafFp2, err := CalculateAlternateFingerprint(leaf)
	if err != nil {
		return nil, fmt.Errorf("could not calculate alternate leaf fingerprint to verify: %w", err)
	}
	if leafFp2 != "" && ncp.IsBlocklisted(leafFp2) {
		return nil, ErrBlockListed
	}

	issuerFp, err := issuer.Fingerprint()
	if err != nil {
		return nil, fmt.Errorf("could not calculate issuer fingerprint to verify: %w", err)
	}
	if ncp.IsBlocklisted(issuerFp) {
		return nil, ErrBlockListed
	}
	issuerFp2, err := CalculateAlternateFingerprint(issuer)
	if err != nil {
		return nil, fmt.Errorf("could not calculate alternate issuer fingerprint to verify: %w", err)
	}
	if issuerFp2 != "" && ncp.IsBlocklisted(issuerFp2) {
		return nil, ErrBlockListed
	}

	root, err := ncp.GetCAForCert(issuer)
	if err != nil {
		return nil, err
	}
	if ncp.IsBlocklisted(root.Fingerprint) || (root.fingerprint2 != "" && ncp.IsBlocklisted(root.fingerprint2)) {
		return nil, ErrBlockListed
	}
	if root.Certificate.Expired(now) {
		return nil, ErrRootExpired
	}
	if root.Certificate.Curve() != issuer.Curve() {
		return nil, ErrCurveMismatch
	}
	if issuer.Expired(now) {
		return nil, fmt.Errorf("issuer certificate: %w", ErrExpired)
	}
	if !issuer.CheckSignature(root.Certificate.PublicKey()) {
		return nil, ErrSignatureMismatch
	}
	if err := checkSubCAConstraints(root.Certificate, issuer.NotBefore(), issuer.NotAfter(), issuer.Groups(), issuer.Networks(), issuer.UnsafeNetworks()); err != nil {
		return nil, err
	}

	if leaf.Issuer() != issuerFp {
		return nil, fmt.Errorf("leaf issuer does not match provided issuer certificate: %w", ErrFingerprintMismatch)
	}
	if issuer.Curve() != leaf.Curve() {
		return nil, ErrCurveMismatch
	}
	if leaf.Expired(now) {
		return nil, ErrExpired
	}
	if !leaf.CheckSignature(issuer.PublicKey()) {
		return nil, ErrSignatureMismatch
	}
	if err := checkSubCALeafConstraints(issuer, leaf.NotBefore(), leaf.NotAfter(), leaf.Groups(), leaf.Networks(), leaf.UnsafeNetworks()); err != nil {
		return nil, err
	}

	// Defense-in-depth: ensure leaf network assignments respect root CA network bounds.
	if rootNetworks := root.Certificate.Networks(); len(rootNetworks) > 0 {
		if len(leaf.Networks()) == 0 {
			return nil, fmt.Errorf("certificate contained no network assignments while root ca restricts networks")
		}
		subNetworks := issuer.Networks()
		for _, leafNet := range leaf.Networks() {
			found := false
			for _, rootNet := range rootNetworks {
				if !rootNet.Contains(leafNet.Addr()) {
					continue
				}
				if rootNet.Bits() <= leafNet.Bits() {
					found = true
					break
				}
				// Leaf mask is wider than rootNet: allow only when a matching Sub-CA
				// network is not strictly narrower than rootNet (e.g. root /27 -> sub /27
				// -> mesh leaf /24) and the leaf prefix encloses rootNet.
				for _, subNet := range subNetworks {
					if rootNet.Contains(subNet.Addr()) && rootNet.Bits() <= subNet.Bits() &&
						subNet.Contains(leafNet.Addr()) && rootNet.Bits() >= subNet.Bits() &&
						leafNet.Masked().Contains(rootNet.Addr()) {
						found = true
						break
					}
				}
				if found {
					break
				}
			}
			if !found {
				return nil, fmt.Errorf("certificate contained a network assignment outside the limitations of the root ca: %s", leafNet.String())
			}
		}
	}

	cc := CachedCertificate{
		Certificate:       leaf,
		InvertedGroups:    make(map[string]struct{}, len(leaf.Groups())),
		Fingerprint:       leafFp,
		fingerprint2:      leafFp2,
		signerFingerprint: issuerFp,
		IssuerFingerprint: issuerFp,
		issuerCert:        issuer,
		issuerFp2:         issuerFp2,
		rootFingerprint:   root.Fingerprint,
	}

	for _, g := range leaf.Groups() {
		cc.InvertedGroups[g] = struct{}{}
	}

	return &cc, nil
}

// VerifyCachedCertificate is the same as VerifyCertificate other than it operates on a pre-verified structure and
// is a cheaper operation to perform as a result.
// For 2-level subordinate CA chains, it re-verifies leaf, issuer, and root against expiry and blocklists.
func (ncp *CAPool) VerifyCachedCertificate(now time.Time, c *CachedCertificate) error {
	if c == nil {
		return fmt.Errorf("no certificate")
	}

	// Check any available alternate fingerprint forms for this certificate, re P256 high-s/low-s
	if c.fingerprint2 != "" && ncp.IsBlocklisted(c.fingerprint2) {
		return ErrBlockListed
	}

	if c.issuerCert != nil {
		if ncp.IsBlocklisted(c.Fingerprint) {
			return ErrBlockListed
		}
		if ncp.IsBlocklisted(c.IssuerFingerprint) || (c.issuerFp2 != "" && ncp.IsBlocklisted(c.issuerFp2)) {
			return ErrBlockListed
		}

		root, ok := ncp.CAs[c.rootFingerprint]
		if !ok {
			return ErrCaNotFound
		}
		if ncp.IsBlocklisted(root.Fingerprint) || (root.fingerprint2 != "" && ncp.IsBlocklisted(root.fingerprint2)) {
			return ErrBlockListed
		}
		if root.Certificate.Expired(now) {
			return ErrRootExpired
		}
		if c.issuerCert.Expired(now) {
			return fmt.Errorf("issuer certificate: %w", ErrExpired)
		}
		if c.Certificate.Expired(now) {
			return ErrExpired
		}
		if c.signerFingerprint != c.IssuerFingerprint {
			return ErrFingerprintMismatch
		}
		return nil
	}

	_, err := ncp.verify(c.Certificate, now, c.Fingerprint, c.signerFingerprint)
	return err
}

func (ncp *CAPool) verify(c Certificate, now time.Time, certFp string, signerFp string) (*CachedCertificate, error) {
	if ncp.IsBlocklisted(certFp) {
		return nil, ErrBlockListed
	}

	signer, err := ncp.GetCAForCert(c)
	if err != nil {
		return nil, err
	}

	if signer.Certificate.Curve() != c.Curve() {
		return nil, ErrCurveMismatch
	}

	if signer.Certificate.Expired(now) {
		return nil, ErrRootExpired
	}

	if c.Expired(now) {
		return nil, ErrExpired
	}

	// If we are checking a cached certificate then we can bail early here
	// Either the root is no longer trusted or everything is fine
	if len(signerFp) > 0 {
		if signerFp != signer.Fingerprint {
			return nil, ErrFingerprintMismatch
		}
		return signer, nil
	}
	if !c.CheckSignature(signer.Certificate.PublicKey()) {
		return nil, ErrSignatureMismatch
	}

	err = CheckCAConstraints(signer.Certificate, c)
	if err != nil {
		return nil, err
	}

	return signer, nil
}

// GetCAForCert attempts to return the signing certificate for the provided certificate.
// No signature validation is performed
func (ncp *CAPool) GetCAForCert(c Certificate) (*CachedCertificate, error) {
	issuer := c.Issuer()
	if issuer == "" {
		return nil, fmt.Errorf("no issuer in certificate")
	}

	signer, ok := ncp.CAs[issuer]
	if ok {
		return signer, nil
	}

	return nil, ErrCaNotFound
}

// GetFingerprints returns an array of trusted CA fingerprints
func (ncp *CAPool) GetFingerprints() []string {
	fp := make([]string, len(ncp.CAs))

	i := 0
	for k := range ncp.CAs {
		fp[i] = k
		i++
	}

	return fp
}

// CheckCAConstraints returns an error if the sub certificate violates constraints present in the signer certificate.
func CheckCAConstraints(signer Certificate, sub Certificate) error {
	return checkCAConstraints(signer, sub.NotBefore(), sub.NotAfter(), sub.Groups(), sub.Networks(), sub.UnsafeNetworks())
}

// checkCAConstraints is a very generic function allowing both Certificates and TBSCertificates to be tested.
func checkCAConstraints(signer Certificate, notBefore, notAfter time.Time, groups []string, networks, unsafeNetworks []netip.Prefix) error {
	if !signer.IsCA() {
		return fmt.Errorf("signing certificate %s: %w", QuoteName(signer.Name()), ErrNotCA)
	}

	// Make sure this cert isn't valid after the root
	if notAfter.After(signer.NotAfter()) {
		return fmt.Errorf("certificate expires after signing certificate")
	}

	// Make sure this cert wasn't valid before the root
	if notBefore.Before(signer.NotBefore()) {
		return fmt.Errorf("certificate is valid before the signing certificate")
	}

	// If the signer has a limited set of groups make sure the cert only contains a subset
	signerGroups := signer.Groups()
	if len(signerGroups) > 0 {
		for _, g := range groups {
			if !slices.Contains(signerGroups, g) {
				return fmt.Errorf("certificate contained a group not present on the signing ca: %s", g)
			}
		}
	}

	// If the signer has a limited set of ip ranges to issue from make sure the cert only contains a subset
	signingNetworks := signer.Networks()
	if len(signingNetworks) > 0 {
		for _, certNetwork := range networks {
			found := false
			for _, signingNetwork := range signingNetworks {
				if signingNetwork.Contains(certNetwork.Addr()) && signingNetwork.Bits() <= certNetwork.Bits() {
					found = true
					break
				}
			}

			if !found {
				return fmt.Errorf("certificate contained a network assignment outside the limitations of the signing ca: %s", certNetwork.String())
			}
		}
	}

	// If the signer has a limited set of subnet ranges to issue from make sure the cert only contains a subset
	signingUnsafeNetworks := signer.UnsafeNetworks()
	if len(signingUnsafeNetworks) > 0 {
		for _, certUnsafeNetwork := range unsafeNetworks {
			found := false
			for _, caNetwork := range signingUnsafeNetworks {
				if caNetwork.Contains(certUnsafeNetwork.Addr()) && caNetwork.Bits() <= certUnsafeNetwork.Bits() {
					found = true
					break
				}
			}

			if !found {
				return fmt.Errorf("certificate contained an unsafe network assignment outside the limitations of the signing ca: %s", certUnsafeNetwork.String())
			}
		}
	}

	return nil
}

// checkSubCAConstraints enforces strict root -> subordinate CA constraints.
// When the root restricts groups or networks, the subordinate CA must specify a non-empty subset
// so a subordinate CA can never widen permissions by omitting constraints.
func checkSubCAConstraints(signer Certificate, notBefore, notAfter time.Time, groups []string, networks, unsafeNetworks []netip.Prefix) error {
	if !signer.IsCA() {
		return fmt.Errorf("signing certificate %s: %w", QuoteName(signer.Name()), ErrNotCA)
	}

	if len(signer.Groups()) > 0 && len(groups) == 0 {
		return fmt.Errorf("subordinate CA must specify groups when signing CA restricts groups")
	}

	if len(signer.Networks()) > 0 && len(networks) == 0 {
		return fmt.Errorf("subordinate CA must specify networks when signing CA restricts networks")
	}

	return checkCAConstraints(signer, notBefore, notAfter, groups, networks, unsafeNetworks)
}

// checkSubCALeafConstraints enforces subordinate CA -> leaf constraints:
//   - Validity within the subordinate CA's validity window
//   - Non-empty groups subset when the subordinate CA restricts groups
//   - Non-empty networks within the subordinate CA's networks, allowing a narrower subordinate CA
//     prefix (e.g. /27) to issue a wider mesh leaf prefix (e.g. /24) whose host IP falls inside the
//     subordinate CA prefix, provided the leaf mask encloses the subordinate CA prefix and is at
//     least /8 (IPv4) or /16 (IPv6)
//   - Unsafe networks are completely forbidden on the leaf when the subordinate CA has no unsafe
//     networks; otherwise strict CIDR containment applies
func checkSubCALeafConstraints(signer Certificate, notBefore, notAfter time.Time, groups []string, networks, unsafeNetworks []netip.Prefix) error {
	if !signer.IsCA() {
		return fmt.Errorf("signing certificate %s: %w", QuoteName(signer.Name()), ErrNotCA)
	}

	if notAfter.After(signer.NotAfter()) {
		return fmt.Errorf("certificate expires after signing certificate")
	}

	if notBefore.Before(signer.NotBefore()) {
		return fmt.Errorf("certificate is valid before the signing certificate")
	}

	signerGroups := signer.Groups()
	if len(signerGroups) > 0 {
		if len(groups) == 0 {
			return fmt.Errorf("certificate must specify groups when signing subordinate ca restricts groups")
		}
		for _, g := range groups {
			if !slices.Contains(signerGroups, g) {
				return fmt.Errorf("certificate contained a group not present on the signing ca: %s", g)
			}
		}
	}

	signingNetworks := signer.Networks()
	if len(signingNetworks) > 0 {
		if len(networks) == 0 {
			return fmt.Errorf("certificate must specify networks when signing subordinate ca restricts networks")
		}
		for _, certNetwork := range networks {
			found := false
			for _, signingNetwork := range signingNetworks {
				if !signingNetwork.Contains(certNetwork.Addr()) {
					continue
				}
				if signingNetwork.Bits() <= certNetwork.Bits() {
					found = true
					break
				}
				minBits := 8
				if certNetwork.Addr().Is6() {
					minBits = 16
				}
				if certNetwork.Bits() >= minBits && certNetwork.Masked().Contains(signingNetwork.Addr()) {
					found = true
					break
				}
			}
			if !found {
				return fmt.Errorf("certificate contained a network assignment outside the limitations of the signing ca: %s", certNetwork.String())
			}
		}
	}

	signingUnsafeNetworks := signer.UnsafeNetworks()
	if len(signingUnsafeNetworks) == 0 {
		if len(unsafeNetworks) > 0 {
			return fmt.Errorf("certificate may not contain unsafe networks when signed by a subordinate ca without unsafe networks")
		}
	} else {
		for _, certUnsafeNetwork := range unsafeNetworks {
			found := false
			for _, caNetwork := range signingUnsafeNetworks {
				if caNetwork.Contains(certUnsafeNetwork.Addr()) && caNetwork.Bits() <= certUnsafeNetwork.Bits() {
					found = true
					break
				}
			}
			if !found {
				return fmt.Errorf("certificate contained an unsafe network assignment outside the limitations of the signing ca: %s", certUnsafeNetwork.String())
			}
		}
	}

	return nil
}
