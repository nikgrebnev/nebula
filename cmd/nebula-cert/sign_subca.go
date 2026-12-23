package main

import (
	"crypto/fips140"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/netip"
	"os"
	"strings"
	"time"

	"github.com/skip2/go-qrcode"
	"github.com/slackhq/nebula/cert"
)

type signSubCAFlags struct {
	set            *flag.FlagSet
	version        *uint
	caKeyPath      *string
	caCertPath     *string
	name           *string
	networks       *string
	unsafeNetworks *string
	groups         *string
	duration       *time.Duration
	outKeyPath     *string
	outCertPath    *string
	outQRPath      *string
}

func newSignSubCAFlags() *signSubCAFlags {
	sf := signSubCAFlags{set: flag.NewFlagSet("sign-subca", flag.ContinueOnError)}
	sf.set.Usage = func() {}
	sf.version = sf.set.Uint("version", 0, "Optional: version of the certificate format to use. The default is to match the version of the signing root CA")
	sf.caKeyPath = sf.set.String("ca-key", "ca.key", "Optional: path to the signing root CA key")
	sf.caCertPath = sf.set.String("ca-crt", "ca.crt", "Optional: path to the signing root CA cert")
	sf.name = sf.set.String("name", "", "Required: name of the subordinate CA")
	sf.networks = sf.set.String("networks", "", "Optional: comma separated list of ip address and network in CIDR notation limiting subordinate certs")
	sf.unsafeNetworks = sf.set.String("unsafe-networks", "", "Optional: comma separated list of ip address and network in CIDR notation limiting unsafe networks on subordinate certs")
	sf.groups = sf.set.String("groups", "", "Optional: comma separated list of groups limiting subordinate certs")
	sf.duration = sf.set.Duration("duration", 0, "Optional: how long the subordinate CA cert should be valid for. The default is 1 second before the signing root CA expires. Valid time units are seconds: \"s\", minutes: \"m\", hours: \"h\"")
	sf.outKeyPath = sf.set.String("out-key", "", "Optional: path to write the subordinate CA private key to")
	sf.outCertPath = sf.set.String("out-crt", "", "Optional: path to write the subordinate CA certificate to")
	sf.outQRPath = sf.set.String("out-qr", "", "Optional: output a qr code image (png) of the subordinate CA certificate")
	return &sf
}

func signSubCA(args []string, out io.Writer, errOut io.Writer, pr PasswordReader) error {
	sf := newSignSubCAFlags()
	err := sf.set.Parse(args)
	if err != nil {
		return err
	}

	if err := mustFlagString("ca-key", sf.caKeyPath); err != nil {
		return err
	}
	if err := mustFlagString("ca-crt", sf.caCertPath); err != nil {
		return err
	}
	if err := mustFlagString("name", sf.name); err != nil {
		return err
	}

	version := cert.Version(*sf.version)
	if version != 0 && version != cert.Version1 && version != cert.Version2 {
		return newHelpErrorf("-version must be either %v or %v", cert.Version1, cert.Version2)
	}

	if *sf.outKeyPath == "" {
		*sf.outKeyPath = *sf.name + ".key"
	}
	if *sf.outCertPath == "" {
		*sf.outCertPath = *sf.name + ".crt"
	}

	var claims ioClaims
	if err := reserveInputs(&claims,
		"ca-key", *sf.caKeyPath,
		"ca-crt", *sf.caCertPath,
	); err != nil {
		return err
	}
	if err := reserveOutputs(&claims,
		"out-key", *sf.outKeyPath,
		"out-crt", *sf.outCertPath,
		"out-qr", *sf.outQRPath,
	); err != nil {
		return err
	}

	rawCAKey, err := readInput("ca-key", *sf.caKeyPath, &claims)
	if err != nil {
		return fmt.Errorf("error while reading ca-key: %s", err)
	}

	caKey, _, curve, err := cert.UnmarshalSigningPrivateKeyFromPEM(rawCAKey)
	if errors.Is(err, cert.ErrPrivateKeyEncrypted) {
		passphrase := []byte(os.Getenv("NEBULA_CA_PASSPHRASE"))
		if len(passphrase) == 0 {
			for range 5 {
				errOut.Write([]byte("Enter passphrase: "))
				passphrase, err = pr.ReadPassword()
				if errors.Is(err, ErrNoTerminal) {
					return fmt.Errorf("ca-key is encrypted and must be decrypted interactively")
				} else if err != nil {
					return fmt.Errorf("error reading password: %s", err)
				}
				if len(passphrase) > 0 {
					break
				}
			}
			if len(passphrase) == 0 {
				return fmt.Errorf("cannot open encrypted ca-key without passphrase")
			}
		}
		curve, caKey, _, err = cert.DecryptAndUnmarshalSigningPrivateKey(passphrase, rawCAKey)
		if err != nil {
			return fmt.Errorf("error while parsing encrypted ca-key: %s", err)
		}
	} else if err != nil {
		return fmt.Errorf("error while parsing ca-key: %s", err)
	}

	rawCACert, err := readInput("ca-crt", *sf.caCertPath, &claims)
	if err != nil {
		return fmt.Errorf("error while reading ca-crt: %s", err)
	}

	caCert, _, err := cert.UnmarshalCertificateFromPEM(rawCACert)
	if err != nil {
		return fmt.Errorf("error while parsing ca-crt: %s", err)
	}

	if err := caCert.VerifyPrivateKey(curve, caKey); err != nil {
		return fmt.Errorf("refusing to sign, root certificate does not match private key")
	}

	if caCert.Expired(time.Now()) {
		return fmt.Errorf("ca certificate is expired")
	}

	if !caCert.IsCA() {
		return fmt.Errorf("signing certificate is not a CA")
	}
	if caCert.Issuer() != "" {
		return fmt.Errorf("can not sign a subordinate CA with another subordinate CA")
	}

	if version == 0 {
		version = caCert.Version()
	}
	if !curve.SupportsVersion(version) {
		return newHelpErrorf("a %s CA is incompatible with version %d certificates", curve, version)
	}
	if fips140.Enforced() && !curve.FIPSApproved() {
		return fmt.Errorf("use of %s is not allowed in FIPS 140-only mode", curve)
	}

	if *sf.duration <= 0 {
		*sf.duration = time.Until(caCert.NotAfter()) - time.Second*1
		if *sf.duration <= 0 {
			return fmt.Errorf("ca certificate expires too soon to sign a subordinate CA")
		}
	}

	var networks []netip.Prefix
	if *sf.networks != "" {
		for rs := range strings.SplitSeq(*sf.networks, ",") {
			rs := strings.TrimSpace(rs)
			if rs != "" {
				n, err := netip.ParsePrefix(rs)
				if err != nil {
					return newHelpErrorf("invalid -networks definition: %s", rs)
				}
				if version == cert.Version1 && !n.Addr().Is4() {
					return newHelpErrorf("invalid -networks definition: v1 certificates can only be ipv4, have %s", rs)
				}
				networks = append(networks, n)
			}
		}
	}

	var unsafeNetworks []netip.Prefix
	if *sf.unsafeNetworks != "" {
		for rs := range strings.SplitSeq(*sf.unsafeNetworks, ",") {
			rs := strings.TrimSpace(rs)
			if rs != "" {
				n, err := netip.ParsePrefix(rs)
				if err != nil {
					return newHelpErrorf("invalid -unsafe-networks definition: %s", rs)
				}
				if version == cert.Version1 && !n.Addr().Is4() {
					return newHelpErrorf("invalid -unsafe-networks definition: v1 certificates can only be ipv4, have %s", rs)
				}
				unsafeNetworks = append(unsafeNetworks, n)
			}
		}
	}

	var groups []string
	if *sf.groups != "" {
		for rg := range strings.SplitSeq(*sf.groups, ",") {
			g := strings.TrimSpace(rg)
			if g != "" {
				groups = append(groups, g)
			}
		}
	}

	if !isStdio(*sf.outKeyPath) {
		if _, err := os.Stat(*sf.outKeyPath); err == nil {
			return fmt.Errorf("refusing to overwrite existing key: %s", *sf.outKeyPath)
		}
	}
	if !isStdio(*sf.outCertPath) {
		if _, err := os.Stat(*sf.outCertPath); err == nil {
			return fmt.Errorf("refusing to overwrite existing cert: %s", *sf.outCertPath)
		}
	}

	pub, rawPriv, err := cert.GenerateSigningKeypair(curve)
	if err != nil {
		return fmt.Errorf("error while generating %s signing keypair: %w", curve, err)
	}

	notBefore := time.Now()
	notAfter := notBefore.Add(*sf.duration)

	t := &cert.TBSCertificate{
		Version:        version,
		Name:           *sf.name,
		Networks:       networks,
		UnsafeNetworks: unsafeNetworks,
		Groups:         groups,
		NotBefore:      notBefore,
		NotAfter:       notAfter,
		PublicKey:      pub,
		IsCA:           true,
		Curve:          curve,
	}

	subCA, err := t.Sign(caCert, curve, caKey)
	if err != nil {
		return fmt.Errorf("error while signing subordinate CA: %w", err)
	}

	err = writeOutput(*sf.outKeyPath, cert.MarshalSigningPrivateKeyToPEM(curve, rawPriv), 0600, out)
	if err != nil {
		return fmt.Errorf("error while writing out-key: %s", err)
	}

	b, err := subCA.MarshalPEM()
	if err != nil {
		return fmt.Errorf("error while marshalling certificate: %s", err)
	}

	err = writeOutput(*sf.outCertPath, b, 0600, out)
	if err != nil {
		return fmt.Errorf("error while writing out-crt: %s", err)
	}

	if *sf.outQRPath != "" {
		b, err = qrcode.Encode(string(b), qrcode.Medium, -5)
		if err != nil {
			return fmt.Errorf("error while generating qr code: %s", err)
		}

		err = writeOutput(*sf.outQRPath, b, 0600, out)
		if err != nil {
			return fmt.Errorf("error while writing out-qr: %s", err)
		}
	}

	return nil
}

func signSubCASummary() string {
	return "sign-subca <flags>: create and sign a subordinate certificate authority"
}

func signSubCAHelp(out io.Writer) {
	sf := newSignSubCAFlags()
	out.Write([]byte("Usage of " + os.Args[0] + " " + signSubCASummary() + "\n"))
	out.Write([]byte(stdioHelpText))
	sf.set.SetOutput(out)
	sf.set.PrintDefaults()
}
