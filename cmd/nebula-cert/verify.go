package main

import (
	"bytes"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/slackhq/nebula/cert"
)

type verifyFlags struct {
	set        *flag.FlagSet
	caPath     *string
	certPath   *string
	issuerPath *string
}

func newVerifyFlags() *verifyFlags {
	vf := verifyFlags{set: flag.NewFlagSet("verify", flag.ContinueOnError)}
	vf.set.Usage = func() {}
	vf.caPath = vf.set.String("ca", "", "Required: path to a file containing one or more ca certificates")
	vf.certPath = vf.set.String("crt", "", "Required: path to a file containing one or more certificates")
	vf.issuerPath = vf.set.String("issuer", "", "Optional: path to a file containing one or more subordinate CA certificates")
	return &vf
}

func verify(args []string, out io.Writer, errOut io.Writer) error {
	vf := newVerifyFlags()
	err := vf.set.Parse(args)
	if err != nil {
		return err
	}

	if err := mustFlagString("ca", vf.caPath); err != nil {
		return err
	}
	if err := mustFlagString("crt", vf.certPath); err != nil {
		return err
	}

	var claims ioClaims
	if err := reserveInputs(&claims,
		"ca", *vf.caPath,
		"crt", *vf.certPath,
		"issuer", *vf.issuerPath,
	); err != nil {
		return err
	}

	caReader, err := openInput("ca", *vf.caPath, &claims)
	if err != nil {
		return fmt.Errorf("error while reading ca: %w", err)
	}
	defer caReader.Close()

	caPool, err := cert.NewCAPoolFromPEMReader(caReader)
	if caPool == nil {
		return fmt.Errorf("error while adding ca cert to pool: %w", err)
	}
	for _, e := range cert.SkippedCertificates(err) {
		fmt.Fprintf(errOut, "skipping ca: %s\n", e)
	}
	if len(caPool.CAs) == 0 {
		return errors.New("no valid CA certificates present")
	}

	explicitIssuers := make(map[string]cert.Certificate)
	var singleExplicitIssuer cert.Certificate
	if *vf.issuerPath != "" {
		rawIssuer, err := readInput("issuer", *vf.issuerPath, &claims)
		if err != nil {
			return fmt.Errorf("unable to read issuer: %w", err)
		}
		issuerScanner := cert.NewPEMScanner(bytes.NewReader(rawIssuer))
		for issuerScanner.Scan() {
			ic, _, err := cert.UnmarshalCertificateFromPEM(issuerScanner.Bytes())
			if err != nil {
				return fmt.Errorf("error while parsing issuer: %w", err)
			}
			if err := cert.CheckKnownCurve(ic); err != nil {
				return fmt.Errorf("error while parsing issuer: %w", err)
			}
			fp, err := ic.Fingerprint()
			if err != nil {
				return fmt.Errorf("error computing issuer fingerprint: %w", err)
			}
			explicitIssuers[fp] = ic
			singleExplicitIssuer = ic
		}
		if err := issuerScanner.Err(); err != nil {
			return fmt.Errorf("error while parsing issuer: %w: %w", cert.ErrInvalidPEMBlock, err)
		}
		if len(explicitIssuers) == 0 {
			return errors.New("no valid certificates found in issuer")
		}
	}

	rawCert, err := readInput("crt", *vf.certPath, &claims)
	if err != nil {
		return fmt.Errorf("unable to read crt: %w", err)
	}

	var leaves []cert.Certificate
	var subCAs []cert.Certificate
	bundledIssuers := make(map[string]cert.Certificate)
	scanner := cert.NewPEMScanner(bytes.NewReader(rawCert))
	for i := 1; scanner.Scan(); i++ {
		c, _, err := cert.UnmarshalCertificateFromPEM(scanner.Bytes())
		if errors.Is(err, cert.ErrUnknownVersion) {
			fmt.Fprintf(errOut, "skipping crt: certificate %d: %s\n", i, err)
			continue
		} else if err != nil {
			return fmt.Errorf("error while parsing crt: %w", err)
		}
		if err := cert.CheckKnownCurve(c); err != nil {
			fmt.Fprintf(errOut, "skipping crt: certificate %d: %s\n", i, err)
			continue
		}
		if c.IsCA() && c.Issuer() != "" {
			fp, err := c.Fingerprint()
			if err != nil {
				return fmt.Errorf("error computing issuer fingerprint: %w", err)
			}
			bundledIssuers[fp] = c
			subCAs = append(subCAs, c)
		} else {
			leaves = append(leaves, c)
		}
	}

	if err := scanner.Err(); err != nil {
		return fmt.Errorf("error while parsing crt: %w: %w", cert.ErrInvalidPEMBlock, err)
	}

	if len(leaves) == 0 && len(subCAs) == 0 {
		return errors.New("no valid certificates found in crt")
	}

	var errs []error
	now := time.Now()
	if len(leaves) == 0 {
		// Allow verifying a standalone subordinate CA certificate directly against the root pool.
		for _, sc := range subCAs {
			if _, err := caPool.VerifyCertificate(now, sc); err != nil {
				switch {
				case errors.Is(err, cert.ErrCaNotFound):
					errs = append(errs, fmt.Errorf("error while verifying certificate v%d %s with issuer %s: %w", sc.Version(), cert.QuoteName(sc.Name()), sc.Issuer(), err))
				default:
					errs = append(errs, fmt.Errorf("error while verifying certificate %+v: %w", sc, err))
				}
			}
		}
		return errors.Join(errs...)
	}

	for _, c := range leaves {
		var issuer cert.Certificate
		if len(explicitIssuers) > 0 {
			if ic, ok := explicitIssuers[c.Issuer()]; ok {
				issuer = ic
			} else if len(explicitIssuers) == 1 {
				issuer = singleExplicitIssuer
			}
		} else if ic, ok := bundledIssuers[c.Issuer()]; ok {
			issuer = ic
		}

		_, err = caPool.VerifyCertificateChain(now, c, issuer)
		if err != nil {
			switch {
			case errors.Is(err, cert.ErrCaNotFound):
				errs = append(errs, fmt.Errorf("error while verifying certificate v%d %s with issuer %s: %w", c.Version(), cert.QuoteName(c.Name()), c.Issuer(), err))
			default:
				errs = append(errs, fmt.Errorf("error while verifying certificate %+v: %w", c, err))
			}
		}
	}

	return errors.Join(errs...)
}

func verifySummary() string {
	return "verify <flags>: verifies a certificate isn't expired and was signed by a trusted authority."
}

func verifyHelp(out io.Writer) {
	vf := newVerifyFlags()
	_, _ = out.Write([]byte("Usage of " + os.Args[0] + " " + verifySummary() + "\n"))
	_, _ = out.Write([]byte(stdioHelpText))
	vf.set.SetOutput(out)
	vf.set.PrintDefaults()
}
