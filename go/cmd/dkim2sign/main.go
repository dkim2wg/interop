package main

import (
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/dkim2wg/interop/go/dkim2"
)

func main() {
	selector := flag.String("selector", "", "DKIM2 selector (required)")
	domain := flag.String("domain", "", "Signing domain (required)")
	mailFrom := flag.String("mail-from", "", "MAIL FROM address")
	rcptToStr := flag.String("rcpt-to", "", "Comma-separated RCPT TO addresses")
	keyFile := flag.String("key", "", "Path to PKCS#8 PEM private key file (required)")
	timestamp := flag.Int64("timestamp", 0, "Signature timestamp (0 = now)")
	nextDomain := flag.String("nd", "", "nd= next-domain for an imaginary forwarding hop (§12.3); omits mf=/rt=")
	hashAlgs := flag.String("hash", "sha256",
		"hash algorithm(s) for the Message-Instance h= tag: sha256, sha512 or both (§3.1)")
	allowNull := flag.Bool("allow-null-body-recipe", false,
		"deprecated, does nothing: this hop's own unsigned null body Recipes are always signed over; for a null that arrived signed see -accept-localpass")
	dnsJSON := flag.String("dns-json", os.Getenv("DKIM2_DNS_JSON"),
		"dns.json for verifying an upstream chain before signing (default $DKIM2_DNS_JSON, else real DNS)")
	exploded := flag.Bool("exploded", false,
		"this hop sends copies to more than one address: set the exploded flag (§12.5; implied by more than one -rcpt-to, never set at i=1)")
	ignoreTS := flag.Bool("ignore-timestamps", false,
		"skip the §14.3 timestamp check when verifying the upstream chain")
	var parentFrom stringList
	flag.Var(&parentFrom, "parent-from",
		"allow -domain to sign for a From in this parent domain (repeatable)")
	var acceptLocalPass stringList
	flag.Var(&acceptLocalPass, "accept-localpass",
		"sign over an upstream Null Recipe set by this domain (§13.1; repeatable)")
	flag.Parse()

	if *selector == "" || *domain == "" || *keyFile == "" {
		fmt.Fprintln(os.Stderr, "usage: dkim2sign -selector SEL -domain DOM -key KEY.pem [flags] < message")
		flag.PrintDefaults()
		os.Exit(1)
	}

	if *allowNull {
		fmt.Fprintln(os.Stderr, "WARNING: -allow-null-body-recipe is deprecated and does nothing")
	}

	pemData, err := os.ReadFile(*keyFile)
	if err != nil {
		fmt.Fprintf(os.Stderr, "ERROR: reading key: %v\n", err)
		os.Exit(1)
	}
	key, err := dkim2.LoadPrivateKey(pemData)
	if err != nil {
		fmt.Fprintf(os.Stderr, "ERROR: parsing key: %v\n", err)
		os.Exit(1)
	}

	ts := *timestamp
	if ts == 0 {
		ts = time.Now().Unix()
	}

	var rcptTo []string
	if *rcptToStr != "" {
		for _, r := range strings.Split(*rcptToStr, ",") {
			r = strings.TrimSpace(r)
			if r != "" {
				rcptTo = append(rcptTo, r)
			}
		}
	}

	var algs []string
	switch *hashAlgs {
	case "sha256", "sha512":
		algs = []string{*hashAlgs}
	case "both":
		algs = []string{"sha256", "sha512"}
	default:
		fmt.Fprintf(os.Stderr, "invalid -hash %q: want sha256, sha512 or both\n", *hashAlgs)
		os.Exit(2)
	}

	opts := dkim2.SignOptions{
		Selector:   *selector,
		Domain:     *domain,
		MailFrom:   *mailFrom,
		RcptTo:     rcptTo,
		NextDomain: *nextDomain,
		Timestamp:  ts,
		HashAlgs:   algs,

		Exploded:           *exploded,
		SkipTimestampCheck: *ignoreTS,
		ParentFrom:         dkim2.ParentFromSet(parentFrom),
		AcceptLocalPass:    acceptLocalPass,
	}
	if *dnsJSON != "" {
		opts.Fetcher = &dkim2.JSONKeyFetcher{Path: *dnsJSON}
	}

	if err := dkim2.Sign(os.Stdin, os.Stdout, key, opts); err != nil {
		fmt.Fprintf(os.Stderr, "ERROR: %v\n", err)
		os.Exit(1)
	}
}

// stringList is a repeatable string flag.
type stringList []string

func (l *stringList) String() string     { return strings.Join(*l, ",") }
func (l *stringList) Set(v string) error { *l = append(*l, v); return nil }
