package main

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/dkim2wg/interop/go/dkim2"
)

func main() {
	dnsFile := flag.String("dns", "", "Path to dns.json key file (required)")
	mailFrom := flag.String("mail-from", "", "SMTP MAIL FROM for the §14.4 envelope check (optional)")
	rcptToStr := flag.String("rcpt-to", "", "Comma-separated SMTP RCPT TO for the §14.4 envelope check (optional)")
	ignoreTS := flag.Bool("ignore-timestamps", false, "Disable the §14.3 timestamp (14-day/1-day future) check")
	flag.Bool("full-chain", false, "Accepted for compatibility; full-chain validation is the default")
	undoWalk := flag.Bool("undo-walk", false, "Check the lower Message-Instances by rebuilding each previous message (the reference walk) instead of the planned walk")
	var acceptLocalPass stringList
	flag.Var(&acceptLocalPass, "accept-localpass",
		"accept a Null Recipe set by this domain: localpass, exit 0; set by any other domain it is a PERMERROR (§14.2; repeatable)")
	flag.Parse()

	if *dnsFile == "" {
		fmt.Fprintln(os.Stderr, "usage: dkim2verify -dns DNS.json [-ignore-timestamps] [-undo-walk] [-accept-localpass DOMAIN] [-mail-from ADDR] [-rcpt-to ADDR,...] < message")
		flag.PrintDefaults()
		os.Exit(1)
	}

	var rcptTo []string
	for _, r := range strings.Split(*rcptToStr, ",") {
		if r = strings.TrimSpace(r); r != "" {
			rcptTo = append(rcptTo, r)
		}
	}
	opt := dkim2.VerifyOptions{MailFrom: *mailFrom, RcptTo: rcptTo, SkipTimestampCheck: *ignoreTS, UndoWalk: *undoWalk,
		AcceptLocalPass: acceptLocalPass}

	fetcher := &dkim2.JSONKeyFetcher{Path: *dnsFile}
	results, err := dkim2.VerifyFull(os.Stdin, fetcher, opt)
	if errors.Is(err, dkim2.ErrNone) {
		// No DKIM2 header fields at all: the result is "none", which is
		// neither a pass nor an error (§14.2, contract E1).
		fmt.Fprintln(os.Stderr, "NONE: "+err.Error())
		fmt.Fprintln(os.Stdout, "dkim2=none")
		os.Exit(1)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "ERROR: %v\n", err)
		os.Exit(1)
	}

	// Contract C9: the primary error is the first "STATE: text" line.
	if p := dkim2.PrimaryResult(results); p != nil {
		fmt.Fprintf(os.Stderr, "ERROR: %v\n", p.Error)
	}
	allPass := true
	for _, r := range results {
		if r.Error != nil {
			fmt.Fprintf(os.Stderr, "FAIL i=%d d=%s: %v\n", r.Sequence, r.Domain, r.Error)
			allPass = false
		} else {
			fmt.Fprintf(os.Stderr, "PASS i=%d d=%s\n", r.Sequence, r.Domain)
		}
	}

	if !allPass {
		os.Exit(1)
	}
	if state, detail := dkim2.Outcome(results, nil); state == "localpass" {
		fmt.Fprintf(os.Stdout, "localpass (%s)\n", detail)
		return
	}
	fmt.Fprintln(os.Stdout, "PASS: all signatures verified")
}

// stringList is a repeatable string flag.
type stringList []string

func (l *stringList) String() string     { return strings.Join(*l, ",") }
func (l *stringList) Set(v string) error { *l = append(*l, v); return nil }
