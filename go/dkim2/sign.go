package dkim2

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"sort"
	"strings"
	"sync"
	"time"
)

// warnAllowNullOnce makes the deprecated AllowNullBodyRecipe warn once.
var warnAllowNullOnce sync.Once

// Sign reads r, prepends a new Message-Instance and DKIM2-Signature header,
// and writes the complete signed message to w. Output uses CRLF line endings
// throughout (input line endings are normalised).
func Sign(r io.Reader, w io.Writer, key crypto.PrivateKey, opts SignOptions) error {
	ts := opts.Timestamp
	if ts == 0 {
		ts = time.Now().Unix()
	}

	raw, err := io.ReadAll(r)
	if err != nil {
		return fmt.Errorf("reading message: %w", err)
	}

	// 1. Parse headers; buffer body for re-emission.
	headers, bodyReader, err := parseHeaders(bytes.NewReader(raw))
	if err != nil {
		return fmt.Errorf("parsing headers: %w", err)
	}
	bodyBuf := &bytes.Buffer{}
	if _, err := io.Copy(bodyBuf, bodyReader); err != nil {
		return fmt.Errorf("reading body: %w", err)
	}

	// A line in the header section that is not a field would be covered
	// by no header hash of ours (CVE-2026-129847): refused, gate or no gate.
	if malformedHeader(headers) {
		return fmt.Errorf("not signing: malformed header field")
	}
	// The local limits (MaxFieldLength, MaxRecipients): a verifier would
	// PERMERROR on what this signs.
	if fieldTooLong(headers) {
		return fmt.Errorf("not signing: header field too long")
	}
	if len(opts.RcptTo) > MaxRecipients {
		return fmt.Errorf("not signing: more than %d recipients", MaxRecipients)
	}

	// Out-of-range i=/m= are refused even with the gate bypassed: the next
	// i= and m= are computed from them below.
	{
		var mis, sigs []string
		for _, h := range headers {
			switch lowerName(h.Name) {
			case "message-instance":
				mis = append(mis, h.Raw)
			case "dkim2-signature":
				sigs = append(sigs, h.Raw)
			}
		}
		if err := chainRangeError(mis, sigs); err != nil {
			return fmt.Errorf("not signing: %w", err)
		}
	}

	if opts.AllowNullBodyRecipe {
		warnAllowNullOnce.Do(func() {
			log.Print("dkim2: SignOptions.AllowNullBodyRecipe is deprecated and does nothing: " +
				"this hop's own null body Recipes are always signed over")
		})
	}

	// Signer gate: never put our signature over a chain that does not check out.
	if !opts.SkipUpstreamCheck {
		if err := checkUpstream(raw, headers, opts); err != nil {
			return err
		}
	}

	// 2. Determine the hash algorithm(s) to sign with (§3.1). Default
	// stays sha256-only: the signer default MUST NOT change.
	algs := opts.HashAlgs
	if len(algs) == 0 {
		algs = []string{"sha256"}
	}

	// 3. Collect existing MI / signature headers, find next m= and i= values.
	var existingMI []string
	var existingSigs []string
	for _, h := range headers {
		switch lowerName(h.Name) {
		case "message-instance":
			existingMI = append(existingMI, h.Raw)
		case "dkim2-signature":
			existingSigs = append(existingSigs, h.Raw)
		}
	}

	miVersion := 1
	var topMI *MessageInstance
	for _, raw := range existingMI {
		mi, err := parseMI(raw)
		if err == nil && mi.Version >= miVersion {
			miVersion = mi.Version + 1
			topMI = mi
		}
	}

	sigSeq := 1
	for _, raw := range existingSigs {
		sig, err := parseSig(raw)
		if err == nil && sig.Sequence >= sigSeq {
			sigSeq = sig.Sequence + 1
		}
	}

	// 4. Header/body hashes for every requested algorithm (excludes
	// MI/DKIM2-Sig/etc per §6.2; body per §6.1), in the requested order.
	var newHashes []HashSet
	for _, alg := range algs {
		hHash, err := hashHeaders(headers, alg)
		if err != nil {
			return fmt.Errorf("header hash: %w", err)
		}
		bHash, err := hashBody(bytes.NewReader(bodyBuf.Bytes()), alg)
		if err != nil {
			return fmt.Errorf("body hash: %w", err)
		}
		newHashes = append(newHashes, HashSet{
			Alg:        alg,
			HeaderHash: base64.StdEncoding.EncodeToString(hHash),
			BodyHash:   base64.StdEncoding.EncodeToString(bHash),
		})
	}

	// 5. Build new MI header — unless this hop changed nothing.
	//
	// §12.1: a forwarder that leaves both hashes unchanged adds
	// no new Message-Instance; it signs against the existing top instance and
	// reuses its m=.  An instance with identical hashes and no Recipe is not
	// forbidden, but §12.1 still calls it "most likely to be pointless and a
	// waste of time and energy"; this implementation avoids it by default,
	// and verifiers must still tolerate one from elsewhere.
	addMI := true
	if topMI != nil && hashSetsEqual(topMI.Hashes, newHashes) {
		addMI = false
		miVersion = topMI.Version
	}

	var newMIStr string
	if addMI {
		newMI := &MessageInstance{
			Version: miVersion,
			Hashes:  newHashes,
		}
		if newMIStr, err = newMI.Field(); err != nil {
			return fmt.Errorf("not signing: %w", err)
		}
	}

	// 6. Determine algorithm from key type.
	algorithm, err := algorithmForKey(key)
	if err != nil {
		return err
	}

	// 7. Build incomplete DKIM2-Signature (s= values empty per §10.9).
	incomplete := buildIncomplete(sigSeq, miVersion, ts,
		opts.Domain, opts.MailFrom, opts.RcptTo,
		opts.NextDomain, signFlags(sigSeq, opts), opts.Selector, algorithm)

	// 8. Build the signing input: existing MIs (incl. new) ascending, existing
	//    sigs ascending, then the incomplete sig.
	sort.Slice(existingMI, func(i, j int) bool {
		a, errA := parseMI(existingMI[i])
		b, errB := parseMI(existingMI[j])
		if errA != nil || errB != nil {
			return false
		}
		return a.Version < b.Version
	})
	sort.Slice(existingSigs, func(i, j int) bool {
		a, errA := parseSig(existingSigs[i])
		b, errB := parseSig(existingSigs[j])
		if errA != nil || errB != nil {
			return false
		}
		return a.Sequence < b.Sequence
	})

	var sigInput []byte
	for _, mi := range existingMI {
		sigInput = append(sigInput, canonicalizeSigHeader(mi)...)
	}
	if addMI {
		sigInput = append(sigInput, canonicalizeSigHeader(newMIStr+"\r\n")...)
	}
	for _, s := range existingSigs {
		sigInput = append(sigInput, canonicalizeSigHeader(s)...)
	}
	sigInput = append(sigInput, canonicalizeSigHeader(incomplete+"\r\n")...)

	// 9. Hash signing input.
	digest := sigDigest(algorithm, sigInput)

	// 10. Sign the digest.
	sigBytes, err := signDigest(key, digest)
	if err != nil {
		return fmt.Errorf("signing: %w", err)
	}

	// 11. Build complete DKIM2-Signature header by inserting the sig bytes
	//     into the empty s= placeholder.
	sigB64 := base64.StdEncoding.EncodeToString(sigBytes)
	target := opts.Selector + ":" + algorithm + ":;"
	completeSig := strings.Replace(incomplete, target,
		opts.Selector+":"+algorithm+":"+sigB64+";", 1)
	if completeSig == incomplete {
		return fmt.Errorf("sign: s= placeholder %q not found in incomplete sig", target)
	}

	// The field as it is sent (unfolded, no final CRLF).
	if len(completeSig) > MaxFieldLength {
		return fmt.Errorf("not signing: DKIM2-Signature would be longer than %d octets", MaxFieldLength)
	}

	// 12. Write: complete sig + new MI + original headers + body.
	if _, err := fmt.Fprintf(w, "%s\r\n", completeSig); err != nil {
		return err
	}
	if addMI {
		if _, err := fmt.Fprintf(w, "%s\r\n", newMIStr); err != nil {
			return err
		}
	}
	for _, h := range headers {
		if _, err := io.WriteString(w, h.Raw); err != nil {
			return err
		}
	}
	if _, err := io.WriteString(w, "\r\n"); err != nil {
		return err
	}
	if _, err := w.Write(bodyBuf.Bytes()); err != nil {
		return err
	}

	return nil
}

func algorithmForKey(key crypto.PrivateKey) (string, error) {
	switch k := key.(type) {
	case ed25519.PrivateKey:
		return "ed25519-sha256", nil
	case *rsa.PrivateKey:
		return "rsa-sha256", nil
	case *ecdsa.PrivateKey:
		if k.Curve == elliptic.P384() {
			return "nistp384-sha384", nil
		}
	}
	return "", fmt.Errorf("unsupported key type: %T", key)
}

func signDigest(key crypto.PrivateKey, digest []byte) ([]byte, error) {
	switch k := key.(type) {
	case ed25519.PrivateKey:
		return ed25519.Sign(k, digest), nil
	case *rsa.PrivateKey:
		return rsa.SignPKCS1v15(rand.Reader, k, crypto.SHA256, digest)
	case *ecdsa.PrivateKey:
		r, s, err := ecdsa.Sign(rand.Reader, k, digest)
		if err != nil {
			return nil, err
		}
		// §3.4: r and s, 48 octets each, big-endian.
		out := make([]byte, 96)
		r.FillBytes(out[:48])
		s.FillBytes(out[48:])
		return out, nil
	default:
		return nil, fmt.Errorf("unsupported key type: %T", key)
	}
}

// LoadPrivateKey parses a PEM-encoded private key (PKCS#8 format).
func LoadPrivateKey(pemData []byte) (crypto.PrivateKey, error) {
	block, _ := pem.Decode(pemData)
	if block == nil {
		return nil, fmt.Errorf("no PEM block found")
	}
	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parsing private key: %w", err)
	}
	return key, nil
}

// checkSignerFrom is §12.4 for a signer about to sign as d: when it is
// signing the original message (no upstream signature covers anything) or
// an unsigned Message-Instance (m= above covered) changed From, the current
// From must be Authentic for d (§11), checked as contract E3.4 says.
//
// Then §11.2: an unsigned instance m=k >= 2 with a Body Recipe other than
// the Null Recipe and no From Recipe is refused unless the current From is
// Authentic for d and no unsigned instance above k changed From (the From
// as it was at k is then not the one at hand).
func checkSignerFrom(headers []Header, mis []*MessageInstance, covered int, opts SignOptions) error {
	need := covered == 0
	fromChanged := 0 // the highest unsigned m= with a From Recipe
	for _, mi := range mis {
		if _, changed := fromRecipe(mi); changed && mi.Version > covered {
			need = true
			fromChanged = max(fromChanged, mi.Version)
		}
	}
	froms := fromFields(headers)
	if need {
		if err := signerFromError(froms, opts); err != nil {
			return err
		}
	}
	unchanged := 0 // the lowest instance §11.2 refuses
	for _, mi := range mis {
		k := mi.Version
		if k < 2 || k <= covered || mi.Recipe == nil || mi.Recipe.Body == nil || mi.Recipe.BodyNull {
			continue
		}
		if _, changed := fromRecipe(mi); changed {
			continue
		}
		if (fromChanged > k || signerFromError(froms, opts) != nil) && (unchanged == 0 || k < unchanged) {
			unchanged = k
		}
	}
	if unchanged != 0 {
		return fmt.Errorf("not signing: Message-Instance m=%d From header field is unchanged", unchanged)
	}
	return nil
}

// signerFromError is contract E3.4: a From at or below d= is Authentic;
// one above it (d= a subdomain of the From domain) is Authentic only when
// SignOptions.ParentFrom says so.  No Domain Policy Record is looked up.
func signerFromError(froms []Header, opts SignOptions) error {
	d := opts.Domain
	refuse := fmt.Errorf("not signing: From header field is not Authentic for d=%s", d)
	if len(froms) != 1 || commaOutsideQuotes(froms[0].Value) {
		return refuse
	}
	addr, ok := fromMailbox(froms[0].Value)
	if !ok {
		return refuse
	}
	dom, lit := domainOf(addr)
	if lit {
		return refuse
	}
	sd := toALabel(strings.TrimSuffix(strings.ToLower(trimFWS(d)), "."))
	if relaxedMatch(dom, sd) {
		return nil
	}
	if relaxedMatch(sd, dom) && opts.ParentFrom != nil && opts.ParentFrom(dom) {
		return nil
	}
	return refuse
}

// ParentFromSet returns a SignOptions.ParentFrom that allows exactly the
// listed From domains (case-insensitive, one trailing dot ignored), as
// dkim2sign -parent-from does.
func ParentFromSet(domains []string) func(fromDomain string) bool {
	allowed := map[string]bool{}
	for _, d := range domains {
		allowed[toALabel(strings.TrimSuffix(strings.ToLower(d), "."))] = true
	}
	return func(fromDomain string) bool { return allowed[fromDomain] }
}

// checkUpstream is the signer gate.  A message with no DKIM2 headers must
// have a From that is Authentic for the signing domain, and passes.
// Otherwise the existing chain is verified in outbound mode: unsigned
// Message-Instances above the top signature are allowed, and so is a null
// body Recipe on one of them -- this hop's own, which it signs over.  A
// null an upstream signature covers is a PERMERROR (§14.2) unless
// SignOptions.AcceptLocalPass lists the domain that set it: refused, naming
// the domain.
func checkUpstream(raw []byte, headers []Header, opts SignOptions) error {
	var mis []*MessageInstance
	covered := 0 // highest m= of a valid upstream signature
	chain := false
	for _, h := range headers {
		switch lowerName(h.Name) {
		case "dkim2-signature":
			chain = true
			// Only a signature with a valid i= can cover anything; the
			// verifier below PERMERRORs on any other.
			if sig, err := parseSig(h.Raw); err == nil && validSequenceTag(h.Raw) && sig.MIVersion > covered {
				covered = sig.MIVersion
			}
		case "message-instance":
			chain = true
			if mi, err := parseMI(h.Raw); err == nil {
				mis = append(mis, mi)
			}
		}
	}
	if !chain {
		return checkSignerFrom(headers, mis, covered, opts)
	}
	fetcher := opts.Fetcher
	if fetcher == nil {
		fetcher = &NetKeyFetcher{}
	}
	results, err := VerifyFull(bytes.NewReader(raw), fetcher,
		VerifyOptions{SkipTimestampCheck: opts.SkipTimestampCheck, Outbound: true, Signer: opts.Domain,
			Policy: opts.Policy, AcceptLocalPass: opts.AcceptLocalPass})
	if err != nil {
		status := "fail"
		if strings.HasPrefix(err.Error(), "PERMERROR") {
			status = "permerror"
		}
		return fmt.Errorf("not signing: upstream DKIM2 chain result=%s: %w", status, err)
	}
	if r := PrimaryResult(results); r != nil {
		var refused *NullRecipeError
		if errors.As(r.Error, &refused) {
			return fmt.Errorf("not signing: upstream DKIM2 chain result=permerror: %w, set by %s", r.Error, refused.Domain)
		}
		if strings.HasPrefix(r.Domain, "MI-chain") {
			return fmt.Errorf("not signing: Message-Instance chain does not undo cleanly: %w", r.Error)
		}
		return fmt.Errorf("not signing: upstream DKIM2 chain result=fail i=%d d=%s: %w", r.Sequence, r.Domain, r.Error)
	}
	return checkSignerFrom(headers, mis, covered, opts)
}
