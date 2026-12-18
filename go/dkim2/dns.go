package dkim2

import (
	"context"
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"strings"
)

// KeyFetcher fetches DKIM2 public keys by selector and domain.
type KeyFetcher interface {
	// FetchPublicKey returns the public key, algorithm string, and error.
	// algorithm is "rsa-sha256", "ed25519-sha256" or "nistp384-sha384".
	FetchPublicKey(selector, domain string) (crypto.PublicKey, string, error)
}

// JSONKeyFetcher reads keys from a dns.json file.
type JSONKeyFetcher struct {
	Path string
}

func (f *JSONKeyFetcher) FetchPublicKey(selector, domain string) (crypto.PublicKey, string, error) {
	data, err := os.ReadFile(f.Path)
	if err != nil {
		return nil, "", fmt.Errorf("reading dns.json: %w", err)
	}
	// dns.json: map[domain]map[selectorKey][][2]string
	var db map[string]map[string][][2]string
	if err := json.Unmarshal(data, &db); err != nil {
		return nil, "", fmt.Errorf("parsing dns.json: %w", err)
	}

	domainRecs, ok := db[domain]
	if !ok {
		return nil, "", fmt.Errorf("%w: domain %q not in dns.json", ErrKeyNotFound, domain)
	}
	key := selector + "._domainkey"
	recs, ok := domainRecs[key]
	if !ok {
		return nil, "", fmt.Errorf("%w: %q not in dns.json for %q", ErrKeyNotFound, key, domain)
	}
	// Each TXT entry is one RR (its strings already joined).
	var rrs [][]string
	for _, rec := range recs {
		if strings.ToLower(rec[0]) == "txt" {
			rrs = append(rrs, []string{rec[1]})
		}
	}
	return keyFromTXTRecords(rrs, key+"."+domain)
}

// FetchPolicy returns the TXT records dns.json holds at _domainkey.<domain>
// (the "_domainkey" entry under domain): the Domain Policy Record source
// (§3.9) for a dns.json key source.  No entry is no records.
func (f *JSONKeyFetcher) FetchPolicy(domain string) ([]string, error) {
	data, err := os.ReadFile(f.Path)
	if err != nil {
		return nil, fmt.Errorf("reading dns.json: %w", err)
	}
	var db map[string]map[string][][2]string
	if err := json.Unmarshal(data, &db); err != nil {
		return nil, fmt.Errorf("parsing dns.json: %w", err)
	}
	var txts []string
	for _, rec := range db[domain]["_domainkey"] {
		if strings.ToLower(rec[0]) == "txt" {
			txts = append(txts, rec[1])
		}
	}
	return txts, nil
}

// Key-record outcomes (§14.5).  A KeyFetcher wraps one of these
// (errors.Is): ErrKeyNotFound for an absent record (the item is skipped), the
// others for a record that is present but unusable ("PERMERROR
// DKIM2-Signature i=<x> public key <selector> <problem>").  Any other fetch
// error is a DNS failure: TEMPERROR ... could not be fetched.
var (
	// ErrKeyNotFound: no key record (NXDOMAIN, or no TXT RR at the name).
	ErrKeyNotFound = errors.New("does not exist")

	ErrKeyMultipleRecords   = errors.New("has multiple records")
	ErrKeySyntax            = errors.New("has a syntax error")
	ErrKeyRevoked           = errors.New("has been revoked")
	ErrKeyAlgorithmMismatch = errors.New("algorithm mismatch")
	// ErrKeyMalformed: p= is base64 but not a key of its type -- an
	// Ed25519 key that is not exactly 32 octets, an RSA p= that does not
	// parse, a nistp384 p= that is not a 97-octet uncompressed point on
	// the curve (§3.2, §14.5; contract D7).
	ErrKeyMalformed = errors.New("is malformed")
	// ErrKeyTooShort: an RSA key under 1024 bits (§3.2, §14.6; contract E5).
	ErrKeyTooShort = errors.New("too short")
)

// keyRecordProblem returns the §14.5 wording for a key-record error, or "".
func keyRecordProblem(err error) string {
	for _, e := range []error{ErrKeyMultipleRecords, ErrKeySyntax, ErrKeyRevoked, ErrKeyAlgorithmMismatch, ErrKeyMalformed, ErrKeyTooShort} {
		if errors.Is(err, e) {
			return e.Error()
		}
	}
	return ""
}

// keyFromTXTRecords turns the TXT RRset at a key's name into a public key.
// Each RR is its list of character-strings, concatenated with nothing between
// them (DKIMKEYS §3.4.2.2).  A record whose first tag is v= with a value
// other than DKIM1 is someone else's (an SPF record, say) and is discarded
// before counting (§3.8, contract E4); a record with no v=, or one that does
// not parse, is kept.  More than one record left is an error.  An empty
// RRset keeps the "no record" behaviour of an absent key.
func keyFromTXTRecords(all [][]string, name string) (crypto.PublicKey, string, error) {
	var rrs [][]string
	for _, rr := range all {
		if isV, v := firstTagV(strings.Join(rr, "")); isV && v != "DKIM1" {
			continue
		}
		rrs = append(rrs, rr)
	}
	switch len(rrs) {
	case 0:
		return nil, "", fmt.Errorf("%w: no TXT record at %s", ErrKeyNotFound, name)
	case 1:
		return parseDKIM1TXT(strings.Join(rrs[0], ""))
	default:
		return nil, "", fmt.Errorf("%w (%d TXT records at %s)", ErrKeyMultipleRecords, len(rrs), name)
	}
}

func isKeyWSP(r rune) bool { return r == ' ' || r == '\t' || r == '\r' || r == '\n' }

// parseKeyTags parses a key record or Domain Policy Record as a tag=value
// list (DKIMKEYS §3.2): tag names are case sensitive; a value outside the
// tag-value grammar, a repeated tag, or a v= that is not first or not
// exactly DKIM1 is ErrKeySyntax.  Every trim is linear in the record's
// length (strings.TrimFunc), however much whitespace an attacker serves.
func parseKeyTags(txt string) (map[string]string, error) {
	tags := make(map[string]string)
	idx := 0
	for _, spec := range strings.Split(txt, ";") {
		if strings.TrimFunc(spec, isKeyWSP) == "" {
			continue // empty spec, e.g. after a trailing ";"
		}
		eq := strings.IndexByte(spec, '=')
		if eq < 0 {
			return nil, fmt.Errorf("%w: %q is not a tag=value", ErrKeySyntax, spec)
		}
		name := strings.TrimFunc(spec[:eq], isKeyWSP)
		if !validTagName(name) {
			return nil, fmt.Errorf("%w: bad tag name %q", ErrKeySyntax, name)
		}
		if _, dup := tags[name]; dup {
			return nil, fmt.Errorf("%w: repeated tag %s=", ErrKeySyntax, name)
		}
		val := strings.TrimFunc(spec[eq+1:], isKeyWSP)
		// Every value, known or ignored, is a tag-value (RFC 6376 §3.2):
		// VALCHARs with FWS only between them; no NUL, DEL or 8-bit byte.
		if !validTagValue(val) {
			return nil, fmt.Errorf("%w: bad value for %s=", ErrKeySyntax, name)
		}
		if name == "v" && (idx != 0 || val != "DKIM1") {
			return nil, fmt.Errorf("%w: v= must be the first tag and DKIM1", ErrKeySyntax)
		}
		tags[name] = val
		idx++
	}
	return tags, nil
}

// firstTagV reports whether a TXT record's first tag is v= (WSP allowed
// before it and around the "="; the name is case sensitive) and, if so, its
// value with WSP trimmed: the test §3.8 and §3.9 (contract E3.2, E4) use to
// tell DKIM records from the other TXT records at a name.  Linear time.
func firstTagV(txt string) (bool, string) {
	s := strings.TrimLeftFunc(txt, isKeyWSP)
	if !strings.HasPrefix(s, "v") {
		return false, ""
	}
	s = strings.TrimLeftFunc(s[1:], isKeyWSP)
	if !strings.HasPrefix(s, "=") {
		return false, ""
	}
	s = s[1:]
	if semi := strings.IndexByte(s, ';'); semi >= 0 {
		s = s[:semi]
	}
	return true, strings.TrimFunc(s, isKeyWSP)
}

// parseDKIM1TXT validates a whole key record (dns-00 §3.2 tag-list, §3.4.1)
// and returns its public key and the signature algorithm that key serves.
// Tag names are case sensitive; a value outside the tag-value grammar, a
// repeated tag, a v= that is not first or not exactly DKIM1, or a
// missing or non-base64 p= is a syntax error; an empty p= is revoked; a k=
// other than rsa, ed25519 or nistp384 is an algorithm mismatch; a base64 p=
// that is not a key of its type (Ed25519 not 32 octets, nistp384 not an
// uncompressed point on the curve) is malformed, and an RSA
// key under 1024 bits is too short.  Unknown
// and retired tags (h=, n=, s=, t=) are ignored.
func parseDKIM1TXT(txt string) (crypto.PublicKey, string, error) {
	tags, err := parseKeyTags(txt)
	if err != nil {
		return nil, "", err
	}

	pubB64, ok := tags["p"]
	if !ok {
		return nil, "", fmt.Errorf("%w: no p= tag", ErrKeySyntax)
	}
	pubB64 = strings.Map(func(r rune) rune {
		if isKeyWSP(r) {
			return -1
		}
		return r
	}, pubB64)
	if pubB64 == "" {
		return nil, "", ErrKeyRevoked
	}

	keyType, ok := tags["k"]
	if !ok {
		keyType = "rsa"
	}
	if keyType != "rsa" && keyType != "ed25519" && keyType != "nistp384" {
		return nil, "", fmt.Errorf("%w: unsupported key type k=%s", ErrKeyAlgorithmMismatch, keyType)
	}

	// A base64string, padded to a multiple of four (§2.14).
	pubBytes, err := base64.StdEncoding.DecodeString(pubB64)
	if err != nil {
		return nil, "", fmt.Errorf("%w: p= is not padded base64", ErrKeySyntax)
	}

	// From here p= is base64: anything that is not a key of its type is
	// malformed (contract D7).
	switch keyType {
	case "ed25519":
		// §3.2: exactly 32 octets.  A DER SubjectPublicKeyInfo (some
		// publish one) is not that.
		if len(pubBytes) != ed25519.PublicKeySize {
			return nil, "", fmt.Errorf("%w: an Ed25519 key is 32 octets, p= has %d", ErrKeyMalformed, len(pubBytes))
		}
		return ed25519.PublicKey(pubBytes), "ed25519-sha256", nil
	case "nistp384":
		// The 97-octet uncompressed point 0x04 || x || y, on the curve.
		if _, err := ecdh.P384().NewPublicKey(pubBytes); err != nil || len(pubBytes) != 97 {
			return nil, "", fmt.Errorf("%w: p= is not an uncompressed P-384 point", ErrKeyMalformed)
		}
		return &ecdsa.PublicKey{Curve: elliptic.P384(),
			X: new(big.Int).SetBytes(pubBytes[1:49]), Y: new(big.Int).SetBytes(pubBytes[49:])}, "nistp384-sha384", nil
	default: // rsa
		var rsaKey *rsa.PublicKey
		if key, err := x509.ParsePKIXPublicKey(pubBytes); err == nil {
			k, ok := key.(*rsa.PublicKey)
			if !ok {
				return nil, "", fmt.Errorf("%w: k=rsa but p= is a %T", ErrKeyMalformed, key)
			}
			rsaKey = k
		} else if k1, e1 := x509.ParsePKCS1PublicKey(pubBytes); e1 == nil {
			// Some DKIM keys are published as bare PKCS#1 (RSAPublicKey)
			// rather than SubjectPublicKeyInfo; accept both.
			rsaKey = k1
		} else {
			return nil, "", fmt.Errorf("%w: parsing RSA public key: %v", ErrKeyMalformed, err)
		}
		// §3.2: RSA keys MUST be at least 1024 bits (contract E5).
		if rsaKey.N.BitLen() < 1024 {
			return nil, "", fmt.Errorf("%w: %d-bit RSA key, below 1024", ErrKeyTooShort, rsaKey.N.BitLen())
		}
		return rsaKey, "rsa-sha256", nil
	}
}

// TXTResolver looks up the TXT records at a name; *net.Resolver is one.
type TXTResolver interface {
	LookupTXT(ctx context.Context, name string) ([]string, error)
}

// NetKeyFetcher looks up real DNS TXT records via Resolver
// (net.DefaultResolver when nil).  It is the one KeyFetcher whose keys
// Verify and VerifyFull prefetch (see prefetchKeys).
type NetKeyFetcher struct {
	Resolver TXTResolver
}

func (f *NetKeyFetcher) resolver() TXTResolver {
	if f.Resolver != nil {
		return f.Resolver
	}
	return net.DefaultResolver
}

func (f *NetKeyFetcher) FetchPublicKey(selector, domain string) (crypto.PublicKey, string, error) {
	fqdn := selector + "._domainkey." + domain
	txts, err := f.resolver().LookupTXT(context.Background(), fqdn)
	return keyFromLookup(fqdn, txts, err)
}

// FetchPolicy looks up the TXT records at _domainkey.<domain> (§3.9):
// NXDOMAIN or no TXT record is no records; any other failure is an error,
// a temporary failure (TEMPERROR).
func (f *NetKeyFetcher) FetchPolicy(domain string) ([]string, error) {
	fqdn := "_domainkey." + domain
	txts, err := f.resolver().LookupTXT(context.Background(), fqdn)
	if err != nil {
		var dnsErr *net.DNSError
		if errors.As(err, &dnsErr) && dnsErr.IsNotFound {
			return nil, nil
		}
		return nil, fmt.Errorf("DNS lookup for %s: %w", fqdn, err)
	}
	return txts, nil
}

// keyFromLookup turns the outcome of a TXT lookup of fqdn into a key.
func keyFromLookup(fqdn string, txts []string, err error) (crypto.PublicKey, string, error) {
	if err != nil {
		var dnsErr *net.DNSError
		if errors.As(err, &dnsErr) && dnsErr.IsNotFound {
			return nil, "", fmt.Errorf("%w: %s", ErrKeyNotFound, fqdn)
		}
		return nil, "", fmt.Errorf("DNS lookup for %s: %w", fqdn, err)
	}
	// LookupTXT returns one string per RR, the RR's character-strings
	// already concatenated with nothing between them.
	rrs := make([][]string, len(txts))
	for i, txt := range txts {
		rrs[i] = []string{txt}
	}
	return keyFromTXTRecords(rrs, fqdn)
}
