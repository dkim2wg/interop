package dkim2

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Every verifier judges the messages in vectors/spec-11.json the same way:
// result and, when not pass, detail (the first error string).
func TestSpec11Vectors(t *testing.T) {
	dir := filepath.Join("..", "..", "vectors")
	data, err := os.ReadFile(filepath.Join(dir, "spec-11.json"))
	if err != nil {
		t.Fatal(err)
	}
	var index struct {
		Cases []struct {
			Name, File, Result, Detail string
			AcceptLocalPass            []string `json:"accept_localpass"`
		}
	}
	if err := json.Unmarshal(data, &index); err != nil {
		t.Fatal(err)
	}
	if len(index.Cases) == 0 {
		t.Fatal("spec-11.json lists no cases")
	}
	fetcher := &JSONKeyFetcher{Path: "../../dns.json"}
	for _, c := range index.Cases {
		msg, err := os.ReadFile(filepath.Join(dir, c.File))
		if err != nil {
			t.Fatal(err)
		}
		for _, undoWalk := range []bool{false, true} {
			state, detail := Outcome(VerifyFull(bytes.NewReader(msg), fetcher,
				VerifyOptions{SkipTimestampCheck: true, UndoWalk: undoWalk, AcceptLocalPass: c.AcceptLocalPass}))
			if state != c.Result || detail != c.Detail {
				t.Errorf("%s (undo walk %v): got %s %q, want %s %q", c.Name, undoWalk, state, detail, c.Result, c.Detail)
			}
		}
	}
}

// ---- nistp384-sha384 (§3.4) ----

const p384KeyPath = "../../keys/nistp384._domainkey.test1.dkim2.com.pem"

const spec11Base = "From: Sender <sender@test1.dkim2.com>\r\nTo: user@test2.dkim2.com\r\n" +
	"Subject: hello\r\n\r\nbody line\r\n"

func spec11Outcome(t *testing.T, msg []byte) (string, string) {
	t.Helper()
	return Outcome(VerifyFull(bytes.NewReader(msg), &JSONKeyFetcher{Path: "../../dns.json"},
		VerifyOptions{SkipTimestampCheck: true}))
}

// p384Value returns the decoded signature value of msg's nistp384-sha384
// item and a copy of msg with that value replaced by with.
func p384Value(t *testing.T, msg []byte, with func([]byte) []byte) ([]byte, []byte) {
	t.Helper()
	const tag = "nistp384:nistp384-sha384:"
	i := bytes.Index(msg, []byte(tag))
	if i < 0 {
		t.Fatalf("no %s item in:\n%s", tag, msg)
	}
	i += len(tag)
	j := i + bytes.IndexByte(msg[i:], ';')
	value, err := base64.StdEncoding.DecodeString(string(msg[i:j]))
	if err != nil {
		t.Fatal(err)
	}
	out := append([]byte{}, msg[:i]...)
	out = append(out, base64.StdEncoding.EncodeToString(with(value))...)
	return value, append(out, msg[j:]...)
}

func TestSpec11P384SignAndVerify(t *testing.T) {
	msg := signOnce(t, []byte(spec11Base), p384KeyPath, "nistp384", "test1.dkim2.com",
		"sender@test1.dkim2.com", []string{"user@test2.dkim2.com"})
	if state, detail := spec11Outcome(t, msg); state != "pass" {
		t.Fatalf("got %s %q, want pass", state, detail)
	}
	value, _ := p384Value(t, msg, func(v []byte) []byte { return v })
	if len(value) != 96 {
		t.Fatalf("signature is %d octets, want r||s in 96", len(value))
	}

	const incorrect = "FAIL: DKIM2-Signature i=1 selector nistp384 incorrect signature"
	der := func(v []byte) []byte {
		b, err := asn1.Marshal(struct{ R, S *big.Int }{new(big.Int).SetBytes(v[:48]), new(big.Int).SetBytes(v[48:])})
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	for name, with := range map[string]func([]byte) []byte{
		"95 octets":   func(v []byte) []byte { return v[:95] },
		"97 octets":   func(v []byte) []byte { return append(append([]byte{}, v...), 0) },
		"ASN.1 DER":   der,
		"r and s cut": func(v []byte) []byte { return append(append([]byte{}, v[48:]...), v[:48]...) },
	} {
		_, bad := p384Value(t, msg, with)
		if state, detail := spec11Outcome(t, bad); state != "fail" || detail != incorrect {
			t.Errorf("%s: got %s %q, want fail %q", name, state, detail, incorrect)
		}
	}
}

func TestSpec11P384AlgorithmMismatch(t *testing.T) {
	for _, tc := range []struct{ keyPath, sel string }{
		// A P-384 signature under an Ed25519 key record, and the reverse.
		{p384KeyPath, "ed25519"},
		{"../../keys/ed25519._domainkey.test1.dkim2.com.pem", "nistp384"},
	} {
		msg := signOnce(t, []byte(spec11Base), tc.keyPath, tc.sel, "test1.dkim2.com",
			"sender@test1.dkim2.com", []string{"user@test2.dkim2.com"})
		want := "PERMERROR: DKIM2-Signature i=1 public key " + tc.sel + " algorithm mismatch"
		if state, detail := spec11Outcome(t, msg); state != "permerror" || detail != want {
			t.Errorf("selector %s: got %s %q, want permerror %q", tc.sel, state, detail, want)
		}
	}
}

func TestSpec11P384KeyRecord(t *testing.T) {
	priv := loadKey(t, p384KeyPath).(*ecdsa.PrivateKey)
	point := append([]byte{4}, priv.X.FillBytes(make([]byte, 48))...)
	point = append(point, priv.Y.FillBytes(make([]byte, 48))...)
	record := func(p []byte) string {
		return "v=DKIM1; k=nistp384; p=" + base64.StdEncoding.EncodeToString(p)
	}
	key, alg, err := parseDKIM1TXT(record(point))
	if err != nil || alg != "nistp384-sha384" || !priv.PublicKey.Equal(key) {
		t.Fatalf("the 97-octet point: got %v %q %v", key, alg, err)
	}

	spki, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	compressed := append([]byte{2 + byte(priv.Y.Bit(0))}, point[1:49]...)
	offCurve := append([]byte{}, point...)
	offCurve[96] ^= 1
	for name, p := range map[string][]byte{
		"96 octets":            point[:96],
		"98 octets":            append(append([]byte{}, point...), 0),
		"compressed point":     compressed,
		"SubjectPublicKeyInfo": spki,
		"off the curve":        offCurve,
		"all zero":             make([]byte, 97),
	} {
		if _, _, err := parseDKIM1TXT(record(p)); !errors.Is(err, ErrKeyMalformed) {
			t.Errorf("%s: got %v, want ErrKeyMalformed", name, err)
		}
	}
}

// ---- localpass (§13.1) ----

// localpassOutcome verifies msg with the accept list, by Verify and by both
// walks of VerifyFull, which must agree.
func localpassOutcome(t *testing.T, msg []byte, opt VerifyOptions) (string, string) {
	t.Helper()
	opt.SkipTimestampCheck = true
	f := &JSONKeyFetcher{Path: "../../dns.json"}
	state, detail := Outcome(Verify(bytes.NewReader(msg), f, opt))
	for _, undoWalk := range []bool{false, true} {
		opt.UndoWalk = undoWalk
		if s, d := Outcome(VerifyFull(bytes.NewReader(msg), f, opt)); s != state || d != detail {
			t.Errorf("VerifyFull (undo walk %v) %s %q, Verify %s %q", undoWalk, s, d, state, detail)
		}
	}
	return state, detail
}

const (
	spec11Null2 = "Message-Instance m=2 has a null recipe"
	spec11Null3 = "Message-Instance m=3 has a null recipe"
)

// §14.2: a Null Recipe is accepted only from a listed domain, matched
// exactly (ASCII case and one trailing dot ignored, no subdomains).
func TestSpec11AcceptLocalPassList(t *testing.T) {
	msg := nullHop(t, nullHopBase(t), subjectTag, "new body\r\n", subjRecipe)
	for _, tc := range []struct {
		name   string
		accept []string
		state  string
	}{
		{"no list", nil, "permerror"},
		{"empty list", []string{}, "permerror"},
		{"another domain", []string{"test1.dkim2.com", "test3.dkim2.com"}, "permerror"},
		{"parent domain", []string{"dkim2.com"}, "permerror"},
		{"subdomain", []string{"lists.test2.dkim2.com"}, "permerror"},
		{"two trailing dots", []string{"test2.dkim2.com.."}, "permerror"},
		{"listed", []string{"example.org", "test2.dkim2.com"}, "localpass"},
		{"listed in another case with a trailing dot", []string{"TEST2.dkim2.COM."}, "localpass"},
	} {
		want := spec11Null2
		if tc.state == "permerror" {
			want = "PERMERROR: " + spec11Null2
		}
		if state, detail := localpassOutcome(t, msg, VerifyOptions{AcceptLocalPass: tc.accept}); state != tc.state || detail != want {
			t.Errorf("%s: got %s %q, want %s %q", tc.name, state, detail, tc.state, want)
		}
	}
	if state, detail := localpassOutcome(t, msg, VerifyOptions{AcceptAnyLocalPass: true}); state != "localpass" || detail != spec11Null2 {
		t.Errorf("accept any: got %s %q, want localpass %q", state, detail, spec11Null2)
	}
}

// twoNulls has a Null Recipe at m=2 set by test2.dkim2.com and one at m=3
// set by test3.dkim2.com.
func twoNulls(t *testing.T) []byte {
	t.Helper()
	m2 := nullHop(t, nullHopBase(t), subjectTag, "new body\r\n", subjRecipe)
	return nullHop(t, m2, func(h []Header) []Header { return h }, "third body\r\n", `{"b":null}`)
}

// Every Null Recipe's domain must be listed; the PERMERROR names the lowest
// m= whose domain is not, and the result carries that instance and domain.
func TestSpec11AcceptLocalPassTwoDomains(t *testing.T) {
	msg := twoNulls(t)
	for _, tc := range []struct {
		accept []string
		state  string
		detail string
		domain string
	}{
		{[]string{"test2.dkim2.com", "test3.dkim2.com"}, "localpass", spec11Null2, ""},
		{[]string{"test2.dkim2.com"}, "permerror", "PERMERROR: " + spec11Null3, "test3.dkim2.com"},
		{[]string{"test3.dkim2.com"}, "permerror", "PERMERROR: " + spec11Null2, "test2.dkim2.com"},
		{nil, "permerror", "PERMERROR: " + spec11Null2, "test2.dkim2.com"},
	} {
		opt := VerifyOptions{AcceptLocalPass: tc.accept}
		if state, detail := localpassOutcome(t, msg, opt); state != tc.state || detail != tc.detail {
			t.Errorf("accept %v: got %s %q, want %s %q", tc.accept, state, detail, tc.state, tc.detail)
		}
		if tc.domain == "" {
			continue
		}
		opt.SkipTimestampCheck = true
		results, err := VerifyFull(bytes.NewReader(msg), &JSONKeyFetcher{Path: "../../dns.json"}, opt)
		if err != nil {
			t.Fatal(err)
		}
		var refused *NullRecipeError
		if p := PrimaryResult(results); p == nil || !errors.As(p.Error, &refused) {
			t.Fatalf("accept %v: no NullRecipeError in %+v", tc.accept, results)
		}
		if want := "PERMERROR: " + fmt.Sprintf("Message-Instance m=%d has a null recipe", refused.Instance); want != tc.detail || refused.Domain != tc.domain {
			t.Errorf("accept %v: refused m=%d %s, want %q set by %s", tc.accept, refused.Instance, refused.Domain, tc.detail, tc.domain)
		}
		for _, r := range results {
			if r.Error == nil || r.FullyVerified || r.NullRecipes != nil {
				t.Errorf("accept %v: i=%d is %+v, want the error alone", tc.accept, r.Sequence, r)
			}
		}
	}
}

// A fault any other check finds is the result, whatever the accept list.
func TestSpec11FaultBeforeNullRecipe(t *testing.T) {
	good := nullHop(t, nullHopBase(t), subjectTag, "new body\r\n", subjRecipe)
	badSig := bytes.Replace(good, []byte("To: user@"), []byte("To: usex@"), 1)
	if bytes.Equal(badSig, good) {
		t.Fatal("To not found")
	}
	f := &JSONKeyFetcher{Path: "../../dns.json"}
	for name, msg := range map[string][]byte{
		"content changed after signing":        badSig,
		"forged header history below the null": nullHop(t, nullHopBase(t), forgeTo, "new body\r\n", subjRecipe),
	} {
		var first string
		for _, opt := range []VerifyOptions{{}, {AcceptLocalPass: []string{"test2.dkim2.com"}}, {AcceptAnyLocalPass: true}} {
			for _, undoWalk := range []bool{false, true} {
				opt.SkipTimestampCheck, opt.UndoWalk = true, undoWalk
				state, detail := Outcome(VerifyFull(bytes.NewReader(msg), f, opt))
				if state != "fail" || strings.Contains(detail, "null recipe") {
					t.Errorf("%s: got %s %q, want the fault", name, state, detail)
				}
				if first == "" {
					first = detail
				}
				if detail != first {
					t.Errorf("%s: %q with one accept list, %q with another", name, first, detail)
				}
			}
		}
	}
}

// The domain that set a Null Recipe is the d= of the lowest i= signature
// whose m= is at or above the instance.
func TestSpec11NullRecipeDomains(t *testing.T) {
	results, err := VerifyFull(bytes.NewReader(twoNulls(t)), &JSONKeyFetcher{Path: "../../dns.json"},
		VerifyOptions{SkipTimestampCheck: true, AcceptAnyLocalPass: true})
	if err != nil || PrimaryResult(results) != nil {
		t.Fatalf("got %v %+v", err, results)
	}
	want := []NullRecipe{{2, "test2.dkim2.com"}, {3, "test3.dkim2.com"}}
	for _, r := range results {
		if len(r.NullRecipes) != 2 || r.NullRecipes[0] != want[0] || r.NullRecipes[1] != want[1] || r.FullyVerified {
			t.Errorf("i=%d: NullRecipes %+v FullyVerified %v, want %+v false", r.Sequence, r.NullRecipes, r.FullyVerified, want)
		}
	}
}

// §16.4: a returned message that is localpass authenticates a DSN as a pass
// does.
func TestSpec11AuthenticateLocalPass(t *testing.T) {
	res, err := Authenticate(signedDSNAround(t, nullRecipeChain(t), "test3.dkim2.com"),
		&JSONKeyFetcher{Path: "../../dns.json"}, VerifyOptions{SkipTimestampCheck: true})
	if err != nil {
		t.Fatal(err)
	}
	if !res.OK {
		t.Fatalf("not OK: %v", res.Reason)
	}
	if state, detail := Outcome(res.Results, nil); state != "localpass" || detail != "Message-Instance m=2 has a null recipe" {
		t.Errorf("returned message: got %s %q, want localpass", state, detail)
	}
}

// ---- a body change needs a From change (§11.2) ----

const spec11Unchanged = "PERMERROR: Message-Instance m=2 From header field is unchanged"

const spec11BodyRecipe = `{"b":[{"d":["body line"]}]}`

func TestSpec11FromUnchangedVerifier(t *testing.T) {
	skip := VerifyOptions{SkipTimestampCheck: true}
	// i=1 d=example.org signs From a@example.org; i=2 d=lists.example.org,
	// below the From domain, changes the body and keeps From.
	base := "From: A <a@example.org>\r\nTo: list@lists.example.org\r\nSubject: hello\r\n\r\nbody line\r\n"
	hop1 := must07(t, []byte(base), "example.org", "a@example.org", []string{"list@lists.example.org"}, "")
	kept := must07(t, revise07(t, hop1, nil, "changed\r\n", spec11BodyRecipe),
		"lists.example.org", "list@lists.example.org", []string{"sub@example.net"}, "")
	for _, tc := range []struct {
		name   string
		policy *fakePolicy
		want   string
	}{
		{"upward match allowed", &fakePolicy{}, ""},
		{"strict policy", &fakePolicy{recs: map[string][]string{"example.org": {"v=DKIM1; f=strict"}}}, spec11Unchanged},
		{"two policy records", &fakePolicy{recs: map[string][]string{"example.org": {"v=DKIM1", "v=DKIM1"}}}, spec11Unchanged},
		{"policy lookup fails", &fakePolicy{temp: map[string]bool{"example.org": true}},
			"TEMPERROR: DKIM2-Signature i=2 policy for example.org unavailable"},
	} {
		opt := skip
		opt.Policy = tc.policy
		if got := primary07(t, kept, opt); got != tc.want {
			t.Errorf("%s: got %q, want %q", tc.name, got, tc.want)
		}
	}

	// A §14.8 error of any signature comes first.
	other := must07(t, []byte(spec07Base), "example.net", "x@example.net", []string{"list@lists.example.org"}, "")
	both := must07(t, revise07(t, other, nil, "changed\r\n", spec11BodyRecipe),
		"example.org", "list@lists.example.org", []string{"sub@example.net"}, "")
	if got, want := primary07(t, both, skip), "FAIL: DKIM2-Signature i=1 matching From is not authentic"; got != want {
		t.Errorf("i=1 From not Authentic and m=2 unchanged: got %q, want %q", got, want)
	}

	// Hops by another domain than the From domain.
	hop := func(mutate func([]Header) []Header, body, recipe string) []byte {
		in := must07(t, []byte(spec07Base), "example.com", "a@example.com", []string{"list@lists.example.org"}, "")
		return must07(t, revise07(t, in, mutate, body, recipe),
			"example.org", "list@lists.example.org", []string{"sub@example.net"}, "")
	}
	for _, tc := range []struct {
		name string
		msg  []byte
		want string
	}{
		{"body changed, From kept", hop(nil, "changed\r\n", spec11BodyRecipe), spec11Unchanged},
		{"body and From changed together", hop(listFrom07, "changed\r\n",
			`{"h":{"from":[{"d":["A <a@example.com>"]}]},"b":[{"d":["body line"]}]}`), ""},
		{"header change only", hop(setHeader("Subject", "[list] hello"), "", ""), ""},
	} {
		if got := primary07(t, tc.msg, skip); got != tc.want {
			t.Errorf("%s: got %q, want %q", tc.name, got, tc.want)
		}
	}
}

func TestSpec11FromUnchangedSigner(t *testing.T) {
	const refusal = "not signing: Message-Instance m=2 From header field is unchanged"
	hop1 := must07(t, []byte(spec07Base), "example.com", "a@example.com", []string{"list@lists.example.org"}, "")
	gate := func(in []byte, d string) string {
		t.Helper()
		_, err := sign07(t, in, d, "list@lists."+d, []string{"sub@example.net"}, "", true)
		if err != nil {
			return err.Error()
		}
		return ""
	}
	const fromBack = `"from":[{"d":["A <a@example.com>"]}]`
	bodyOnly := revise07(t, hop1, nil, "changed\r\n", spec11BodyRecipe)
	later := revise07(t, bodyOnly, listFrom07, "", `{"h":{`+fromBack+`}}`)
	for _, tc := range []struct {
		name string
		msg  []byte
		d    string
		want string
	}{
		{"body changed, From kept", bodyOnly, "example.org", refusal},
		{"body changed, From kept by its own domain", bodyOnly, "example.com", ""},
		{"body and From changed together", revise07(t, hop1, listFrom07, "changed\r\n",
			`{"h":{`+fromBack+`},"b":[{"d":["body line"]}]}`), "example.org", ""},
		{"From changed one instance later", later, "example.org", refusal},
		{"Null Recipe, From kept", revise07(t, hop1, nil, "changed\r\n", `{"b":null}`), "example.org", ""},
		{"header change only", revise07(t, hop1, setHeader("Subject", "[list] hello"), "", ""), "example.org", ""},
	} {
		if got := gate(tc.msg, tc.d); got != tc.want {
			t.Errorf("%s: got %q, want %q", tc.name, got, tc.want)
		}
	}
}
