package dkim2

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"testing"
)

// Local limits (not the draft's): no header field over MaxFieldLength
// octets, no rt= over MaxRecipients addresses.

const tooLongText = "PERMERROR: header field too long"

// longField is an "X-Long" field of exactly n octets, name through the last
// octet of its last line (no final CRLF); folded puts one fold mid-value.
func longField(n int, folded bool) string {
	prefix := "X-Long: "
	if !folded {
		return prefix + strings.Repeat("a", n-len(prefix))
	}
	k := (n - len(prefix)) / 2
	return prefix + strings.Repeat("a", k) + "\r\n " + strings.Repeat("b", n-len(prefix)-k-3)
}

const limitsPlain = "From: a@test3.dkim2.com\r\nTo: b@test2.dkim2.com\r\nSubject: hi\r\n\r\nbody\r\n"

func limitsSign(t *testing.T, in []byte, rcpts []string) ([]byte, error) {
	t.Helper()
	key := loadKey(t, "../../keys/sel1._domainkey.test3.dkim2.com.pem")
	var out bytes.Buffer
	err := Sign(bytes.NewReader(in), &out, key, SignOptions{
		Selector: "sel1", Domain: "test3.dkim2.com",
		MailFrom: "<list@test3.dkim2.com>", RcptTo: rcpts,
		Fetcher:            &JSONKeyFetcher{Path: "../../dns.json"},
		SkipTimestampCheck: true,
	})
	if err != nil && out.Len() != 0 {
		t.Errorf("refused (%v) but wrote %d bytes", err, out.Len())
	}
	return out.Bytes(), err
}

func limitsVerify(msg []byte) error {
	fetcher := &JSONKeyFetcher{Path: "../../dns.json"}
	for _, f := range []func() ([]VerifyResult, error){
		func() ([]VerifyResult, error) {
			return Verify(bytes.NewReader(msg), fetcher, VerifyOptions{SkipTimestampCheck: true})
		},
		func() ([]VerifyResult, error) {
			return VerifyFull(bytes.NewReader(msg), fetcher, VerifyOptions{SkipTimestampCheck: true})
		},
		func() ([]VerifyResult, error) {
			return VerifyFull(bytes.NewReader(msg), fetcher, VerifyOptions{SkipTimestampCheck: true, UndoWalk: true})
		},
	} {
		res, err := f()
		if err == nil {
			if r := PrimaryResult(res); r != nil {
				err = r.Error
			}
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// withS replaces the value of the (unfolded) top DKIM2-Signature's s=.
func withSValue(t *testing.T, msg, val string) string {
	t.Helper()
	i := strings.Index(msg, "; s=")
	if i < 0 {
		t.Fatal("no s=")
	}
	i += len("; s=")
	j := strings.IndexAny(msg[i:], ";\r")
	return msg[:i] + val + msg[i+j:]
}

func rcptList(n int) []string {
	var r []string
	for i := 0; i < n; i++ {
		r = append(r, fmt.Sprintf("<r%d@test4.dkim2.com>", i))
	}
	return r
}

func TestFieldAtLimitVerifies(t *testing.T) {
	for _, folded := range []bool{false, true} {
		f := longField(MaxFieldLength, folded)
		if len(f) != MaxFieldLength {
			t.Fatalf("built %d octets", len(f))
		}
		signed, err := limitsSign(t, withLine(t, []byte(limitsPlain), f, false), []string{"<b@test2.dkim2.com>"})
		if err != nil {
			t.Fatalf("folded=%v: Sign refused a field at the limit: %v", folded, err)
		}
		if err := limitsVerify(signed); err != nil {
			t.Errorf("folded=%v: %v", folded, err)
		}
	}
}

func TestFieldOverLimitPermerror(t *testing.T) {
	signed, err := limitsSign(t, []byte(limitsPlain), []string{"<b@test2.dkim2.com>"})
	if err != nil {
		t.Fatal(err)
	}
	for _, folded := range []bool{false, true} {
		msg := withLine(t, signed, longField(MaxFieldLength+1, folded), false)
		if err := limitsVerify(msg); err == nil || err.Error() != tooLongText {
			t.Errorf("folded=%v: err %v, want %q", folded, err, tooLongText)
		}
		// Ahead of every structure check: an m= gap and a missing i=.
		gap := append([]byte("DKIM2-Signature: i=5; m=3\r\n"), msg...)
		if err := limitsVerify(gap); err == nil || err.Error() != tooLongText {
			t.Errorf("folded=%v gap: err %v, want %q", folded, err, tooLongText)
		}
		// Malformed wins over too long.
		bad := withLine(t, msg, "NoColonHere", false)
		if err := limitsVerify(bad); err == nil || err.Error() != malformedText {
			t.Errorf("folded=%v malformed: err %v, want %q", folded, err, malformedText)
		}
	}
	// A DKIM2 field itself counts too.
	big := strings.Replace(string(signed), "DKIM2-Signature: ", "DKIM2-Signature: x="+strings.Repeat("a", MaxFieldLength)+"; ", 1)
	if err := limitsVerify([]byte(big)); err == nil || err.Error() != tooLongText {
		t.Errorf("long DKIM2-Signature: err %v", err)
	}
}

func TestFieldOverLimitNoDKIM2IsNone(t *testing.T) {
	msg := withLine(t, []byte(limitsPlain), longField(MaxFieldLength+1, false), false)
	if _, err := VerifyFull(bytes.NewReader(msg), &JSONKeyFetcher{Path: "../../dns.json"}); !errors.Is(err, ErrNone) {
		t.Errorf("err %v, want ErrNone", err)
	}
}

func TestSignRefusesLongField(t *testing.T) {
	for _, folded := range []bool{false, true} {
		_, err := limitsSign(t, withLine(t, []byte(limitsPlain), longField(MaxFieldLength+1, folded), false),
			[]string{"<b@test2.dkim2.com>"})
		if err == nil || err.Error() != "not signing: header field too long" {
			t.Errorf("folded=%v: err %v", folded, err)
		}
	}
}

func TestRecipientLimitVerify(t *testing.T) {
	signed, err := limitsSign(t, []byte(limitsPlain), rcptList(MaxRecipients))
	if err != nil {
		t.Fatalf("Sign refused %d recipients: %v", MaxRecipients, err)
	}
	if err := limitsVerify(signed); err != nil {
		t.Fatalf("%d recipients: %v", MaxRecipients, err)
	}
	extra := base64.StdEncoding.EncodeToString([]byte("<extra@test4.dkim2.com>"))
	over := strings.Replace(string(signed), "; rt=", "; rt="+extra+",", 1)
	want := "PERMERROR: DKIM2-Signature i=1 has more than 100 recipients"
	if err := limitsVerify([]byte(over)); err == nil || err.Error() != want {
		t.Errorf("101 recipients: err %v, want %q", err, want)
	}
	// After every syntax error: an s= value that is not base64.
	if err := limitsVerify([]byte(withSValue(t, over, "sel1:ed25519-sha256:!!!"))); err == nil ||
		err.Error() != "PERMERROR: DKIM2-Signature i=1 syntax error" {
		t.Errorf("101 recipients + bad s=: err %v", err)
	}
	// After the i=1 exploded flag.
	expl := strings.Replace(over, "; rt=", "; f=exploded; rt=", 1)
	if err := limitsVerify([]byte(expl)); err == nil ||
		err.Error() != "PERMERROR: DKIM2-Signature i=1 has an exploded flag" {
		t.Errorf("101 recipients + exploded: err %v", err)
	}
	// Before the duplicate Selector and the 8-item limit.
	if err := limitsVerify([]byte(withSValue(t, over, "sel1:ed25519-sha256:AAAA,SEL1:ed25519-sha256:AAAA"))); err == nil || err.Error() != want {
		t.Errorf("101 recipients + duplicate selector: err %v, want %q", err, want)
	}
	var nine []string
	for k := 0; k < MaxSignatureItems+1; k++ {
		nine = append(nine, fmt.Sprintf("s%d:ed25519-sha256:AAAA", k))
	}
	if err := limitsVerify([]byte(withSValue(t, over, strings.Join(nine, ",")))); err == nil || err.Error() != want {
		t.Errorf("101 recipients + 9 items: err %v, want %q", err, want)
	}
	// After the bracketed-path check.
	unbr := base64.StdEncoding.EncodeToString([]byte("bare@test4.dkim2.com"))
	nobr := strings.Replace(string(signed), "; rt=", "; rt="+unbr+",", 1)
	if err := limitsVerify([]byte(nobr)); err == nil || err.Error() != "PERMERROR: DKIM2-Signature i=1 syntax error" {
		t.Errorf("101 recipients, one bare: err %v", err)
	}
}

// A signature over the recipient limit costs no key lookup.
func TestRecipientLimitNoPrefetch(t *testing.T) {
	b64 := func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }
	var rt []string
	for _, r := range rcptList(MaxRecipients + 1) {
		rt = append(rt, b64(r))
	}
	sig := fmt.Sprintf("DKIM2-Signature: i=1; m=1; t=1; d=top.example; mf=%s; rt=%s; s=s0:ed25519-sha256:AAAA\r\n",
		b64("<a@top.example>"), strings.Join(rt, ","))
	res := newFakeResolver(t, nil)
	pf, ok := prefetchKeys([]string{sig}, &NetKeyFetcher{Resolver: res}).(*keyPrefetcher)
	if !ok {
		t.Fatal("not prefetched")
	}
	if len(pf.lookups) != 0 {
		t.Errorf("prefetched %d names", len(pf.lookups))
	}
}

func TestSignRefusesTooManyRecipients(t *testing.T) {
	_, err := limitsSign(t, []byte(limitsPlain), rcptList(MaxRecipients+1))
	if err == nil || err.Error() != "not signing: more than 100 recipients" {
		t.Errorf("err %v", err)
	}
}

func TestSignRefusesLongSignature(t *testing.T) {
	var rcpts []string
	for i := 0; i < MaxRecipients; i++ {
		rcpts = append(rcpts, fmt.Sprintf("<%s%d@test4.dkim2.com>", strings.Repeat("x", 600), i))
	}
	_, err := limitsSign(t, []byte(limitsPlain), rcpts)
	if err == nil || err.Error() != "not signing: DKIM2-Signature would be longer than 65536 octets" {
		t.Errorf("err %v", err)
	}
}

func TestMessageInstanceFieldLimit(t *testing.T) {
	hs := []HashSet{{Alg: "sha256", HeaderHash: "AAAA", BodyHash: "AAAA"}}
	var lits []string
	for i := 0; i < 900; i++ {
		lits = append(lits, strings.Repeat("y", 80))
	}
	body := []RecipeStep{{Data: lits}}
	small := map[string][]RecipeStep{"subject": {{Data: []string{"old"}}}}

	// Under the limit: emitted as is.
	mi := &MessageInstance{Version: 2, Hashes: hs, Recipe: &Recipe{Headers: small, Body: []RecipeStep{{Data: []string{"x"}}}}}
	f, err := mi.Field()
	if err != nil || f != mi.String() || mi.Recipe.BodyNull {
		t.Fatalf("small: %v %q", err, f)
	}

	// Body diff over the limit: the null body Recipe instead.
	orig := &Recipe{Headers: small, Body: body}
	mi = &MessageInstance{Version: 2, Hashes: hs, Recipe: orig}
	if len(mi.String()) <= MaxFieldLength {
		t.Fatal("fixture not over the limit")
	}
	f, err = mi.Field()
	if err != nil {
		t.Fatal(err)
	}
	if len(f) > MaxFieldLength || !mi.Recipe.BodyNull || mi.Recipe.Body != nil || f != mi.String() {
		t.Errorf("not the null body Recipe: %d octets", len(f))
	}
	if orig.BodyNull || orig.Body == nil {
		t.Error("caller's Recipe changed")
	}
	got, err := parseMI(f + "\r\n")
	if err != nil || got.Recipe == nil || !got.Recipe.BodyNull || len(got.Recipe.Headers["subject"]) != 1 {
		t.Errorf("reparsed: %v", err)
	}

	// Header Recipes alone over the limit: fails.
	mi = &MessageInstance{Version: 2, Hashes: hs, Recipe: &Recipe{
		Headers: map[string][]RecipeStep{"subject": {{Data: lits}}}, Body: body}}
	if _, err := mi.Field(); err == nil || err.Error() != "Message-Instance would be longer than 65536 octets" {
		t.Errorf("header Recipes: err %v", err)
	}
}
