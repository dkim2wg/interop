/* Two local limits (local policy, not the draft's):
   DKIM2_MAX_FIELD_LENGTH -- no header field longer than 65536 octets
   (name through the last octet of its last line, folds included, the
   final line break not): the verifier says "PERMERROR: header field too
   long" right after the malformed-field check, before everything else
   (when the message has a DKIM2 field at all), and the signer refuses;
   the signer also refuses a DKIM2-Signature of its own that would be
   longer. DKIM2_MAX_RECIPIENTS -- no rt= with more than 100 addresses:
   the verifier gives "PERMERROR: DKIM2-Signature i=N has more than 100
   recipients" (a field that did not parse: no key is fetched for it), and
   the signer refuses to sign for more. */
#include <stdio.h>
#include <string.h>
#include <strings.h>
#include <stdlib.h>
#include <ctype.h>
#include <time.h>
#include <unistd.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include "../dkim2_internal.h"
#include "../dkim2_sign.h"
#include "../dkim2_verify.h"
#include "../dkim2_header.h"
#include "../dkim2_dns.h"
#include "../dkim2_crypto.h"
#include "../dkim2_hash.h"
#include "../dkim2_message.h"
#include "../eml_parse.h"
#include "../base64.h"

#define HARNESS_KEY_PATH "/tmp/dkim2_test_limits.pem"
#include "spec_harness.h"

static const char *TOO_LONG = "PERMERROR: header field too long";
static const char *MALFORMED = "PERMERROR: malformed header field";

/* A field "X-Long: aaa...\r\n" of exactly len octets before its CRLF.
   folded: a fold ("\r\n ") every 70 octets or so, counted in len. */
static char *long_field(size_t len, int folded) {
    char *f = malloc(len + 3);
    size_t n = (size_t)sprintf(f, "X-Long: ");
    size_t line = n;
    while (n < len) {
        if (folded && line >= 70 && len - n > 4 && f[n - 1] != ' ') {
            memcpy(f + n, "\r\n ", 3);
            n += 3;
            line = 1;
            continue;
        }
        f[n++] = 'a';
        line++;
    }
    memcpy(f + n, "\r\n", 3);
    return f;
}

static void msg_insert(msg_t *m, int at, char *line) {
    memmove(m->h + at + 1, m->h + at, (size_t)(m->n - at) * sizeof m->h[0]);
    m->h[at] = line;
    m->n++;
}

/* A message with the field in it, then signed (i=1 over m=1). */
static void signed_with(msg_t *m, char *field) {
    msg_init(m, "a@example.com", "test", "Hello\r\n");
    msg_insert(m, 2, field);
    add_mi(m, NULL);
    add_sig(m, 1, 1, "example.com", "<a@example.com>", "<list@lists.example.org>", NULL);
}

static void test_predicate(void) {
    for (int folded = 0; folded < 2; folded++) {
        char *ok = long_field(65536, folded), *bad = long_field(65537, folded);
        CHECK(strlen(ok) == 65538);
        CHECK(!dkim2_header_field_too_long(ok));
        CHECK(dkim2_header_field_too_long(bad));
        /* The final line break is not counted, nor needed. */
        ok[65536] = '\0';
        CHECK(!dkim2_header_field_too_long(ok));
        bad[65537] = '\0';
        CHECK(dkim2_header_field_too_long(bad));
        free(ok);
        free(bad);
    }
    CHECK(!dkim2_header_field_too_long("Subject: x\r\n"));
    CHECK(!dkim2_headers_too_long(NULL, 0));
}

static void test_verify(void) {
    for (int folded = 0; folded < 2; folded++) {
        msg_t m;
        signed_with(&m, long_field(65536, folded));
        CHECK_PASS(verify(&m));
        msg_free(&m);

        signed_with(&m, long_field(65537, folded));
        dkim2_verify_result_t r = verify(&m);
        CHECK(r.status == DKIM2_PERMERROR);
        CHECK_MSG(r, TOO_LONG);
        CHECK_MSG(verify_mode(&m, 1), TOO_LONG);
        msg_free(&m);
    }
    {   /* Every field counts, a DKIM2 field too. */
        msg_t m;
        base_signed(&m, "a@example.com");
        char *mi = malloc(65600);
        size_t n = (size_t)sprintf(mi, "m=2; h=sha256:AAAA:AAAA; r=");
        memset(mi + n, 'A', 65540 - n);
        strcpy(mi + 65540, ";");
        msg_add_top(&m, "Message-Instance", mi);
        free(mi);
        CHECK_MSG(verify(&m), TOO_LONG);
        msg_free(&m);
    }
    {   /* Before the chain structure: an m= gap too. */
        msg_t m;
        signed_with(&m, long_field(65537, 1));
        msg_add_top(&m, "Message-Instance", "m=3; h=sha256:AAAA:AAAA;");
        CHECK_MSG(verify(&m), TOO_LONG);
        msg_free(&m);
    }
    {   /* ...and before the chain-length check. */
        msg_t m;
        signed_with(&m, long_field(65537, 0));
        for (int k = 0; k < 33; k++)
            msg_add_top(&m, "Message-Instance", "m=1; h=sha256:AAAA:AAAA;");
        CHECK_MSG(verify(&m), TOO_LONG);
        msg_free(&m);
    }
    {   /* Malformed wins when both apply. */
        msg_t m;
        signed_with(&m, long_field(65537, 0));
        msg_insert(&m, 1, strdup("NoColonHere\r\n"));
        CHECK_MSG(verify(&m), MALFORMED);
        msg_free(&m);
    }
    {   /* No DKIM2 field: none, as before. */
        msg_t m;
        msg_init(&m, "a@example.com", "test", "Hello\r\n");
        msg_insert(&m, 1, long_field(65537, 0));
        CHECK(verify(&m).status == DKIM2_NONE);
        msg_free(&m);
    }
}

/* rt= of n short addresses, base64, comma-separated (malloc'd). */
static char *rt_list(int n, int bad_last) {
    char *out = malloc((size_t)n * 40 + 64);
    size_t pos = 0;
    for (int k = 0; k < n; k++) {
        char a[64];
        snprintf(a, sizeof a, bad_last && k == n - 1 ? "r%d@d.example" : "<r%d@d.example>", k);
        char *e = b64(a);
        pos += (size_t)sprintf(out + pos, "%s%s", k ? "," : "", e);
        free(e);
    }
    out[pos] = '\0';
    return out;
}

static dkim2_verify_result_t verify_rt(int n, int bad_last, const char *extra_s) {
    msg_t m;
    msg_init(&m, "a@example.com", "test", "Hello\r\n");
    add_mi(&m, NULL);
    char *mf = b64("<a@example.com>"), *rt = rt_list(n, bad_last);
    char tags[4096];
    snprintf(tags, sizeof tags, "i=1; m=1; t=%llu; d=example.com; mf=%s; rt=%s",
             now(), mf, rt);
    free(mf);
    free(rt);
    if (!extra_s) {
        add_sig_raw(&m, tags, 1, 0);
    } else {
        char val[4200];
        snprintf(val, sizeof val, "%s; s=%s;", tags, extra_s);
        msg_add_top(&m, "DKIM2-Signature", val);
    }
    dkim2_verify_result_t r = verify(&m);
    msg_free(&m);
    return r;
}

static void test_verify_recipients(void) {
    static const char *MANY = "PERMERROR: DKIM2-Signature i=1 has more than 100 recipients";
    CHECK_PASS(verify_rt(100, 0, NULL));
    dkim2_verify_result_t r = verify_rt(101, 0, NULL);
    CHECK(r.status == DKIM2_PERMERROR);
    CHECK_MSG(r, MANY);
    /* After the bracketed-path check... */
    CHECK_MSG(verify_rt(101, 1, NULL), "PERMERROR: DKIM2-Signature i=1 syntax error");
    /* C reports every syntax error first, an s= value that is not base64
       included; the limit comes after them... */
    CHECK_MSG(verify_rt(101, 0, "sel:ed25519-sha256:!!!"), "PERMERROR: DKIM2-Signature i=1 syntax error");
    /* ...and before the duplicate Selector and 8-item checks. */
    CHECK_MSG(verify_rt(101, 0, "sel:ed25519-sha256:AAAA,sel:ed25519-sha256:AAAA"), MANY);
    CHECK_MSG(verify_rt(101, 0, "a:ed25519-sha256:AAAA,b:ed25519-sha256:AAAA,"
                                "c:ed25519-sha256:AAAA,d:ed25519-sha256:AAAA,"
                                "e:ed25519-sha256:AAAA,f:ed25519-sha256:AAAA,"
                                "g:ed25519-sha256:AAAA,h:ed25519-sha256:AAAA,"
                                "i:ed25519-sha256:AAAA"), MANY);
    /* A refused signature is not parsed: no key is ever looked up for it. */
    char *mf = b64("<a@example.com>"), *rt = rt_list(101, 0);
    char val[4096];
    snprintf(val, sizeof val, "i=1; m=1; t=1; d=example.com; mf=%s; rt=%s; s=sel:ed25519-sha256:AAAA;", mf, rt);
    free(mf);
    free(rt);
    CHECK(dkim2_sig_parse(val) == NULL);
}

static void test_sign(void) {
    char err[512];
    char *one[] = { "<list@lists.example.org>", NULL };
    {   /* A field over the limit, with no chain and over one. */
        for (int chained = 0; chained < 2; chained++) {
            msg_t m;
            if (chained) base_signed(&m, "a@example.com");
            else msg_init(&m, "a@example.com", "test", "Hello\r\n");
            msg_insert(&m, 1, long_field(65537, chained));
            CHECK(lib_sign(&m, "example.com", "<a@example.com>", one, 0, err, sizeof err, NULL, 0) < 0);
            CHECK(strcmp(err, "not signing: header field too long") == 0);
            msg_free(&m);
        }
        msg_t m;
        msg_init(&m, "a@example.com", "test", "Hello\r\n");
        msg_insert(&m, 1, long_field(65536, 1));
        CHECK(lib_sign(&m, "example.com", "<a@example.com>", one, 0, err, sizeof err, NULL, 0) == 0);
        CHECK_PASS(verify(&m));
        msg_free(&m);
    }
    {   /* 100 recipients sign, 101 do not. */
        char *rc[102];
        for (int k = 0; k < 101; k++) {
            rc[k] = malloc(32);
            snprintf(rc[k], 32, "<r%d@d.example>", k);
        }
        rc[101] = NULL;
        msg_t m;
        msg_init(&m, "a@example.com", "test", "Hello\r\n");
        CHECK(lib_sign(&m, "example.com", "<a@example.com>", rc, 0, err, sizeof err, NULL, 0) < 0);
        CHECK(strcmp(err, "not signing: more than 100 recipients") == 0);
        msg_free(&m);
        char *last = rc[100];
        rc[100] = NULL;
        msg_init(&m, "a@example.com", "test", "Hello\r\n");
        CHECK(lib_sign(&m, "example.com", "<a@example.com>", rc, 0, err, sizeof err, NULL, 0) == 0);
        CHECK_PASS(verify(&m));
        msg_free(&m);
        rc[100] = last;
        for (int k = 0; k < 101; k++) free(rc[k]);
    }
    {   /* 100 long recipients: the signature itself would be too long. */
        char *rc[101];
        for (int k = 0; k < 100; k++) {
            rc[k] = malloc(600);
            int n = sprintf(rc[k], "<r%d", k);
            memset(rc[k] + n, 'a', 490);
            strcpy(rc[k] + n + 490, "@d.example>");
        }
        rc[100] = NULL;
        msg_t m;
        msg_init(&m, "a@example.com", "test", "Hello\r\n");
        CHECK(lib_sign(&m, "example.com", "<a@example.com>", rc, 0, err, sizeof err, NULL, 0) < 0);
        CHECK(strcmp(err, "not signing: DKIM2-Signature would be longer than 65536 octets") == 0);
        CHECK(m.n == 4);    /* nothing added */
        msg_free(&m);
        for (int k = 0; k < 100; k++) free(rc[k]);
    }
}

int main(void) {
    harness_init();
    test_predicate();
    test_verify();
    test_verify_recipients();
    test_sign();
    harness_done();
    if (g_fail) { printf("test_limits: %d failure(s)\n", g_fail); return 1; }
    printf("test_limits: all passed\n");
    return 0;
}
