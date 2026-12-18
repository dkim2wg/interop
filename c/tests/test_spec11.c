/* draft-ietf-dkim-dkim2-spec-11: every case in ../vectors/spec-11.json,
   then nistp384-sha384 (§3.4), localpass (§13.1) and the From rule (§11.2)
   on messages built in memory (spec_harness.h) and through the CLIs.
   Run from c/ (the paths below are relative to it). */
#include <stdio.h>
#include <string.h>
#include <strings.h>
#include <stdlib.h>
#include <ctype.h>
#include <time.h>
#include <sys/wait.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <openssl/core_names.h>
#include <cjson/cJSON.h>
#include "../dkim2_internal.h"
#include "../dkim2_sign.h"
#include "../dkim2_verify.h"
#include "../dkim2_header.h"
#include "../dkim2_dns.h"
#include "../dkim2_crypto.h"
#include "../dkim2_hash.h"
#include "../dkim2_message.h"
#include "../dkim2_dnsjson.h"
#include "../base64.h"

#define HARNESS_KEY_PATH "/tmp/dkim2_test_spec11.pem"
#include "spec_harness.h"

#define VECTORS  "../vectors/spec-11.json"
#define DNS_JSON "../dns.json"
#define P384_KEY "../keys/nistp384._domainkey.test1.dkim2.com.pem"
#define TMP_MSG  "/tmp/dkim2_test_spec11.eml"
#define TMP_OUT  "/tmp/dkim2_test_spec11.out"
#define TMP_ERR  "/tmp/dkim2_test_spec11.err"

static const char *result_name(dkim2_status_t st) {
    switch (st) {
    case DKIM2_OK:        return "pass";
    case DKIM2_FAIL:      return "fail";
    case DKIM2_PERMERROR: return "permerror";
    case DKIM2_TEMPERROR: return "temperror";
    case DKIM2_NONE:      return "none";
    case DKIM2_LOCALPASS: return "localpass";
    }
    return "?";
}

static char *slurp(const char *path) {
    FILE *f = fopen(path, "rb");
    if (!f) return NULL;
    char *buf = malloc(1 << 20);
    size_t n = buf ? fread(buf, 1, (1 << 20) - 1, f) : 0;
    fclose(f);
    if (buf) buf[n] = '\0';
    return buf;
}

/* ---- the shared vectors ---- */

static void test_vectors(void) {
    char err[256];
    if (dkim2_dns_json_load(DNS_JSON, err, sizeof err) < 0) {
        printf("FAIL: %s\n", err);
        g_fail++;
        return;
    }
    char *text = slurp(VECTORS);
    cJSON *root = text ? cJSON_Parse(text) : NULL;
    const cJSON *cases = root ? cJSON_GetObjectItemCaseSensitive(root, "cases") : NULL;
    const cJSON *c;
    int n = 0;
    CHECK(cJSON_IsArray(cases));
    cJSON_ArrayForEach(c, cases) {
        const char *name = cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(c, "name"));
        const char *file = cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(c, "file"));
        const char *want = cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(c, "result"));
        const char *detail = cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(c, "detail"));
        if (!name || !file || !want) {
            printf("FAIL: a case without name, file or result\n");
            g_fail++;
            continue;
        }
        char path[512];
        snprintf(path, sizeof path, "../vectors/%s", file);
        char *accept[17];
        int n_accept = 0;
        const cJSON *dom;
        cJSON_ArrayForEach(dom, cJSON_GetObjectItemCaseSensitive(c, "accept_localpass"))
            if (n_accept < 16 && cJSON_IsString(dom)) accept[n_accept++] = dom->valuestring;
        accept[n_accept] = NULL;
        for (int walk = 0; walk < 2; walk++) {
            dkim2_verify_opts_t opts = { .undo_walk = walk, .accept_localpass = accept };
            dkim2_verify_result_t r = dkim2_verify_message_opts(path, NULL, NULL, 1, &opts);
            const char *got = result_name(r.status);
            int ok = strcmp(got, want) == 0 && (!detail || strcmp(r.message, detail) == 0);
            if (!ok) {
                printf("FAIL: vector %s (%s walk): got %s \"%s\", want %s \"%s\"\n", name,
                       walk ? "undo" : "planned", got, r.message, want, detail ? detail : "");
                g_fail++;
            }
        }
        n++;
    }
    CHECK(n >= 9);
    printf("  spec-11 vectors: %d cases\n", n);
    cJSON_Delete(root);
    free(text);
    dkim2_dns_json_free();
}

/* ---- records served to the in-memory tests ---- */

static char g_p384_txt[512];        /* p384._domainkey.* */
static const char *g_sel_txt;       /* sel._domainkey.* when set */
static int g_policy;                /* _domainkey.*: 0 no record, 1 strict, 2 failure */

static int txt_hook(const char *qname, dkim2_txt_t *out) {
    const char *rec = NULL;
    if (strncmp(qname, "_domainkey.", 11) == 0) {
        if (g_policy == 2) return -1;
        if (g_policy == 0) return 0;
        rec = "v=DKIM1; f=strict";
    } else if (strncmp(qname, "p384._domainkey.", 16) == 0) {
        rec = g_p384_txt;
    } else if (g_sel_txt && strncmp(qname, "sel._domainkey.", 15) == 0) {
        rec = g_sel_txt;
    }
    if (!rec) return 1;
    return dkim2_txt_push(out, rec, strlen(rec)) < 0 ? -1 : 0;
}

static void p384_record(const unsigned char *p, size_t len) {
    char b[400];
    b64_encode(p, len, b, sizeof b);
    snprintf(g_p384_txt, sizeof g_p384_txt, "v=DKIM1; k=nistp384; p=%s", b);
}

/* The key the record in g_p384_txt gives: its error text, or "ok". */
static const char *p384_lookup(void) {
    dkim2_status_t st = DKIM2_OK;
    const char *why = NULL;
    dkim2_pubkey_t *k = dkim2_dns_getkey("p384", "example.com", &st, &why);
    int ok = k && st == DKIM2_OK && strcmp(k->alg, "nistp384") == 0;
    dkim2_pubkey_free(k);
    if (ok) return "ok";
    return st == DKIM2_PERMERROR && why ? why : "?";
}

/* ---- §3.4 ---- */

static void test_p384(void) {
    EVP_PKEY *priv = dkim2_load_privkey(P384_KEY);
    CHECK(priv != NULL);
    if (!priv) return;
    CHECK(dkim2_pkey_is_p384(priv));
    CHECK(!dkim2_pkey_is_p384(g_priv));

    unsigned char pt[133];
    size_t ptlen = 0;
    CHECK(EVP_PKEY_get_octet_string_param(priv, OSSL_PKEY_PARAM_PUB_KEY, pt, sizeof pt, &ptlen) == 1);
    CHECK(ptlen == 97 && pt[0] == 0x04);

    /* the signature value: 96 octets, r||s */
    const unsigned char data[] = "the signing input";
    char *sig = dkim2_sign(priv, "nistp384-sha384", data, sizeof data - 1);
    CHECK(sig != NULL);
    unsigned char raw[200];
    CHECK(sig && b64_decode(sig, raw, sizeof raw) == 96);
    CHECK(dkim2_sign(g_priv, "nistp384-sha384", data, sizeof data - 1) == NULL);

    p384_record(pt, 97);
    CHECK(strcmp(p384_lookup(), "ok") == 0);
    {
        dkim2_status_t st;
        const char *why;
        dkim2_pubkey_t *k = dkim2_dns_getkey("p384", "example.com", &st, &why);
        CHECK(k != NULL);
        if (k && sig) {
            CHECK(dkim2_verify(k->pkey, "nistp384-sha384", data, sizeof data - 1, sig) == 0);
            CHECK(dkim2_verify(k->pkey, "nistp384-sha384", data, sizeof data - 2, sig) != 0);
            /* 95 and 97 octets, and the ASN.1 DER form */
            char b[400];
            b64_encode(raw, 95, b, sizeof b);
            CHECK(dkim2_verify(k->pkey, "nistp384-sha384", data, sizeof data - 1, b) != 0);
            raw[96] = 0;
            b64_encode(raw, 97, b, sizeof b);
            CHECK(dkim2_verify(k->pkey, "nistp384-sha384", data, sizeof data - 1, b) != 0);
            unsigned char der[200];
            size_t derlen = sizeof der;
            EVP_MD_CTX *mctx = EVP_MD_CTX_new();
            CHECK(EVP_DigestSignInit(mctx, NULL, EVP_sha384(), NULL, priv) == 1);
            CHECK(EVP_DigestSign(mctx, der, &derlen, data, sizeof data - 1) == 1);
            EVP_MD_CTX_free(mctx);
            b64_encode(der, derlen, b, sizeof b);
            CHECK(dkim2_verify(k->pkey, "nistp384-sha384", data, sizeof data - 1, b) != 0);
            /* an Ed25519 key never verifies it */
            CHECK(dkim2_verify(g_priv, "nistp384-sha384", data, sizeof data - 1, sig) != 0);
        }
        dkim2_pubkey_free(k);
    }
    free(sig);

    /* p= that is base64 but not the 97-octet point on the curve */
    unsigned char bad[200];
    p384_record(pt, 96);
    CHECK(strcmp(p384_lookup(), DKIM2_KEYERR_MALFORMED) == 0);
    memcpy(bad, pt, 97);
    bad[97] = 0;
    p384_record(bad, 98);
    CHECK(strcmp(p384_lookup(), DKIM2_KEYERR_MALFORMED) == 0);
    bad[0] = (pt[96] & 1) ? 0x03 : 0x02;            /* compressed */
    p384_record(bad, 49);
    CHECK(strcmp(p384_lookup(), DKIM2_KEYERR_MALFORMED) == 0);
    memcpy(bad, pt, 97);
    bad[96] ^= 1;                                   /* off the curve */
    p384_record(bad, 97);
    CHECK(strcmp(p384_lookup(), DKIM2_KEYERR_MALFORMED) == 0);
    memcpy(bad, pt, 97);
    bad[0] = 0x00;
    p384_record(bad, 97);
    CHECK(strcmp(p384_lookup(), DKIM2_KEYERR_MALFORMED) == 0);
    memset(bad, 0, 97);
    p384_record(bad, 97);
    CHECK(strcmp(p384_lookup(), DKIM2_KEYERR_MALFORMED) == 0);
    {
        unsigned char *spki = NULL;
        int sl = i2d_PUBKEY(priv, &spki);
        CHECK(sl > 97 && sl < 200);
        if (sl > 0 && sl < 200) {
            p384_record(spki, (size_t)sl);
            CHECK(strcmp(p384_lookup(), DKIM2_KEYERR_MALFORMED) == 0);
        }
        OPENSSL_free(spki);
    }
    EVP_PKEY_free(priv);
    p384_record(pt, 97);
}

/* dkim2_do_sign over m, as lib_sign, with the MAIL FROM, key, algorithm
   (NULL: from the key) and accept_localpass list given. */
static int sign11(msg_t *m, const char *d, const char *mf, const char *sel, const char *key,
                  const char *alg, char **accept, char *err, size_t errsz) {
    dkim2_ctx_t ctx;
    memset(&ctx, 0, sizeof ctx);
    ctx.headers = m->h;
    ctx.n_headers = m->n;
    ctx.body = m->body;
    ctx.body_len = strlen(m->body);
    dkim2_body_hash_raw_alg(m->body, ctx.body_len, 0, ctx.body_digests.d[0]);
    dkim2_body_hash_raw_alg(m->body, ctx.body_len, 1, ctx.body_digests.d[1]);
    ctx.mail_from = (char *)mf;
    ctx.rcpt_to = (char *[]){ "<r@dest.example>", NULL };
    dkim2_ctx_collect(&ctx);
    dkim2_sign_config_t cfg = {
        .domain = (char *)d, .selector = (char *)sel, .privkey_path = (char *)key,
        .alg = (char *)alg, .accept_localpass = accept,
    };
    char *mi = NULL, *sig = NULL;
    int rc = dkim2_do_sign(&ctx, &cfg, &mi, &sig);
    snprintf(err, errsz, "%s", rc ? ctx.errmsg : "");
    dkim2_mi_free(ctx.mi_list);
    dkim2_sig_free(ctx.sig_list);
    dkim2_badfield_free(ctx.bad_list);
    if (rc == 0) {
        if (mi) msg_add_top(m, "Message-Instance", mi);
        msg_add_top(m, "DKIM2-Signature", sig);
    }
    free(mi);
    free(sig);
    return rc;
}

static void test_p384_messages(void) {
    msg_t m;
    char err[512];

    /* a P-384 key signs nistp384-sha384 without being told to */
    msg_init(&m, "a@example.com", "test", "Hello\r\n");
    CHECK(sign11(&m, "example.com", "<a@example.com>", "p384", P384_KEY, NULL, NULL, err, sizeof err) == 0);
    CHECK(strstr(m.h[0], "s=p384:nistp384-sha384:") != NULL);
    CHECK_PASS(verify(&m));

    /* a signature value that is not 96 octets */
    {
        msg_t bad;
        msg_copy(&bad, &m);
        char *v = strstr(bad.h[0], ":nistp384-sha384:");
        CHECK(v != NULL);
        if (v) {
            v += strlen(":nistp384-sha384:");
            CHECK(strlen(v) >= 128 + 3);
            memset(v, 'A', 124);
            snprintf(v + 124, 4, ";\r\n");
            CHECK_MSG(verify(&bad), "FAIL: DKIM2-Signature i=1 selector p384 incorrect signature");
        }
        msg_free(&bad);
    }

    /* the key record's type and the algorithm differ, either way round */
    char keep[sizeof g_p384_txt];
    snprintf(keep, sizeof keep, "%s", g_p384_txt);
    snprintf(g_p384_txt, sizeof g_p384_txt, "%s", g_dns_txt);
    CHECK_MSG(verify(&m), "PERMERROR: DKIM2-Signature i=1 public key p384 algorithm mismatch");
    snprintf(g_p384_txt, sizeof g_p384_txt, "%s", keep);
    msg_free(&m);

    msg_init(&m, "a@example.com", "test", "Hello\r\n");
    add_mi(&m, NULL);
    add_sig(&m, 1, 1, "example.com", "<a@example.com>", "<r@dest.example>", NULL);
    CHECK_PASS(verify(&m));
    g_sel_txt = g_p384_txt;
    CHECK_MSG(verify(&m), "PERMERROR: DKIM2-Signature i=1 public key sel algorithm mismatch");
    g_sel_txt = NULL;
    msg_free(&m);
}

/* ---- §13.1 ---- */

/* Verify with both walks, as verify_mode, with an accept_localpass list
   and the accept-any flag. */
static dkim2_verify_result_t verify11_any(const msg_t *m, int outbound, char **accept, int any) {
    dkim2_verify_result_t res[2];
    for (int walk = 0; walk < 2; walk++) {
        dkim2_ctx_t ctx;
        memset(&ctx, 0, sizeof ctx);
        ctx.headers = (char **)m->h;
        ctx.n_headers = m->n;
        ctx.body = (char *)m->body;
        ctx.body_len = strlen(m->body);
        ctx.outbound = outbound;
        ctx.undo_walk = walk;
        ctx.accept_localpass = accept;
        ctx.accept_any_localpass = any;
        dkim2_ctx_collect(&ctx);
        dkim2_do_verify(&ctx, &res[walk]);
        dkim2_mi_free(ctx.mi_list);
        dkim2_sig_free(ctx.sig_list);
        dkim2_badfield_free(ctx.bad_list);
    }
    CHECK(res[0].status == res[1].status && strcmp(res[0].message, res[1].message) == 0);
    return res[0];
}

static dkim2_verify_result_t verify11(const msg_t *m, int outbound, char **accept) {
    return verify11_any(m, outbound, accept, 0);
}

/* i=1 by example.com over m=1, then m=2 with this Recipe and a new body,
   signed i=2 by example.org. */
static void two_hops(msg_t *m, const char *recipe) {
    base_signed(m, "a@example.com");
    snprintf(m->body, sizeof m->body, "Something else\r\n");
    add_mi(m, recipe);
    add_sig(m, 2, 2, "example.org", "<list-bounces@lists.example.org>", "<r@dest.example>", NULL);
}

#define LIST_MF "<list-bounces@lists.example.org>"
#define NULL_M2 "Message-Instance m=2 has a null recipe"
#define NULL_M3 "Message-Instance m=3 has a null recipe"

/* The §14.2 PERMERROR for a Null Recipe at m, set by a domain not listed. */
#define CHECK_REFUSED(res, msg, m_, dom) do { \
    dkim2_verify_result_t r_ = (res); \
    CHECK(r_.status == DKIM2_PERMERROR); \
    CHECK_MSG(r_, "PERMERROR: " msg); \
    CHECK(r_.fully_verified == 0); \
    CHECK(r_.null_refused_m == (m_)); \
    CHECK(strcmp(r_.null_refused_domain, (dom)) == 0); } while (0)
#define CHECK_LOCALPASS(res, msg) do { \
    dkim2_verify_result_t r_ = (res); \
    CHECK(r_.status == DKIM2_LOCALPASS); \
    CHECK_MSG(r_, msg); \
    CHECK(r_.fully_verified == 0); \
    CHECK(r_.null_refused_m == 0 && r_.null_refused_domain[0] == '\0'); } while (0)

static void test_localpass(void) {
    msg_t m;
    char err[512];

    /* the list: exact, any case, one trailing dot; no subdomain or parent */
    two_hops(&m, "{\"b\":null}");
    CHECK_REFUSED(verify11(&m, 0, NULL), NULL_M2, 2, "example.org");
    CHECK_REFUSED(verify11(&m, 0, (char *[]){ NULL }), NULL_M2, 2, "example.org");
    CHECK_REFUSED(verify11(&m, 0, (char *[]){ "other.example", NULL }), NULL_M2, 2, "example.org");
    CHECK_REFUSED(verify11(&m, 0, (char *[]){ "org", NULL }), NULL_M2, 2, "example.org");
    CHECK_REFUSED(verify11(&m, 0, (char *[]){ "lists.example.org", "example.org..", NULL }),
                  NULL_M2, 2, "example.org");
    CHECK_LOCALPASS(verify11(&m, 0, (char *[]){ "other.example", "EXAMPLE.org.", NULL }), NULL_M2);
    CHECK_LOCALPASS(verify11_any(&m, 0, NULL, 1), NULL_M2);

    /* the next signer signs over it only when the domain is listed */
    {
        msg_t s;
        msg_copy(&s, &m);
        CHECK(sign11(&s, "dest.example", "<x@dest.example>", "sel", KEY_PATH, NULL, NULL, err, sizeof err) != 0);
        CHECK(strcmp(err, "not signing: upstream DKIM2 chain result=permerror (PERMERROR: " NULL_M2
                          "), set by example.org") == 0);
        CHECK(sign11(&s, "dest.example", "<x@dest.example>", "sel", KEY_PATH, NULL,
                     (char *[]){ "example.com", NULL }, err, sizeof err) != 0);
        CHECK(sign11(&s, "dest.example", "<x@dest.example>", "sel", KEY_PATH, NULL,
                     (char *[]){ "example.org", NULL }, err, sizeof err) == 0);
        CHECK_LOCALPASS(verify11(&s, 0, (char *[]){ "example.org", NULL }), NULL_M2);
        CHECK_REFUSED(verify11(&s, 0, (char *[]){ "dest.example", NULL }), NULL_M2, 2, "example.org");
        msg_free(&s);
    }

    /* a signature that does not verify is that fault, listed or not */
    {
        msg_t bad;
        msg_copy(&bad, &m);
        add_mi(&bad, NULL);
        add_sig(&bad, 3, 3, "dest.example", "<x@dest.example>", "<y@final.example>", NULL);
        msg_set(&bad, "Subject", "changed after signing");
        CHECK_MSG(verify11(&bad, 0, NULL), "FAIL: Message-Instance m=3 header hash sha256 mismatch");
        CHECK_MSG(verify11_any(&bad, 0, NULL, 1), "FAIL: Message-Instance m=3 header hash sha256 mismatch");
        msg_free(&bad);
    }
    msg_free(&m);

    /* two nulls set by two domains */
    two_hops(&m, "{\"b\":null}");
    snprintf(m.body, sizeof m.body, "Third body\r\n");
    add_mi(&m, "{\"b\":null}");
    add_sig(&m, 3, 3, "dest.example", "<x@dest.example>", "<y@final.example>", NULL);
    CHECK_LOCALPASS(verify11(&m, 0, (char *[]){ "dest.example", "example.org", NULL }), NULL_M2);
    CHECK_REFUSED(verify11(&m, 0, (char *[]){ "example.org", NULL }), NULL_M3, 3, "dest.example");
    CHECK_REFUSED(verify11(&m, 0, (char *[]){ "dest.example", NULL }), NULL_M2, 2, "example.org");
    CHECK_REFUSED(verify11(&m, 0, NULL), NULL_M2, 2, "example.org");
    CHECK_LOCALPASS(verify11_any(&m, 0, NULL, 1), NULL_M2);
    msg_free(&m);

    /* one signature over m=2 and m=3: the null at m=2 is that signature's */
    base_signed(&m, "a@example.com");
    snprintf(m.body, sizeof m.body, "Something else\r\n");
    add_mi(&m, "{\"b\":null}");
    msg_set(&m, "Subject", "changed");
    add_mi(&m, "{\"h\":{\"subject\":[{\"d\":[\"test\"]}]}}");
    add_sig(&m, 2, 3, "example.org", "<list-bounces@lists.example.org>", "<r@dest.example>", NULL);
    CHECK_REFUSED(verify11(&m, 0, (char *[]){ "example.com", NULL }), NULL_M2, 2, "example.org");
    CHECK_LOCALPASS(verify11(&m, 0, (char *[]){ "example.org", NULL }), NULL_M2);
    msg_free(&m);

    /* a header history that does not check below the null is that fault */
    base_signed(&m, "a@example.com");
    msg_set(&m, "Subject", "forged");
    snprintf(m.body, sizeof m.body, "Something else\r\n");
    add_mi(&m, "{\"b\":null}");
    add_sig(&m, 2, 2, "example.org", "<list-bounces@lists.example.org>", "<r@dest.example>", NULL);
    CHECK_MSG(verify11(&m, 0, NULL), "FAIL: Message-Instance m=1 header hash sha256 mismatch");
    CHECK_MSG(verify11(&m, 0, (char *[]){ "example.org", NULL }),
              "FAIL: Message-Instance m=1 header hash sha256 mismatch");
    msg_free(&m);

    /* a null above every signature is the signer's own */
    base_signed(&m, "a@example.com");
    snprintf(m.body, sizeof m.body, "Something else\r\n");
    add_mi(&m, "{\"b\":null}");
    CHECK_PASS(verify11(&m, 1, NULL));
    CHECK(sign11(&m, "example.org", LIST_MF, "sel", KEY_PATH, NULL, NULL, err, sizeof err) == 0);
    msg_free(&m);
}

/* ---- §11.2 ---- */

#define FOOTER_RECIPE "\"b\":[{\"c\":[1,2]}]"
#define UNCHANGED_M2  "Message-Instance m=2 From header field is unchanged"

/* base_signed (From a@example.com, rt= the list), then a footer on the body. */
static void footer_base(msg_t *m) {
    base_signed(m, "a@example.com");
    snprintf(m->body, sizeof m->body, "Hello\r\nworld\r\nfooter\r\n");
}

static void sig2(msg_t *m, int mi_m, const char *d) {
    add_sig(m, 2, mi_m, d, LIST_MF, "<r@dest.example>", NULL);
}

static void test_from_rule_verifier(void) {
    msg_t m;

    footer_base(&m);
    add_mi(&m, "{" FOOTER_RECIPE "}");
    sig2(&m, 2, "example.org");
    CHECK_MSG(verify(&m), "PERMERROR: " UNCHANGED_M2);
    msg_free(&m);

    /* From changed in the same instance */
    footer_base(&m);
    msg_set(&m, "From", "list@lists.example.org");
    add_mi(&m, "{" FOOTER_RECIPE ",\"h\":{\"from\":[{\"d\":[\"a@example.com\"]}]}}");
    sig2(&m, 2, "example.org");
    CHECK_PASS(verify(&m));
    msg_free(&m);

    /* From changed in a later instance under the same signature */
    footer_base(&m);
    add_mi(&m, "{" FOOTER_RECIPE "}");
    msg_set(&m, "From", "list@lists.example.org");
    add_mi(&m, "{\"h\":{\"from\":[{\"d\":[\"a@example.com\"]}]}}");
    sig2(&m, 3, "example.org");
    CHECK_MSG(verify(&m), "PERMERROR: " UNCHANGED_M2);
    msg_free(&m);

    /* a Null Recipe, and a header-only change, keep From */
    footer_base(&m);
    add_mi(&m, "{\"b\":null}");
    sig2(&m, 2, "example.org");
    CHECK(verify11(&m, 0, (char *[]){ "example.org", NULL }).status == DKIM2_LOCALPASS);
    msg_free(&m);
    base_signed(&m, "a@example.com");
    msg_set(&m, "Subject", "changed");
    add_mi(&m, "{\"h\":{\"subject\":[{\"d\":[\"test\"]}]}}");
    sig2(&m, 2, "example.org");
    CHECK_PASS(verify(&m));
    msg_free(&m);

    /* m=1 is exempt */
    msg_init(&m, "a@example.com", "test", "Hello\r\n");
    add_mi(&m, "{\"b\":[{\"c\":[1,1]}]}");
    add_sig(&m, 1, 1, "example.com", "<a@example.com>", "<list@lists.example.org>", NULL);
    CHECK_PASS(verify(&m));
    msg_free(&m);

    /* a From that is not Authentic is reported before a From left unchanged */
    base_signed(&m, "a@example.com");
    msg_set(&m, "From", "x@elsewhere.example");
    add_mi(&m, "{\"h\":{\"from\":[{\"d\":[\"a@example.com\"]}]}}");
    snprintf(m.body, sizeof m.body, "Hello\r\nworld\r\nfooter\r\n");
    add_mi(&m, "{" FOOTER_RECIPE "}");
    sig2(&m, 3, "example.org");
    CHECK_MSG(verify(&m), "FAIL: DKIM2-Signature i=2 matching From is not authentic");
    msg_free(&m);

    /* the hop is below the From domain: the Domain Policy Record decides */
    for (int policy = 0; policy < 3; policy++) {
        msg_init(&m, "a@example.com", "test", "Hello\r\nworld\r\n");
        add_mi(&m, NULL);
        add_sig(&m, 1, 1, "example.com", "<a@example.com>", "<list@sub.example.com>", NULL);
        snprintf(m.body, sizeof m.body, "Hello\r\nworld\r\nfooter\r\n");
        add_mi(&m, "{" FOOTER_RECIPE "}");
        add_sig(&m, 2, 2, "sub.example.com", "<bounce@sub.example.com>", "<r@dest.example>", NULL);
        g_policy = policy;
        dkim2_verify_result_t r = verify(&m);
        g_policy = 0;
        if (policy == 0) CHECK_PASS(r);
        if (policy == 1) CHECK_MSG(r, "PERMERROR: " UNCHANGED_M2);
        if (policy == 2) {
            CHECK(r.status == DKIM2_TEMPERROR);
            CHECK_MSG(r, "TEMPERROR: DKIM2-Signature i=2 policy for example.com unavailable");
        }
        msg_free(&m);
    }
}

static void test_from_rule_signer(void) {
    msg_t m;
    char err[512];

    /* an unsigned m=2 that changes the body and keeps another domain's From */
    footer_base(&m);
    add_mi(&m, "{" FOOTER_RECIPE "}");
    CHECK(sign11(&m, "example.org", LIST_MF, "sel", KEY_PATH, NULL, NULL, err, sizeof err) != 0);
    CHECK(strcmp(err, "not signing: " UNCHANGED_M2) == 0);
    msg_free(&m);

    /* the From domain itself may */
    msg_init(&m, "a@example.com", "test", "Hello\r\nworld\r\n");
    add_mi(&m, NULL);
    add_sig(&m, 1, 1, "example.com", "<a@example.com>", "<list@lists.example.com>", NULL);
    snprintf(m.body, sizeof m.body, "Hello\r\nworld\r\nfooter\r\n");
    add_mi(&m, "{" FOOTER_RECIPE "}");
    CHECK(sign11(&m, "example.com", "<bounce@lists.example.com>", "sel", KEY_PATH, NULL, NULL,
                 err, sizeof err) == 0);
    CHECK_PASS(verify(&m));
    msg_free(&m);

    /* with the From Recipe in the same instance */
    footer_base(&m);
    msg_set(&m, "From", "list@lists.example.org");
    add_mi(&m, "{" FOOTER_RECIPE ",\"h\":{\"from\":[{\"d\":[\"a@example.com\"]}]}}");
    CHECK(sign11(&m, "example.org", LIST_MF, "sel", KEY_PATH, NULL, NULL, err, sizeof err) == 0);
    CHECK_PASS(verify(&m));
    msg_free(&m);

    /* From changed by a later unsigned instance */
    footer_base(&m);
    add_mi(&m, "{" FOOTER_RECIPE "}");
    msg_set(&m, "From", "list@lists.example.org");
    add_mi(&m, "{\"h\":{\"from\":[{\"d\":[\"a@example.com\"]}]}}");
    CHECK(sign11(&m, "example.org", LIST_MF, "sel", KEY_PATH, NULL, NULL, err, sizeof err) != 0);
    CHECK(strcmp(err, "not signing: " UNCHANGED_M2) == 0);
    msg_free(&m);

    /* a Null Recipe keeps From */
    footer_base(&m);
    add_mi(&m, "{\"b\":null}");
    CHECK(sign11(&m, "example.org", LIST_MF, "sel", KEY_PATH, NULL, NULL, err, sizeof err) == 0);
    msg_free(&m);
}

/* ---- the CLIs ---- */

static int run(const char *cmd) {
    int st = system(cmd);
    return WIFEXITED(st) ? WEXITSTATUS(st) : -1;
}

static int file_has(const char *path, const char *want) {
    char *text = slurp(path);
    int has = text && strstr(text, want) != NULL;
    free(text);
    return has;
}

static int file_is(const char *path, const char *want) {
    char *text = slurp(path);
    int is = text && strcmp(text, want) == 0;
    free(text);
    return is;
}

static void test_cli(void) {
    const char *verify_cli = "./dkim2verify ../vectors/spec-11/localpass.eml --dns-json " DNS_JSON
                             " --ignore-timestamps";
    char cmd[1024];
    snprintf(cmd, sizeof cmd, "%s 2> " TMP_ERR, verify_cli);
    CHECK(run(cmd) == 1);
    CHECK(file_is(TMP_ERR, "PERMERROR: " NULL_M2 "\n"));
    snprintf(cmd, sizeof cmd, "%s --accept-localpass test1.dkim2.com 2> " TMP_ERR, verify_cli);
    CHECK(run(cmd) == 1);
    CHECK(file_is(TMP_ERR, "PERMERROR: " NULL_M2 "\n"));
    snprintf(cmd, sizeof cmd, "%s --accept-localpass test1.dkim2.com"
             " --accept-localpass Test2.DKIM2.com. 2> " TMP_ERR, verify_cli);
    CHECK(run(cmd) == 0);
    CHECK(file_is(TMP_ERR, ""));
    snprintf(cmd, sizeof cmd, "%s --accept-localpass test2.dkim2.com -v 2> " TMP_ERR, verify_cli);
    CHECK(run(cmd) == 0);
    CHECK(file_is(TMP_ERR, "LOCALPASS: " NULL_M2 "\n"));

    const char *sign_cli = "./dkim2sign ../vectors/spec-11/localpass.eml -s sel1 -d test3.dkim2.com"
                           " -k ../keys/sel1._domainkey.test3.dkim2.com.pem"
                           " --mailfrom '<u@test3.dkim2.com>' --rcptto '<x@example.net>'"
                           " --dns-json " DNS_JSON " --ignore-timestamps";
    snprintf(cmd, sizeof cmd, "%s > " TMP_OUT " 2> " TMP_ERR, sign_cli);
    CHECK(run(cmd) == 1);
    CHECK(file_has(TMP_ERR, "not signing: upstream DKIM2 chain result=permerror (PERMERROR: " NULL_M2
                            "), set by test2.dkim2.com\n"));
    snprintf(cmd, sizeof cmd, "%s --accept-localpass test2.dkim2.com > " TMP_OUT " 2> " TMP_ERR,
             sign_cli);
    CHECK(run(cmd) == 0);
    CHECK(run("./dkim2verify " TMP_OUT " --dns-json " DNS_JSON " --ignore-timestamps"
              " --accept-localpass test2.dkim2.com 2> " TMP_ERR) == 0);
    CHECK(run("./dkim2verify " TMP_OUT " --dns-json " DNS_JSON " --ignore-timestamps"
              " --accept-localpass test3.dkim2.com 2> " TMP_ERR) == 1);

    /* a P-384 key file signs nistp384-sha384 */
    FILE *f = fopen(TMP_MSG, "w");
    CHECK(f != NULL);
    if (f) {
        fputs("From: a@test1.dkim2.com\r\nTo: b@example.net\r\nSubject: p384\r\n\r\nHello\r\n", f);
        fclose(f);
        CHECK(run("./dkim2sign " TMP_MSG " -s nistp384 -d test1.dkim2.com -k " P384_KEY
                  " --mailfrom '<a@test1.dkim2.com>' --rcptto '<b@example.net>' > " TMP_OUT) == 0);
        CHECK(file_has(TMP_OUT, "s=nistp384:nistp384-sha384:"));
        CHECK(run("./dkim2verify " TMP_OUT " --dns-json " DNS_JSON " 2> " TMP_ERR) == 0);
    }
    remove(TMP_MSG);
    remove(TMP_OUT);
    remove(TMP_ERR);
}

int main(void) {
    test_vectors();

    harness_init();
    dkim2_dns_txt_hook = txt_hook;
    test_p384();
    test_p384_messages();
    test_localpass();
    test_from_rule_verifier();
    test_from_rule_signer();
    dkim2_dns_txt_hook = NULL;
    harness_done();

    test_cli();

    if (g_fail) { printf("test_spec11: %d failure(s)\n", g_fail); return 1; }
    printf("test_spec11: all passed\n");
    return 0;
}
