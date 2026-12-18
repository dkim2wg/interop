#include "dkim2_verify.h"
#include "dkim2_hash.h"
#include "dkim2_header.h"
#include "dkim2_crypto.h"
#include "dkim2_dns.h"
#include "dkim2_recipe.h"
#include "dkim2_plan.h"
#include "dkim2_prefetch.h"
#include "dkim2_domain.h"
#include "base64.h"
#include <strings.h>
#include <time.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <ctype.h>
#include <openssl/evp.h>
#include <cjson/cJSON.h>

#define SETSTATUS(s, fmt, ...) do { \
    result->status = (s); \
    snprintf(result->message, sizeof result->message, fmt, ##__VA_ARGS__); \
    return; } while(0)

/* -11 §12.8 canonicalization — same as in dkim2_sign.c.
   Forward-declare to avoid duplicating code; share via static inline or header.
   Here we duplicate for self-containment. */
static char *canon_for_sig(const char *hdr) {
    size_t len = strlen(hdr);
    char *out = malloc(len + 4);
    if (!out) return NULL;
    char *p = out;
    const char *h = hdr;
    const char *colon = strchr(h, ':');
    if (!colon) { free(out); return NULL; }
    for (; h < colon; h++) *p++ = (char)tolower((unsigned char)*h);
    *p++ = ':'; h++;
    while (*h) {
        if (h[0] == '\r' && h[1] == '\n') {
            h += 2;
            while (*h == ' ' || *h == '\t') h++;
            continue;
        }
        if (*h == ' ' || *h == '\t') { h++; continue; }
        *p++ = *h++;
    }
    if (p > out && p[-1] == '\n') {
        if (p > out + 1 && p[-2] == '\r') { /* ok */ }
        else { p[-1] = '\r'; *p++ = '\n'; }
    } else {
        *p++ = '\r'; *p++ = '\n';
    }
    *p = '\0';
    return out;
}


/* Strip optional RFC5321 angle brackets into out (NUL-terminated). */
static void unbracket(const char *s, char *out, size_t outsz) {
    if (*s == '<') s++;
    size_t n = strlen(s);
    if (n > 0 && s[n - 1] == '>') n--;
    if (n >= outsz) n = outsz - 1;
    memcpy(out, s, n);
    out[n] = '\0';
}

/* -11 §14.4 envelope comparison: local-part case-sensitive, domain
   case-insensitive, angle brackets ignored; two null senders (<>) are equal. */
static int env_addr_eq(const char *a, const char *b) {
    char ab[512], bb[512];
    unbracket(a, ab, sizeof ab);
    unbracket(b, bb, sizeof bb);
    if (ab[0] == '\0' && bb[0] == '\0') return 1; /* both null sender */
    const char *aat = strrchr(ab, '@');
    const char *bat = strrchr(bb, '@');
    if (!aat || !bat) return strcasecmp(ab, bb) == 0;
    size_t al = (size_t)(aat - ab), bl = (size_t)(bat - bb);
    if (al != bl || strncmp(ab, bb, al) != 0) return 0; /* local-part: exact */
    return strcasecmp(aat + 1, bat + 1) == 0;           /* domain: case-insensitive */
}

/* d is in list (NULL-terminated, or NULL): an exact match, ignoring ASCII
   case and one trailing dot. */
static int domain_listed(const char *d, char **list) {
    size_t dl = strlen(d);
    if (dl && d[dl - 1] == '.') dl--;
    for (char **p = list; p && *p; p++) {
        size_t pl = strlen(*p);
        if (pl && (*p)[pl - 1] == '.') pl--;
        if (pl == dl && strncasecmp(*p, d, dl) == 0) return 1;
    }
    return 0;
}

static int is_null_path(const char *path) { return path && strcmp(path, "<>") == 0; }

/* Some rt= address of p whose (A-label) domain relaxed-matches p2 as
   Parameter1 (-11 §7.2: a domain literal never matches). */
static int rt_matches(const dkim2_sig_t *p, const char *p2) {
    for (int j = 0; p->rt && p->rt[j]; j++) {
        char rd[512];
        if (dkim2_addr_alabel(p->rt[j], rd, sizeof rd, NULL) == 0 && dkim2_relaxed_match(rd, p2))
            return 1;
    }
    return 0;
}

/* Some rt= address of p whose domain is relaxed-matched by p1 (Parameter1). */
static int matches_rt(const char *p1, const dkim2_sig_t *p) {
    for (int j = 0; p->rt && p->rt[j]; j++) {
        char rd[512];
        if (dkim2_addr_alabel(p->rt[j], rd, sizeof rd, NULL) == 0 && dkim2_relaxed_match(p1, rd))
            return 1;
    }
    return 0;
}

/* -11 Chain of Custody (§7.1 items 1 and 2, §14.4; contract C4) over the
   signatures in ascending i= order. 0, or -1 with the error in msg: FAIL
   (-11 §14.4, contract D5), but PERMERROR for a missing mf=.
   Every signature after the first is checked against the one before it:
   after an nd= hop its d= must be that nd=; an nd= hop, or a null mf=, needs
   an rt= domain of the previous hop that relaxed-matches its d= (rt= is
   Parameter1); otherwise its mf= domain must relaxed-match an rt= domain of
   the previous hop (mf= is Parameter1). Then every signature with a
   non-null mf= (and so no nd=) needs its mf= domain to relaxed-match its d=.
   mf=/rt= domains are compared as A-labels (§18). */
static int check_custody(dkim2_sig_t **sig_arr, int n_sigs, char *msg, size_t msgsz);

/* ---- From Authentic (-11 §11, §14.8; contract C5) ---- */

/* The values of a message's From fields, bottom-up (v[0] is the last From
   field, as header Recipes number them). */
typedef struct { char **v; int n; } fromlist_t;

static void fromlist_free(fromlist_t *f) {
    for (int i = 0; i < f->n; i++) free(f->v[i]);
    free(f->v);
    f->v = NULL;
    f->n = 0;
}

static int fromlist_push(fromlist_t *f, const char *s, size_t len) {
    char **nv = realloc(f->v, (size_t)(f->n + 1) * sizeof *nv);
    if (!nv) return -1;
    f->v = nv;
    if (!(f->v[f->n] = malloc(len + 1))) return -1;
    memcpy(f->v[f->n], s, len);
    f->v[f->n][len] = '\0';
    f->n++;
    return 0;
}

static int fromlist_of(char **hdrs, int n, fromlist_t *out) {
    out->v = NULL;
    out->n = 0;
    for (int i = n - 1; i >= 0; i--) {
        if (!hdrs[i] || strncasecmp(hdrs[i], "from", 4) != 0) continue;
        const char *v = hdrs[i] + 4;
        while (*v == ' ' || *v == '\t') v++;
        if (*v != ':') continue;
        v++;
        size_t len = strlen(v);
        while (len && (v[len - 1] == '\r' || v[len - 1] == '\n')) len--;
        if (fromlist_push(out, v, len) < 0) { fromlist_free(out); return -1; }
    }
    return 0;
}

/* The Domain Policy Records looked up in one verification (contract E3.2:
   one lookup per distinct From domain, made only when needed). A pair is
   one signature, so there are never more distinct domains than signatures. */
typedef struct {
    struct { char dom[512]; dkim2_policy_t pol; } e[DKIM2_MAX_CHAIN_LENGTH];
    int n;
} dpr_cache_t;

static dkim2_policy_t dpr_get(dpr_cache_t *c, const char *dom) {
    for (int i = 0; i < c->n; i++)
        if (strcmp(c->e[i].dom, dom) == 0) return c->e[i].pol;
    dkim2_policy_t pol = dkim2_dns_get_policy(dom);
    if (c->n < DKIM2_MAX_CHAIN_LENGTH) {
        snprintf(c->e[c->n].dom, sizeof c->e[c->n].dom, "%s", dom);
        c->e[c->n++].pol = pol;
    }
    return pol;
}

/* -11 §14.8 for one (signature d=, From fields) pair, contract E3.1: the
   first failing step, with the From domain in dom (A-label, lowercased, no
   trailing dot) when there is one. The policy is looked up (through cache)
   only when the downward match fails and the upward one holds. */
enum { FP_OK = 0, FP_MULTI, FP_LITERAL, FP_NOT_AUTH, FP_TEMP, FP_MULTIPLE, FP_STRICT };

static int from_pair(const fromlist_t *f, const char *d, dpr_cache_t *cache,
                     char *dom, size_t domsz) {
    dom[0] = '\0';
    int cls = f->n > 1 ? DKIM2_FROM_MULTI
            : f->n == 0 ? DKIM2_FROM_NOT_MAILBOX
            : dkim2_from_classify(f->v[0], dom, domsz);
    if (cls == DKIM2_FROM_MULTI) return FP_MULTI;
    if (cls == DKIM2_FROM_LITERAL) return FP_LITERAL;
    if (cls != DKIM2_FROM_OK || !d) return FP_NOT_AUTH;
    if (dkim2_relaxed_match(dom, d)) return FP_OK;          /* 3. downward */
    if (!dkim2_relaxed_match(d, dom)) return FP_NOT_AUTH;   /* 4. upward */
    switch (dpr_get(cache, dom)) {                          /* 5. the DPR */
    case DKIM2_POLICY_TEMP:     return FP_TEMP;
    case DKIM2_POLICY_MULTIPLE: return FP_MULTIPLE;
    case DKIM2_POLICY_STRICT:   return FP_STRICT;
    case DKIM2_POLICY_OPEN:     break;
    }
    return FP_OK;
}

/* from_pair's verdict for signature s as its §14.8 string: 0, or -1 with
   the error in msg. */
static int from_pair_error(const fromlist_t *f, const dkim2_sig_t *s, dpr_cache_t *cache,
                           char *msg, size_t msgsz) {
    char dom[512];
    switch (from_pair(f, s->d, cache, dom, sizeof dom)) {
    case FP_OK:
        return 0;
    case FP_MULTI:
        snprintf(msg, msgsz, "FAIL: DKIM2-Signature i=%d From has more than one address", s->i);
        break;
    case FP_LITERAL:
        snprintf(msg, msgsz, "FAIL: DKIM2-Signature i=%d From uses a domain literal", s->i);
        break;
    case FP_TEMP:
        snprintf(msg, msgsz, "TEMPERROR: DKIM2-Signature i=%d policy for %s unavailable", s->i, dom);
        break;
    case FP_MULTIPLE:
        snprintf(msg, msgsz, "PERMERROR: DKIM2-Signature i=%d multiple records for %s policy",
                 s->i, dom);
        break;
    case FP_STRICT:
        snprintf(msg, msgsz, "FAIL: DKIM2-Signature i=%d From %s forbids subdomain signing",
                 s->i, dom);
        break;
    default:
        snprintf(msg, msgsz, "FAIL: DKIM2-Signature i=%d matching From is not authentic", s->i);
        break;
    }
    return -1;
}

int dkim2_from_authentic(char **hdrs, int n_hdrs, const char *d,
                         int (*parent)(const char *from_domain, void *arg), void *arg) {
    fromlist_t f;
    if (fromlist_of(hdrs, n_hdrs, &f) < 0) return 0;
    char dom[512];
    dom[0] = '\0';
    int cls = f.n != 1 ? DKIM2_FROM_MULTI : dkim2_from_classify(f.v[0], dom, sizeof dom);
    fromlist_free(&f);
    if (cls != DKIM2_FROM_OK || !d) return 0;
    if (dkim2_relaxed_match(dom, d)) return 1;              /* downward */
    return dkim2_relaxed_match(d, dom) && parent && parent(dom, arg);   /* upward */
}

/* Undo MI's header Recipe for From (a "from" key) on cur: 1 with
   *prev the From fields as they were before this instance, 0 when the
   Recipe does not name From, -1 when it cannot be read or does not fit. */
static int from_undo(const dkim2_mi_t *mi, const fromlist_t *cur, fromlist_t *prev) {
    prev->v = NULL;
    prev->n = 0;
    if (!mi->r_raw) return 0;
    size_t rl = strlen(mi->r_raw), dmax = rl * 3 / 4 + 4;
    unsigned char *rj = malloc(dmax + 1);
    if (!rj) return -1;
    int jl = b64_decode(mi->r_raw, rj, dmax);
    if (jl <= 0) { free(rj); return -1; }
    rj[jl] = '\0';
    cJSON *root = dkim2_recipe_parse((const char *)rj);
    free(rj);
    if (!root) return -1;
    const cJSON *h = cJSON_GetObjectItemCaseSensitive(root, "h");   /* keys are lowercase */
    const cJSON *list = h ? cJSON_GetObjectItemCaseSensitive(h, "from") : NULL;
    if (!list) { cJSON_Delete(root); return 0; }
    dkim2_recipe_op_t *ops;
    int n_ops, rc = 1;
    if (dkim2_recipe_ops(list, 1, &ops, &n_ops) < 0) { cJSON_Delete(root); return -1; }
    for (int i = 0; i < n_ops && rc == 1; i++) {
        if (ops[i].lit) {
            if (fromlist_push(prev, (const char *)ops[i].s, ops[i].len) < 0) rc = -1;
            continue;
        }
        for (int k = ops[i].from; k <= ops[i].to && rc == 1; k++)
            if (k > cur->n || fromlist_push(prev, cur->v[k - 1], strlen(cur->v[k - 1])) < 0) rc = -1;
    }
    dkim2_recipe_ops_free(ops, n_ops);
    cJSON_Delete(root);
    if (rc < 0) fromlist_free(prev);
    return rc;
}

/* The Message-Instance's Recipe document, or NULL when it has none or it
   cannot be read. The caller frees it with cJSON_Delete. */
static cJSON *mi_recipe(const dkim2_mi_t *mi) {
    if (!mi->r_raw) return NULL;
    size_t max = strlen(mi->r_raw) * 3 / 4 + 4;
    unsigned char *json = malloc(max + 1);
    if (!json) return NULL;
    int len = b64_decode(mi->r_raw, json, max);
    cJSON *root = NULL;
    if (len > 0) {
        json[len] = '\0';
        root = dkim2_recipe_parse((const char *)json);
    }
    free(json);
    return root;
}

int dkim2_mi_body_keeps_from(const dkim2_mi_t *mi) {
    cJSON *root = mi_recipe(mi);
    if (!root) return 0;
    const cJSON *b = cJSON_GetObjectItemCaseSensitive(root, "b");
    int keeps = b && !cJSON_IsNull(b);
    const cJSON *h = cJSON_GetObjectItemCaseSensitive(root, "h");
    for (const cJSON *f = h ? h->child : NULL; f && keeps; f = f->next)
        if (f->string && strcasecmp(f->string, "from") == 0) keeps = 0;
    cJSON_Delete(root);
    return keeps;
}

/* The index in sig_arr (ascending i=) of the first signature whose m= is
   at or above m: the hop that sent instance m. -1 when there is none. */
static int covering_sig(dkim2_sig_t **sig_arr, int n_sigs, int m) {
    for (int k = 0; k < n_sigs; k++)
        if (sig_arr[k]->m >= m) return k;
    return -1;
}

int dkim2_mi_changes_from(const dkim2_mi_t *mi) {
    fromlist_t none = { NULL, 0 }, prev;
    int rc = from_undo(mi, &none, &prev);
    fromlist_free(&prev);
    return rc != 0;     /* a Recipe naming From, or one we cannot read */
}

/* The pairs of -11 §11 (contract C5 as corrected by Ruling 19): the From in
   effect when each signature was made. State k is the message as it was when
   m=k was the highest instance. The From fields of state m(i=1) are checked
   with i=1, and for each i >= 2 where some instance k with m(i-1) < k <= m(i)
   has a header Recipe naming From, the From fields of state m(i) with i. A
   From replaced before any signature covered it is never checked, nor are
   instances above the top signature's m= (the signer gate leaves the
   unsigned top to the signer's own check). sig_arr is ascending i= from 1;
   the instances are contiguous 1..N (both checked already). Each pair is
   judged by from_pair_error (-11 §14.8, contract E3), in i= order.
   0, or -1 with the error in msg. */
static int check_from_authentic(const dkim2_ctx_t *ctx, dkim2_sig_t **sig_arr, int n_sigs,
                                char *msg, size_t msgsz) {
    enum { MAX_MI = 64 };
    dkim2_mi_t *mis[MAX_MI];
    int n_mi = dkim2_mi_sorted(ctx->mi_list, mis, MAX_MI);
    fromlist_t lists[MAX_MI + 1];   /* distinct From states, top first */
    int state_of[MAX_MI], changed[MAX_MI];
    int nl = 1, cur = 0, rc_out = 0;
    dpr_cache_t cache;
    cache.n = 0;
    if (fromlist_of(ctx->headers, ctx->n_headers, &lists[0]) < 0) {
        snprintf(msg, msgsz, "PERMERROR: OOM");
        return -1;
    }
    for (int vi = 0; vi < n_mi; vi++) {
        state_of[vi] = -1;          /* not reached (yet) */
        changed[vi] = 0;
    }
    for (int vi = n_mi - 1; vi >= 0; vi--) {
        state_of[vi] = cur;
        if (vi == 0) break;
        fromlist_t prev;
        int rc = from_undo(mis[vi], &lists[cur], &prev);
        /* A From Recipe that cannot be undone leaves the states below it
           unreached: they are not checked here, and the Recipe is already
           the §14.2 error the chain walk reported (C9 runs this check
           last), as in the other implementations (final review M1). */
        if (rc < 0) { changed[vi] = 1; break; }
        if (rc == 0) continue;
        changed[vi] = 1;
        lists[nl] = prev;
        cur = nl++;
    }
    for (int k = 0, prev_m = 0; k < n_sigs; k++) {
        const dkim2_sig_t *s = sig_arr[k];
        int due = s->i == 1, at = -1;
        for (int vi = 0; vi < n_mi; vi++) {
            if (mis[vi]->m > prev_m && mis[vi]->m <= s->m && changed[vi]) due = 1;
            if (mis[vi]->m == s->m) at = vi;
        }
        prev_m = s->m;
        if (!due || at < 0 || state_of[at] < 0) continue;
        if (from_pair_error(&lists[state_of[at]], s, &cache, msg, msgsz) < 0) {
            rc_out = -1;
            goto done;
        }
    }
    /* -11 §11.2, §14.8: an instance above m=1 with a Body Recipe other
       than the Null Recipe and no Recipe for From passes only when its From
       is Authentic for the hop that sent it. After every check above. */
    for (int k = 0; k < n_sigs; k++) {
        const dkim2_sig_t *s = sig_arr[k];
        for (int vi = 0; vi < n_mi; vi++) {
            int m = mis[vi]->m;
            if (m < 2 || covering_sig(sig_arr, n_sigs, m) != k) continue;
            if (!dkim2_mi_body_keeps_from(mis[vi])) continue;
            char dom[512];
            int fp = state_of[vi] < 0 ? FP_NOT_AUTH
                   : from_pair(&lists[state_of[vi]], s->d, &cache, dom, sizeof dom);
            if (fp == FP_OK) continue;
            if (fp == FP_TEMP)
                snprintf(msg, msgsz, "TEMPERROR: DKIM2-Signature i=%d policy for %s unavailable",
                         s->i, dom);
            else
                snprintf(msg, msgsz,
                         "PERMERROR: Message-Instance m=%d From header field is unchanged", m);
            rc_out = -1;
            goto done;
        }
    }
done:
    for (int i = 0; i < nl; i++) fromlist_free(&lists[i]);
    return rc_out;
}

static int check_custody(dkim2_sig_t **sig_arr, int n_sigs, char *msg, size_t msgsz) {
    for (int k = 1; k < n_sigs; k++) {
        const dkim2_sig_t *s = sig_arr[k], *p = sig_arr[k - 1];
        if (p->nd) {
            if (!s->d || strcasecmp(p->nd, s->d) != 0) {
                snprintf(msg, msgsz, "FAIL: DKIM2-Signature i=%d nd= does not match", p->i);
                return -1;
            }
            continue;
        }
        /* The field parser reports a missing mf= first; it is never read
           here as the null path <>. */
        if (!s->nd && !s->mf) {
            snprintf(msg, msgsz, "PERMERROR: DKIM2-Signature i=%d tag=mf missing", s->i);
            return -1;
        }
        if (s->nd || is_null_path(s->mf)) {
            if (!s->d || !rt_matches(p, s->d)) {
                snprintf(msg, msgsz,
                    "FAIL: DKIM2-Signature i=%d d= does not match the rt= of i=%d", s->i, p->i);
                return -1;
            }
            continue;
        }
        char md[512];
        if (dkim2_addr_alabel(s->mf, md, sizeof md, NULL) != 0 || !matches_rt(md, p)) {
            snprintf(msg, msgsz,
                "FAIL: DKIM2-Signature i=%d mf= does not match the rt= of i=%d", s->i, p->i);
            return -1;
        }
    }
    for (int k = 0; k < n_sigs; k++) {
        const dkim2_sig_t *s = sig_arr[k];
        if (s->nd || !s->mf || is_null_path(s->mf)) continue;
        char md[512];
        if (dkim2_addr_alabel(s->mf, md, sizeof md, NULL) != 0 || !s->d ||
            !dkim2_relaxed_match(md, s->d)) {
            snprintf(msg, msgsz, "FAIL: DKIM2-Signature i=%d mf= and d= do not match", s->i);
            return -1;
        }
    }
    return 0;
}

/* -11 §3.6/§10.9: the signing algorithms we implement, by exact
   (case-significant) name. Anything else -- mldsa44 (deferred, contract
   D8) and the old mldsa44-ed25519-sha512 included -- is "algorithm
   unknown", a PERMERROR item (§14.6 step 4). */
static int known_sig_alg(const char *alg) {
    return strcmp(alg, "rsa-sha256") == 0 || strcmp(alg, "ed25519-sha256") == 0
        || strcmp(alg, "nistp384-sha384") == 0;
}

/* The key type an implemented algorithm needs (dkim2_pubkey_t.alg). */
static const char *sig_alg_key_type(const char *alg) {
    return strcmp(alg, "rsa-sha256") == 0 ? "rsa"
         : strcmp(alg, "nistp384-sha384") == 0 ? "nistp384" : "ed25519";
}

static int is_fws_c(char c) { return c == ' ' || c == '\t' || c == '\r' || c == '\n'; }

/* The DKIM2-Signature value as it was signed (-11 §12.8, §14.6 step 2):
   in the s= tag (its name exactly "s", FWS allowed before the "="), every
   signature value -- the text after an item's second ':' up to the next
   ',' or '|' -- is removed. Selectors, algorithm names and every ':' ','
   '|' stay byte for byte, as does everything outside s=. Returns a
   malloc'd string, no longer than raw_val. */
static char *blank_sig_values(const char *raw_val) {
    char *out = malloc(strlen(raw_val) + 1);
    if (!out) return NULL;
    char *w = out;
    const char *p = raw_val;
    while (*p) {
        const char *frag = p, *q = p;
        while (*p && *p != ';') p++;            /* the tag-spec is frag..p */
        while (q < p && is_fws_c(*q)) q++;
        int is_s = q < p && *q == 's';
        if (is_s) {
            const char *e = q + 1;
            while (e < p && is_fws_c(*e)) e++;
            is_s = e < p && *e == '=';
            if (is_s) q = e + 1;
        }
        if (!is_s) q = p;
        memcpy(w, frag, (size_t)(q - frag));
        w += q - frag;
        for (int colons = 0; q < p; q++) {
            if (*q == ',' || *q == '|') colons = 0;
            else if (*q == ':') colons++;
            else if (colons >= 2) continue;     /* a signature value */
            *w++ = *q;
        }
        if (*p) *w++ = *p++;                    /* the ';' */
    }
    *w = '\0';
    return out;
}

/* Append the canonical form of "hdr_name: val" to *buf, growing it.
   Returns 0, or -1 on allocation failure. */
static int append_canon(char **buf, size_t *pos, size_t *bufsz,
                        const char *hdr_name, const char *val) {
    size_t fl = strlen(val) + strlen(hdr_name) + 5;
    char *full = malloc(fl);
    if (!full) return -1;
    snprintf(full, fl, "%s: %s\r\n", hdr_name, val);
    char *canon = canon_for_sig(full);
    free(full);
    if (!canon) return -1;
    size_t cl = strlen(canon);
    if (*pos + cl > *bufsz) {
        size_t nsz = (*pos + cl) * 2;
        char *nb = realloc(*buf, nsz);
        if (!nb) { free(canon); return -1; }
        *buf = nb; *bufsz = nsz;
    }
    memcpy(*buf + *pos, canon, cl);
    *pos += cl;
    free(canon);
    return 0;
}

static unsigned char *build_verify_input(
    dkim2_mi_t *mi_list, dkim2_sig_t *sig_list,
    dkim2_sig_t *target_sig, int target_sset_idx __attribute__((unused)),
    size_t *out_len) {
    /* Build signing input for target_sig: include only MI headers with m <=
       target_sig->m, and only DKIM2-Signature headers with i <= target_sig->i.
       The email stores them newest-first; -11 §12.8 requires ascending order. */
    const int MAX = 64;
    dkim2_mi_t *mi_arr[MAX]; int n_mi = 0;
    dkim2_sig_t *sig_arr[MAX]; int n_sig = 0;

    for (dkim2_mi_t *mi = mi_list; mi && n_mi < MAX; mi = mi->next)
        if (mi->raw_value && mi->m <= target_sig->m) mi_arr[n_mi++] = mi;
    for (dkim2_sig_t *s = sig_list; s && n_sig < MAX; s = s->next)
        if (s->raw_value && s->i <= target_sig->i) sig_arr[n_sig++] = s;

    /* Insertion sort MI by ascending m= */
    for (int i = 1; i < n_mi; i++) {
        dkim2_mi_t *key = mi_arr[i]; int j = i - 1;
        while (j >= 0 && mi_arr[j]->m > key->m) { mi_arr[j+1] = mi_arr[j]; j--; }
        mi_arr[j+1] = key;
    }
    /* Insertion sort sig by ascending i= */
    for (int i = 1; i < n_sig; i++) {
        dkim2_sig_t *key = sig_arr[i]; int j = i - 1;
        while (j >= 0 && sig_arr[j]->i > key->i) { sig_arr[j+1] = sig_arr[j]; j--; }
        sig_arr[j+1] = key;
    }

    size_t bufsz = 65536;
    char *buf = malloc(bufsz);
    if (!buf) return NULL;
    size_t pos = 0;

    /* MI headers ascending m= */
    for (int i = 0; i < n_mi; i++)
        if (append_canon(&buf, &pos, &bufsz, "message-instance", mi_arr[i]->raw_value) < 0) {
            free(buf); return NULL;
        }

    /* DKIM2-Signature headers ascending i= */
    for (int i = 0; i < n_sig; i++) {
        dkim2_sig_t *sig = sig_arr[i];
        char *to_use;
        if (sig->i == target_sig->i)
            to_use = blank_sig_values(sig->raw_value);
        else
            to_use = strdup(sig->raw_value);
        if (!to_use) { free(buf); return NULL; }
        int ar = append_canon(&buf, &pos, &bufsz, "dkim2-signature", to_use);
        free(to_use);
        if (ar < 0) { free(buf); return NULL; }
    }

    *out_len = pos;
    return (unsigned char *)buf;
}

/* The undo walk (the reference for the planned walk in dkim2_plan.c, which
   is the default; ctx->undo_walk selects this one): verify all MI
   body+header hashes, walking from highest to lowest version and applying
   Recipes to rebuild each earlier message. Returns 0 on success, sets errbuf
   on failure. With trace (n_mi entries) it records what each instance
   hashed to, every algorithm, and carries on past hash mismatches: only a
   Recipe error stops it (parity tests). */
static int undo_walk(
    dkim2_mi_t **mi_arr, int n_mi,
    char **all_hdrs, int n_all_hdrs,
    const char *initial_body, size_t initial_body_len,
    const dkim2_ctx_t *ctx,
    char *errbuf, size_t errbufsz, dkim2_plan_level_t *trace)
{
    /* Build content-headers array (exclude Message-Instance and DKIM2-Signature). */
    char **content = malloc((size_t)n_all_hdrs * sizeof(char *));
    if (!content) { snprintf(errbuf, errbufsz, "PERMERROR: OOM"); return -1; }
    int n_content = 0;
    for (int i = 0; i < n_all_hdrs; i++) {
        const char *colon = strchr(all_hdrs[i], ':');
        size_t nl = colon ? (size_t)(colon - all_hdrs[i]) : strlen(all_hdrs[i]);
        char lname[64] = {0};
        if (nl < sizeof lname) {
            for (size_t j = 0; j < nl; j++)
                lname[j] = (char)tolower((unsigned char)all_hdrs[i][j]);
            if (strcmp(lname, "message-instance") == 0 ||
                strcmp(lname, "dkim2-signature")  == 0) continue;
        }
        content[n_content++] = all_hdrs[i];
    }
    int content_owned = 0; /* initially points into all_hdrs, not owned */

    char *cur_body = NULL;
    size_t cur_body_len = 0;
    /* A non-NULL body of length 0 is a valid EMPTY body (still hashed and
       Recipe-undone like any other); only a NULL pointer means digest-only. */
    if (initial_body) {
        cur_body = malloc(initial_body_len + 1);
        if (!cur_body) {
            free(content);
            snprintf(errbuf, errbufsz, "PERMERROR: OOM");
            return -1;
        }
        memcpy(cur_body, initial_body, initial_body_len);
        cur_body[initial_body_len] = '\0';
        cur_body_len = initial_body_len;
    }

    int ret = 0;
    /* -11 §5.2: a null body Recipe means the previous body cannot be
       recreated -- but header Recipes are mandatory (-11 §5.1), so the header
       history can still be walked. Once set (sticky), every lower instance
       is checked on its header hashes only and body Recipes are not applied. */
    int body_gone = 0;
    for (int vi = n_mi - 1; vi >= 0; vi--) {
        dkim2_mi_t *mi = mi_arr[vi];

        if (trace) {
            dkim2_plan_level_t *t = &trace[vi];
            t->reached = 1;
            t->have_body = !body_gone && cur_body;
            for (int a = 0; a < DKIM2_N_HASH_ALGS; a++) {
                if (t->have_body)
                    dkim2_body_hash_raw_alg(cur_body, cur_body_len, a, t->body.d[a]);
                dkim2_header_hash_raw_alg((const char **)content, n_content, a, t->hdr.d[a]);
            }
        }
        /* -11 §14.7 (contract D4): every hash-set in h= order, each its
           header hash before its body hash, combined over the "|" groups.
           The body hash is only compared where there are body bytes (or,
           at the top, the caller's digest) and no null body Recipe above. */
        if (!trace) {
            dkim2_digests_t hdr, body;
            int have_body = !body_gone && (cur_body || vi == n_mi - 1);
            for (int hi = 0; hi < mi->n_hsets; hi++) {
                int alg = dkim2_hash_alg_index(mi->hsets[hi].alg);
                if (alg < 0) continue;
                if (dkim2_header_hash_raw_alg((const char **)content, n_content, alg, hdr.d[alg]) < 0) {
                    snprintf(errbuf, errbufsz, "PERMERROR: header hash computation failed");
                    ret = -1; goto done;
                }
                if (have_body && cur_body)
                    dkim2_body_hash_raw_alg(cur_body, cur_body_len, alg, body.d[alg]);
                else if (have_body)
                    memcpy(body.d[alg], ctx->body_digests.d[alg], dkim2_hash_alg_len(alg));
            }
            if (dkim2_mi_hash_verdict(mi, &hdr, have_body ? &body : NULL, errbuf, errbufsz) < 0) {
                ret = -1; goto done;
            }
        }

        /* -11 §12.1: even the bottom (m=1) instance MAY carry Recipes
           ("if it is wished to record any changes made to a message as it
           enters the DKIM2 ecosystem"), so a malformed r= there must be
           reported exactly like on any other instance -- this check is NOT
           gated on vi > 0. Only the UNDO step below (reconstructing the
           prior hop's state) is skipped at vi == 0: there is no earlier
           state to undo to. */
        if (mi->r_raw) {
            size_t rraw_len = strlen(mi->r_raw);
            size_t decoded_max = rraw_len * 3 / 4 + 4;
            unsigned char *r_json_bytes = malloc(decoded_max + 1);
            if (!r_json_bytes) {
                if (vi > 0) continue; /* OOM — skip undo, inner hash unverified */
            } else {
                int r_json_len = (int)b64_decode(mi->r_raw, r_json_bytes, decoded_max);
                if (r_json_len <= 0) {
                    /* -11 §14.2: a malformed r= base64 payload is a
                       syntax error -- distinct from, and reported before,
                       a post-decode JSON parse failure. This used to
                       silently `continue`, the same silent-drop shape as
                       the JSON-parse case above it (and the duplicate-h=
                       case fixed in commit 66bd3e6): nothing was ever
                       reported for a malformed r= base64 value. */
                    free(r_json_bytes);
                    snprintf(errbuf, errbufsz,
                        "PERMERROR: Message-Instance m=%d syntax error", mi->m);
                    if (trace) trace[vi].r_err = 1;
                    ret = -1; goto done;
                }
                r_json_bytes[r_json_len] = '\0';
                const char *rj = (const char *)r_json_bytes;

                /* -11 §14.2: "errors in a JSON object specifying Recipes
                   should be called out specifically". dkim2_apply_body_recipe()
                   and dkim2_apply_header_recipe() both return NULL on a
                   cJSON_Parse() failure with no way to distinguish that from
                   their other NULL cases, and their call sites below used to
                   just silently no-op (keep the old body / keep the old
                   headers) rather than report anything -- so a malformed r=
                   payload never surfaced as an error at all. Probe the decoded
                   JSON directly here, before either apply_*_recipe() call, so
                   that failure is reported specifically instead of vanishing. */
                /* dkim2_recipe_parse(): a duplicate key (ignoring case) and
                   anything the -11 §5 schema forbids are invalid JSON too. */
                cJSON *probe = dkim2_recipe_parse(rj);
                if (!probe) {
                    free(r_json_bytes);
                    snprintf(errbuf, errbufsz,
                        "PERMERROR: Message-Instance m=%d contains invalid JSON", mi->m);
                    if (trace) trace[vi].r_err = 2;
                    ret = -1; goto done;
                }
                int null_body = 0;
                {
                    cJSON *pb = cJSON_GetObjectItemCaseSensitive(probe, "b");
                    null_body = pb && cJSON_IsNull(pb);
                }
                cJSON_Delete(probe);

                /* Undo this MI's Recipe to reconstruct the previous hop's
                   state -- only meaningful when there IS a previous hop. */
                if (vi > 0) {
                    /* Apply body Recipe */
                    /* The JSON parsed and met the schema above, so a NULL
                       from either apply_* call now means the Recipe does not
                       fit the message (a copy past the last line or field).
                       That is "contains invalid JSON" too (contract D6:
                       only a step the schema rejects is "Recipe <path> is
                       invalid"), not a fall-through to a hash mismatch on
                       the un-undone content. */
                    if (null_body) {
                        /* Previous body is unrecoverable: stop checking
                           bodies from here down (headers still checked). */
                        body_gone = 1;
                        free(cur_body);
                        cur_body = NULL;
                        cur_body_len = 0;
                    } else if (body_gone) {
                        /* Structure is still validated below a null. */
                        if (dkim2_validate_body_recipe(rj) != 0) {
                            free(r_json_bytes);
                            snprintf(errbuf, errbufsz,
                                "PERMERROR: Message-Instance m=%d contains invalid JSON", mi->m);
                            if (trace) trace[vi].body_err = 1;
                            ret = -1; goto done;
                        }
                    } else if (cur_body) {
                        size_t new_len;
                        char *new_body = dkim2_apply_body_recipe(rj, cur_body, cur_body_len, &new_len);
                        if (!new_body) {
                            free(r_json_bytes);
                            snprintf(errbuf, errbufsz,
                                "PERMERROR: Message-Instance m=%d contains invalid JSON", mi->m);
                            if (trace) trace[vi].body_err = 1;
                            ret = -1; goto done;
                        }
                        free(cur_body);
                        cur_body = new_body;
                        cur_body_len = new_len;
                    }

                    /* Apply header Recipe — result is always a new owned array */
                    int new_n = 0;
                    char **new_content = dkim2_apply_header_recipe(rj, content, n_content, &new_n);
                    if (!new_content) {
                        free(r_json_bytes);
                        snprintf(errbuf, errbufsz,
                            "PERMERROR: Message-Instance m=%d contains invalid JSON", mi->m);
                        if (trace) trace[vi].hdr_err = 1;
                        ret = -1; goto done;
                    }
                    if (content_owned) {
                        for (int i = 0; i < n_content; i++) free(content[i]);
                    }
                    free(content);
                    content = new_content;
                    n_content = new_n;
                    content_owned = 1;
                }

                free(r_json_bytes);
            }
        }
    }

done:
    if (content_owned) for (int i = 0; i < n_content; i++) free(content[i]);
    free(content);
    free(cur_body);
    return ret;
}

/* -11 §14.2 structure, contract C9 steps a..h: what the field names and
   their m=/i= numbers alone decide, the first that applies being primary.
   0, or -1 with the PERMERROR in msg. */
static int structure_error(const dkim2_ctx_t *ctx, int outbound, char *msg, size_t msgsz) {
    enum { N = DKIM2_MAX_CHAIN_LENGTH + 1 };
    int n_mi[N] = {0}, n_sig[N] = {0}, sig_m[N] = {0};
    int max_m = 0, max_i = 0;
    const dkim2_badfield_t *b;

    /* Before a: a header section with a line that is not a field
       (dkim2_header_field_malformed). No instance hashed that line, so no
       result about the message can stand (CVE-2026-129847). Only asked
       when there is a DKIM2 field: without one the result stays none. */
    if ((ctx->mi_list || ctx->sig_list || ctx->bad_list
         || ctx->n_mi_fields || ctx->n_sig_fields)
        && dkim2_headers_malformed((const char *const *)ctx->headers, ctx->n_headers)) {
        snprintf(msg, msgsz, "PERMERROR: malformed header field");
        return -1;
    }
    /* Then a field longer than the local limit (DKIM2_MAX_FIELD_LENGTH),
       any field: before every check below, and before any key lookup. */
    if ((ctx->mi_list || ctx->sig_list || ctx->bad_list
         || ctx->n_mi_fields || ctx->n_sig_fields)
        && dkim2_headers_too_long((const char *const *)ctx->headers, ctx->n_headers)) {
        snprintf(msg, msgsz, "PERMERROR: header field too long");
        return -1;
    }

    /* a. Too many fields (the chain-length limit), parsed or not:
       Message-Instance first. */
    if (ctx->n_mi_fields > DKIM2_MAX_CHAIN_LENGTH) {
        snprintf(msg, msgsz, "PERMERROR: more than %d Message-Instance fields", DKIM2_MAX_CHAIN_LENGTH);
        return -1;
    }
    if (ctx->n_sig_fields > DKIM2_MAX_CHAIN_LENGTH) {
        snprintf(msg, msgsz, "PERMERROR: more than %d DKIM2-Signature fields", DKIM2_MAX_CHAIN_LENGTH);
        return -1;
    }
    /* b. A Message-Instance with no usable m=, the first top down. */
    for (b = ctx->bad_list; b; b = b->next)
        if (!b->is_sig && b->structural) {
            snprintf(msg, msgsz, "%s", b->err);
            return -1;
        }
    /* c. A Message-Instance m= given twice: the lowest. */
    for (const dkim2_mi_t *mi = ctx->mi_list; mi; mi = mi->next)
        if (mi->m >= 1 && mi->m < N) n_mi[mi->m]++;
    for (b = ctx->bad_list; b; b = b->next)
        if (!b->is_sig && b->num >= 1 && b->num < N) n_mi[b->num]++;
    for (int x = 1; x < N; x++) {
        if (n_mi[x] > 1) {
            snprintf(msg, msgsz, "PERMERROR: Message-Instance m=%d is duplicated", x);
            return -1;
        }
        if (n_mi[x]) max_m = x;
    }
    /* d. A DKIM2-Signature with no usable i= (or m=), the first top down. */
    for (b = ctx->bad_list; b; b = b->next)
        if (b->is_sig && b->structural) {
            snprintf(msg, msgsz, "%s", b->err);
            return -1;
        }
    /* e. A DKIM2-Signature i= given twice: the lowest. */
    for (const dkim2_sig_t *s = ctx->sig_list; s; s = s->next)
        if (s->i >= 1 && s->i < N) { n_sig[s->i]++; sig_m[s->i] = s->m; }
    for (b = ctx->bad_list; b; b = b->next)
        if (b->is_sig && b->num >= 1 && b->num < N) { n_sig[b->num]++; sig_m[b->num] = b->sig_m; }
    for (int x = 1; x < N; x++) {
        if (n_sig[x] > 1) {
            snprintf(msg, msgsz, "PERMERROR: DKIM2-Signature i=%d is duplicated", x);
            return -1;
        }
        if (n_sig[x]) max_i = x;
    }
    /* f. The lowest m= missing up to the higher of the highest m= and the
       top signature's m= (0 when that field has none: its content error
       is reported later). */
    int top_m = max_i ? sig_m[max_i] : 0;
    for (int x = 1; x <= (max_m > top_m ? max_m : top_m); x++)
        if (!n_mi[x]) {
            snprintf(msg, msgsz, "PERMERROR: Message-Instance m=%d missing", x);
            return -1;
        }
    /* g. The highest Message-Instance is not signed: no signature's m=
       reaches it (any signature, not only the top one; 0 when none has a
       usable m=: their content errors are reported later). Outbound mode
       (signer gate): the unsigned top instance is the one the signer is
       about to cover. */
    int signed_m = 0;
    for (int x = 1; x <= max_i; x++)
        if (sig_m[x] > signed_m) signed_m = sig_m[x];
    if (!outbound && max_m && (!max_i || (signed_m && signed_m < max_m))) {
        snprintf(msg, msgsz, "PERMERROR: Message-Instance m=%d is not signed", max_m);
        return -1;
    }
    /* h. The lowest i= missing. */
    for (int x = 1; x <= max_i; x++)
        if (!n_sig[x]) {
            snprintf(msg, msgsz, "PERMERROR: DKIM2-Signature i=%d missing", x);
            return -1;
        }
    return 0;
}

int dkim2_structure_check(const dkim2_ctx_t *ctx, int outbound) {
    char msg[256];
    return structure_error(ctx, outbound, msg, sizeof msg);
}

/* The field on ctx->bad_list of this kind and number, or NULL. */
static const dkim2_badfield_t *bad_field(const dkim2_ctx_t *ctx, int is_sig, int num) {
    for (const dkim2_badfield_t *b = ctx->bad_list; b; b = b->next)
        if (b->is_sig == is_sig && b->num == num) return b;
    return NULL;
}

/* -11 §14.2 Message-Instance content, by ascending m= (after the structure
   checks: m= is 1..N, each once): a field that did not parse reports its
   own error; otherwise its r= on its own, whether or not the chain walk
   reaches it -- base64 that does not decode is a syntax error, a document
   that does not parse or breaks the §5 schema as a whole (duplicate or
   uppercase keys, "h"/"b" of the wrong type, ...) is invalid JSON, and
   then the first step that breaks it is "recipe <path> is invalid"
   (dkim2_recipe_parse_ex; contract D6, E6). A Recipe that does not fit the
   message (a copy past the end) is the walk's to find (§14.7). 0, or -1
   with the error in msg. On 0, nulls[0..*n_nulls) (room for
   DKIM2_MAX_CHAIN_LENGTH) holds the m= of each instance with a Null Recipe
   that a signature covers, ascending (-11 §13.1). In outbound mode (the
   signer's own view of the chain) the instances above every
   validly-numbered signature's m= are this hop's own, not yet signed, and
   are left out. */
static int mi_content_error(const dkim2_ctx_t *ctx, int *nulls, int *n_nulls,
                            char *msg, size_t msgsz) {
    *n_nulls = 0;
    int covered = DKIM2_MAX_CHAIN_LENGTH;
    if (ctx->outbound) {
        covered = 0;
        for (const dkim2_sig_t *s = ctx->sig_list; s; s = s->next)
            if (s->m > covered) covered = s->m;
        for (const dkim2_badfield_t *b = ctx->bad_list; b; b = b->next)
            if (b->is_sig && b->num >= 1 && b->sig_m > covered) covered = b->sig_m;
    }
    for (int x = 1; x <= DKIM2_MAX_CHAIN_LENGTH; x++) {
        const dkim2_badfield_t *b = bad_field(ctx, 0, x);
        if (b) {
            snprintf(msg, msgsz, "%s", b->err);
            return -1;
        }
        const dkim2_mi_t *mi = ctx->mi_list;
        while (mi && mi->m != x) mi = mi->next;
        if (!mi || !mi->r_raw) continue;
        size_t max = strlen(mi->r_raw) * 3 / 4 + 4;
        unsigned char *json = malloc(max + 1);
        if (!json) {
            snprintf(msg, msgsz, "TEMPERROR: out of memory");
            return -1;
        }
        int len = (int)b64_decode(mi->r_raw, json, max);
        if (len <= 0) {
            free(json);
            snprintf(msg, msgsz, "PERMERROR: Message-Instance m=%d syntax error", mi->m);
            return -1;
        }
        json[len] = '\0';
        char path[160];
        cJSON *r = dkim2_recipe_parse_ex((const char *)json, (size_t)len, path, sizeof path);
        free(json);
        if (!r && path[0]) {
            snprintf(msg, msgsz, "PERMERROR: Message-Instance m=%d recipe %s is invalid", mi->m, path);
            return -1;
        }
        if (!r) {
            snprintf(msg, msgsz, "PERMERROR: Message-Instance m=%d contains invalid JSON", mi->m);
            return -1;
        }
        const cJSON *body = cJSON_GetObjectItemCaseSensitive(r, "b");
        int null_body = body && cJSON_IsNull(body);
        cJSON_Delete(r);
        if (null_body && mi->m <= covered) nulls[(*n_nulls)++] = mi->m;
    }
    return 0;
}

/* -11 §14.2 DKIM2-Signature content, by ascending i= (sig_arr: every
   signature, i= 1..n_sigs): a field that did not parse reports its own
   error -- the parser has checked its tags, that every s= item's value is
   a padded base64string, the §10.9 duplicate Selector rule and the local
   limit of DKIM2_MAX_SIGNATURES items, in that order. 0, or -1 with the
   PERMERROR in msg. */
static int sig_content_error(const dkim2_ctx_t *ctx, dkim2_sig_t **sig_arr, int n_sigs,
                             char *msg, size_t msgsz) {
    for (int x = 1, si = 0; x <= DKIM2_MAX_CHAIN_LENGTH; x++) {
        const dkim2_badfield_t *b = bad_field(ctx, 1, x);
        if (b) {
            snprintf(msg, msgsz, "%s", b->err);
            return -1;
        }
        if (si >= n_sigs || sig_arr[si]->i != x) continue;
        si++;
    }
    return 0;
}

static int verify_mi_hashes(
    dkim2_mi_t **mi_arr, int n_mi,
    char **all_hdrs, int n_all_hdrs,
    const char *initial_body, size_t initial_body_len,
    const dkim2_ctx_t *ctx,
    char *errbuf, size_t errbufsz) {
    return undo_walk(mi_arr, n_mi, all_hdrs, n_all_hdrs, initial_body,
                     initial_body_len, ctx, errbuf, errbufsz, NULL);
}

int dkim2_undo_walk_trace(dkim2_mi_t **mi_arr, int n_mi, char **hdrs, int n_hdrs,
                          const char *body, size_t body_len,
                          dkim2_plan_level_t *trace, char *errbuf, size_t errbufsz) {
    dkim2_ctx_t ctx;
    memset(&ctx, 0, sizeof ctx);
    memset(trace, 0, (size_t)n_mi * sizeof *trace);
    errbuf[0] = '\0';
    return undo_walk(mi_arr, n_mi, hdrs, n_hdrs, body, body_len, &ctx,
                     errbuf, errbufsz, trace);
}

/* -11 §14.7 over ctx->mi_list, sorted by m=. The planned walk (dkim2_plan.c) by
   default: on the plan the caller fed (ctx->plan, e.g. the milter's
   streamed body), else on one made here from ctx->body. The undo walk when
   asked (ctx->undo_walk), when there are no body bytes at all (digest-only
   callers: the top body hash is checked, inner ones cannot be), and for the
   one case the plan does not model -- which fails closed when the caller
   streamed the body into its plan and kept no copy. Returns 0, or -1 with errbuf set
   ("FAIL..." / "PERMERROR..."). */
static int verify_ctx_mi_chain(const dkim2_ctx_t *ctx, char *errbuf, size_t errbufsz) {
    const int MAX_MI = 64;
    dkim2_mi_t *mi_sorted[MAX_MI];
    int n_mi = dkim2_mi_sorted(ctx->mi_list, mi_sorted, MAX_MI);
    if (!ctx->undo_walk && (ctx->plan || ctx->body)) {
        dkim2_plan_t *plan = ctx->plan;
        if (!plan) {
            plan = dkim2_plan_new(mi_sorted, n_mi, ctx->headers, ctx->n_headers, 0, 0);
            if (plan && (dkim2_plan_body_update(plan, ctx->body, ctx->body_len) < 0 ||
                         dkim2_plan_body_final(plan) < 0)) {
                dkim2_plan_free(plan);
                plan = NULL;
            }
        } else if (dkim2_plan_body_final(plan) < 0) {
            plan = NULL;
        }
        if (!plan) {
            snprintf(errbuf, errbufsz, "PERMERROR: OOM");
            return -1;
        }
        int rc = dkim2_plan_check(plan, errbuf, errbufsz);
        if (plan != ctx->plan) dkim2_plan_free(plan);
        if (rc <= 0) return rc;
        /* The plan hands this one to the undo walk, which needs the body
           bytes: without them (a caller that streamed the body into the
           plan, as the milter does) it would check only the top instance's
           body hash, and a body rewritten below it would pass. */
        if (!ctx->body) {
            snprintf(errbuf, errbufsz,
                     "PERMERROR: Message-Instance chain needs the message body to verify");
            return -1;
        }
    }
    return verify_mi_hashes(mi_sorted, n_mi, ctx->headers, ctx->n_headers,
                            ctx->body, ctx->body_len, ctx, errbuf, errbufsz);
}

/* -11 §14.5/§14.6 for one DKIM2-Signature (contract D3). Each s= item
   (at most DKIM2_MAX_SIGNATURES: the parser's limit) gets a result: an
   algorithm not implemented here is PERMERROR "selector <s> algorithm
   unknown", with no key fetched; a key that cannot be had is the §14.5
   TEMPERROR or PERMERROR; otherwise the signature is PASS or FAIL
   "selector <s> incorrect signature". Every item is checked, and the
   results combine as dkim2_combine says. *st stays DKIM2_OK on PASS; else
   it is the state and msg the string. */
static void verify_signature(const dkim2_ctx_t *ctx, dkim2_sig_t *sig,
                             dkim2_status_t *st, char *msg, size_t msgsz) {
    enum { N = DKIM2_MAX_SIGNATURES };
    int n = sig->n_ssets < N ? sig->n_ssets : N;
    int r[N], g[N];
    const char *why[N];             /* a key error's text, or NULL */
    unsigned char *input = NULL;
    size_t input_len = 0;
    int input_failed = 0;
    for (int j = 0; j < n; j++) {
        const dkim2_sigset_t *ss = &sig->ssets[j];
        g[j] = ss->group;
        why[j] = NULL;
        if (!known_sig_alg(ss->alg)) { r[j] = DKIM2_R_PERMERROR; continue; }
        dkim2_status_t dns_status = DKIM2_OK;
        const char *dns_err = NULL;
        dkim2_pubkey_t *key = dkim2_prefetch_getkey(ctx->prefetch, ss->selector, sig->d,
                                                    &dns_status, &dns_err);
        if (!key || key->revoked) {
            r[j] = dns_status == DKIM2_TEMPERROR ? DKIM2_R_TEMPERROR : DKIM2_R_PERMERROR;
            why[j] = dns_err ? dns_err :
                     dns_status == DKIM2_TEMPERROR ? DKIM2_KEYERR_FETCH : DKIM2_KEYERR_SYNTAX;
        } else if (strcmp(key->alg, sig_alg_key_type(ss->alg)) != 0) {
            r[j] = DKIM2_R_PERMERROR;
            why[j] = DKIM2_KEYERR_ALG;                      /* -11 §10.9 */
        } else {
            /* The signed input is the same for every item (§12.8). */
            if (!input && !input_failed) {
                input = build_verify_input(ctx->mi_list, ctx->sig_list, sig, j, &input_len);
                input_failed = !input;
            }
            r[j] = input && dkim2_verify(key->pkey, ss->alg, input, input_len, ss->sig_b64) == 0
                   ? DKIM2_R_PASS : DKIM2_R_FAIL;
        }
        dkim2_pubkey_free(key);
    }
    free(input);
    if (input_failed) {
        *st = DKIM2_TEMPERROR;
        snprintf(msg, msgsz, "TEMPERROR: out of memory");
        return;
    }
    int pick, res = dkim2_combine(r, g, n, sig->n_groups, &pick);
    if (res == DKIM2_R_PASS) return;
    *st = res == DKIM2_R_FAIL ? DKIM2_FAIL : res == DKIM2_R_TEMPERROR ? DKIM2_TEMPERROR
                                                                        : DKIM2_PERMERROR;
    if (pick < 0)
        snprintf(msg, msgsz, "FAIL: DKIM2-Signature i=%d no group of signatures passed", sig->i);
    else if (res == DKIM2_R_FAIL)
        snprintf(msg, msgsz, "FAIL: DKIM2-Signature i=%d selector %s incorrect signature",
                 sig->i, sig->ssets[pick].selector);
    else if (why[pick])
        snprintf(msg, msgsz, "%s: DKIM2-Signature i=%d public key %s %s",
                 res == DKIM2_R_TEMPERROR ? "TEMPERROR" : "PERMERROR", sig->i,
                 sig->ssets[pick].selector, why[pick]);
    else
        snprintf(msg, msgsz, "PERMERROR: DKIM2-Signature i=%d selector %s algorithm unknown",
                 sig->i, sig->ssets[pick].selector);
}

void dkim2_do_verify(dkim2_ctx_t *ctx, dkim2_verify_result_t *result) {
    result->status = DKIM2_PERMERROR;
    result->message[0] = '\0';
    result->sig_i = 0;
    result->domain[0] = '\0';
    result->fully_verified = 0;
    result->null_refused_domain[0] = '\0';
    result->null_refused_m = 0;

    /* No DKIM2 header fields at all: NONE (A-R dkim2=none), not a
       PERMERROR (-11 §14.2, contract E1). */
    if (!ctx->mi_list && !ctx->sig_list && !ctx->bad_list)
        SETSTATUS(DKIM2_NONE, "NONE: No DKIM2 header fields found");

    /* Contract C9: the checks run in this order, so the first error found
       is the primary one: §14.2 structure, Message-Instance content, the
       §14.7 chain walk, DKIM2-Signature content, then §14.3, §14.4, §14.5,
       §14.6 and §14.8 over the signatures. A field that did not parse
       (ctx->bad_list) is never verified around as if it were absent: its
       number counts for the structure, and its error ranks with its
       kind's content. No key is used before the walk passes (the
       prefetch only looks them up). */
    {
        char sbuf[256];
        if (structure_error(ctx, ctx->outbound, sbuf, sizeof sbuf) < 0)
            SETSTATUS(DKIM2_PERMERROR, "%s", sbuf);
    }

    /* The signatures, ascending i= (1..n_sigs once the content of any
       that did not parse has been reported below). */
    dkim2_sig_t *sig_arr[DKIM2_MAX_CHAIN_LENGTH]; int n_sigs = 0;
    for (dkim2_sig_t *s = ctx->sig_list; s && n_sigs < DKIM2_MAX_CHAIN_LENGTH; s = s->next)
        sig_arr[n_sigs++] = s;
    for (int i = 1; i < n_sigs; i++) {
        dkim2_sig_t *key = sig_arr[i]; int j = i - 1;
        while (j >= 0 && sig_arr[j]->i > key->i) { sig_arr[j+1] = sig_arr[j]; j--; }
        sig_arr[j+1] = key;
    }
    dkim2_sig_t *latest = n_sigs ? sig_arr[n_sigs - 1] : NULL;
    if (latest) {
        result->sig_i = latest->i;
        snprintf(result->domain, sizeof result->domain, "%s", latest->d ? latest->d : "");
    }

    int nulls[DKIM2_MAX_CHAIN_LENGTH], n_nulls;
    {
        char rbuf[256];
        if (mi_content_error(ctx, nulls, &n_nulls, rbuf, sizeof rbuf) < 0)
            SETSTATUS(rbuf[0] == 'T' ? DKIM2_TEMPERROR : DKIM2_PERMERROR, "%s", rbuf);
    }

    /* -11 §14.7: every Message-Instance's hashes, undoing Recipes for the
       inner ones. A walk that fails is the primary error, whatever is
       wrong with the signatures. */
    if (ctx->mi_list) {
        char mi_errbuf[512];
        if (verify_ctx_mi_chain(ctx, mi_errbuf, sizeof mi_errbuf) < 0)
            SETSTATUS((mi_errbuf[0] == 'F') ? DKIM2_FAIL : DKIM2_PERMERROR,
                "%s", mi_errbuf);
    }

    {
        char cbuf[256];
        if (sig_content_error(ctx, sig_arr, n_sigs, cbuf, sizeof cbuf) < 0)
            SETSTATUS(DKIM2_PERMERROR, "%s", cbuf);
    }

    /* Outbound mode (signer gate): a chain with no signature yet -- just an
       unsigned Message-Instance the signer is about to cover -- has no
       signature to verify; its chain was walked above. (Inbound, the
       structure checks have reported it as not signed.) */
    if (!latest) {
        result->status = DKIM2_OK;
        result->fully_verified = 1;
        snprintf(result->message, sizeof result->message,
            "PASS: no DKIM2-Signature yet; Message-Instance chain verified");
        return;
    }

    /* -11 §14.3: not Fully Verified when made more than 14 days before
       delivery (now), or from more than one day ahead of it. */
    if (!ctx->skip_timestamp_check) {
        uint64_t now = (uint64_t)time(NULL);
        for (int si = 0; si < n_sigs; si++) {
            dkim2_sig_t *sig = sig_arr[si];
            if (sig->t > now + DKIM2_MAX_FUTURE_SECS)
                SETSTATUS(DKIM2_FAIL,
                    "FAIL: DKIM2-Signature i=%d signature is from the future", sig->i);
            if (now > sig->t + DKIM2_MAX_AGE_SECS)
                SETSTATUS(DKIM2_FAIL,
                    "FAIL: DKIM2-Signature i=%d signature expired", sig->i);
        }
    }

    /* -11 §14.4: an nd= on the topmost (highest i=) DKIM2-Signature names a
       next signature that is not there ("unexpected nd= tag"). Non-top nd=
       adjacency is checked with the Chain of Custody below. In outbound
       (signer gate) mode the signer has already required nd= to name its own
       domain -- it is about to add that signature -- so the check is
       skipped. */
    if (!ctx->outbound && latest->nd && latest->nd[0])
        SETSTATUS(DKIM2_FAIL, "FAIL: DKIM2-Signature i=%d unexpected nd= tag", latest->i);

    /* -11 §14.4: Envelope MAIL FROM must match top sig's mf= (domain
       case-insensitive, local-part case-sensitive, null sender aware). */
    if (!ctx->outbound && ctx->mail_from && latest->mf) {
        if (!env_addr_eq(ctx->mail_from, latest->mf))
            SETSTATUS(DKIM2_FAIL,
                "FAIL: DKIM2-Signature i=%d MAIL FROM %s did not match",
                latest->i, ctx->mail_from);
    }

    /* RCPT TO: every envelope recipient must appear in rt= (-11 §14.4: domains
       match case-insensitively). */
    if (!ctx->outbound && ctx->rcpt_to && latest->rt) {
        for (int i = 0; ctx->rcpt_to[i]; i++) {
            int found = 0;
            for (int j = 0; latest->rt[j]; j++)
                if (env_addr_eq(ctx->rcpt_to[i], latest->rt[j])) { found = 1; break; }
            if (!found)
                SETSTATUS(DKIM2_FAIL,
                    "FAIL: DKIM2-Signature i=%d RCPT TO %s did not match",
                    latest->i, ctx->rcpt_to[i]);
        }
    }

    /* -11 §14.4: the Chain of Custody, from the tags alone (before any DNS
       or crypto work). */
    {
        char cmsg[256];
        if (check_custody(sig_arr, n_sigs, cmsg, sizeof cmsg) < 0)
            SETSTATUS(cmsg[0] == 'F' ? DKIM2_FAIL : DKIM2_PERMERROR, "%s", cmsg);
    }

    /* -11 §14.5 and §14.6, one step per signature from i=1 up (contract
       D3, amending C9): each s= item's key, then its signature, then the
       items combined over the "," lists and "|" groups. The lowest i=
       whose combination is not PASS is the primary error. */
    for (int si = 0; si < n_sigs; si++) {
        dkim2_sig_t *sig = sig_arr[si];
        result->sig_i = sig->i;
        snprintf(result->domain, sizeof result->domain, "%s", sig->d ? sig->d : "");
        dkim2_status_t st = DKIM2_OK;
        verify_signature(ctx, sig, &st, result->message, sizeof result->message);
        if (st != DKIM2_OK) {
            result->status = st;
            return;
        }
    }
    result->sig_i = latest->i;
    snprintf(result->domain, sizeof result->domain, "%s", latest->d ? latest->d : "");

    /* -11 §14.8: every From the Recipes show, and the current one, is
       Authentic for its relevant signature. */
    {
        char fmsg[512];
        if (check_from_authentic(ctx, sig_arr, n_sigs, fmsg, sizeof fmsg) < 0)
            SETSTATUS(fmsg[0] == 'F' ? DKIM2_FAIL : fmsg[0] == 'T' ? DKIM2_TEMPERROR
                                                                   : DKIM2_PERMERROR, "%s", fmsg);
    }

    /* -11 §13.1: Correctly Transported, not Fully Verified. §14.2: a Null
       Recipe this receiver does not accept is a PERMERROR that names it. */
    if (n_nulls) {
        for (int k = 0; k < n_nulls && !ctx->accept_any_localpass; k++) {
            int si = covering_sig(sig_arr, n_sigs, nulls[k]);
            const char *d = si >= 0 && sig_arr[si]->d ? sig_arr[si]->d : "(unknown)";
            if (domain_listed(d, ctx->accept_localpass)) continue;
            snprintf(result->null_refused_domain, sizeof result->null_refused_domain, "%s", d);
            result->null_refused_m = nulls[k];
            SETSTATUS(DKIM2_PERMERROR, "PERMERROR: Message-Instance m=%d has a null recipe", nulls[k]);
        }
        SETSTATUS(DKIM2_LOCALPASS, "Message-Instance m=%d has a null recipe", nulls[0]);
    }

    result->status = DKIM2_OK;
    result->fully_verified = 1;
    snprintf(result->message, sizeof result->message,
        "PASS: DKIM2-Signature i=%d verified", latest->i);
}
