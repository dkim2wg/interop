#pragma once
#include "dkim2_internal.h"

typedef struct {
    char *domain;           /* d= signing domain */
    char *selector;         /* selector for DNS key lookup */
    char *privkey_path;     /* path to PEM private key file */
    char *alg;              /* "rsa-sha256", "ed25519-sha256" or "nistp384-sha384";
                               NULL = auto-detect from key */
    uint64_t timestamp;     /* t= unix timestamp; 0 = use current time */
    const char *hash;       /* -11 §3.1: "sha256" (default when NULL), "sha512", or "both" */
    /* Signer gate: before extending an existing DKIM2 chain, dkim2_do_sign
       verifies it (outbound mode: Message-Instances above every signature's
       m= are the ones being signed) and refuses on any failure, with -1 and
       ctx->errmsg starting "not signing: ". A null body Recipe ("b": null)
       on such an unsigned instance is signed over; one an upstream
       signature covers (-11 §13.1) is signed over only for a domain in
       accept_localpass.
       Deprecated and ignored: the -08 option that allowed signing over an
       unsigned null, now the only behaviour. Kept so callers still build. */
    int allow_null_body_recipe;
    /* -11 §12.5: this hop sends copies to more than one address. Adds
       "exploded" to f= when i > 1 (also added, requested or not, when rt=
       holds more than one address); ignored at i = 1. */
    int exploded;
    int skip_timestamp_check;   /* the chain gate ignores t= expiry (harness use) */
    int skip_chain_check;       /* DO NOT USE outside tests: sign without running the
                                   gate, to build deliberately broken chains */
    /* -11 §12.4, contract E3.4: the upward From match (d= below the From
       domain) is signed only when parent_from(from_domain, parent_from_arg)
       returns non-zero; from_domain is the A-label, lowercased, no trailing
       dot. NULL refuses it. A From at or below d= never calls it, and the
       signer looks no Domain Policy Record up. */
    int (*parent_from)(const char *from_domain, void *arg);
    void *parent_from_arg;
    /* -11 §13.1: the domains (NULL-terminated; NULL: none) whose signed Null
       Recipes may be signed over. A domain is the d= of the lowest-i=
       signature whose m= is at or above the instance; it matches exactly,
       ignoring ASCII case and one trailing dot. A chain with a Null
       Recipe from any other domain is refused (-11 §14.2), with
       ", set by <domain>" after the error. */
    char **accept_localpass;
} dkim2_sign_config_t;

/* A parent_from over a list of domains: arg is a NULL-terminated char **;
   non-zero when from_domain is one of them (case-insensitive, one trailing
   dot ignored, U-labels as A-labels). For --parent-from / parent_from=. */
int dkim2_parent_from_list(const char *from_domain, void *arg);

/* Sign the message in ctx.
   ctx must have: headers[], n_headers, body_buf, body_len, mail_from, rcpt_to set.
   On success: returns 0, sets *mi_out and *sig_out to allocated header value strings
   (NOT full "Name: value" — just the value; caller frees).
   On failure: returns -1, ctx->errmsg is set. */
int dkim2_do_sign(dkim2_ctx_t *ctx, const dkim2_sign_config_t *cfg,
    char **mi_out, char **sig_out);
