#pragma once
#include "dkim2_internal.h"

/* Every i= and m= names one hop, and a chain has at most this many. */
#define DKIM2_MAX_CHAIN_LENGTH 32

/* Local limit (contract D3): an s= with more items than this, in any
   groups, is "has more than 8 signatures" -- every item can cost a key
   lookup and a verification. */
#define DKIM2_MAX_SIGNATURES 8

/* Local limits, not the draft's: no header field longer than this many
   octets (its name through the last octet of its last line, every fold
   counted, the line break that ends it not), and no rt= with more than
   this many addresses. Either is a PERMERROR to the verifier and a
   refusal to the signer. */
#define DKIM2_MAX_FIELD_LENGTH 65536
#define DKIM2_MAX_RECIPIENTS 100

/* The largest number an i= or m= may be written as (at most two digits). */
#define DKIM2_MAX_CHAIN_NUMBER 99

/* 0 when v is a chain number, or NULL (an absent tag is left to the
   callers). Otherwise non-zero, with the PERMERROR written to errbuf, the
   field named by its own number as written (ident: a DKIM2-Signature's i=,
   a Message-Instance's m=; NULL means v), contract C6 forms:
   not 1*DIGIT in ASCII, or zero: "PERMERROR: <field> i=<ident> syntax
   error" (m= for a Message-Instance); more than two digits or above
   DKIM2_MAX_CHAIN_NUMBER: "PERMERROR: DKIM2-Signature i=<ident>[ m=<v>]
   exceeds the maximum chain number of 99"; above DKIM2_MAX_CHAIN_LENGTH:
   "... exceeds the maximum chain length of 32". "01" is 1;
   nothing is converted that could overflow. errbuf/errbufsz may be NULL/0. */
int dkim2_chain_number_error(const char *field, const char *tag, const char *v,
                             const char *ident, char *errbuf, size_t errbufsz);

/* Parse a Message-Instance header value (everything after "Message-Instance:").
   Tag names are case insignificant; a tag repeated in any case is a parse
   error ("PERMERROR Message-Instance m=<x> syntax error" via _err).
   Returns allocated struct or NULL on parse error. */
dkim2_mi_t *dkim2_mi_parse(const char *value);

/* Same as dkim2_mi_parse, but on failure (NULL) writes a specific,
   reportable reason to errbuf when one applies (currently: -11 §9.3
   duplicate hash algorithm in h=, formatted as the full PERMERROR string).
   errbuf is left as an empty string for any other failure (malloc/syntax) --
   those remain indistinguishable from "no Message-Instance present" to the
   caller, same as dkim2_mi_parse. errbuf/errbufsz may be NULL/0, in which
   case this behaves exactly like dkim2_mi_parse. */
dkim2_mi_t *dkim2_mi_parse_err(const char *value, char *errbuf, size_t errbufsz);

void dkim2_mi_free(dkim2_mi_t *mi);

/* Format a Message-Instance header value (caller frees). */
char *dkim2_mi_format(const dkim2_mi_t *mi);

/* Parse a DKIM2-Signature header value.
   mf= and rt= are base64-decoded into the struct.
   Returns allocated struct or NULL if any required tag is absent. */
dkim2_sig_t *dkim2_sig_parse(const char *value);
/* As dkim2_sig_parse(); on failure errbuf gets the PERMERROR to report:
   "PERMERROR: DKIM2-Signature i= tag=i missing" when i= is missing,
   "PERMERROR: DKIM2-Signature i=<as written> syntax error" when it is not a
   positive integer; the dkim2_chain_number_error() text
   when i= or m= is not a chain number; "PERMERROR DKIM2-Signature i=<x>
   syntax error" when t= is not 1*DIGIT (-11 §10.4); else "PERMERROR
   DKIM2-Signature is malformed". */
dkim2_sig_t *dkim2_sig_parse_err(const char *value, char *errbuf, size_t errbufsz);
void dkim2_sig_free(dkim2_sig_t *sig);

/* Format a DKIM2-Signature header value.
   If empty_sig is non-zero, s= signature values are set to "" (for the -11 §12.8 signing input).
   Caller frees. */
char *dkim2_sig_format(const dkim2_sig_t *sig, int empty_sig);

/* Parse one Message-Instance (is_sig 0) or DKIM2-Signature (is_sig 1)
   field value into ctx->mi_list / ctx->sig_list; one that does not parse
   goes on ctx->bad_list with its error, the first of each kind also into
   ctx->mi_error / ctx->sig_error. Every field is counted (ctx->n_mi_fields,
   ctx->n_sig_fields); past DKIM2_MAX_CHAIN_LENGTH of a kind none is kept.
   Returns 0, or -1 when out of memory. */
int dkim2_ctx_add_field(dkim2_ctx_t *ctx, int is_sig, const char *value);

void dkim2_badfield_free(dkim2_badfield_t *b);

/* Non-zero when field -- one logical header field as the parsers keep it,
   "Name: value\r\n" with its continuation lines -- is not a header field.
   Its name (1*(any octet but WSP, CR, LF and ":")) must start the field
   and be followed by ":", optionally after WSP (RFC 5322 obsolete syntax),
   never after a fold. No colon, white space inside the name, an
   empty name, or a field that starts with white space (a continuation of
   nothing) is malformed: such a line is in no header hash, so the
   verifier gives "PERMERROR: malformed header field" and the signer
   refuses (CVE-2026-129847). */
int dkim2_header_field_malformed(const char *field);

/* Non-zero when any of the n fields is malformed (above). */
int dkim2_headers_malformed(const char *const *fields, int n);

/* Non-zero when field ("Name: value\r\n", as above) is longer than
   DKIM2_MAX_FIELD_LENGTH octets. A bare LF counts as the CRLF it is sent
   as; the final line break is not counted. */
int dkim2_header_field_too_long(const char *field);

/* Non-zero when any of the n fields is too long (above). */
int dkim2_headers_too_long(const char *const *fields, int n);
