#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include "dkim2_message.h"
#include "dkim2_dnsjson.h"

static void usage(const char *prog) {
    fprintf(stderr,
        "Usage: %s <email.eml> -s SELECTOR -d DOMAIN -k KEYFILE\n"
        "       [--mailfrom ADDR] [--rcptto ADDR]... [--timestamp N]\n"
        "       [--hash sha256|sha512|both]\n"
        "       [--allow-null-body-recipe] [--dns-json PATH] [--ignore-timestamps]\n"
        "       [--exploded] [--parent-from DOMAIN]... [--accept-localpass DOMAIN]...\n"
        "A message already carrying a DKIM2 chain is verified first (keys from\n"
        "--dns-json or $DKIM2_DNS_JSON, else DNS) and is not signed if it fails.\n"
        "A null body Recipe on an UNSIGNED Message-Instance (m= above every\n"
        "signature's m=) is signed over. One an upstream signature covers is\n"
        "signed over only when --accept-localpass DOMAIN (repeatable) names the\n"
        "d= of the signature that first covered it; otherwise the chain is a\n"
        "PERMERROR and is not signed.\n"
        "--allow-null-body-recipe is deprecated and does nothing.\n"
        "--exploded: this hop sends copies to more than one address (f=exploded\n"
        "when i > 1; set anyway when there is more than one --rcptto).\n"
        "--parent-from DOMAIN: -d may sign for a From in this parent domain\n"
        "(repeatable); without it, a From above -d is refused.\n",
        prog);
    exit(1);
}

int main(int argc, char *argv[]) {
    if (argc < 2) usage(argv[0]);

    const char *eml_path  = argv[1];
    const char *selector  = NULL;
    const char *domain    = NULL;
    const char *keyfile   = NULL;
    const char *mailfrom  = "<>";
    char *rcptto[64];
    int n_rcpt = 0;
    long long timestamp = -1;
    const char *hash = NULL;
    const char *dns_json = getenv("DKIM2_DNS_JSON");
    int ignore_ts = 0, exploded = 0;
    char *parents[argc];
    int n_parents = 0;
    char *accept[argc];
    int n_accept = 0;

    for (int i = 2; i < argc; i++) {
        if (strcmp(argv[i], "-s") == 0 && i + 1 < argc)
            selector = argv[++i];
        else if (strcmp(argv[i], "-d") == 0 && i + 1 < argc)
            domain = argv[++i];
        else if (strcmp(argv[i], "-k") == 0 && i + 1 < argc)
            keyfile = argv[++i];
        else if (strcmp(argv[i], "--mailfrom") == 0 && i + 1 < argc)
            mailfrom = argv[++i];
        else if (strcmp(argv[i], "--rcptto") == 0 && i + 1 < argc) {
            if (n_rcpt < 63) rcptto[n_rcpt++] = argv[++i];
        } else if (strcmp(argv[i], "--timestamp") == 0 && i + 1 < argc)
            timestamp = atoll(argv[++i]);
        else if (strcmp(argv[i], "--allow-null-body-recipe") == 0)
            fprintf(stderr, "warning: --allow-null-body-recipe is deprecated and does nothing "
                            "(a null body Recipe on an unsigned instance is always signed over)\n");
        else if (strcmp(argv[i], "--ignore-timestamps") == 0)
            ignore_ts = 1;
        else if (strcmp(argv[i], "--exploded") == 0)
            exploded = 1;
        else if (strcmp(argv[i], "--parent-from") == 0 && i + 1 < argc)
            parents[n_parents++] = argv[++i];
        else if (strcmp(argv[i], "--accept-localpass") == 0 && i + 1 < argc)
            accept[n_accept++] = argv[++i];
        else if (strcmp(argv[i], "--dns-json") == 0 && i + 1 < argc)
            dns_json = argv[++i];
        else if (strcmp(argv[i], "--hash") == 0 && i + 1 < argc) {
            hash = argv[++i];
            if (strcmp(hash, "sha256") != 0 && strcmp(hash, "sha512") != 0 &&
                strcmp(hash, "both") != 0) {
                fprintf(stderr, "--hash must be sha256, sha512, or both\n");
                usage(argv[0]);
            }
        } else { fprintf(stderr, "Unknown option: %s\n", argv[i]); usage(argv[0]); }
    }

    if (!selector || !domain || !keyfile) {
        fprintf(stderr, "-s, -d, and -k are required\n");
        usage(argv[0]);
    }

    dkim2_sign_config_t cfg = {
        .domain       = (char *)domain,
        .selector     = (char *)selector,
        .privkey_path = (char *)keyfile,
        .alg          = NULL,
        .timestamp    = (timestamp >= 0) ? (uint64_t)timestamp : 0,
        .hash         = hash,
        .skip_timestamp_check   = ignore_ts,
        .exploded               = exploded,
        .parent_from            = dkim2_parent_from_list,
        .parent_from_arg        = parents,
        .accept_localpass       = accept,
    };
    parents[n_parents] = NULL;
    accept[n_accept] = NULL;
    if (dns_json && *dns_json) {
        char jerr[256];
        if (dkim2_dns_json_load(dns_json, jerr, sizeof jerr) < 0) {
            fprintf(stderr, "%s\n", jerr);
            return 1;
        }
    }
    rcptto[n_rcpt] = NULL;

    char errbuf[512];
    if (dkim2_sign_message(eml_path, stdout, &cfg,
                           mailfrom, n_rcpt > 0 ? rcptto : NULL,
                           errbuf, sizeof errbuf) != 0) {
        fprintf(stderr, "Sign failed: %s\n", errbuf);
        return 1;
    }
    return 0;
}
