CC      = cc
CFLAGS  = -std=c11 -D_DEFAULT_SOURCE -Wall -Wextra -O2 -g -MMD -MP \
          $(shell pkg-config --cflags openssl) \
          $(shell PKG_CONFIG_PATH=/opt/homebrew/lib/pkgconfig pkg-config --cflags libcjson)
LDFLAGS = $(shell pkg-config --libs openssl) \
          $(shell PKG_CONFIG_PATH=/opt/homebrew/lib/pkgconfig pkg-config --libs libcjson) \
          -lresolv -pthread

MILTER_SRC  = /tmp/sendmail-8.18.2
MILTER_INC  = -I$(MILTER_SRC)/include -I$(MILTER_SRC)/include/libmilter
MILTER_LIB  = $(MILTER_SRC)/obj/libmilter/libmilter.a
MILTER_DEFS = -DDARWIN=250000 -DBIND_8_COMPAT -DNETINET6

CORE_SRCS = base64.c tagparse.c dkim2_hash.c dkim2_header.c \
            dkim2_recipe.c dkim2_dns.c dkim2_crypto.c \
            dkim2_sign.c dkim2_verify.c dkim2_message.c dkim2_dnsjson.c \
            dkim2_plan.c dkim2_prefetch.c dkim2_domain.c
CORE_OBJS = $(CORE_SRCS:.c=.o)

all: dkim2-milter dkim2sign dkim2verify

# CLIs only (no milter — avoids the libmilter dependency that is usually absent
# in dev). NOTE: `make test` builds the tests/ binaries but NOT these CLIs, so
# always run `make tools` (or `make check`) before cross-impl interop testing,
# otherwise dkim2sign/dkim2verify may be stale relative to the library sources.
tools: dkim2sign dkim2verify

# Rebuild the CLIs and run the unit tests together — the safe target to use
# before relying on dkim2sign/dkim2verify for interop checks.
check: tools test

dkim2-milter: dkim2_milter.o eml_parse.o $(CORE_OBJS)
	$(CC) $(CFLAGS) -pthread -o $@ $^ $(MILTER_LIB) $(LDFLAGS)

dkim2_milter.o: dkim2_milter.c
	$(CC) $(CFLAGS) $(MILTER_INC) $(MILTER_DEFS) -pthread -c -o $@ $<

%.o: %.c
	$(CC) $(CFLAGS) -c -o $@ $<

TESTS = tests/test_base64 tests/test_tagparse tests/test_hash \
        tests/test_header tests/test_recipe tests/test_crypto \
        tests/test_dns tests/test_verify tests/test_null_body \
        tests/test_body_diff tests/test_strictness \
        tests/test_plan tests/test_prefetch tests/test_threads \
        tests/test_domain tests/test_spec07 tests/test_spec08 tests/test_spec09 \
        tests/test_spec11 tests/test_milter tests/test_malformed_header tests/test_limits

GATE_FIXTURES = tests/.gate-fixtures

test: $(TESTS)
	@for t in $(TESTS); do echo "Running $$t..."; $$t || exit 1; done
	$(MAKE) test-plan-corpus
	$(MAKE) test-signer-gate

# Planned walk vs undo walk on real mail: the Perl fixtures and, when this
# checkout has it, the captured list corpus (CORPUS=... to point elsewhere).
CORPUS ?= ../corpus/results
test-plan-corpus: tests/test_plan_corpus
	@echo "Running tests/test_plan_corpus..."
	@tests/test_plan_corpus ../dns.json ../perl/tests/expected \
	    $(CORPUS)/dns-live.json $(CORPUS)/capture

# Signer gate: needs the fixtures from util/build-signer-gate-fixtures.py.
test-signer-gate: tests/test_signer_gate
	@rm -rf $(GATE_FIXTURES) && python3 ../util/build-signer-gate-fixtures.py $(GATE_FIXTURES)
	@echo "Running tests/test_signer_gate..."
	@tests/test_signer_gate $(GATE_FIXTURES) ../dns.json ../keys/sel1._domainkey.test3.dkim2.com.pem; rc=$$?; rm -rf $(GATE_FIXTURES); exit $$rc

tests/test_signer_gate: tests/test_signer_gate.c eml_parse.o $(CORE_OBJS)
	$(CC) $(CFLAGS) -o $@ $^ $(LDFLAGS)

tests/test_base64: tests/test_base64.c base64.o
	$(CC) $(CFLAGS) -o $@ $^ $(LDFLAGS)

tests/test_tagparse: tests/test_tagparse.c tagparse.o
	$(CC) $(CFLAGS) -o $@ $^ $(LDFLAGS)

tests/test_hash: tests/test_hash.c dkim2_hash.o base64.o
	$(CC) $(CFLAGS) -o $@ $^ $(LDFLAGS)

tests/test_header: tests/test_header.c eml_parse.o $(CORE_OBJS)
	$(CC) $(CFLAGS) -o $@ $^ $(LDFLAGS)

tests/test_recipe: tests/test_recipe.c dkim2_recipe.o base64.o
	$(CC) $(CFLAGS) -o $@ $^ $(LDFLAGS)

tests/test_body_diff: tests/test_body_diff.c dkim2_recipe.o base64.o
	$(CC) $(CFLAGS) -o $@ $^ $(LDFLAGS)

tests/test_crypto: tests/test_crypto.c dkim2_crypto.o base64.o
	$(CC) $(CFLAGS) -o $@ $^ $(LDFLAGS)

tests/test_dns: tests/test_dns.c dkim2_dns.o dkim2_dnsjson.o tagparse.o base64.o
	$(CC) $(CFLAGS) -o $@ $^ $(LDFLAGS)

tests/test_verify: tests/test_verify.c eml_parse.o $(CORE_OBJS)
	$(CC) $(CFLAGS) -o $@ $^ $(LDFLAGS)

tests/test_prefetch: tests/test_prefetch.c eml_parse.o $(CORE_OBJS)
	$(CC) $(CFLAGS) -o $@ $^ $(LDFLAGS)

tests/test_domain: tests/test_domain.c dkim2_domain.o
	$(CC) $(CFLAGS) -o $@ $^ $(LDFLAGS)

tests/test_spec07: tests/test_spec07.c tests/spec_harness.h eml_parse.o $(CORE_OBJS)
	$(CC) $(CFLAGS) -o $@ $(filter-out %.h,$^) $(LDFLAGS)

tests/test_spec08: tests/test_spec08.c tests/spec_harness.h eml_parse.o $(CORE_OBJS)
	$(CC) $(CFLAGS) -o $@ $(filter-out %.h,$^) $(LDFLAGS)

# E3.4 runs ./dkim2sign (order-only: the test need not relink when it changes).
tests/test_spec09: tests/test_spec09.c tests/spec_harness.h eml_parse.o $(CORE_OBJS) | dkim2sign
	$(CC) $(CFLAGS) -o $@ $(filter-out %.h,$^) $(LDFLAGS)

# Runs ./dkim2sign and ./dkim2verify (order-only, as test_spec09).
tests/test_spec11: tests/test_spec11.c tests/spec_harness.h eml_parse.o $(CORE_OBJS) | dkim2sign dkim2verify
	$(CC) $(CFLAGS) -o $@ $(filter-out %.h,$^) $(LDFLAGS)

# The milter's callbacks against a fake libmilter (tests/stub), so this
# runs where sendmail's libmilter is not installed.
tests/test_milter: tests/test_milter.c dkim2_milter.c tests/stub/libmilter/mfapi.h eml_parse.o $(CORE_OBJS)
	$(CC) $(CFLAGS) -Itests/stub -o $@ tests/test_milter.c eml_parse.o $(CORE_OBJS) $(LDFLAGS)

tests/test_malformed_header: tests/test_malformed_header.c tests/spec_harness.h eml_parse.o $(CORE_OBJS)
	$(CC) $(CFLAGS) -o $@ $(filter-out %.h,$^) $(LDFLAGS)

tests/test_limits: tests/test_limits.c tests/spec_harness.h eml_parse.o $(CORE_OBJS)
	$(CC) $(CFLAGS) -o $@ $(filter-out %.h,$^) $(LDFLAGS)

tests/test_plan_corpus: tests/test_plan_corpus.c eml_parse.o $(CORE_OBJS)
	$(CC) $(CFLAGS) -o $@ $^ $(LDFLAGS)

tests/test_plan: tests/test_plan.c eml_parse.o $(CORE_OBJS)
	$(CC) $(CFLAGS) -o $@ $^ $(LDFLAGS)

tests/test_threads: tests/test_threads.c eml_parse.o $(CORE_OBJS)
	$(CC) $(CFLAGS) -o $@ $^ $(LDFLAGS)

tests/test_strictness: tests/test_strictness.c eml_parse.o $(CORE_OBJS)
	$(CC) $(CFLAGS) -o $@ $^ $(LDFLAGS)

# Includes dkim2_verify.c itself (tests the static chain walk), so link every
# core object EXCEPT dkim2_verify.o.
tests/test_null_body: dkim2_verify.c
tests/test_null_body: tests/test_null_body.c eml_parse.o $(filter-out dkim2_verify.o,$(CORE_OBJS))
	$(CC) $(CFLAGS) -o $@ $(filter-out dkim2_verify.c,$^) $(LDFLAGS)

dkim2sign: dkim2sign_cli.o eml_parse.o $(CORE_OBJS)
	$(CC) $(CFLAGS) -o $@ $^ $(LDFLAGS)

dkim2verify: dkim2verify_cli.o eml_parse.o $(CORE_OBJS)
	$(CC) $(CFLAGS) -o $@ $^ $(LDFLAGS)

-include $(CORE_SRCS:.c=.d) dkim2_milter.d dkim2sign_cli.d dkim2verify_cli.d eml_parse.d

clean:
	rm -f *.o *.d dkim2-milter dkim2sign dkim2verify $(TESTS) tests/test_signer_gate \
	      tests/test_plan_corpus
