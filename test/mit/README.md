# MIT krb5 Fixtures

This directory generates test fixtures with MIT krb5, so that the tokens this library reads and the layouts it
produces are checked against a real peer rather than only against itself.

`gssgen.c` establishes a pair of GSS-API Kerberos contexts in one process and protects messages with them using
`gss_wrap`, `gss_wrap_iov` with a header buffer and no trailer buffer, and `gss_get_mic`. It then exports the context
with `gss_krb5_export_lucid_sec_context` to record the key that protects the tokens. `generate.py` runs it in a
throwaway realm created with [k5test](https://pypi.org/project/k5test/) for each encryption type, with an initiator
subkey context, a mutually authenticated context in which the acceptor asserts a subkey, and a `GSS_C_DCE_STYLE`
context.

Run `./generate.sh` from this directory to rebuild the container and regenerate `gssapi/testdata/mit_tokens.json`.
Sealed tokens contain a random confounder and the keys are random, so every run produces different bytes; the
tests in `gssapi/mit_fixtures_test.go` only depend on what MIT krb5 produces, not on particular values.
