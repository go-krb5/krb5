<!--
SPDX-FileCopyrightText: 2026 The go-krb5 Authors

SPDX-License-Identifier: Apache-2.0
-->

# MIT krb5 Fixtures

This directory generates test fixtures with MIT krb5, so that what this library reads and produces is checked against
a real peer rather than only against itself. The container builds MIT krb5 from a release tarball, pinned by version
and SHA-256 in the `Dockerfile`, rather than using a distribution package, so that the fixtures follow current MIT
behaviour.

Run `./generate.sh` to rebuild the container and regenerate the fixtures in `test/testdata/mit`, or name
those to regenerate, as `./generate.sh crypto kdc`:

| Fixture           | What MIT krb5 recorded                                                                                     |
|:------------------|:-----------------------------------------------------------------------------------------------------------|
| `tokens.json`     | `gss_wrap`, `gss_wrap_iov` and `gss_get_mic` tokens for each encryption type, with and without DCE style    |
| `config.json`     | What the profile library and `krb5_init_context` make of a set of `krb5.conf` files, and durations          |
| `ccache.json`     | Credential caches of each file format written by `kinit` and `kvno`, and their contents                    |
| `keytab.json`     | A keytab written by `kadmin.local ktadd` and its entries, and string-to-key results                        |
| `principals.json` | `krb5_parse_name_flags` and `krb5_unparse_name` results for a set of principal names                       |
| `contexts.json`   | GSS-API and SPNEGO context establishment tokens, with the service and `krbtgt` keytabs                    |
| `messages.json`   | `krb5_mk_priv`, `krb5_mk_safe` and `krb5_mk_1cred` messages with the keys that protect them                |
| `crypto.json`     | Encryption, checksums, `krb5_c_prf` and `krb5_c_fx_cf2_simple` for each encryption type                    |
| `kdc.json`        | AS and TGS exchanges with a KDC for each encryption type, with aliases and salts                           |
| `kpasswd.json`    | Password changes with `kpasswd`, with the keys that protect them                                           |

`gssgen.c` produces the Wrap and MIC tokens and `mitfix.c` everything else; `generate.py` runs them in throwaway realms
created with [k5test](https://pypi.org/project/k5test/). Keys, confounders and timestamps are random, so every run
produces different bytes, and the tests only depend on what MIT krb5 produces, not on particular values. The realm
that issues the tickets in `ccache.json` and `contexts.json` gives them a lifetime of ten years, so that the tests can
use them without a KDC.
