<!--
SPDX-FileCopyrightText: 2026 The go-krb5 Authors

SPDX-License-Identifier: Apache-2.0
-->

# Fixtures

Data for the tests, in a directory for what it comes from. The files that end in `.hex` are binary data in hexadecimal.

- `active-directory`: recorded from domain controllers of Microsoft Active Directory by
  [gokrb5](https://github.com/jcmturner/gokrb5), the project that this is a fork of. `pac.hex` is a part of
  `authorization_data.hex`, and most of the others are parts of that. The version of Windows is not recorded. gokrb5 was
  tested with Windows Server 2008 R2, and the claims need at least 2012.
- `gokrb5`: written for the tests of gokrb5. It didn't record which programs made the keytabs, the credential cache and
  the messages to change a password.
- `mit`: from MIT krb5.
  - `asn1.txt` has lines of `src/tests/asn.1/reference_encode.out` in the source of version 1.22.3, for the messages that
    are tested here.
  - `testuser1.testtab` was made by `kadmin.local`, in gokrb5. It didn't record the version.
  - The JSON files are made by [generate.sh](../interop/mit/generate.sh).
- `ms-pac`: the example of
  [MS-PAC Section 3.1](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-pac/7d4f403e-cc0a-455f-8eeb-f38326a903a9).
- `samba`: made with the Python bindings of Samba by [generate.sh](../interop/samba/generate.sh).
