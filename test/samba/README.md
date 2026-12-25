<!--
SPDX-FileCopyrightText: 2026 The go-krb5 Authors

SPDX-License-Identifier: Apache-2.0
-->

# Samba Fixtures

This directory generates test fixtures with the Python bindings of Samba, for the parts of a PAC that MIT krb5 doesn't write. Run `./generate.sh`
to rebuild the container and regenerate `test/testdata/samba/pac.json`. It needs nothing but Docker.
