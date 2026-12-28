<!--
SPDX-FileCopyrightText: 2026 The go-krb5 Authors

SPDX-License-Identifier: Apache-2.0
-->

# krb5-test

What is left of the integration tests of [gokrb5](https://github.com/jcmturner/gokrb5), the project that this is a fork of. They need the
servers of [go-krb5/krb5-test](https://github.com/go-krb5/krb5-test), at fixed addresses, so they are only run by hand:

```shell
test/interop/krb5-test/run.sh
```

| Test                                    | Needs                                                                                     |
| --------------------------------------- | ----------------------------------------------------------------------------------------- |
| `TestClientSuccessfulLoginAD`           | Two domains of Microsoft Active Directory, at `192.168.88.100` and `192.168.88.101`       |
| `TestClientGetServiceTicketAD`          | The same                                                                                  |
| `TestClientGetServiceTicketADCanonicalize` | The same, with a trust between them                                                    |
| `TestClientGetServiceTicketOlderKDC`    | A KDC of an old version of MIT krb5, on port 78 of `10.80.88.88` or of `TEST_KDC_ADDR`    |
| `TestClientFindsTheKDCInDNS`            | A resolver with the `SRV` records of `TEST.GOKRB5`                                        |

The other directories test everything else that these tests did, in containers.
