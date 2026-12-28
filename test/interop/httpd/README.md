<!--
SPDX-FileCopyrightText: 2026 The go-krb5 Authors

SPDX-License-Identifier: Apache-2.0
-->

# Apache httpd and curl

[Apache httpd](https://httpd.apache.org) takes `Negotiate` authentication with [mod_auth_gssapi](https://github.com/gssapi/mod_auth_gssapi), and
[curl](https://curl.se) is the usual client for it. Both use the GSS-API of [MIT krb5](../mit/README.md).

No spec violations were found.

## Apache httpd 2.4.72 with mod_auth_gssapi 1.6.4, and curl 8.14.1

Tested with the versions of Debian 13 and with MIT krb5 1.22.3, over HTTP and HTTPS, with a KDC of MIT krb5.

A client for the server, which works without any of these settings too:

```go
c := spnego.NewClient(cl, nil, "HTTP/web.interop.test",
	spnego.TokenOptions(spnego.MutualAuthentication()), // The server has to prove who it is.
	spnego.ChannelBindingTLSServerEndPoint(),
)
```

A service for curl, where the first setting is for the [KDC of MIT krb5](../mit/README.md):

```go
h := spnego.SPNEGOKRB5Authenticate(inner, kt,
	service.AcceptPACWithoutLogonInfo(true),
	service.RequireChannelBinding(binding), // From gssapi.NewChannelBindingTLSServerEndPoint. Only with HTTPS.
)
```

### Things to know

- **The server doesn't check channel bindings.** It accepts a wrong one, so they don't protect against a relay there.
- **curl sends the channel binding** over HTTPS by itself.
- **curl only delegates with `--delegation`.** With `always`, the service gets the credentials of the user from `DelegatedCredentials`. The server
  puts those that this library delegates into a credential cache if it has `GssapiDelegCcacheDir`.
