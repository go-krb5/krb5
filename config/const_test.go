// SPDX-FileCopyrightText: 2017 Jonathan Turner and the gokrb5 contributors
// SPDX-FileCopyrightText: 2020 Jonathan Turner and the gokrb5 contributors
// SPDX-FileCopyrightText: 2025 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package config

// multiKDCConf names four KDCs and four kpasswd servers so a shuffle has something to permute.
const multiKDCConf = `
[libdefaults]
 default_realm = TEST.GOKRB5

[realms]
 TEST.GOKRB5 = {
  kdc = kdc1.test.gokrb5:88
  kdc = kdc2.test.gokrb5:88
  kdc = kdc3.test.gokrb5:88
  kdc = kdc4.test.gokrb5:88
  kpasswd_server = kpasswd1.test.gokrb5:464
  kpasswd_server = kpasswd2.test.gokrb5:464
  kpasswd_server = kpasswd3.test.gokrb5:464
  kpasswd_server = kpasswd4.test.gokrb5:464
 }
`

const (
	krb5Conf = `
[logging]
 default = FILE:/var/log/kerberos/krb5libs.log
 kdc = FILE:/var/log/kerberos/krb5kdc.log
 admin_server = FILE:/var/log/kerberos/kadmind.log

[libdefaults]
 default_realm = TEST.GOKRB5
 dns_lookup_realm = false

 dns_lookup_kdc = false
 #dns_lookup_kdc = true
 ;dns_lookup_kdc = true
#dns_lookup_kdc = true
;dns_lookup_kdc = true
 ticket_lifetime = 10h
 forwardable = yes
 default_keytab_name = FILE:/etc/krb5.keytab

 default_client_keytab_name = FILE:/home/krb5/client.keytab
 default_tkt_enctypes = aes256-cts-hmac-sha1-96 aes128-cts-hmac-sha1-96


[realms]
 TEST.GOKRB5 = {
  kdc = 10.80.88.88:88
  kdc = assume.port.num
  kdc = some.other.port:1234

  kdc* = 10.80.88.88
  kdc = 10.1.2.3.4:88

  admin_server = 10.80.88.88:749
  default_domain = test.gokrb5
 }
 EXAMPLE.COM = {
        kdc = kerberos.example.com
        kdc = kerberos-1.example.com
        admin_server = kerberos.example.com
        auth_to_local = RULE:[1:$1@$0](.*@EXAMPLE.COM)s/.*//
 }
 lowercase.org = {
  kdc = kerberos.lowercase.org
  admin_server = kerberos.lowercase.org
 }


[domain_realm]
 .test.gokrb5 = TEST.GOKRB5

 test.gokrb5 = TEST.GOKRB5

  .example.com = EXAMPLE.COM
 hostname1.example.com = EXAMPLE.COM
 hostname2.example.com = TEST.GOKRB5
 .testlowercase.org = lowercase.org


[appdefaults]
 pam = {
   debug = false

   ticket_lifetime = 36000

   renew_lifetime = 36000
   forwardable = true
   krb4_convert = false
 }
`
	krb5ConfJson = `{
  "LibDefaults": {
    "AllowWeakCrypto": false,
    "Canonicalize": false,
    "CCacheType": 4,
    "Clockskew": 300000000000,
    "DefaultCCacheName": "FILE:/tmp/krb5cc_test",
    "DefaultClientKeytabName": "FILE:/home/krb5/client.keytab",
    "DefaultKeytabName": "FILE:/etc/krb5.keytab",
    "DefaultRealm": "TEST.GOKRB5",
    "DefaultTGSEnctypes": [
      "aes256-cts-hmac-sha1-96",
      "aes128-cts-hmac-sha1-96",
      "aes256-cts-hmac-sha384-192",
      "aes128-cts-hmac-sha256-128",
      "des3-cbc-sha1",
      "arcfour-hmac",
      "camellia128-cts-cmac",
      "camellia256-cts-cmac"
    ],
    "DefaultTktEnctypes": [
      "aes256-cts-hmac-sha1-96",
      "aes128-cts-hmac-sha1-96"
    ],
    "DefaultTGSEnctypeIDs": [
      18,
      17,
      20,
      19
    ],
    "DefaultTktEnctypeIDs": [
      18,
      17
    ],
    "DNSCanonicalizeHostname": true,
    "DNSCanonicalizeHostnameFallback": false,
    "DNSLookupKDC": false,
    "DNSLookupRealm": false,
    "ExtraAddresses": null,
    "Forwardable": true,
    "IgnoreAcceptorHostname": false,
    "K5LoginAuthoritative": true,
    "K5LoginDirectory": "/home/test",
    "KCMSocket": "/var/run/.heim_org.h5l.kcm-socket",
    "KDCDefaultOptions": {
      "Bytes": "AAAAEA==",
      "BitLength": 32
    },
    "KDCTimeSync": 1,
    "NoAddresses": true,
    "PermittedEnctypes": [
      "aes256-cts-hmac-sha1-96",
      "aes128-cts-hmac-sha1-96",
      "aes256-cts-hmac-sha384-192",
      "aes128-cts-hmac-sha256-128",
      "des3-cbc-sha1",
      "arcfour-hmac",
      "camellia128-cts-cmac",
      "camellia256-cts-cmac"
    ],
    "PermittedEnctypeIDs": [
      18,
      17,
      20,
      19
    ],
    "PreferredPreauthTypes": [
      17,
      16,
      15,
      14
    ],
    "Proxiable": false,
    "RDNS": true,
    "RealmTryDomains": -1,
    "RenewLifetime": 0,
    "SafeChecksumType": 8,
    "TicketLifetime": 36000000000000,
    "UDPPreferenceLimit": 1465,
    "VerifyAPReqNofail": false
  },
  "Realms": [
    {
      "Realm": "TEST.GOKRB5",
      "AdminServer": [
        "10.80.88.88:749"
      ],
      "DefaultDomain": "test.gokrb5",
      "KDC": [
        "10.80.88.88:88",
        "assume.port.num:88",
        "some.other.port:1234",
        "10.80.88.88:88"
      ],
      "KPasswdServer": [
        "10.80.88.88:464"
      ],
      "MasterKDC": null
    },
    {
      "Realm": "EXAMPLE.COM",
      "AdminServer": [
        "kerberos.example.com"
      ],
      "DefaultDomain": "",
      "KDC": [
        "kerberos.example.com:88",
        "kerberos-1.example.com:88"
      ],
      "KPasswdServer": [
        "kerberos.example.com:464"
      ],
      "MasterKDC": null
    },
    {
      "Realm": "lowercase.org",
      "AdminServer": [
        "kerberos.lowercase.org"
      ],
      "DefaultDomain": "",
      "KDC": [
        "kerberos.lowercase.org:88"
      ],
      "KPasswdServer": [
        "kerberos.lowercase.org:464"
      ],
      "MasterKDC": null
    }
  ],
  "DomainRealm": {
    ".example.com": "EXAMPLE.COM",
    ".test.gokrb5": "TEST.GOKRB5",
    ".testlowercase.org": "lowercase.org",
    "hostname1.example.com": "EXAMPLE.COM",
    "hostname2.example.com": "TEST.GOKRB5",
    "test.gokrb5": "TEST.GOKRB5"
  }
}`
	krb5Conf2 = `
[logging]
 default = FILE:/var/log/kerberos/krb5libs.log
 kdc = FILE:/var/log/kerberos/krb5kdc.log
 admin_server = FILE:/var/log/kerberos/kadmind.log

[libdefaults]
 noaddresses = true
 default_realm = TEST.GOKRB5
 dns_lookup_realm = false

 dns_lookup_kdc = false
 #dns_lookup_kdc = true
 ;dns_lookup_kdc = true
#dns_lookup_kdc = true
;dns_lookup_kdc = true
 ticket_lifetime = 10h
 forwardable = yes
 default_keytab_name = FILE:/etc/krb5.keytab

 default_client_keytab_name = FILE:/home/krb5/client.keytab
 default_tkt_enctypes = aes256-cts-hmac-sha1-96 aes128-cts-hmac-sha1-96

[domain_realm]
 .test.gokrb5 = TEST.GOKRB5

 test.gokrb5 = TEST.GOKRB5

[appdefaults]
 pam = {
   debug = false

   ticket_lifetime = 36000

   renew_lifetime = 36000
   forwardable = true
   krb4_convert = false
 }
 [realms]
 TEST.GOKRB5 = {
  kdc = 10.80.88.88:88
  kdc = assume.port.num
  kdc = some.other.port:1234

  kdc* = 10.80.88.88
  kdc = 10.1.2.3.4:88

  admin_server = 10.80.88.88:749
  default_domain = test.gokrb5
 }
 EXAMPLE.COM = {
        kdc = kerberos.example.com
        kdc = kerberos-1.example.com
        admin_server = kerberos.example.com
 }
`
	krb5ConfNoBlankLines = `
[logging]
 default = FILE:/var/log/kerberos/krb5libs.log
 kdc = FILE:/var/log/kerberos/krb5kdc.log
 admin_server = FILE:/var/log/kerberos/kadmind.log
[libdefaults]
 default_realm = TEST.GOKRB5
 dns_lookup_realm = false
 dns_lookup_kdc = false
 #dns_lookup_kdc = true
 ;dns_lookup_kdc = true
#dns_lookup_kdc = true
;dns_lookup_kdc = true
 ticket_lifetime = 10h
 forwardable = yes
 default_keytab_name = FILE:/etc/krb5.keytab
 default_client_keytab_name = FILE:/home/krb5/client.keytab
 default_tkt_enctypes = aes256-cts-hmac-sha1-96 aes128-cts-hmac-sha1-96
[realms]
 TEST.GOKRB5 = {
  kdc = 10.80.88.88:88
  kdc = assume.port.num
  kdc = some.other.port:1234
  kdc* = 10.80.88.88
  kdc = 10.1.2.3.4:88
  admin_server = 10.80.88.88:749
  default_domain = test.gokrb5
 }
 EXAMPLE.COM = {
        kdc = kerberos.example.com
        kdc = kerberos-1.example.com
        admin_server = kerberos.example.com
        auth_to_local = RULE:[1:$1@$0](.*@EXAMPLE.COM)s/.*//
 }
[domain_realm]
 .test.gokrb5 = TEST.GOKRB5
 test.gokrb5 = TEST.GOKRB5
`
	krb5ConfTabs = `
[logging]
	default = FILE:/var/log/kerberos/krb5libs.log
	kdc = FILE:/var/log/kerberos/krb5kdc.log
	admin_server = FILE:/var/log/kerberos/kadmind.log

[libdefaults]
	default_realm = TEST.GOKRB5
	dns_lookup_realm = false

	dns_lookup_kdc = false
	#dns_lookup_kdc = true
	;dns_lookup_kdc = true
	#dns_lookup_kdc = true
	;dns_lookup_kdc = true
	ticket_lifetime = 10h
	forwardable = yes
	default_keytab_name = FILE:/etc/krb5.keytab

	default_client_keytab_name = FILE:/home/krb5/client.keytab
	default_tkt_enctypes = aes256-cts-hmac-sha1-96 aes128-cts-hmac-sha1-96


[realms]
	TEST.GOKRB5 = {
		kdc = 10.80.88.88:88
		kdc = assume.port.num
		kdc = some.other.port:1234

		kdc* = 10.80.88.88
		kdc = 10.1.2.3.4:88

		admin_server = 10.80.88.88:749
		default_domain = test.gokrb5
	}
	EXAMPLE.COM = {
		kdc = kerberos.example.com
		kdc = kerberos-1.example.com
		admin_server = kerberos.example.com
		auth_to_local = RULE:[1:$1@$0](.*@EXAMPLE.COM)s/.*//
	}


[domain_realm]
	.test.gokrb5 = TEST.GOKRB5

	test.gokrb5 = TEST.GOKRB5

	.example.com = EXAMPLE.COM
	hostname1.example.com = EXAMPLE.COM
	hostname2.example.com = TEST.GOKRB5


[appdefaults]
	pam = {
	debug = false

	ticket_lifetime = 36000

	renew_lifetime = 36000
	forwardable = true
	krb4_convert = false
}`

	krb5ConfV4Lines = `
[logging]
 default = FILE:/var/log/kerberos/krb5libs.log
 kdc = FILE:/var/log/kerberos/krb5kdc.log
 admin_server = FILE:/var/log/kerberos/kadmind.log

[libdefaults]
 default_realm = TEST.GOKRB5
 dns_lookup_realm = false

 dns_lookup_kdc = false
 #dns_lookup_kdc = true
 ;dns_lookup_kdc = true
#dns_lookup_kdc = true
;dns_lookup_kdc = true
 ticket_lifetime = 10h
 forwardable = yes
 default_keytab_name = FILE:/etc/krb5.keytab

 default_client_keytab_name = FILE:/home/krb5/client.keytab
 default_tkt_enctypes = aes256-cts-hmac-sha1-96 aes128-cts-hmac-sha1-96


[realms]
 TEST.GOKRB5 = {
  kdc = 10.80.88.88:88
  kdc = assume.port.num
  kdc = some.other.port:1234

  kdc* = 10.80.88.88
  kdc = 10.1.2.3.4:88

  admin_server = 10.80.88.88:749
  default_domain = test.gokrb5
    v4_name_convert = {
     host = {
        rcmd = host
     }
   }
 }
 EXAMPLE.COM = {
        kdc = kerberos.example.com
        kdc = kerberos-1.example.com
        admin_server = kerberos.example.com
        auth_to_local = RULE:[1:$1@$0](.*@EXAMPLE.COM)s/.*//
 }


[domain_realm]
 .test.gokrb5 = TEST.GOKRB5

 test.gokrb5 = TEST.GOKRB5

  .example.com = EXAMPLE.COM
 hostname1.example.com = EXAMPLE.COM
 hostname2.example.com = TEST.GOKRB5


[appdefaults]
 pam = {
   debug = false

   ticket_lifetime = 36000

   renew_lifetime = 36000
   forwardable = true
   krb4_convert = false
 }
`
)

const nestedRealmKDC = "kdc1.test.gokrb5:88"

const (
	confFallback     = "fallback"
	secondRealmKDC   = "kdc2.test.gokrb5:88"
	realmTestAthena  = "TEST.ATHENA.MIT.EDU"
	realmAthena      = "ATHENA.MIT.EDU"
	pathNoParameters = "no parameters"
	pathWithPercent  = "FILE:/etc/krb5.keytab?a=b%c"
)

// mitDurationDivergences are the durations MIT krb5 accepts and this library deliberately rejects, with the reason.
var mitDurationDivergences = map[string]string{
	// MIT returns one second for this, reading the leading digits and discarding the fraction and unit that follow
	// rather than rejecting the input; a fraction has no meaning in its grammar, and the time it yields is not the
	// one written.
	"1.5h": "MIT reads only the leading digits and discards the rest",
}
