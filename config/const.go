// SPDX-FileCopyrightText: 2017 Jonathan Turner and the gokrb5 contributors
// SPDX-FileCopyrightText: 2025 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"math"
	"strings"
	"time"

	"github.com/go-krb5/krb5/iana/etypeID"
)

// Names of the relations and sections of krb5.conf.
//
// See https://web.mit.edu/kerberos/krb5-latest/doc/admin/conf_files/krb5_conf.html.
const (
	ConfigKeyAllowWeakCrypto         = "allow_weak_crypto"
	ConfigKeyCanonicalize            = "canonicalize"
	ConfigKeyCredentialCacheType     = "ccache_type"
	ConfigKeyClockSkew               = "clockskew"
	ConfigKeyDefaultCCacheName       = "default_ccache_name"
	ConfigKeyDefaultClientKeytabName = "default_client_keytab_name"
	ConfigKeyDefaultKeytabName       = "default_keytab_name"
	ConfigKeyDefaultRealm            = "default_realm"
	ConfigKeyDefaultTGSENCtypes      = "default_tgs_enctypes"
	ConfigKeyDefaultTKTENCtypes      = "default_tkt_enctypes"
	ConfigKeyDNSCanonicalizeHostname = "dns_canonicalize_hostname"
	ConfigKeyDNSFallback             = "dns_fallback"
	ConfigKeyDNSLookupKDC            = "dns_lookup_kdc"
	ConfigKeyDNSLookupRealm          = "dns_lookup_realm"
	ConfigKeyExtraAddresses          = "extra_addresses"
	ConfigKeyForwardable             = "forwardable"
	ConfigKeyIgnoreAcceptorHostname  = "ignore_acceptor_hostname"
	ConfigKeyK5LoginAuthoritative    = "k5login_authoritative"
	ConfigKeyK5LoginDirectory        = "k5login_directory"
	ConfigKeyKCMSocket               = "kcm_socket"
	ConfigKeyKDCDefaultOptions       = "kdc_default_options"
	ConfigKeyKDCTimeSync             = "kdc_timesync"
	ConfigKeyNoAddresses             = "noaddresses"
	ConfigKeyPermittedEncTypes       = "permitted_enctypes"
	ConfigKeyPreferredPreAuthTypes   = "preferred_preauth_types"
	ConfigKeyProxiable               = "proxiable"
	ConfigKeyRDNS                    = "rdns"
	ConfigKeyRealmTryDomains         = "realm_try_domains"
	ConfigKeyRenewLifetime           = "renew_lifetime"
	ConfigKeySafeChecksumType        = "safe_checksum_type"
	ConfigKeySPAKEPreauthGroups      = "spake_preauth_groups"
	ConfigKeyTicketLifetime          = "ticket_lifetime"
	ConfigKeyUDPPreferenceLimit      = "udp_preference_limit"
	ConfigKeyVerifyAPReqNoFail       = "verify_ap_req_nofail"
	ConfigKeyAdminServer             = "admin_server"
	ConfigKeyDefaultDomain           = "default_domain"
	ConfigKeyDisableEncTimestamp     = "disable_encrypted_timestamp"
	ConfigKeyKDC                     = "kdc"
	ConfigKeyKPasswdServer           = "kpasswd_server"
	ConfigKeyMasterKDC               = "master_kdc"
	ConfigKeyPrimaryKDC              = "primary_kdc"
	ConfigSectionLibDefaults         = "libdefaults"
	ConfigSectionRealms              = "realms"
	ConfigSectionDomainRealm         = "domain_realm"
	ConfigSectionUnknown             = "unknown_section"
)

const (
	protoUDP = "udp"
	protoTCP = "tcp"

	svcKerberos         = "kerberos"
	svcKerberosAdmin    = "kerberos-adm"
	svcKerberosPassword = "kpasswd"
)

const (
	deltatMaxTime = math.MaxInt32
	deltatMinTime = math.MinInt32
	deltatDay     = 24 * 3600
	deltatHour    = 3600
)

const (
	etypeNameDES3        = "des3-cbc-sha1"
	etypeNameRC4         = "arcfour-hmac"
	etypeNameAES128SHA1  = "aes128-cts-hmac-sha1-96"
	etypeNameAES256SHA1  = "aes256-cts-hmac-sha1-96"
	etypeNameCamellia128 = "camellia128-cts-cmac"
	etypeNameCamellia256 = "camellia256-cts-cmac"
	etypeNameAES128SHA2  = "aes128-cts-hmac-sha256-128"
	etypeNameAES256SHA2  = "aes256-cts-hmac-sha384-192"
)

// WeakETypeList is a list of encryption types that have been deemed weak.
//
// ASVS v5.0.0-11.3.2 (L1 / PARTIAL): triple DES and RC4 are missing here, as they are in MIT krb5, so allow_weak_crypto
// = false doesn't withhold them once the application registers them. By default they aren't registered.
// RFC6649 §5 (SHOULD / FULL): single DES and RC4-HMAC-EXP are withheld even if an application registers them, unless
// allow_weak_crypto is set.
// RFC8429 §7 (SHOULD / NONE): triple DES and RC4-HMAC are not in the list, so allow_weak_crypto does not withhold them
// once an application registers them.
const WeakETypeList = "des-cbc-crc des-cbc-md4 des-cbc-md5 des-cbc-raw des3-cbc-raw des-hmac-sha1 arcfour-hmac-exp rc4-hmac-exp arcfour-hmac-md5-exp des"

const (
	// ASVS v5.0.0-13.3.1 (L2 / PARTIAL): the default credential cache is a file with unencrypted session keys, in a
	// directory that all users can write to. Set default_ccache_name, such as to a KCM cache, to change it.
	defaultCCacheName       = "FILE:/tmp/krb5cc_%{uid}"
	defaultConfigPath       = "/etc/krb5.conf"
	defaultClientKeytabName = "/usr/local/var/krb5/user/%{euid}/client.keytab"
	defaultKDCOptions       = 0x00000010
	defaultUDPPreference    = 1465
	maxUDPPreference        = 32700
)

const (
	portKDC     = 88
	portKpasswd = 464
)

// ASVS v5.0.0-15.2.2 (L2 / FULL): a file that includes itself can't exhaust the stack.
const maxIncludeDepth = 32

const (
	parseStateInitComment = iota
	parseStateStdLine
	parseStateGetOBrace
)

var mitETypeNames = map[string]int32{
	"des3-cbc-raw":         etypeID.DES3_CBC_RAW,
	etypeNameDES3:          etypeID.DES3_CBC_SHA1_KD,
	"des3-hmac-sha1":       etypeID.DES3_CBC_SHA1_KD,
	"des3-cbc-sha1-kd":     etypeID.DES3_CBC_SHA1_KD,
	etypeNameRC4:           etypeID.RC4_HMAC,
	"rc4-hmac":             etypeID.RC4_HMAC,
	"arcfour-hmac-md5":     etypeID.RC4_HMAC,
	"arcfour-hmac-exp":     etypeID.RC4_HMAC_EXP,
	"rc4-hmac-exp":         etypeID.RC4_HMAC_EXP,
	"arcfour-hmac-md5-exp": etypeID.RC4_HMAC_EXP,
	etypeNameAES128SHA1:    etypeID.AES128_CTS_HMAC_SHA1_96,
	"aes128-cts":           etypeID.AES128_CTS_HMAC_SHA1_96,
	"aes128-sha1":          etypeID.AES128_CTS_HMAC_SHA1_96,
	etypeNameAES256SHA1:    etypeID.AES256_CTS_HMAC_SHA1_96,
	"aes256-cts":           etypeID.AES256_CTS_HMAC_SHA1_96,
	"aes256-sha1":          etypeID.AES256_CTS_HMAC_SHA1_96,
	etypeNameCamellia128:   etypeID.CAMELLIA128_CTS_CMAC,
	"camellia128-cts":      etypeID.CAMELLIA128_CTS_CMAC,
	etypeNameCamellia256:   etypeID.CAMELLIA256_CTS_CMAC,
	"camellia256-cts":      etypeID.CAMELLIA256_CTS_CMAC,
	etypeNameAES128SHA2:    etypeID.AES128_CTS_HMAC_SHA256_128,
	"aes128-sha2":          etypeID.AES128_CTS_HMAC_SHA256_128,
	etypeNameAES256SHA2:    etypeID.AES256_CTS_HMAC_SHA384_192,
	"aes256-sha2":          etypeID.AES256_CTS_HMAC_SHA384_192,
}

var mitETypeFamilies = map[string][]int32{
	"des3":     {etypeID.DES3_CBC_SHA1_KD},
	"aes":      {etypeID.AES256_CTS_HMAC_SHA1_96, etypeID.AES128_CTS_HMAC_SHA1_96, etypeID.AES256_CTS_HMAC_SHA384_192, etypeID.AES128_CTS_HMAC_SHA256_128},
	"rc4":      {etypeID.RC4_HMAC},
	"camellia": {etypeID.CAMELLIA256_CTS_CMAC, etypeID.CAMELLIA128_CTS_CMAC},
}

// ASVS v5.0.0-11.2.3 (L2 / PARTIAL): this is the order of MIT krb5, and the types that come first have a MAC of only 96
// bits. Set permitted_enctypes to change it.
// ASVS v5.0.0-11.4.1 (L1 / PARTIAL): the types with HMAC-SHA1 come before those with SHA-2. Triple DES and RC4 are
// named, but only used if the application registers them.
// RFC4757 §8 (RECOMMENDED / FULL): RC4 is after the AES types.
// RFC8429 §7 (SHOULD / PARTIAL): triple DES and RC4-HMAC are named, and so asked for by default once an application
// registers them.
var defaultETypeNames = []string{
	etypeNameAES256SHA1,
	etypeNameAES128SHA1,
	etypeNameAES256SHA2,
	etypeNameAES128SHA2,
	etypeNameDES3,
	etypeNameRC4,
	etypeNameCamellia128,
	etypeNameCamellia256,
}

var libDefaultSetters = map[string]libDefaultSetter{
	ConfigKeyAllowWeakCrypto: booleanSetter(func(l *LibDefaults, v bool) { l.AllowWeakCrypto = v }),
	ConfigKeyCanonicalize:    booleanSetter(func(l *LibDefaults, v bool) { l.Canonicalize = v }),
	ConfigKeyCredentialCacheType: integerSetter(func(l *LibDefaults, v int) {
		l.CCacheType = v
	}),
	ConfigKeyClockSkew:               durationSetter(func(l *LibDefaults, v time.Duration) { l.Clockskew = v }),
	ConfigKeyDefaultCCacheName:       pathSetter(func(l *LibDefaults, v string) { l.DefaultCCacheName = v }),
	ConfigKeyDefaultClientKeytabName: pathSetter(func(l *LibDefaults, v string) { l.DefaultClientKeytabName = v }),
	ConfigKeyDefaultKeytabName:       pathSetter(func(l *LibDefaults, v string) { l.DefaultKeytabName = v }),
	ConfigKeyDefaultRealm: func(l *LibDefaults, v string) error {
		l.DefaultRealm = v

		return nil
	},
	ConfigKeyDNSCanonicalizeHostname: func(l *LibDefaults, s string) error {
		if strings.EqualFold(s, "fallback") {
			l.DNSCanonicalizeHostname, l.DNSCanonicalizeHostnameFallback = false, true

			return nil
		}

		v, err := parseBoolean(s)
		if err != nil {
			return err
		}

		l.DNSCanonicalizeHostname, l.DNSCanonicalizeHostnameFallback = v, false

		return nil
	},
	ConfigKeyForwardable:            booleanSetter(func(l *LibDefaults, v bool) { l.Forwardable = v }),
	ConfigKeyIgnoreAcceptorHostname: booleanSetter(func(l *LibDefaults, v bool) { l.IgnoreAcceptorHostname = v }),
	ConfigKeyK5LoginAuthoritative:   booleanSetter(func(l *LibDefaults, v bool) { l.K5LoginAuthoritative = v }),
	ConfigKeyK5LoginDirectory: func(l *LibDefaults, v string) error {
		l.K5LoginDirectory = v

		return nil
	},
	ConfigKeyKCMSocket: func(l *LibDefaults, v string) error {
		l.KCMSocket = v

		return nil
	},
	ConfigKeyKDCDefaultOptions: func(l *LibDefaults, s string) error {
		v, err := parseKDCOptions(s)
		if err != nil {
			return err
		}

		l.KDCDefaultOptions = kdcOptions(v)

		return nil
	},
	ConfigKeyKDCTimeSync: integerSetter(func(l *LibDefaults, v int) { l.KDCTimeSync = v }),
	ConfigKeyNoAddresses: booleanSetter(func(l *LibDefaults, v bool) { l.NoAddresses = v }),
	ConfigKeyProxiable:   booleanSetter(func(l *LibDefaults, v bool) { l.Proxiable = v }),
	ConfigKeyRDNS:        booleanSetter(func(l *LibDefaults, v bool) { l.RDNS = v }),
	ConfigKeyRenewLifetime: durationSetter(func(l *LibDefaults, v time.Duration) {
		l.RenewLifetime = v
	}),
	ConfigKeyPreferredPreAuthTypes: func(l *LibDefaults, s string) error {
		v, err := parsePreauthTypes(s)
		if err != nil {
			return err
		}

		l.PreferredPreauthTypes = v

		return nil
	},
	ConfigKeyRealmTryDomains: integerSetter(func(l *LibDefaults, v int) { l.RealmTryDomains = v }),
	ConfigKeySafeChecksumType: integerSetter(func(l *LibDefaults, v int) {
		l.SafeChecksumType = v
	}),
	ConfigKeySPAKEPreauthGroups: func(l *LibDefaults, v string) error {
		l.SPAKEPreauthGroups = splitETypeList(v)

		return nil
	},
	ConfigKeyTicketLifetime: durationSetter(func(l *LibDefaults, v time.Duration) {
		l.TicketLifetime = v
	}),
	ConfigKeyUDPPreferenceLimit: integerSetter(func(l *LibDefaults, v int) {
		switch {
		case v < 0:
			v = defaultUDPPreference
		case v > maxUDPPreference:
			v = maxUDPPreference
		}

		l.UDPPreferenceLimit = v
	}),
	ConfigKeyVerifyAPReqNoFail: booleanSetter(func(l *LibDefaults, v bool) { l.VerifyAPReqNofail = v }),
}

var realmLibDefaultKeys = []string{
	ConfigKeyCanonicalize,
	ConfigKeyForwardable,
	ConfigKeyNoAddresses,
	ConfigKeyPreferredPreAuthTypes,
	ConfigKeyProxiable,
	ConfigKeyRenewLifetime,
	ConfigKeyTicketLifetime,
	ConfigKeyVerifyAPReqNoFail,
}
