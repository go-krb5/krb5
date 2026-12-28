#!/usr/bin/python3

# SPDX-FileCopyrightText: 2026 The go-krb5 Authors
#
# SPDX-License-Identifier: Apache-2.0

"""Makes the domain trust another one, and the other way around. The arguments are the realm of that, the address of its
KDC, and its SID if it has one. Without arguments, the SID of this domain is printed.

samba-tool can only do that with another domain controller. The KDC of Samba ignores trusts of the type for other KDCs, so
one for such a realm is one for a domain too, with a SID that nobody has.
"""

import sys

import samba
from samba import credentials, param
from samba.auth import system_session
from samba.dcerpc import drsblobs, lsa, security
from samba.lsa_utils import CreateTrustedDomainFallback, OpenPolicyFallback
from samba.samdb import SamDB

lp = param.LoadParm()
lp.load_default()

if len(sys.argv) == 1:
    print(SamDB(session_info=system_session(), lp=lp).get_domain_sid())
    sys.exit()

realm, address = sys.argv[1:3]
sid = sys.argv[3] if len(sys.argv) > 3 else "S-1-5-21-1-2-3"


def connect(basis_connection=None):
    creds = credentials.Credentials()
    creds.guess(lp)
    creds.set_machine_account(lp)

    return lsa.lsarpc("ncalrpc:[auth_type=ncalrpc_as_system]", lp, creds)


def password(text):
    data = list(text.encode("utf-16-le"))

    clear = drsblobs.AuthInfoClear()
    clear.size = len(data)
    clear.password = data

    info = drsblobs.AuthenticationInformation()
    info.LastUpdateTime = samba.unix2nttime(samba.current_unix_time())
    info.AuthType = lsa.TRUST_AUTH_TYPE_CLEAR
    info.AuthInfo = clear

    array = drsblobs.AuthenticationInformationArray()
    array.count = 1
    array.array = [info]

    blob = drsblobs.trustAuthInOutBlob()
    blob.count = 1
    blob.current = array

    return blob


revision = lsa.revision_info1()
revision.revision = 1
revision.supported_features = lsa.LSA_FEATURE_TDO_AUTH_INFO_AES_CIPHER

conn, version, revision, policy = OpenPolicyFallback(connect, "", 1, revision, False, security.SEC_FLAG_MAXIMUM_ALLOWED)

info = lsa.TrustDomainInfoInfoEx()
info.domain_name.string = realm.lower()
info.netbios_name.string = realm.split(".")[0]
info.sid = security.dom_sid(sid)
info.trust_direction = lsa.LSA_TRUST_DIRECTION_INBOUND | lsa.LSA_TRUST_DIRECTION_OUTBOUND
info.trust_type = lsa.LSA_TRUST_TYPE_UPLEVEL
info.trust_attributes = lsa.LSA_TRUST_ATTRIBUTE_FOREST_TRANSITIVE

secret = password("Passw0rd-trust")
handle = CreateTrustedDomainFallback(
    conn, policy, info, lsa.LSA_TRUSTED_DOMAIN_ALL_ACCESS, version, revision, secret, secret
)

etypes = lsa.TrustDomainInfoSupportedEncTypes()
etypes.enc_types = security.KERB_ENCTYPE_AES128_CTS_HMAC_SHA1_96 | security.KERB_ENCTYPE_AES256_CTS_HMAC_SHA1_96
conn.SetInformationTrustedDomain(handle, lsa.LSA_TRUSTED_DOMAIN_SUPPORTED_ENCRYPTION_TYPES, etypes)

with open("/etc/krb5.conf", "a") as f:
    f.write("[realms]\n %s = {\n  kdc = %s:88\n }\n" % (realm, address))
