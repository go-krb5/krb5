# SPDX-FileCopyrightText: 2026 The go-krb5 Authors
#
# SPDX-License-Identifier: Apache-2.0

"""Generate PAC test fixtures with Samba.

Each fixture is a PAC info buffer packed by Samba's NDR library, along with the
values it was packed from, so that the Go implementation can be tested against
a real peer. The fixtures are written to the directory given as the only
argument.
"""

import json
import os
import struct
import sys

import samba
from samba.dcerpc import claims, krb5pac, lsa, netlogon, samr, security
from samba.ndr import ndr_pack

DOMAIN = "S-1-5-21-1111111111-2222222222-3333333333"
RESOURCE = "S-1-5-21-4444444-5555555-6666666"
LM_HASH = bytes(range(0x10, 0x20))
NT_HASH = bytes(range(0xA0, 0xB0))


def pack(kind, info):
    """Returns the bytes of one info buffer, as they appear in a PAC."""
    buffer = krb5pac.PAC_BUFFER()
    buffer.type = kind
    buffer.info = info

    data = krb5pac.PAC_DATA()
    data.num_buffers = 1
    data.version = 0
    data.buffers = [buffer]

    raw = ndr_pack(data)
    count, _, packed_kind, size, offset = struct.unpack_from("<IIIIQ", raw)
    assert (count, packed_kind) == (1, kind)

    return raw[offset:offset + size]


def string(value):
    s = lsa.String()
    s.string = value
    return s


def rid(value, attributes=7):
    group = samr.RidWithAttribute()
    group.rid = value
    group.attributes = attributes
    return group


def rids(*values):
    array = samr.RidWithAttributeArray()
    array.rids = [rid(v) for v in values]
    array.count = len(values)
    return array


def ntlm_credentials():
    for name, flags in (
        ("lm", krb5pac.PAC_CREDENTIAL_NTLM_HAS_LM_HASH),
        ("nt", krb5pac.PAC_CREDENTIAL_NTLM_HAS_NT_HASH),
        ("lm-and-nt", krb5pac.PAC_CREDENTIAL_NTLM_HAS_LM_HASH | krb5pac.PAC_CREDENTIAL_NTLM_HAS_NT_HASH),
    ):
        secpkg = krb5pac.PAC_CREDENTIAL_NTLM_SECPKG()
        secpkg.version = 0
        secpkg.flags = flags

        for field, value, flag in (
            ("lm_password", LM_HASH, krb5pac.PAC_CREDENTIAL_NTLM_HAS_LM_HASH),
            ("nt_password", NT_HASH, krb5pac.PAC_CREDENTIAL_NTLM_HAS_NT_HASH),
        ):
            # A hash whose flag is not set must be ignored, so it is given something other than zeros.
            password = samr.Password()
            password.hash = list(value if flags & flag else b"\xee" * 16)
            setattr(secpkg, field, password)

        packed = ndr_pack(secpkg)

        supplemental = krb5pac.PAC_CREDENTIAL_SUPPLEMENTAL_SECPKG()
        supplemental.package_name = string("NTLM")
        supplemental.credential_size = len(packed)
        supplemental.credential = list(packed)

        data = krb5pac.PAC_CREDENTIAL_DATA()
        data.credential_count = 1
        data.credentials = [supplemental]

        ctr = krb5pac.PAC_CREDENTIAL_DATA_CTR()
        ctr.data = data

        outer = krb5pac.PAC_CREDENTIAL_DATA_NDR()
        outer.ctr = ctr

        yield {
            "name": name, "credential": packed.hex(), "credential_data": ndr_pack(outer).hex(), "flags": flags,
            "lm": LM_HASH.hex() if "lm" in name else None, "nt": NT_HASH.hex() if "nt" in name else None,
        }


def delegations():
    for transited in ([], ["host/one.samba.test@SAMBA.TEST"], ["host/one.samba.test@SAMBA.TEST", "host/two.samba.test@SAMBA.TEST"]):
        info = krb5pac.PAC_CONSTRAINED_DELEGATION()
        info.proxy_target = string("cifs/file.samba.test")
        info.num_transited_services = len(transited)
        info.transited_services = [string(s) for s in transited]

        ctr = krb5pac.PAC_CONSTRAINED_DELEGATION_CTR()
        ctr.info = info

        yield {"target": "cifs/file.samba.test", "transited": transited,
               "buffer": pack(krb5pac.PAC_TYPE_CONSTRAINED_DELEGATION, ctr).hex()}


def device():
    info = krb5pac.PAC_DEVICE_INFO()
    info.rid = 1104
    info.primary_gid = 515
    info.domain_sid = security.dom_sid(DOMAIN)
    info.groups = rids(515, 1200)

    sid = netlogon.netr_SidAttr()
    sid.sid = security.dom_sid("S-1-18-1")
    sid.attributes = 7
    info.sid_count = 1
    info.sids = [sid]

    resource = krb5pac.PAC_DOMAIN_GROUP_MEMBERSHIP()
    resource.domain_sid = security.dom_sid(RESOURCE)
    resource.groups = rids(2001, 2002, 2003)
    info.domain_group_count = 1
    info.domain_groups = [resource]

    ctr = krb5pac.PAC_DEVICE_INFO_CTR()
    ctr.info = info

    return {
        "buffer": pack(krb5pac.PAC_TYPE_DEVICE_INFO, ctr).hex(), "rid": 1104, "primary_group": 515, "domain": DOMAIN,
        "groups": [515, 1200], "extra_sids": ["S-1-18-1"], "resource_domain": RESOURCE, "resource_groups": [2001, 2002, 2003],
    }


CLAIMS = [
    ("ad://ext/count", claims.CLAIM_TYPE_INT64, claims.CLAIM_INT64, [-5, 42]),
    ("ad://ext/size", claims.CLAIM_TYPE_UINT64, claims.CLAIM_UINT64, [2 ** 63, 7]),
    ("ad://ext/department", claims.CLAIM_TYPE_STRING, claims.CLAIM_STRING, ["Engineering", "Zürich"]),
    ("ad://ext/managed", claims.CLAIM_TYPE_BOOLEAN, claims.CLAIM_UINT64, [1]),
]


def device_claims():
    entries = []

    for name, kind, values_type, values in CLAIMS:
        held = values_type()
        held.value_count = len(values)
        held.values = values

        entry = claims.CLAIM_ENTRY()
        entry.id = name
        entry.type = kind
        entry.values = held
        entries.append(entry)

    array = claims.CLAIMS_ARRAY()
    array.claims_source_type = claims.CLAIMS_SOURCE_TYPE_AD
    array.claims_count = len(entries)
    array.claim_entries = entries

    held = claims.CLAIMS_SET()
    held.claims_array_count = 1
    held.claims_arrays = [array]

    ctr = claims.CLAIMS_SET_CTR()
    ctr.claims = held

    ndr = claims.CLAIMS_SET_NDR()
    ndr.claims = ctr

    for name, compression in (
        ("uncompressed", claims.CLAIMS_COMPRESSION_FORMAT_NONE),
        ("xpress-huffman", claims.CLAIMS_COMPRESSION_FORMAT_XPRESS_HUFF),
    ):
        # Samba compresses the claims and fills in both sizes when it packs the metadata.
        metadata = claims.CLAIMS_SET_METADATA()
        metadata.claims_set = ndr
        metadata.compression_format = compression

        mctr = claims.CLAIMS_SET_METADATA_CTR()
        mctr.metadata = metadata

        mndr = claims.CLAIMS_SET_METADATA_NDR()
        mndr.claims = mctr

        yield {"name": name, "buffer": ndr_pack(mndr).hex(),
               "claims": [{"id": i, "type": k, "values": v} for i, k, _, v in CLAIMS]}


def upn():
    for name, extended in (("plain", False), ("with-sam-name-and-sid", True)):
        info = krb5pac.PAC_UPN_DNS_INFO()
        info.upn_name = "jürgen@samba.test"
        info.dns_domain_name = "SAMBA.TEST"
        info.flags = krb5pac.PAC_UPN_DNS_FLAG_CONSTRUCTED

        if extended:
            info.flags |= krb5pac.PAC_UPN_DNS_FLAG_HAS_SAM_NAME_AND_SID
            info.ex = krb5pac.PAC_UPN_DNS_INFO_SAM_NAME_AND_SID()
            info.ex.samaccountname = "jürgen"
            info.ex.objectsid = security.dom_sid(DOMAIN + "-1105")

        yield {"name": name, "buffer": pack(krb5pac.PAC_TYPE_UPN_DNS_INFO, info).hex(), "flags": info.flags,
               "upn": info.upn_name, "dns_domain": info.dns_domain_name}


def main():
    path = os.path.join(sys.argv[1], "pac.json")
    fixture = {
        "generator": "test/interop/samba", "samba": samba.version, "ntlm_credentials": list(ntlm_credentials()),
        "delegations": list(delegations()), "device": device(), "device_claims": list(device_claims()),
        "upn_dns": list(upn()),
    }

    with open(path, "w") as f:
        json.dump(fixture, f, indent=1)
        f.write("\n")

    # The container runs as root, so the file is given to whoever owns the directory.
    owner = os.stat(sys.argv[1])
    os.chown(path, owner.st_uid, owner.st_gid)


if __name__ == "__main__":
    main()
