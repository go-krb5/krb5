"""Generate GSS-API Wrap and MIC token fixtures with MIT krb5.

For each encryption type a throwaway realm is created with k5test, whose
principals only have keys of that type, and gssgen is run in it for each kind
of context. The fixtures are written to stdout as JSON.
"""

import json
import subprocess
import sys

import k5test

ENCTYPES = [
    ("aes128-cts-hmac-sha1-96", 17),
    ("aes256-cts-hmac-sha1-96", 18),
    ("aes128-cts-hmac-sha256-128", 19),
    ("aes256-cts-hmac-sha384-192", 20),
    ("des3-cbc-sha1", 16),
    ("arcfour-hmac", 23),
]

CONTEXTS = [
    ("initiator-subkey", []),
    ("mutual", ["-m"]),
    ("dce", ["-m", "-d"]),
]


def version():
    out = subprocess.run(["krb5-config", "--version"], capture_output=True, text=True, check=True)
    return out.stdout.strip()


def generate(name, number):
    krb5_conf = {
        "libdefaults": {
            "permitted_enctypes": name,
            "allow_des3": "true",
            "allow_rc4": "true",
            "allow_weak_crypto": "true",
        },
    }
    kdc_conf = {
        "realms": {
            "$realm": {"supported_enctypes": name + ":normal"},
        },
    }

    realm = k5test.K5Realm(krb5_conf=krb5_conf, kdc_conf=kdc_conf, get_creds=True)

    try:
        fixtures = []
        service = "host@" + realm.hostname

        for context, flags in CONTEXTS:
            out = realm.run(["/usr/local/bin/gssgen", *flags, service])
            fixture = json.loads(out)
            fixture["context"] = context
            fixture["enctype"] = number
            fixture["enctype_name"] = name
            fixtures.append(fixture)

        return fixtures
    finally:
        realm.stop()


def main():
    fixtures = []

    for name, number in ENCTYPES:
        fixtures.extend(generate(name, number))

    json.dump({"generator": "test/mit", "mit_krb5": version(), "fixtures": fixtures}, sys.stdout, indent=1)
    sys.stdout.write("\n")


if __name__ == "__main__":
    main()
