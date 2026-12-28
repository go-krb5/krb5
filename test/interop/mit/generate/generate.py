# SPDX-FileCopyrightText: 2026 The go-krb5 Authors
#
# SPDX-License-Identifier: Apache-2.0

"""Generate test fixtures with MIT krb5.

Each fixture records what MIT krb5 produces, or what it makes of an input, so
that the Go implementation can be tested against a real peer. The fixtures are
written as JSON files to the directory given as the first argument. Any further
arguments name the fixtures to write, without the .json; the default is all of
them.
"""

import base64
import json
import os
import random
import shutil
import socket
import subprocess
import sys
import tempfile
import threading

import k5test

MITFIX = "/usr/local/bin/mitfix"
GSSGEN = "/usr/local/bin/gssgen"
KINIT = shutil.which("kinit")
KVNO = shutil.which("kvno")

ENCTYPES = [
    ("aes128-cts-hmac-sha1-96", 17),
    ("aes256-cts-hmac-sha1-96", 18),
    ("aes128-cts-hmac-sha256-128", 19),
    ("aes256-cts-hmac-sha384-192", 20),
    ("des3-cbc-sha1", 16),
    ("arcfour-hmac", 23),
    ("camellia128-cts-cmac", 25),
    ("camellia256-cts-cmac", 26),
]

TOKEN_CONTEXTS = [
    ("initiator-subkey", []),
    ("mutual", ["-m"]),
    ("dce", ["-m", "-d"]),
]

LONG_LIFE = "3650d"


def version():
    out = subprocess.run(["krb5-config", "--version"], capture_output=True, text=True, check=True)
    return out.stdout.strip()


def b64(path):
    with open(path, "rb") as f:
        return base64.b64encode(f.read()).decode()


def write(out, name, data):
    path = os.path.join(out, name)
    with open(path, "w") as f:
        json.dump({"generator": "test/interop/mit", "mit_krb5": version(), **data}, f, indent=1)
        f.write("\n")

    # The container runs as root, so the file is given to whoever owns the directory.
    owner = os.stat(out)
    os.chown(path, owner.st_uid, owner.st_gid)


def tokens():
    fixtures = []

    for name, number in ENCTYPES:
        realm = k5test.K5Realm(
            krb5_conf={"libdefaults": {"permitted_enctypes": name, "allow_des3": "true", "allow_rc4": "true", "allow_weak_crypto": "true"}},
            kdc_conf={"realms": {"$realm": {"supported_enctypes": name + ":normal"}}},
            get_creds=True,
        )

        try:
            for context, flags in TOKEN_CONTEXTS:
                fixture = json.loads(realm.run([GSSGEN, *flags, "host@" + realm.hostname]))
                fixture.update(context=context, enctype=number, enctype_name=name)
                fixtures.append(fixture)
        finally:
            realm.stop()

    return {"fixtures": fixtures}


DURATIONS = [
    "28s", "7m ", "6m 9s", "2h", "2h-5s", "2h3m", "2h3m5s", "5d ", "5d-48s", "5d18m", "5d -6m56s", "5d4h",
    "5d4h 1s", "5d4h3m", " \t 15d \n 4h  3m  2s", "10-8:45:0", "1000:67:99", "999:11", "382512", "12:30",
    "12:30:15", "1d12h30m15s", "1d", "0", "-5", "+5", "1.5h", "300ms", "2s ", "1m1h", "1:2:3:4", "1:234",
    "1d1d", "abc", "", " ", "24855d", "24856d", "2147483647", "2147483648", "-2147483648", "596523h",
    "596524h", "1h 2", "1 h", "1d-1", "1d-1:2:3", "1:2:3", "1:02", "01:02:03", "100:100", "1:1:1",
    "1d 1h 1m 1s", "1s1m", "1d1s", "1h1s",
]


def random_durations(n):
    rng = random.Random(4121)
    alphabet = "0123456789dhms:- \t"
    return ["".join(rng.choice(alphabet) for _ in range(rng.randint(1, 8))) for _ in range(n)]


PRINCIPALS = [
    "user", "user@KRBTEST.COM", "user@OTHER.REALM", "host/host.example.com", "host/host.example.com@KRBTEST.COM",
    "a/b/c@KRBTEST.COM", "a\\/b@KRBTEST.COM", "a\\@b@KRBTEST.COM", "a\\\\b@KRBTEST.COM", "a\\nb\\tc\\bd\\0e",
    "a@b@KRBTEST.COM", "user@example.com", "user@example.com@KRBTEST.COM", "@KRBTEST.COM", "", "user@",
    "/user", "user/", "a//b", "user@REALM/WITH/SLASH", "user@REALM\\@AT", "üser@KRBTEST.COM",
    "krbtgt/KRBTEST.COM@KRBTEST.COM", "a\\", "a\\x", "WELLKNOWN/ANONYMOUS@WELLKNOWN:ANONYMOUS",
]


S2K = [
    (17, "password", "ATHENA.MIT.EDUraeburn", "00000001"),
    (18, "password", "ATHENA.MIT.EDUraeburn", "00000002"),
    (19, "password", "10DF9DD783E5BC8ACEA1730E74355F61ATHENA.MIT.EDUraeburn", "00008000"),
    (20, "password", "10DF9DD783E5BC8ACEA1730E74355F61ATHENA.MIT.EDUraeburn", "00008000"),
]

for _etype in (17, 18, 19, 20, 16, 23):
    for _password in ("passwordvalue", "pässwörd", "", "x" * 64):
        for _salt in ("KRBTEST.COMuser", "KRBTEST.COMhosthost.krbtest.com", "", "KRBTEST.COMHTTPweb.krbtest.com"):
            S2K.append((_etype, _password, _salt, ""))
    if _etype in (17, 18):
        S2K.append((_etype, "passwordvalue", "KRBTEST.COMuser", "00001000"))
    if _etype in (19, 20):
        S2K.append((_etype, "passwordvalue", "KRBTEST.COMuser", "00010000"))


CONFIG_HOSTS = [
    "host.example.com", "example.com", "a.b.example.com", "host.dev.example.com", "dev.example.com",
    "crash.example.com", "notexample.com", "10.0.0.1", "HOST.EXAMPLE.COM", "host.example.com.", "unmapped.test",
]

BASE_DOMAINS = """
[domain_realm]
 crash.example.com = CRASH.REALM
 .dev.example.com = DEV.REALM
 example.com = EXAMPLE.REALM
 example.com = SECOND.REALM
"""

CONFIGS = {
    "minimal": "[libdefaults]\n default_realm = EXAMPLE.REALM\n",
    "inline_comment": "[libdefaults]\n default_realm = EXAMPLE.REALM # not a comment\n forwardable = true ; neither\n",
    "comment_lines": "[libdefaults]\n # default_realm = COMMENTED.OUT\n ; default_realm = COMMENTED.OUT\n default_realm = EXAMPLE.REALM\n",
    "first_value_wins": "[libdefaults]\n default_realm = FIRST.REALM\n forwardable = true\n[realms]\n[libdefaults]\n default_realm = SECOND.REALM\n forwardable = false\n",
    "before_first_section": "default_realm = IGNORED.REALM\n[libdefaults]\n default_realm = EXAMPLE.REALM\n",
    "indented_first_section": " [libdefaults]\n default_realm = IGNORED.REALM\n[realms]\n EXAMPLE.REALM = {\n  kdc = kdc.example.com\n }\n",
    "quoted": "[libdefaults]\n default_realm = \"  EXAMPLE.REALM  \" trailing\n default_keytab_name = \"FILE:/a\\tb\"\n",
    "brace_next_line": "[realms]\n EXAMPLE.REALM =\n {\n  kdc = kdc.example.com\n }\n",
    "realm_on_one_line": "[realms]\n EXAMPLE.REALM = { kdc = kdc.example.com }\n",
    "double_close": "[realms]\n EXAMPLE.REALM = {\n  kdc = kdc1.example.com\n  sub = {\n   x = 1\n  }}\n OTHER.REALM = {\n  kdc = kdc.other.realm\n }\n",
    "extra_close": "[realms]\n EXAMPLE.REALM = {\n  kdc = kdc.example.com\n }\n }\n",
    "section_in_subsection": "[realms]\n EXAMPLE.REALM = {\n  sub = {\n[libdefaults]\n",
    "tag_with_space": "[libdefaults]\n default realm = EXAMPLE.REALM\n",
    "text_after_header": "[libdefaults] extra\n default_realm = EXAMPLE.REALM\n",
    "missing_brace": "[realms]\n EXAMPLE.REALM =\n kdc = kdc.example.com\n",
    "merged_realms": "[realms]\n EXAMPLE.REALM = {\n  kdc = kdc1.example.com\n }\n[domain_realm]\n[realms]\n EXAMPLE.REALM = {\n  kdc = kdc2.example.com\n }\n",
    "final_relation": "[realms]\n EXAMPLE.REALM = {\n  kdc* = kdc1.example.com\n  kdc = kdc2.example.com\n }\n",
    "final_value_star": "[realms]\n EXAMPLE.REALM = {\n  kdc = kdc1.example.com*\n  kdc = kdc2.example.com\n }\n",
    "final_subsection_tag": "[realms]\n EXAMPLE.REALM* = {\n  kdc = kdc1.example.com\n }\n EXAMPLE.REALM = {\n  kdc = kdc2.example.com\n }\n",
    "final_subsection_brace": "[realms]\n EXAMPLE.REALM = {\n  kdc = kdc1.example.com\n }*\n EXAMPLE.REALM = {\n  kdc = kdc2.example.com\n }\n",
    "final_section": "[realms]*\n EXAMPLE.REALM = {\n  kdc = kdc1.example.com\n }\n[realms]\n EXAMPLE.REALM = {\n  kdc = kdc2.example.com\n }\n",
    "booleans": "[libdefaults]\n forwardable = on\n proxiable = T\n canonicalize = nil\n noaddresses = OFF\n rdns = 1\n verify_ap_req_nofail = Yes\n",
    "bad_boolean": "[libdefaults]\n forwardable = maybe\n",
    "bad_boolean_init": "[libdefaults]\n allow_weak_crypto = maybe\n",
    "dns_fallback": "[libdefaults]\n dns_canonicalize_hostname = fallback\n dns_fallback = yes\n dns_lookup_kdc = no\n",
    "integers": "[libdefaults]\n clockskew = 600\n kdc_default_options = 1073741840\n udp_preference_limit = 100000\n kdc_timesync = 0\n ccache_type = 3\n realm_try_domains = 1\n",
    "integer_hex": "[libdefaults]\n kdc_default_options = 0x40000010\n clockskew = 5m\n",
    "enctype_lists": "[libdefaults]\n permitted_enctypes = DEFAULT -aes128-cts\n default_tgs_enctypes = aes -aes256-sha1 +AES256-CTS\n default_tkt_enctypes = aes256-cts-hmac-sha1-96,aes128-cts-hmac-sha1-96\n",
    "permitted_default": "[libdefaults]\n permitted_enctypes = aes256-sha2 aes128-sha2\n",
    "enctype_families": "[libdefaults]\n permitted_enctypes = camellia aes rc4 des3\n allow_weak_crypto = true\n",
    "enctype_names": "[libdefaults]\n permitted_enctypes = des3-hmac-sha1 ARCFOUR-HMAC aes128-cts camellia256-cts unknown-type\n",
    "realm_addresses": "[realms]\n EXAMPLE.REALM = {\n  kdc = kdc1.example.com\n  kdc = kdc2.example.com:750\n  kdc = [2001:db8::1]\n  kdc = [2001:db8::2]:750\n  admin_server = [2001:db8::3]:749\n  primary_kdc = primary.example.com\n  master_kdc = master.example.com\n  default_domain = example.com\n }\n OTHER.REALM = {\n  kpasswd_server = kpasswd.other.realm\n  master_kdc = master.other.realm\n }\n",
    "realm_libdefaults": "[libdefaults]\n forwardable = false\n ticket_lifetime = 10h\n EXAMPLE.REALM = {\n  forwardable = true\n  ticket_lifetime = 1h\n }\n",
    "paths": "[libdefaults]\n default_ccache_name = FILE:/run/user/%{uid}/krb5cc\n default_keytab_name = FILE:/etc/%{euid}.keytab\n default_client_keytab_name = FILE:%{TEMP}/%{null}client.keytab\n",
    "include": "[libdefaults]\n default_realm = EXAMPLE.REALM\ninclude @DIR@/realms.conf\n[domain_realm]\n .example.com = EXAMPLE.REALM\n",
    "includedir": "includedir @DIR@/conf.d\n",
    "include_missing": "[libdefaults]\ninclude @DIR@/missing.conf\n",
    "includedir_missing": "includedir @DIR@/missing.d\n",
    "include_indented": "[libdefaults]\n include @DIR@/realms.conf\n",
    "module": "module /nonexistent/profile.so:residual\n[libdefaults]\n default_realm = EXAMPLE.REALM\n",
    "domain_realm": "[libdefaults]\n default_realm = EXAMPLE.REALM\n" + BASE_DOMAINS,
}

CONFIG_FILES = {
    "realms.conf": "[realms]\n EXAMPLE.REALM = {\n  kdc = kdc.example.com\n }\n",
    "conf.d/10_first": "[realms]\n EXAMPLE.REALM = {\n  kdc = kdc1.example.com\n }\n",
    "conf.d/20-second.conf": "[realms]\n EXAMPLE.REALM = {\n  kdc = kdc2.example.com\n }\n",
    "conf.d/.hidden.conf": "[realms]\n EXAMPLE.REALM = {\n  kdc = hidden.example.com\n }\n",
    "conf.d/30-third.rpmsave": "[realms]\n EXAMPLE.REALM = {\n  kdc = rpmsave.example.com\n }\n",
    "conf.d/40-fourth.conf~": "[realms]\n EXAMPLE.REALM = {\n  kdc = backup.example.com\n }\n",
    "conf.d/50-settings": "[libdefaults]\n default_realm = EXAMPLE.REALM\n",
}


def mitfix(args, env, stdin=None):
    proc = subprocess.run([MITFIX, *args], env=env, input=stdin, capture_output=True, text=True)
    if proc.returncode != 0:
        raise RuntimeError("mitfix %s: %s" % (" ".join(args), proc.stderr))
    return json.loads(proc.stdout)


def config():
    cases = []

    with tempfile.TemporaryDirectory() as tmp:
        for name, content in CONFIG_FILES.items():
            path = os.path.join(tmp, name)
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w") as f:
                f.write(content.replace("@DIR@", tmp))

        env = {"PATH": os.environ["PATH"], "HOME": tmp, "TMPDIR": "/tmp"}

        for name, content in CONFIGS.items():
            path = os.path.join(tmp, "krb5.conf")
            with open(path, "w") as f:
                f.write(content.replace("@DIR@", tmp))

            result = mitfix(["profile", *CONFIG_HOSTS], dict(env, KRB5_CONFIG=path))
            cases.append({"name": name, "config": content, "mit": result})

        base = dict(env, KRB5_CONFIG=os.path.join(tmp, "realms.conf"))
        durations = mitfix(["deltat"], base, "".join(d + "\0" for d in DURATIONS + random_durations(400)))

    return {
        "uid": os.getuid(),
        "euid": os.geteuid(),
        "hosts": CONFIG_HOSTS,
        "files": CONFIG_FILES,
        "cases": cases,
        "durations": durations,
    }


def long_lived_realm():
    return k5test.K5Realm(
        krb5_conf={"libdefaults": {"ticket_lifetime": LONG_LIFE, "renew_lifetime": LONG_LIFE, "forwardable": "true", "noaddresses": "false"}},
        kdc_conf={"realms": {"$realm": {"max_life": LONG_LIFE, "max_renewable_life": LONG_LIFE}}},
        get_creds=False,
    )


def kinit(realm, ccache, flags, env=None):
    realm.run([KINIT, "-c", ccache, *flags, realm.user_princ], env=env or realm.env, input=realm.password("user") + "\n")


def ccaches(realm):
    caches = []

    for version in (1, 2, 3, 4):
        env = realm.special_env("cc%d" % version, False, krb5_conf={"libdefaults": {"ccache_type": str(version)}})
        path = os.path.join(realm.tmpdir, "cc%d" % version)
        kinit(realm, path, ["-f", "-p", "-r", "7d", "-a"], env)
        realm.run([KVNO, "-c", path, realm.host_princ], env=env)
        caches.append({"name": "v%d" % version, "file": b64(path), "mit": mitfix(["ccache", "FILE:" + path], env)})

    path = os.path.join(realm.tmpdir, "cc-plain")
    kinit(realm, path, ["-F", "-P", "-A"])
    caches.append({"name": "not-forwardable", "file": b64(path), "mit": mitfix(["ccache", "FILE:" + path], realm.env)})

    return caches


def keytabs(realm):
    keys = "aes256-cts:normal aes128-cts:normal aes256-sha2:normal aes128-sha2:normal"
    service = "svc/multi.krbtest.com"
    unicode_service = "svc/ünicode.krbtest.com"
    path = os.path.join(realm.tmpdir, "multi.keytab")

    realm.run_kadminl("addprinc -randkey -e \"%s\" %s" % (keys, service))
    realm.run_kadminl("addprinc -randkey %s" % unicode_service)
    realm.run_kadminl("ktadd -k %s -e \"%s\" %s" % (path, keys, service))
    realm.run_kadminl("ktadd -k %s -e \"%s\" %s" % (path, keys, service))
    realm.run_kadminl("modprinc -kvno 300 %s" % service)
    realm.run_kadminl("ktadd -k %s -e \"%s\" %s" % (path, keys, service))
    realm.run_kadminl("ktadd -k %s %s" % (path, unicode_service))

    s2k = mitfix(["s2k"], realm.env, "".join("%d\t%s\t%s\t%s\n" % case for case in S2K))

    return {"keytabs": [{"name": "multi", "file": b64(path), "mit": mitfix(["keytab", "FILE:" + path], realm.env)}], "string_to_key": s2k}


def contexts(realm):
    path = os.path.join(realm.tmpdir, "krbtgt.keytab")
    realm.run_kadminl("ktadd -norandkey -k %s krbtgt/%s" % (path, realm.realm))

    kinit(realm, realm.ccache, ["-f"])

    return {
        "realm": realm.realm,
        "service": realm.host_princ,
        "user": realm.user_princ,
        "service_keytab": b64(realm.keytab),
        "krbtgt_keytab": b64(path),
        "contexts": mitfix(["ctx", "host@" + realm.hostname], realm.env),
    }


KDC_CLIENTS = [
    # name, password, addprinc options, the name asked for, whether to request canonicalization
    ("plain", "plain-password", "", "plain", False),
    ("preauth", "preauth-password", "+requires_preauth", "preauth", False),
    ("onlyrealm", "salted-password", "+requires_preauth -e {}:onlyrealm", "onlyrealm", False),
    ("special", "special-password", "+requires_preauth -e {}:special", "special", False),
    ("canonical", "canonical-password", "+requires_preauth", "alias", True),
    ("expired", "expired-password", "+needchange", "expired", False),
    ("mistyped", "mistyped-password", "+requires_preauth", "mistyped", False),
]


def kdc():
    realms = []

    for name, number in ENCTYPES:
        libdefaults = {"permitted_enctypes": name, "allow_des3": "true", "allow_rc4": "true", "udp_preference_limit": "1"}
        realm = k5test.K5Realm(
            krb5_conf={"libdefaults": libdefaults},
            kdc_conf={"realms": {"$realm": {"supported_enctypes": name + ":normal", "master_key_type": name}}},
            create_user=False, get_creds=False,
        )

        try:
            service_alias = "HTTP/alias.krbtest.com"
            realm.run_kadminl("alias %s %s" % (service_alias, realm.host_princ))

            canonicalize = realm.special_env("canonicalize", False, krb5_conf={"libdefaults": {"canonicalize": "true"}})
            clients = []

            for client, password, options, requested, canon in KDC_CLIENTS:
                realm.run_kadminl("addprinc -pw %s %s %s" % (password, options.format(name), client))
                if requested != client:
                    realm.run_kadminl("alias %s %s" % (requested, client))

                typed = "wrong" if client == "mistyped" else password
                result = mitfix(["kdc", requested, typed, realm.host_princ], canonicalize if canon else realm.env)
                clients.append({"name": client, "requested": requested, "password": password, "canonicalize": canon, **result})

            for client, password, target, case in (
                ("plain", "plain-password", service_alias, "service-alias"),
                ("plain", "plain-password", "HTTP/unknown.krbtest.com", "unknown-service"),
                ("nobody", "nobody", realm.host_princ, "unknown-client"),
            ):
                result = mitfix(["kdc", client, password, target], realm.env)
                clients.append({"name": case, "requested": client, "password": password, "canonicalize": False, **result})

            krbtgt = os.path.join(realm.tmpdir, "krbtgt.keytab")
            realm.run_kadminl("ktadd -norandkey -k %s krbtgt/%s" % (krbtgt, realm.realm))

            realms.append({
                "enctype": number, "enctype_name": name, "realm": realm.realm, "service": realm.host_princ,
                "service_keytab": b64(realm.keytab), "krbtgt_keytab": b64(krbtgt), "clients": clients,
            })
        finally:
            realm.stop()

    return {"realms": realms}


class Recorder:
    """Relays TCP connections to a kpasswd server and keeps what each side sent."""

    def __init__(self, port):
        self.port = port
        self.exchanges = []
        self.listener = socket.create_server(("127.0.0.1", 0))
        self.address = "%s:%d" % self.listener.getsockname()
        threading.Thread(target=self.serve, daemon=True).start()

    @staticmethod
    def receive(conn):
        with conn.makefile("rb") as f:
            return f.read(int.from_bytes(f.read(4), "big"))

    def serve(self):
        while True:
            client, _ = self.listener.accept()
            with client, socket.create_connection(("127.0.0.1", self.port)) as server:
                request = self.receive(client)
                server.sendall(len(request).to_bytes(4, "big") + request)
                reply = self.receive(server)
                self.exchanges.append({"request": request.hex(), "reply": reply.hex()})
                client.sendall(len(reply).to_bytes(4, "big") + reply)


def kpasswd():
    realm = k5test.K5Realm(start_kadmind=True, create_user=False, get_creds=False,
                           krb5_conf={"libdefaults": {"udp_preference_limit": "1"}})
    cases = []

    try:
        recorder = Recorder(realm.portbase + 2)
        env = realm.special_env("kpasswd", False, krb5_conf={
            "realms": {"$realm": {"kpasswd_server": recorder.address, "admin_server": recorder.address}}})

        realm.run_kadminl("addpol -minlength 8 strict")

        for name, options, new in (("success", "", "new-password"), ("policy", "-policy strict", "short")):
            realm.run_kadminl("addprinc -pw old-password %s %s" % (options, name))
            proc = subprocess.run([shutil.which("kpasswd"), name], env=env, text=True, capture_output=True,
                                  input="old-password\n%s\n%s\n" % (new, new))
            cases.append({"name": name, "client": name, "new_password": new, "exit_code": proc.returncode,
                          "exchanges": list(recorder.exchanges)})
            recorder.exchanges.clear()

        path = os.path.join(realm.tmpdir, "changepw.keytab")
        realm.run_kadminl("ktadd -norandkey -k %s kadmin/changepw" % path)

        return {"realm": realm.realm, "changepw_keytab": b64(path), "cases": cases}
    finally:
        realm.stop()


REALM_FIXTURES = {
    "ccache": lambda realm: {"realm": realm.realm, "caches": ccaches(realm)},
    "keytab": keytabs,
    "contexts": contexts,
    "messages": lambda realm: mitfix(["msgs"], realm.env),
    "principals": lambda realm: {
        "default_realm": realm.realm,
        "principals": mitfix(["princ"], realm.env, "\n".join(PRINCIPALS) + "\n"),
    },
}


FIXTURES = {
    "tokens": tokens,
    "config": config,
    "crypto": lambda: mitfix(["crypto"], dict(os.environ, KRB5_CONFIG="/dev/null")),
    "kdc": kdc,
    "kpasswd": kpasswd,
}


def main():
    out = sys.argv[1]
    names = sys.argv[2:] or [*FIXTURES, *REALM_FIXTURES]

    unknown = set(names) - set(FIXTURES) - set(REALM_FIXTURES)
    if unknown:
        sys.exit("unknown fixtures: " + ", ".join(sorted(unknown)))

    # "messages" forwards the ticket that "contexts" gets.
    if "messages" in names and "contexts" not in names:
        sys.exit("messages can only be written along with contexts")

    for name, generate in FIXTURES.items():
        if name in names:
            write(out, name + ".json", generate())

    if not any(name in names for name in REALM_FIXTURES):
        return

    realm = long_lived_realm()

    try:
        for name, generate in REALM_FIXTURES.items():
            if name in names:
                write(out, name + ".json", generate(realm))
    finally:
        realm.stop()


if __name__ == "__main__":
    main()
