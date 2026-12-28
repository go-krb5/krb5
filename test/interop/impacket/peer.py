# SPDX-FileCopyrightText: 2026 The go-krb5 Authors
#
# SPDX-License-Identifier: Apache-2.0

"""What gsspeer.c does as an initiator, and a search of a directory, with Impacket."""

import os
import socket
import struct
import sys

from impacket.krb5.asn1 import AP_REP, EncAPRepPart
from impacket.krb5.ccache import CCache
from impacket.krb5.crypto import Key, _enctype_table
from impacket.krb5.gssapi import GSSAPI, MechIndepToken
from impacket.krb5.kerberosv5 import getKerberosType1
from impacket.ldap.ldap import LDAPConnection
from impacket.spnego import SPNEGO_NegTokenInit, SPNEGO_NegTokenResp
from pyasn1.codec.der import decoder

REALM = 'INTEROP.TEST'
HOST = 'web.interop.test'

os.environ.setdefault('KRB5CCNAME', '/tmp/krb5cc_0')


def get():
    head = sys.stdin.buffer.read(4)
    if not head:
        return None

    return sys.stdin.buffer.read(struct.unpack('>L', head)[0])


def put(token):
    sys.stdout.buffer.write(struct.pack('>L', len(token)) + token)
    sys.stdout.buffer.flush()


def initiate(mech, mode):
    # Without a ticket this asks for one of the service "host".
    _, _, _, ticket = CCache.parseFile(REALM, 'user', 'HTTP/' + HOST)
    cipher, key, token = getKerberosType1('user', '', REALM, '', '', TGS=ticket)
    put(token if mech == 'spnego' else SPNEGO_NegTokenInit(token)['MechToken'])

    reply = get()
    if mech == 'spnego':
        reply = SPNEGO_NegTokenResp(reply)['ResponseToken']

    # getKerberosType3 only reads the reply of the DCE style, which has no framing.
    reply = decoder.decode(MechIndepToken.from_bytes(reply).data[2:], asn1Spec=AP_REP())[0]
    part = decoder.decode(cipher.decrypt(key, 12, reply['enc-part']['cipher'].asOctets()), asn1Spec=EncAPRepPart())[0]
    if part['subkey'].hasValue():
        cipher = _enctype_table[int(part['subkey']['keytype'])]
        key = Key(cipher.enctype, part['subkey']['keyvalue'].asOctets())

    gss = GSSAPI(cipher)

    def wrap(message, n):
        data, header = gss.GSS_Wrap_LDAP(key, message, n)

        return header + data

    def unwrap(token):
        return gss.GSS_Unwrap_LDAP(key, token, 0)[0]

    if mode != 'echo':
        put(wrap(b'hello', 0))
        print(unwrap(get()).decode(), file=sys.stderr)

        return

    n = 0
    while (token := get()) is not None:
        put(wrap(unwrap(token), n))
        n += 1


def search(port, signing):
    # The client has no setting for the port.
    resolve = socket.getaddrinfo
    socket.getaddrinfo = lambda host, p, *args: resolve(host, port if p == 389 else p, *args)

    connection = LDAPConnection('ldap://' + HOST, 'dc=interop,dc=test', signing=signing)
    connection.kerberosLogin('user', '', REALM)

    for entry in connection.search(attributes=['description']):
        print(entry['attributes'][0]['vals'][0])


if sys.argv[1] == 'rewrite':
    CCache.loadFile(sys.argv[2]).saveFile(sys.argv[2])
elif sys.argv[1] == 'search':
    search(sys.argv[2], sys.argv[3] == 'signing')
else:
    initiate(sys.argv[2], sys.argv[-1])
