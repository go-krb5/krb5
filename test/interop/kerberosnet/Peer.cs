// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

using System.Buffers.Binary;
using System.Formats.Asn1;
using System.Security.Cryptography;
using Kerberos.NET;
using Kerberos.NET.Client;
using Kerberos.NET.Configuration;
using Kerberos.NET.Credentials;
using Kerberos.NET.Crypto;
using Kerberos.NET.Entities;

switch (args[0])
{
    case "kdc":
        await Kdc.Run();
        break;
    case "kinit":
        await Peer.Login(args[1], args[2]);
        break;
    case "http":
        await Web.Send(args[1]);
        break;
    case "init":
        await Peer.Initiate(args[1], args[2]);
        break;
    default:
        await Peer.Accept();
        break;
}

/// <summary>What gsspeer.c does up to the messages, which Kerberos.NET doesn't protect.</summary>
static class Peer
{
    static readonly Stream In = Console.OpenStandardInput();
    static readonly Stream Out = Console.OpenStandardOutput();

    static byte[] Get()
    {
        var head = new byte[4];
        In.ReadExactly(head);

        var token = new byte[BinaryPrimitives.ReadInt32BigEndian(head)];
        In.ReadExactly(token);

        return token;
    }

    static void Put(ReadOnlySpan<byte> token)
    {
        var head = new byte[4];
        BinaryPrimitives.WriteInt32BigEndian(head, token.Length);
        Out.Write(head);
        Out.Write(token);
        Out.Flush();
    }

    static KerberosClient Client(string cache)
    {
        var config = Krb5Config.Parse(File.ReadAllText("/etc/krb5.conf"));
        config.Defaults.DefaultCCacheName = "FILE:" + cache;

        return new KerberosClient(config) { CacheInMemory = false };
    }

    public static async Task Login(string cache, string user)
    {
        using var client = Client(cache);
        await client.Authenticate(new KerberosPasswordCredential(user, Console.ReadLine(), Kdc.Realm));
    }

    public static async Task Initiate(string mechanism, string host)
    {
        using var client = Client("/tmp/krb5cc_0");

        var context = await client.GetServiceTicket(new RequestServiceTicket
        {
            ServicePrincipalName = host.Replace('@', '/'),
            ApOptions = ApOptions.MutualRequired,
            GssContextFlags = GssContextEstablishmentFlag.GSS_C_MUTUAL_FLAG | GssContextEstablishmentFlag.GSS_C_REPLAY_FLAG |
                GssContextEstablishmentFlag.GSS_C_SEQUENCE_FLAG | GssContextEstablishmentFlag.GSS_C_INTEG_FLAG,
        });

        Put((mechanism == "spnego" ? context.ApReq.EncodeGssApi() : GssApiToken.Encode(new Oid(MechType.KerberosGssApi), context.ApReq)).Span);
        var reply = Get();

        if (mechanism == "spnego")
        {
            reply = ResponseToken(reply);
        }

        context.AuthenticateServiceResponse(GssApiToken.Decode(reply).Token);
        Console.Error.WriteLine("goodbye");
    }

    // NegotiationToken.Decode takes negState for an INTEGER, where RFC 4178 Section 4.2.2 has an ENUMERATED.
    static byte[] ResponseToken(byte[] reply)
    {
        var fields = new AsnReader(reply, AsnEncodingRules.DER).ReadSequence(new Asn1Tag(TagClass.ContextSpecific, 1)).ReadSequence();
        var tag = new Asn1Tag(TagClass.ContextSpecific, 2);

        while (!fields.PeekTag().HasSameClassAndValue(tag))
        {
            fields.ReadEncodedValue();
        }

        return fields.ReadSequence(tag).ReadOctetString();
    }

    public static async Task Accept()
    {
        var validator = new KerberosValidator(new KeyTable(File.ReadAllBytes("/var/krb5/service.keytab")));
        var request = await validator.Validate(Get());

        Put(request.CreateResponseMessage().EncodeApplication().Span);
        Console.Error.WriteLine(request.Ticket.CName.FullyQualifiedName + "@" + request.Ticket.CRealm + "|" + (request.DelegationTicket != null ? "delegated" : ""));
    }
}
