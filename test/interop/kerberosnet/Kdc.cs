// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography.X509Certificates;
using Kerberos.NET;
using Kerberos.NET.Configuration;
using Kerberos.NET.Crypto;
using Kerberos.NET.Entities;
using Kerberos.NET.Entities.Pac;
using Kerberos.NET.Server;

/// <summary>A KDC of Kerberos.NET for INTEROP.TEST on port 88, which is only on TCP.</summary>
static class Kdc
{
    public const string Realm = "INTEROP.TEST";

    public static readonly EncryptionType[] ETypes =
    [
        EncryptionType.AES256_CTS_HMAC_SHA1_96,
        EncryptionType.AES128_CTS_HMAC_SHA1_96,
        EncryptionType.AES256_CTS_HMAC_SHA384_192,
        EncryptionType.AES128_CTS_HMAC_SHA256_128,
    ];

    static readonly Dictionary<string, string> Passwords = new()
    {
        ["user"] = "Passw0rd-user",
        ["plain"] = "Passw0rd-plain",
        ["HTTP/web.interop.test"] = "Passw0rd-web",
        ["krbtgt/INTEROP.TEST"] = "Passw0rd-krbtgt",
    };

    public static KerberosKey Key(string name, EncryptionType etype) => new(
        Passwords[name],
        new PrincipalName(PrincipalNameType.NT_PRINCIPAL, Realm, name.Split('/')),
        salt: Realm + name.Replace("/", ""),
        etype: etype,
        saltType: SaltType.Rfc4120,
        kvno: 1);

    static void WriteKeytab(string path, string name)
    {
        using var file = new BinaryWriter(File.Create(path));
        new KeyTable(ETypes.Select(etype => Key(name, etype)).ToArray()).Write(file);
    }

    public static async Task Run()
    {
        WriteKeytab("/var/krb5/service.keytab", "HTTP/web.interop.test");
        WriteKeytab("/var/krb5/user.keytab", "user");

        var config = Krb5Config.Kdc();

        var options = new ListenerOptions
        {
            Configuration = config,
            DefaultRealm = Realm,
            IsDebug = true,
            RealmLocator = realm => new RealmService(config),
        };

        using var listener = new TcpListener(IPAddress.Any, 88);
        listener.Start();
        await Web.Serve();
        Console.WriteLine("ready");

        while (true)
        {
            _ = Serve(await listener.AcceptTcpClientAsync(), options);
        }
    }

    // KdcServiceListener of 4.6.168 answers no one anymore once a client has closed its connection.
    static async Task Serve(TcpClient client, KdcServerOptions options)
    {
        using var connection = client;
        var stream = client.GetStream();
        var head = new byte[4];

        while (await stream.ReadAtLeastAsync(head, 4, throwOnEndOfStream: false) == 4)
        {
            var request = new byte[BinaryPrimitives.ReadInt32BigEndian(head)];
            await stream.ReadExactlyAsync(request);

            var response = await new KdcServer(options).ProcessMessage(request);
            BinaryPrimitives.WriteInt32BigEndian(head, response.Length);
            await stream.WriteAsync((byte[])[.. head, .. response.Span]);
        }
    }

    sealed class RealmService(Krb5Config config) : IRealmService, IRealmSettings, IPrincipalService, ITrustedRealmService
    {
        public string Name => Realm;

        public IRealmSettings Settings => this;

        public IPrincipalService Principals => this;

        public ITrustedRealmService TrustedRealms => this;

        public Krb5Config Configuration => config;

        public TimeSpan MaximumSkew => TimeSpan.FromMinutes(5);

        public TimeSpan SessionLifetime => TimeSpan.FromHours(10);

        public TimeSpan MaximumRenewalWindow => TimeSpan.FromDays(7);

        public KerberosCompatibilityFlags Compatibility =>
            KerberosCompatibilityFlags.IsolateRealmsConsistently | KerberosCompatibilityFlags.EnableSpecCompliantCNameHandling;

        public DateTimeOffset Now() => DateTimeOffset.UtcNow;

        // The client of Kerberos.NET asks for user@INTEROP.TEST.
        public IKerberosPrincipal? Find(KrbPrincipalName name, string? realm = null)
        {
            var found = name.FullyQualifiedName.Replace("@" + Realm, "");

            return Passwords.ContainsKey(found) ? new Principal(found) : null;
        }

        public Task<IKerberosPrincipal> FindAsync(KrbPrincipalName name, string? realm = null) => Task.FromResult(Find(name, realm)!);

        public IRealmReferral? ProposeTransit(KrbTgsReq request, PreAuthenticationContext context) => null;

        public X509Certificate2? RetrieveKdcCertificate() => null;

        public IExchangeKey? RetrieveKeyCache(KeyAgreementAlgorithm algorithm) => null;

        public IExchangeKey CacheKey(IExchangeKey key) => key;
    }

    sealed class Principal(string name) : IKerberosPrincipal
    {
        static readonly SecurityIdentifier Domain = new(IdentifierAuthority.NTAuthority, [21, 1, 2, 3], 0);

        public string PrincipalName => name;

        public DateTimeOffset? Expires => DateTimeOffset.UtcNow.AddYears(1);

        public PrincipalType Type => name.Contains('/') ? PrincipalType.Service : PrincipalType.User;

        public SupportedEncryptionTypes SupportedEncryptionTypes =>
            SupportedEncryptionTypes.Aes256CtsHmacSha196 | SupportedEncryptionTypes.Aes128CtsHmacSha196 |
            SupportedEncryptionTypes.Aes256CtsHmacSha384 | SupportedEncryptionTypes.Aes128CtsHmacSha256;

        public IEnumerable<PaDataType> SupportedPreAuthenticationTypes => [PaDataType.PA_ENC_TIMESTAMP];

        public KerberosKey RetrieveLongTermCredential() => Key(name, EncryptionType.AES256_CTS_HMAC_SHA1_96);

        public KerberosKey RetrieveLongTermCredential(EncryptionType etype) => Key(name, etype);

        public void Validate(X509Certificate2Collection certificates)
        {
        }

        public PrivilegedAttributeCertificate GeneratePac() => new()
        {
            LogonInfo = new PacLogonInfo
            {
                DomainName = "INTEROP",
                UserName = name,
                UserDisplayName = name,
                DomainSid = Domain,
                UserSid = new SecurityIdentifier(Domain, 1000),
                GroupSid = new SecurityIdentifier(Domain, 513),
                LogonTime = DateTimeOffset.UtcNow,
                ServerName = "KDC",
                UserAccountControl = UserAccountControlFlags.ADS_UF_NORMAL_ACCOUNT,
                UserFlags = UserFlags.LOGON_WINLOGON,
            },
        };
    }
}
