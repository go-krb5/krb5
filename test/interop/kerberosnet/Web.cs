// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.AspNetCore.Authentication.Negotiate;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;

/// <summary>The web client and the web server of .NET, which use the GSS-API of MIT krb5 on Linux.</summary>
static class Web
{
    /// <summary>Answers with the user, an empty field as nothing is delegated, and the body of the request.</summary>
    public static async Task Serve()
    {
        var builder = WebApplication.CreateBuilder();
        builder.Logging.SetMinimumLevel(LogLevel.Warning);
        builder.Services.AddAuthentication(NegotiateDefaults.AuthenticationScheme).AddNegotiate();
        builder.Services.AddAuthorization(options => options.FallbackPolicy = options.DefaultPolicy);
        builder.WebHost.ConfigureKestrel(options =>
        {
            options.ListenAnyIP(80);
            options.ListenAnyIP(443, listen => listen.UseHttps(Certificate()));
        });

        var app = builder.Build();
        app.UseAuthentication();
        app.UseAuthorization();
        app.Map("/", async context =>
        {
            await context.Response.WriteAsync(context.User.Identity?.Name + "||");
            await context.Request.Body.CopyToAsync(context.Response.Body);
        });

        await app.StartAsync();
    }

    static X509Certificate2 Certificate()
    {
        using var key = RSA.Create(2048);
        var request = new CertificateRequest("CN=web.interop.test", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);

        return request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(2));
    }

    /// <summary>Sends its standard input, if there is any, and prints the answer and its status.</summary>
    public static async Task Send(string url)
    {
        using var body = new MemoryStream();
        await Console.OpenStandardInput().CopyToAsync(body);

        using var client = new HttpClient(new SocketsHttpHandler
        {
            Credentials = new CredentialCache { { new Uri(url), "Negotiate", CredentialCache.DefaultNetworkCredentials } },
            SslOptions = { RemoteCertificateValidationCallback = (_, _, _, _) => true },
        });

        using var request = new HttpRequestMessage(body.Length > 0 ? HttpMethod.Post : HttpMethod.Get, url);
        if (body.Length > 0)
        {
            request.Content = new ByteArrayContent(body.ToArray());
        }

        using var response = await client.SendAsync(request);
        Console.Write(await response.Content.ReadAsStringAsync() + "\n" + (int)response.StatusCode);
    }
}
