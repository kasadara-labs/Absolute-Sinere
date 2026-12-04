using System.IO.Compression;
using System.Net;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Security.Cryptography.Xml;
using System.Text;
using System.Text.RegularExpressions;
using System.Xml;
using AbsoluteSinere.Data;
using AbsoluteSinere.Infrastructure;
using AbsoluteSinere.Protocols.Saml;
using AbsoluteSinere.Tests.Infrastructure;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;

namespace AbsoluteSinere.Tests.Saml;

/// <summary>Test SP: key pair, registration, AuthnRequest construction and HTTP-Redirect signing.</summary>
internal sealed class TestSp : IDisposable
{
    public const string Acs = "https://sp.example.test/acs";
    public const string Acs2 = "https://sp.example.test/acs2";
    public const string SsoUrl = SinereWebFactory.Issuer + "/saml/sso";
    public const string Sha256 = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256";
    public const string Sha1 = "http://www.w3.org/2000/09/xmldsig#rsa-sha1";

    public RSA Key { get; } = RSA.Create(2048);
    public X509Certificate2 Certificate { get; }
    public string EntityId { get; } = "https://sp.example.test/" + Guid.NewGuid().ToString("N")[..10];

    public TestSp()
    {
        var req = new CertificateRequest("CN=Test SP", Key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        Certificate = req.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddYears(1));
    }

    public async Task<SamlServiceProvider> RegisterAsync(SinereWebFactory factory, Action<SamlServiceProvider>? configure = null)
    {
        var app = new Application { Name = SinereWebFactory.Unique("saml-app"), Kind = ApplicationKind.Saml };
        var sp = new SamlServiceProvider
        {
            ApplicationId = app.Id,
            EntityId = EntityId,
            DisplayName = "Test SP",
            AcsEndpoints = SamlSpConfig.Serialize(new[] { new SamlAcs(0, Acs, true), new SamlAcs(1, Acs2, false) }),
            SigningCertificates = SamlSpConfig.Serialize(new[] { Convert.ToBase64String(Certificate.RawData) }),
            RequireSignedAuthnRequests = true,
            AttributeRelease = SamlSpConfig.Serialize(new[] { new SamlAttributeRule("email", "urn:oid:0.9.2342.19200300.100.1.3"), new SamlAttributeRule("name", "displayName") }),
        };
        configure?.Invoke(sp);
        await factory.WithDbAsync(async db =>
        {
            db.Applications.Add(app);
            db.SamlServiceProviders.Add(sp);
            await db.SaveChangesAsync();
        });
        return sp;
    }

    public static string NewRequestId() => "_" + Guid.NewGuid().ToString("N");

    public string AuthnRequest(string? id = null, DateTimeOffset? issueInstant = null, string? acsUrl = Acs, string? destination = SsoUrl,
        string? issuer = null, string extraAttributes = "", string inner = "", string prolog = "")
    {
        var attrs = new StringBuilder();
        attrs.Append($" ID=\"{id ?? NewRequestId()}\" Version=\"2.0\" IssueInstant=\"{(issueInstant ?? DateTimeOffset.UtcNow).UtcDateTime:yyyy-MM-ddTHH:mm:ssZ}\"");
        if (destination is not null) attrs.Append($" Destination=\"{destination}\"");
        if (acsUrl is not null) attrs.Append($" AssertionConsumerServiceURL=\"{acsUrl}\" ProtocolBinding=\"urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST\"");
        attrs.Append(extraAttributes);
        return prolog + $"<samlp:AuthnRequest xmlns:samlp=\"urn:oasis:names:tc:SAML:2.0:protocol\" xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\"{attrs}>" +
               $"<saml:Issuer>{issuer ?? EntityId}</saml:Issuer>{inner}" +
               "<samlp:NameIDPolicy Format=\"urn:oasis:names:tc:SAML:2.0:nameid-format:persistent\" AllowCreate=\"true\"/></samlp:AuthnRequest>";
    }

    public static string Deflate(string xml) => Deflate(Encoding.UTF8.GetBytes(xml));

    public static string Deflate(byte[] bytes)
    {
        using var ms = new MemoryStream();
        using (var d = new DeflateStream(ms, CompressionLevel.Optimal, leaveOpen: true)) d.Write(bytes);
        return Convert.ToBase64String(ms.ToArray());
    }

    /// <summary>Builds the HTTP-Redirect query (Bindings section 3.4.4.1); signs when <paramref name="sigAlg"/> is set.</summary>
    public string Query(string xml, string? relayState = null, string? sigAlg = Sha256, RSA? key = null, bool tamper = false)
        => QueryFromEncoded(Deflate(xml), relayState, sigAlg, key, tamper);

    public string QueryFromEncoded(string samlRequestB64, string? relayState = null, string? sigAlg = Sha256, RSA? key = null, bool tamper = false)
    {
        var q = "SAMLRequest=" + Uri.EscapeDataString(samlRequestB64);
        if (relayState is not null) q += "&RelayState=" + Uri.EscapeDataString(relayState);
        if (sigAlg is null) return "?" + q;
        q += "&SigAlg=" + Uri.EscapeDataString(sigAlg);
        var hash = sigAlg == Sha1 ? HashAlgorithmName.SHA1 : sigAlg.EndsWith("sha512") ? HashAlgorithmName.SHA512 : HashAlgorithmName.SHA256;
        var sig = (key ?? Key).SignData(Encoding.UTF8.GetBytes(q), hash, RSASignaturePadding.Pkcs1);
        if (tamper) sig[10] ^= 0x01;
        return "?" + q + "&Signature=" + Uri.EscapeDataString(Convert.ToBase64String(sig));
    }

    public void Dispose()
    {
        Certificate.Dispose();
        Key.Dispose();
    }
}

internal static class SamlAssert
{
    public const string P = "urn:oasis:names:tc:SAML:2.0:protocol";
    public const string A = "urn:oasis:names:tc:SAML:2.0:assertion";

    public static XmlDocument Load(string xml)
    {
        var doc = new XmlDocument { PreserveWhitespace = true, XmlResolver = null };
        doc.LoadXml(xml);
        return doc;
    }

    /// <summary>Verifies the enveloped signature that is a direct child of <paramref name="signedElement"/> and references exactly that element.</summary>
    public static bool VerifyEnveloped(XmlDocument doc, XmlElement signedElement, X509Certificate2 cert)
    {
        var sigs = signedElement.ChildNodes.OfType<XmlElement>().Where(e => e.LocalName == "Signature" && e.NamespaceURI == SignedXml.XmlDsigNamespaceUrl).ToList();
        if (sigs.Count != 1) return false;
        var signed = new SignedXml(doc);
        signed.LoadXml(sigs[0]);
        if (signed.SignedInfo!.References.Count != 1) return false;
        var reference = (Reference)signed.SignedInfo.References[0]!;
        if (reference.Uri != "#" + signedElement.GetAttribute("ID")) return false;
        if (signed.SignatureMethod != SignedXml.XmlDsigRSASHA256Url) return false;
        return signed.CheckSignature(cert, verifySignatureOnly: true);
    }

    /// <summary>Extracts SAMLResponse / RelayState / form action from the auto-POST page.</summary>
    public static (string Action, string Xml, string? RelayState) ParseAutoPost(string html)
    {
        var action = WebUtility.HtmlDecode(Regex.Match(html, "<form method=\"post\" action=\"([^\"]+)\"").Groups[1].Value);
        var resp = WebUtility.HtmlDecode(Regex.Match(html, "name=\"SAMLResponse\" value=\"([^\"]+)\"").Groups[1].Value);
        var relayMatch = Regex.Match(html, "name=\"RelayState\" value=\"([^\"]*)\"");
        return (action, Encoding.UTF8.GetString(Convert.FromBase64String(resp)), relayMatch.Success ? WebUtility.HtmlDecode(relayMatch.Groups[1].Value) : null);
    }
}

internal static class TestSessions
{
    /// <summary>Creates a user + server-side session row and returns a valid session cookie header value.</summary>
    public static async Task<(User User, Session Session, string Cookie)> CreateAsync(SinereWebFactory factory, string amr = "pwd", DateTimeOffset? authTime = null)
    {
        var user = new User
        {
            Username = SinereWebFactory.Unique("saml-user"),
            Email = SinereWebFactory.Unique("u") + "@example.test",
            EmailVerified = true,
            DisplayName = "Saml Tester",
            GivenName = "Saml",
            FamilyName = "Tester",
        };
        var now = DateTimeOffset.UtcNow;
        var session = new Session { UserId = user.Id, AuthTime = authTime ?? now, CreatedAt = now, LastSeenAt = now, AbsoluteExpiresAt = now.AddHours(1), Amr = amr };
        await factory.WithDbAsync(async db =>
        {
            db.Users.Add(user);
            db.Sessions.Add(session);
            await db.SaveChangesAsync();
        });

        var identity = new ClaimsIdentity(SinereSchemes.Session, "name", "role");
        identity.AddClaim(new Claim("sub", user.Id.ToString()));
        identity.AddClaim(new Claim("sid", session.Id.ToString()));
        identity.AddClaim(new Claim("amr", amr));
        identity.AddClaim(new Claim("auth_time", session.AuthTime.ToUnixTimeSeconds().ToString(System.Globalization.CultureInfo.InvariantCulture)));
        identity.AddClaim(new Claim("name", user.DisplayName!));
        var ticket = new AuthenticationTicket(new ClaimsPrincipal(identity),
            new AuthenticationProperties { IssuedUtc = now, ExpiresUtc = now.AddHours(1), AllowRefresh = false }, SinereSchemes.Session);
        var cookieOptions = factory.Services.GetRequiredService<IOptionsMonitor<CookieAuthenticationOptions>>().Get(SinereSchemes.Session);
        var value = cookieOptions.TicketDataFormat.Protect(ticket);
        return (user, session, SinereSchemes.SessionCookieName + "=" + value);
    }
}
