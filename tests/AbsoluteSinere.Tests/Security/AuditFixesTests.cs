using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Xml.Linq;
using AbsoluteSinere.Data;
using AbsoluteSinere.Infrastructure;
using AbsoluteSinere.Tests.CrossDevice;
using AbsoluteSinere.Tests.Infrastructure;
using Microsoft.EntityFrameworkCore;
using static AbsoluteSinere.Tests.Infrastructure.TestFlows;

namespace AbsoluteSinere.Tests.Security;

/// <summary>Regression tests for the V1.1 security audit (docs/security-audit-2026-11-21-v1.1.md).</summary>
[TestClass]
public sealed partial class AuditFixesTests
{
    private static SinereWebFactory _f = null!;

    [ClassInitialize]
    public static void Init(TestContext _) => _f = new SinereWebFactory();

    [ClassCleanup]
    public static void Cleanup() => _f.Dispose();

    [GeneratedRegex("data-af=\"([^\"]+)\"")]
    private static partial Regex AfAttribute();

    [GeneratedRegex("name=\"code\" value=\"(\\d\\d)\"")]
    private static partial Regex CodeChoice();

    private static async Task<HttpClient> AdminAsync()
    {
        var c = _f.CreateClient();
        await LoginAsync(c, await CreateUserAsync(_f, admin: true), returnUrl: "/admin/");
        var me = await c.GetAsync("/api/admin/me");
        var xsrf = me.Headers.GetValues("Set-Cookie").Select(v => v.Split(';')[0]).First(v => v.StartsWith("XSRF-TOKEN=", StringComparison.Ordinal))["XSRF-TOKEN=".Length..];
        c.DefaultRequestHeaders.Add("X-XSRF-TOKEN", Uri.UnescapeDataString(xsrf));
        return c;
    }

    private static object ClientBody(string[] redirects, string clientType = "Public", string[]? grants = null, string[]? scopes = null, string? clientId = null) => new
    {
        newApplicationName = SinereWebFactory.Unique("app"), clientId, displayName = "C", clientType, allowedGrantTypes = grants ?? new[] { "authorization_code" },
        redirectUris = redirects, postLogoutRedirectUris = Array.Empty<string>(), allowedScopes = scopes ?? new[] { "openid" },
        requirePkce = true, includeRolesInTokens = false, deviceCodeTrusted = false,
    };

    [TestMethod]
    public async Task M6_IntegerEnums_AreRejected()
    {
        var admin = await AdminAsync();
        var me = await admin.GetFromJsonAsync<JsonElement>("/api/admin/me");
        var res = await admin.PostAsync($"/api/admin/users/{me.GetProperty("userId").GetString()}/type", new StringContent("{\"userType\":2}", Encoding.UTF8, "application/json"));
        Assert.AreEqual(HttpStatusCode.BadRequest, res.StatusCode);
        Assert.AreEqual(HttpStatusCode.OK, (await admin.GetAsync("/api/admin/me")).StatusCode, "the administrator keeps access");
    }

    [TestMethod]
    public async Task M8_SvgLogo_AllowlistBlocksActiveContent()
    {
        var admin = await AdminAsync();
        async Task<HttpStatusCode> Upload(string svg)
        {
            var content = new MultipartFormDataContent { { new ByteArrayContent(Encoding.UTF8.GetBytes(svg)) { Headers = { ContentType = new MediaTypeHeaderValue("image/svg+xml") } }, "file", "l.svg" } };
            return (await admin.PostAsync("/api/admin/branding/logo", content)).StatusCode;
        }
        Assert.AreEqual(HttpStatusCode.BadRequest, await Upload("<svg xmlns=\"http://www.w3.org/2000/svg\"><style></style><script>alert(1)</script></svg>"));
        Assert.AreEqual(HttpStatusCode.BadRequest, await Upload("<svg xmlns=\"http://www.w3.org/2000/svg\"><circle style=\"fill:red\" r=\"1\"/></svg>"));
        Assert.AreEqual(HttpStatusCode.BadRequest, await Upload("<svg xmlns=\"http://www.w3.org/2000/svg\" xmlns:h=\"http://www.w3.org/1999/xhtml\"><h:script>x</h:script></svg>"));
        Assert.AreEqual(HttpStatusCode.BadRequest, await Upload("<svg xmlns=\"http://www.w3.org/2000/svg\"><rect fill=\"url(https://evil.example/x)\" width=\"1\" height=\"1\"/></svg>"));
        Assert.AreEqual(HttpStatusCode.OK, await Upload("<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 2 2\"><defs><linearGradient id=\"g\"><stop offset=\"0\" stop-color=\"#000\"/></linearGradient></defs><rect fill=\"url(#g)\" width=\"2\" height=\"2\"/></svg>"));
        await admin.PostAsync("/api/admin/branding/reset", null);
    }

    [TestMethod]
    public async Task L2_L17_I7_ClientValidation()
    {
        var admin = await AdminAsync();
        Assert.AreEqual(HttpStatusCode.BadRequest, (await admin.PostAsJsonAsync("/api/admin/clients", ClientBody(["https://ok.example/cb\nhttp://evil.example/cb"]))).StatusCode, "newline smuggling");
        Assert.AreEqual(HttpStatusCode.BadRequest, (await admin.PostAsJsonAsync("/api/admin/clients", ClientBody(["https://ok.example/cb"], clientId: Guid.NewGuid().ToString()))).StatusCode, "GUID client id");
        Assert.AreEqual(HttpStatusCode.BadRequest, (await admin.PostAsJsonAsync("/api/admin/clients", ClientBody(["https://ok.example/cb"], scopes: ["openid", Platform.ApiKeyIntrospectScope]))).StatusCode, "introspection scope on a public client");
    }

    [TestMethod]
    public async Task L1_EncryptingApi_CannotBeCombinedWithOtherAudiences()
    {
        using var key = RSA.Create(2048);
        var admin = await AdminAsync();
        async Task<(string AppId, string Scope)> Api(bool encrypt)
        {
            var app = await (await admin.PostAsJsonAsync("/api/admin/applications", new
            {
                name = SinereWebFactory.Unique("api"), kind = "Api", audience = "https://api.example/" + Guid.NewGuid().ToString("N")[..8], qrLoginEnabled = false,
                accessTokenEncryptionEnabled = encrypt, accessTokenEncryptionKey = encrypt ? key.ExportSubjectPublicKeyInfoPem() : null,
            })).Content.ReadFromJsonAsync<JsonElement>();
            var scope = SinereWebFactory.Unique("s");
            await admin.PostAsJsonAsync("/api/admin/scopes", new { name = scope, kind = "Resource", applicationId = app.GetProperty("id").GetString() });
            return (app.GetProperty("id").GetString()!, scope);
        }
        var (encApp, encScope) = await Api(true);
        var (_, plainScope) = await Api(false);
        var created = await (await admin.PostAsJsonAsync("/api/admin/clients", new
        {
            applicationId = encApp, displayName = "Worker", clientType = "Confidential", allowedGrantTypes = new[] { "client_credentials" },
            redirectUris = Array.Empty<string>(), postLogoutRedirectUris = Array.Empty<string>(), allowedScopes = new[] { encScope, plainScope },
            requirePkce = true, includeRolesInTokens = false, deviceCodeTrusted = false,
        })).Content.ReadFromJsonAsync<JsonElement>();
        var id = created.GetProperty("client").GetProperty("clientId").GetString()!;
        var (status, body) = await TokenAsync(_f.CreateClient(), new() { ["grant_type"] = "client_credentials", ["scope"] = encScope + " " + plainScope }, id, created.GetProperty("secret").GetString()!);
        Assert.AreEqual(HttpStatusCode.BadRequest, status);
        Assert.AreEqual("invalid_scope", body.GetProperty("error").GetString());
    }

    [TestMethod]
    public async Task L3_FederationSecret_MustBeReenteredWhenAuthorityChanges()
    {
        var admin = await AdminAsync();
        var created = await (await admin.PostAsJsonAsync("/api/admin/federation/providers", new
        {
            name = SinereWebFactory.Unique("fed").ToLowerInvariant(), displayName = "Fed", kind = "oidc", authority = "https://login.microsoftonline.com/00000000-0000-0000-0000-000000000001/v2.0",
            clientId = "abc", clientSecret = "s3cret", scopes = "openid", allowJitProvisioning = true, emailClaim = "email", nameClaim = "name", groupsClaim = "groups",
        })).Content.ReadFromJsonAsync<JsonElement>();
        var id = created.GetProperty("id").GetString();
        var res = await admin.PutAsJsonAsync($"/api/admin/federation/providers/{id}", new
        {
            name = created.GetProperty("name").GetString(), displayName = "Fed", kind = "oidc", authority = "https://login.microsoftonline.com/00000000-0000-0000-0000-000000000002/v2.0",
            clientId = "abc", scopes = "openid", allowJitProvisioning = true, emailClaim = "email", nameClaim = "name", groupsClaim = "groups",
        });
        Assert.AreEqual(HttpStatusCode.BadRequest, res.StatusCode);
        StringAssert.Contains(await res.Content.ReadAsStringAsync(), "clientSecret");
    }

    [TestMethod]
    public async Task M4_SsrfGuard_RejectsInternalTargets()
    {
        var admin = await AdminAsync();
        var res = await admin.PostAsJsonAsync("/api/admin/saml/metadata/parse", new { url = "https://127.0.0.1/metadata" });
        Assert.AreEqual(HttpStatusCode.BadRequest, res.StatusCode);
        Assert.IsTrue(OutboundHttp.IsBlocked(IPAddress.Parse("169.254.169.254")));
        Assert.IsTrue(OutboundHttp.IsBlocked(IPAddress.Parse("100.64.1.1")));
        Assert.IsTrue(OutboundHttp.IsBlocked(IPAddress.Parse("::ffff:10.0.0.1")));
        Assert.IsTrue(OutboundHttp.IsBlocked(IPAddress.Parse("64:ff9b::a00:1")));
        Assert.IsFalse(OutboundHttp.IsBlocked(IPAddress.Parse("20.190.128.1")));
    }

    [TestMethod]
    public async Task M2_L4_L5_QrSession_InheritsAuthTime_StableDecoys_RevokedWithParent()
    {
        var user = await CreateUserAsync(_f);
        var client = await CreateClientAsync(_f, ClientType.Public, "authorization_code", qrLogin: true);
        var desktop = _f.CreateClient();
        var res = await desktop.GetAsync(AuthorizeUrl(client.ClientId, Pkce().Challenge, "openid"));
        var tx = res.Headers.Location!.OriginalString["/login?tx=".Length..];
        var page = await desktop.GetStringAsync("/login/qr?tx=" + tx);
        using var req = new HttpRequestMessage(HttpMethod.Post, "/api/auth/qr-login/challenges") { Content = JsonContent.Create(new { tx }) };
        req.Headers.Add("X-XSRF-TOKEN", WebUtility.HtmlDecode(AfAttribute().Match(page).Groups[1].Value));
        var challenge = await (await desktop.SendAsync(req)).Content.ReadFromJsonAsync<JsonElement>();
        var approveUrl = QrLoginTests.DecodeSvg(XDocument.Parse(challenge.GetProperty("svg").GetString()!))[SinereWebFactory.Issuer.Length..];

        var phone = _f.CreateClient();
        await LoginAsync(phone, user, returnUrl: "/account");
        var first = CodeChoice().Matches(await phone.GetStringAsync(approveUrl)).Select(m => m.Groups[1].Value).ToList();
        var second = CodeChoice().Matches(await phone.GetStringAsync(approveUrl)).Select(m => m.Groups[1].Value).ToList();
        CollectionAssert.AreEqual(first, second, "decoys must not change between loads");

        var phoneSession = await _f.WithDbAsync(db => db.Sessions.Where(s => s.UserId == user.Id).OrderByDescending(s => s.CreatedAt).FirstAsync());
        var oldAuth = DateTimeOffset.UtcNow.AddHours(-3);
        await _f.WithDbAsync(db => db.Sessions.Where(s => s.Id == phoneSession.Id).ExecuteUpdateAsync(s => s.SetProperty(x => x.AuthTime, oldAuth)));
        var token = await AntiforgeryTokenAsync(phone, approveUrl);
        await phone.PostAsync(approveUrl, new FormUrlEncodedContent(new Dictionary<string, string>
            { ["decision"] = "approve", ["code"] = challenge.GetProperty("comparisonCode").GetString()!, ["__RequestVerificationToken"] = token, ["ref"] = approveUrl[(approveUrl.IndexOf("ref=", StringComparison.Ordinal) + 4)..] }));
        var status = await desktop.GetFromJsonAsync<JsonElement>("/api/auth/qr-login/status");
        Assert.AreEqual("consumed", status.GetProperty("status").GetString());

        var child = await _f.WithDbAsync(db => db.Sessions.SingleAsync(s => s.ParentSessionId == phoneSession.Id));
        Assert.IsLessThan(2, Math.Abs((child.AuthTime - oldAuth).TotalSeconds), "QR session reports the approver's real authentication time");
        Assert.IsLessThanOrEqualTo(phoneSession.AbsoluteExpiresAt, child.AbsoluteExpiresAt);

        // Signing out of the phone ends the desktop session it approved.
        await _f.WithDbAsync(async db => await new SessionService(db, new Microsoft.Extensions.Caching.Memory.MemoryCache(new Microsoft.Extensions.Caching.Memory.MemoryCacheOptions()),
            Microsoft.Extensions.Options.Options.Create(new SinereOptions()), Microsoft.Extensions.DependencyInjection.ServiceProviderServiceExtensions.GetRequiredService<AuditLog>(_f.Services))
            .RevokeAsync(phoneSession.Id, "logout", CancellationToken.None));
        Assert.IsNotNull((await _f.WithDbAsync(db => db.Sessions.SingleAsync(s => s.Id == child.Id))).RevokedAt);
    }

    [TestMethod]
    public async Task I3_StaticAdminShell_IsNotServedDirectly()
    {
        Assert.AreEqual(HttpStatusCode.NotFound, (await _f.CreateClient().GetAsync("/admin/index.html")).StatusCode);
    }

    [TestMethod]
    public async Task I9_UnknownKey_Returns404()
    {
        var admin = await AdminAsync();
        Assert.AreEqual(HttpStatusCode.NotFound, (await admin.PostAsync($"/api/admin/keys/{Guid.NewGuid()}/activate", null)).StatusCode);
    }
}
