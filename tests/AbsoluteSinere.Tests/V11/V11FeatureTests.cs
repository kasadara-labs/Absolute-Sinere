using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using AbsoluteSinere.Data;
using AbsoluteSinere.Infrastructure;
using AbsoluteSinere.Tests.Infrastructure;
using Microsoft.EntityFrameworkCore;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;
using static AbsoluteSinere.Tests.Infrastructure.TestFlows;

namespace AbsoluteSinere.Tests.V11;

/// <summary>User types, message codes, per-application JWE, SAML XML download, bulk permissions, ASCII-only text.</summary>
[TestClass]
public sealed class V11FeatureTests
{
    private static SinereWebFactory _f = null!;

    [ClassInitialize]
    public static void Init(TestContext _) => _f = new SinereWebFactory();

    [ClassCleanup]
    public static void Cleanup() => _f.Dispose();

    private static async Task<HttpClient> AdminAsync()
    {
        var c = _f.CreateClient();
        await LoginAsync(c, await CreateUserAsync(_f, admin: true), returnUrl: "/admin/");
        var me = await c.GetAsync("/api/admin/me");
        var xsrf = me.Headers.GetValues("Set-Cookie").Select(v => v.Split(';')[0]).First(v => v.StartsWith("XSRF-TOKEN=", StringComparison.Ordinal))["XSRF-TOKEN=".Length..];
        c.DefaultRequestHeaders.Add("X-XSRF-TOKEN", Uri.UnescapeDataString(xsrf));
        return c;
    }

    private static async Task<string?> CodeOf(HttpResponseMessage res) =>
        (await res.Content.ReadFromJsonAsync<JsonElement>()).TryGetProperty("code", out var c) ? c.GetString() : null;

    [TestMethod]
    public async Task UserTypes_OnlyIdpUsersCanAdminister()
    {
        // An app user holding a platform role row (e.g. legacy data) still cannot open the admin portal.
        var appUser = await CreateUserAsync(_f);
        await _f.WithDbAsync(async db =>
        {
            db.PrincipalRoles.Add(new PrincipalRole { PrincipalId = appUser.Id, PrincipalType = PrincipalType.User, RoleId = Platform.AdminRoleId });
            await db.SaveChangesAsync();
        });
        var c = _f.CreateClient();
        await LoginAsync(c, appUser, returnUrl: "/admin/");
        Assert.AreEqual(HttpStatusCode.Forbidden, (await c.GetAsync("/api/admin/me")).StatusCode);

        var admin = await AdminAsync();
        var other = await CreateUserAsync(_f);
        var assign = await admin.PostAsJsonAsync("/api/admin/role-assignments", new { roleId = Platform.AuditorRoleId, principalType = "User", principalId = other.Id });
        Assert.AreEqual(HttpStatusCode.BadRequest, assign.StatusCode);
        Assert.AreEqual(Messages.ValidationFailed, await CodeOf(assign));

        var changed = await admin.PostAsJsonAsync($"/api/admin/users/{other.Id}/type", new { userType = "IdpUser" });
        Assert.AreEqual("IdpUser", (await changed.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("userType").GetString());
        Assert.AreEqual(HttpStatusCode.Created, (await admin.PostAsJsonAsync("/api/admin/role-assignments", new { roleId = Platform.AuditorRoleId, principalType = "User", principalId = other.Id })).StatusCode);

        // Converting back to an app user removes the platform role.
        await admin.PostAsJsonAsync($"/api/admin/users/{other.Id}/type", new { userType = "AppUser" });
        Assert.IsFalse(await _f.WithDbAsync(db => db.PrincipalRoles.AnyAsync(r => r.PrincipalId == other.Id && r.RoleId == Platform.AuditorRoleId)));

        var idp = await admin.GetFromJsonAsync<JsonElement>("/api/admin/users?type=IdpUser&pageSize=100");
        Assert.IsTrue(idp.GetProperty("items").EnumerateArray().All(u => u.GetProperty("userType").GetString() == "IdpUser"));
    }

    [TestMethod]
    public async Task ApiErrors_CarryDictionaryCodes()
    {
        var admin = await AdminAsync();
        var notFound = await admin.GetAsync("/api/admin/clients/" + Guid.NewGuid());
        Assert.AreEqual(HttpStatusCode.NotFound, notFound.StatusCode);
        Assert.AreEqual(Messages.NotFound, await CodeOf(notFound));

        var invalid = await admin.PostAsJsonAsync("/api/admin/applications", new { name = "", kind = "Oidc", qrLoginEnabled = false });
        Assert.AreEqual(Messages.ValidationFailed, await CodeOf(invalid));

        var builtIn = await admin.DeleteAsync("/api/admin/roles/" + Platform.AdminRoleId);
        Assert.AreEqual(Messages.ProtectedObject, await CodeOf(builtIn));

        var unauth = await _f.CreateClient().GetAsync("/api/admin/me");
        Assert.AreEqual(HttpStatusCode.Unauthorized, unauth.StatusCode);
        Assert.AreEqual(Messages.SessionExpired, await CodeOf(unauth));

        var catalog = await admin.GetFromJsonAsync<JsonElement>("/api/admin/messages");
        var codes = catalog.EnumerateArray().Select(m => m.GetProperty("code").GetString()!).ToList();
        CollectionAssert.AllItemsAreUnique(codes);
        Assert.IsTrue(codes.All(c => System.Text.RegularExpressions.Regex.IsMatch(c, "^[EWSI][0-9]{4}$")));
        CollectionAssert.IsSubsetOf(new[] { "E1004", "E2008", "E5001", "S5001", "W5001" }, codes);
    }

    [TestMethod]
    public async Task EndUserPages_ShowCodes_AndAuditRecordsThem()
    {
        var page = await _f.CreateClient().GetAsync("/error?code=expired_request");
        var html = await page.Content.ReadAsStringAsync();
        StringAssert.Contains(html, ">E1004<");
        var unknown = await (await _f.CreateClient().GetAsync("/error?code=nonsense")).Content.ReadAsStringAsync();
        StringAssert.Contains(unknown, ">E9001<");

        var user = await CreateUserAsync(_f);
        var c = _f.CreateClient();
        var token = await AntiforgeryTokenAsync(c, "/login");
        var res = await c.PostAsync("/login", new FormUrlEncodedContent(new Dictionary<string, string> { ["Username"] = user.Username!, ["Password"] = "wrong", ["__RequestVerificationToken"] = token }));
        StringAssert.Contains(await res.Content.ReadAsStringAsync(), "error E1001");
        var found = false;
        for (var i = 0; i < 30 && !found; i++)
        {
            await Task.Delay(100);
            found = await _f.WithDbAsync(db => db.AuditEvents.AnyAsync(e => e.Code == "E1001" && e.TargetId == user.Id.ToString()));
        }
        Assert.IsTrue(found, "audit events carry the dictionary code");
    }

    [TestMethod]
    public async Task Jwe_PerApi_AccessTokens_And_PerClient_IdTokens()
    {
        using var apiKey = RSA.Create(2048);
        var admin = await AdminAsync();
        var app = await (await admin.PostAsJsonAsync("/api/admin/applications", new
        {
            name = SinereWebFactory.Unique("enc-api"), kind = "Api", audience = "https://enc.example/" + Guid.NewGuid().ToString("N")[..6], qrLoginEnabled = false,
            accessTokenEncryptionEnabled = true, accessTokenEncryptionKey = apiKey.ExportSubjectPublicKeyInfoPem(),
        })).Content.ReadFromJsonAsync<JsonElement>();
        Assert.IsTrue(app.GetProperty("accessTokenEncryptionEnabled").GetBoolean(), app.ToString());
        var appId = app.GetProperty("id").GetString();
        var scope = SinereWebFactory.Unique("enc.read");
        await admin.PostAsJsonAsync("/api/admin/scopes", new { name = scope, kind = "Resource", applicationId = appId });
        var created = await (await admin.PostAsJsonAsync("/api/admin/clients", new
        {
            applicationId = appId, displayName = "Enc worker", clientType = "Confidential", allowedGrantTypes = new[] { "client_credentials" },
            redirectUris = Array.Empty<string>(), postLogoutRedirectUris = Array.Empty<string>(), allowedScopes = new[] { scope },
            requirePkce = true, includeRolesInTokens = false, deviceCodeTrusted = false,
        })).Content.ReadFromJsonAsync<JsonElement>();
        var clientId = created.GetProperty("client").GetProperty("clientId").GetString()!;
        var (_, tok) = await TokenAsync(_f.CreateClient(), new() { ["grant_type"] = "client_credentials", ["scope"] = scope }, clientId, created.GetProperty("secret").GetString()!);
        var at = tok.GetProperty("access_token").GetString()!;
        Assert.AreEqual(5, at.Split('.').Length, "access token for an encrypting API is a JWE");
        var jwks = new JsonWebKeySet(await _f.CreateClient().GetStringAsync("/.well-known/jwks.json"));
        var result = await new JsonWebTokenHandler().ValidateTokenAsync(at, new TokenValidationParameters
        {
            ValidIssuer = SinereWebFactory.Issuer, ValidAudience = app.GetProperty("audience").GetString(), IssuerSigningKeys = jwks.GetSigningKeys(),
            TokenDecryptionKey = new RsaSecurityKey(apiKey), ValidTypes = ["at+jwt"],
        });
        Assert.IsTrue(result.IsValid, result.Exception?.Message);

        // ID token encryption from a PEM certificate, enabled by flag.
        using var rpKey = RSA.Create(2048);
        using var cert = new CertificateRequest("CN=rp", rpKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1).CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-1), DateTimeOffset.UtcNow.AddYears(1));
        var rp = await (await admin.PostAsJsonAsync("/api/admin/clients", new
        {
            newApplicationName = SinereWebFactory.Unique("enc-rp"), displayName = "Enc RP", clientType = "Public", allowedGrantTypes = new[] { "authorization_code" },
            redirectUris = new[] { RedirectUri }, postLogoutRedirectUris = Array.Empty<string>(), allowedScopes = new[] { "openid", "profile" },
            requirePkce = true, includeRolesInTokens = false, deviceCodeTrusted = false, idTokenEncryptionEnabled = true, idTokenEncryptionKey = cert.ExportCertificatePem(),
        })).Content.ReadFromJsonAsync<JsonElement>();
        var rpClient = rp.GetProperty("client");
        Assert.IsTrue(rpClient.GetProperty("idTokenEncryptionEnabled").GetBoolean(), rp.ToString());
        Assert.AreEqual(2048, rpClient.GetProperty("idTokenEncryptionKeyInfo").GetProperty("keySize").GetInt32());

        var bad = await admin.PostAsJsonAsync("/api/admin/clients", new
        {
            newApplicationName = SinereWebFactory.Unique("bad"), displayName = "Bad", clientType = "Public", allowedGrantTypes = new[] { "authorization_code" },
            redirectUris = new[] { RedirectUri }, postLogoutRedirectUris = Array.Empty<string>(), allowedScopes = new[] { "openid" },
            requirePkce = true, includeRolesInTokens = false, deviceCodeTrusted = false, idTokenEncryptionEnabled = true, idTokenEncryptionKey = rpKey.ExportPkcs8PrivateKeyPem(),
        });
        Assert.AreEqual(HttpStatusCode.BadRequest, bad.StatusCode);
        StringAssert.Contains(await bad.Content.ReadAsStringAsync(), "private key");
    }

    [TestMethod]
    public async Task SamlMetadata_DownloadsAsXmlFile()
    {
        var res = await _f.CreateClient().GetAsync("/saml/metadata?download=1");
        Assert.AreEqual("application/xml", res.Content.Headers.ContentType?.MediaType);
        StringAssert.Contains(res.Content.Headers.ContentDisposition?.ToString() ?? "", "idp-metadata.xml");
        StringAssert.StartsWith((await res.Content.ReadAsStringAsync()).TrimStart(), "<");
    }

    [TestMethod]
    public async Task Permissions_BulkCreate_SkipsExisting()
    {
        var admin = await AdminAsync();
        var app = await (await admin.PostAsJsonAsync("/api/admin/applications", new { name = SinereWebFactory.Unique("erp"), kind = "Oidc", qrLoginEnabled = false })).Content.ReadFromJsonAsync<JsonElement>();
        var appId = app.GetProperty("id").GetString();
        var names = Enumerable.Range(1, 300).Select(i => $"resource{i % 30}:action{i / 30}").ToArray();
        var first = await (await admin.PostAsJsonAsync("/api/admin/permissions/bulk", new { applicationId = appId, names })).Content.ReadFromJsonAsync<JsonElement>();
        Assert.AreEqual(300, first.GetProperty("created").GetArrayLength());
        var second = await (await admin.PostAsJsonAsync("/api/admin/permissions/bulk", new { applicationId = appId, names = new[] { "resource1:action1", "new:thing" } })).Content.ReadFromJsonAsync<JsonElement>();
        Assert.AreEqual(1, second.GetProperty("created").GetArrayLength());
        Assert.AreEqual(1, second.GetProperty("skipped").GetArrayLength());
        var filtered = await admin.GetFromJsonAsync<JsonElement>($"/api/admin/permissions?applicationId={appId}&q=resource7:");
        Assert.AreEqual(10, filtered.GetArrayLength());
    }

    [TestMethod]
    public async Task TextContent_IsAsciiOnly()
    {
        // Product rule: no characters that are not on a QWERTY keyboard in text content.
        foreach (var url in new[] { "/login", "/error?code=E1004", "/logged-out", "/branding.css" })
        {
            var body = await (await _f.CreateClient().GetAsync(url)).Content.ReadAsStringAsync();
            var bad = body.Where(c => c > 127).Distinct().ToArray();
            Assert.IsEmpty(bad, $"{url} contains non-ASCII: {string.Join(",", bad.Select(c => ((int)c).ToString("X4")))}");
        }

        var root = AppContext.BaseDirectory;
        while (root is not null && !File.Exists(Path.Combine(root, "AbsoluteSinere.slnx"))) root = Path.GetDirectoryName(root);
        Assert.IsNotNull(root);
        var offenders = new List<string>();
        foreach (var dir in new[] { "src/AbsoluteSinere.Server", "src/AbsoluteSinere.Admin/src" })
        {
            foreach (var file in Directory.EnumerateFiles(Path.Combine(root, dir), "*.*", SearchOption.AllDirectories))
            {
                if (file.Contains($"{Path.DirectorySeparatorChar}bin{Path.DirectorySeparatorChar}") || file.Contains($"{Path.DirectorySeparatorChar}obj{Path.DirectorySeparatorChar}")
                    || file.Contains($"wwwroot{Path.DirectorySeparatorChar}admin") || file.Contains("node_modules")) continue;
                if (!new[] { ".cs", ".cshtml", ".ts", ".html", ".css", ".js", ".json" }.Contains(Path.GetExtension(file))) continue;
                if (file.EndsWith(".spec.ts", StringComparison.Ordinal)) continue;
                var text = (await File.ReadAllTextAsync(file, Encoding.UTF8)).TrimStart('﻿');
                if (text.Any(c => c > 127)) offenders.Add(Path.GetRelativePath(root, file));
            }
        }
        Assert.IsEmpty(offenders, "Non-ASCII text found in: " + string.Join(", ", offenders));
    }
}
