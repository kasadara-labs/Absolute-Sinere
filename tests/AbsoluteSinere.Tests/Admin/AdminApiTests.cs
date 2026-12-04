using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;
using AbsoluteSinere.Data;
using AbsoluteSinere.Infrastructure;
using AbsoluteSinere.Tests.Infrastructure;
using Microsoft.EntityFrameworkCore;
using static AbsoluteSinere.Tests.Infrastructure.TestFlows;

namespace AbsoluteSinere.Tests.Admin;

[TestClass]
public sealed class AdminApiTests
{
    private static SinereWebFactory _f = null!;

    [ClassInitialize]
    public static void Init(TestContext _) => _f = new SinereWebFactory();

    [ClassCleanup]
    public static void Cleanup() => _f.Dispose();

    private static async Task<HttpClient> AdminAsync(bool admin = true)
    {
        var c = _f.CreateClient();
        var user = await CreateUserAsync(_f, admin);
        await LoginAsync(c, user, returnUrl: "/admin/");
        var me = await c.GetAsync("/api/admin/me");
        if (me.StatusCode != HttpStatusCode.OK) return c;
        var xsrf = me.Headers.GetValues("Set-Cookie").Select(v => v.Split(';')[0]).First(v => v.StartsWith("XSRF-TOKEN=", StringComparison.Ordinal))["XSRF-TOKEN=".Length..];
        c.DefaultRequestHeaders.Add("X-XSRF-TOKEN", Uri.UnescapeDataString(xsrf));
        return c;
    }

    [TestMethod]
    public async Task AdminApi_RequiresSession_Role_AndXsrf()
    {
        Assert.AreEqual(HttpStatusCode.Unauthorized, (await _f.CreateClient().GetAsync("/api/admin/me")).StatusCode);
        var nonAdmin = await AdminAsync(admin: false);
        Assert.AreEqual(HttpStatusCode.Forbidden, (await nonAdmin.GetAsync("/api/admin/applications")).StatusCode);

        var admin = await AdminAsync();
        var me = await admin.GetFromJsonAsync<JsonElement>("/api/admin/me");
        Assert.IsTrue(me.GetProperty("canWrite").GetBoolean());

        var noXsrf = _f.CreateClient();
        var u = await CreateUserAsync(_f, admin: true);
        await LoginAsync(noXsrf, u, returnUrl: "/admin/");
        var res = await noXsrf.PostAsJsonAsync("/api/admin/applications", new { name = "x", kind = "Oidc", qrLoginEnabled = false });
        Assert.AreEqual(HttpStatusCode.BadRequest, res.StatusCode, "writes require X-XSRF-TOKEN");
    }

    [TestMethod]
    public async Task Clients_CreateRevealsSecretOnce_AndValidatesRedirects()
    {
        var admin = await AdminAsync();
        var bad = await admin.PostAsJsonAsync("/api/admin/clients", new
        {
            newApplicationName = SinereWebFactory.Unique("app"), displayName = "Bad", clientType = "Public",
            allowedGrantTypes = new[] { "authorization_code", "client_credentials" }, redirectUris = new[] { "http://evil.example/cb", "https://x.example/*" },
            postLogoutRedirectUris = Array.Empty<string>(), allowedScopes = new[] { "openid" }, requirePkce = true, includeRolesInTokens = false, deviceCodeTrusted = false,
        });
        Assert.AreEqual(HttpStatusCode.BadRequest, bad.StatusCode);
        var problem = await bad.Content.ReadFromJsonAsync<JsonElement>();
        Assert.IsTrue(problem.GetProperty("errors").TryGetProperty("allowedGrantTypes", out _));
        Assert.IsTrue(problem.GetProperty("errors").TryGetProperty("redirectUris", out _));

        var create = await admin.PostAsJsonAsync("/api/admin/clients", new
        {
            newApplicationName = SinereWebFactory.Unique("app"), displayName = "Orders Web", clientType = "Confidential",
            allowedGrantTypes = new[] { "authorization_code", "refresh_token", "client_credentials" }, redirectUris = new[] { "https://orders.example/cb" },
            postLogoutRedirectUris = Array.Empty<string>(), allowedScopes = new[] { "openid", "profile", "offline_access" }, requirePkce = false,
            includeRolesInTokens = true, deviceCodeTrusted = false,
        });
        var body = await create.Content.ReadFromJsonAsync<JsonElement>();
        Assert.AreEqual(HttpStatusCode.Created, create.StatusCode, body.ToString());
        var secret = body.GetProperty("secret").GetString()!;
        StringAssert.StartsWith(secret, "cs_");
        var id = body.GetProperty("client").GetProperty("id").GetString();
        var clientId = body.GetProperty("client").GetProperty("clientId").GetString()!;
        Assert.IsTrue(body.GetProperty("client").GetProperty("requirePkce").GetBoolean(), "PKCE is enforced regardless of input");

        var read = await admin.GetStringAsync("/api/admin/clients/" + id);
        Assert.IsFalse(read.Contains(secret), "secret must never be returned by reads");
        var list = await admin.GetStringAsync("/api/admin/clients?q=" + clientId);
        Assert.IsFalse(list.Contains(secret));

        // The issued secret works at the token endpoint (client_credentials needs a resource scope -> invalid_scope proves authentication succeeded).
        var (status, tok) = await TokenAsync(_f.CreateClient(), new() { ["grant_type"] = "client_credentials" }, clientId, secret);
        Assert.AreEqual("invalid_scope", tok.GetProperty("error").GetString(), status.ToString());

        // Rotate: new secret, revoke old.
        var rotateRes = await admin.PostAsJsonAsync($"/api/admin/clients/{id}/secrets", new { description = "rotation", expiresInDays = 90 });
        var rotateText = await rotateRes.Content.ReadAsStringAsync();
        Assert.AreEqual(HttpStatusCode.Created, rotateRes.StatusCode, rotateText[..Math.Min(3000, rotateText.Length)]);
        var rotated = JsonDocument.Parse(rotateText).RootElement;
        var oldSecretId = (await admin.GetFromJsonAsync<JsonElement>("/api/admin/clients/" + id)).GetProperty("secrets").EnumerateArray().Last().GetProperty("id").GetString();
        Assert.AreEqual(HttpStatusCode.OK, (await admin.PostAsync($"/api/admin/clients/{id}/secrets/{oldSecretId}/revoke", null)).StatusCode);
        Assert.AreEqual(HttpStatusCode.Unauthorized, (await TokenAsync(_f.CreateClient(), new() { ["grant_type"] = "client_credentials" }, clientId, secret)).Status);
        Assert.AreEqual("invalid_scope", (await TokenAsync(_f.CreateClient(), new() { ["grant_type"] = "client_credentials" }, clientId, rotated.GetProperty("secret").GetString()!)).Body.GetProperty("error").GetString());

        var audit = await _f.WithDbAsync(db => db.AuditEvents.Where(e => e.EventType == AuditEvents.AdminChange && e.TargetId == id).ToListAsync());
        for (var i = 0; i < 20 && audit.Count < 3; i++) { await Task.Delay(100); audit = await _f.WithDbAsync(db => db.AuditEvents.Where(e => e.EventType == AuditEvents.AdminChange && e.TargetId == id).ToListAsync()); }
        Assert.IsGreaterThanOrEqualTo(3, audit.Count);
        Assert.IsFalse(audit.Any(a => a.Details?.Contains(secret) == true), "audit must not contain secrets");
    }

    [TestMethod]
    public async Task ApiKeys_LifeCycle_WithGatewayIntrospection()
    {
        var admin = await AdminAsync();
        var app = await (await admin.PostAsJsonAsync("/api/admin/applications", new { name = SinereWebFactory.Unique("billing-api"), kind = "Api", audience = "https://billing.example/" + Guid.NewGuid().ToString("N")[..6], qrLoginEnabled = false }))
            .Content.ReadFromJsonAsync<JsonElement>();
        var appId = app.GetProperty("id").GetString();
        var scopeName = SinereWebFactory.Unique("billing.read");
        Assert.AreEqual(HttpStatusCode.Created, (await admin.PostAsJsonAsync("/api/admin/scopes", new { name = scopeName, kind = "Resource", applicationId = appId })).StatusCode);
        var sp = await (await admin.PostAsJsonAsync("/api/admin/service-principals", new { name = "batch-job" })).Content.ReadFromJsonAsync<JsonElement>();

        var created = await (await admin.PostAsJsonAsync("/api/admin/api-keys", new { name = "batch", applicationId = appId, servicePrincipalId = sp.GetProperty("id").GetString(), scopes = new[] { scopeName }, expiresInDays = 30 }))
            .Content.ReadFromJsonAsync<JsonElement>();
        var key = created.GetProperty("key").GetString()!;
        StringAssert.StartsWith(key, "idpk_");
        var keyId = created.GetProperty("info").GetProperty("id").GetString();
        Assert.IsFalse((await admin.GetStringAsync("/api/admin/api-keys")).Contains(key));

        // Gateway: client-credentials token with the introspection scope.
        var gateway = await CreateClientAsync(_f, ClientType.Confidential, "client_credentials", extraScopes: Platform.ApiKeyIntrospectScope);
        var (_, tok) = await TokenAsync(_f.CreateClient(), new() { ["grant_type"] = "client_credentials", ["scope"] = Platform.ApiKeyIntrospectScope }, gateway.ClientId, gateway.Secret);
        var gw = _f.CreateClient();
        gw.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", tok.GetProperty("access_token").GetString());
        async Task<JsonElement> Introspect(string k) => await (await gw.PostAsync("/api/apikeys/introspect", new FormUrlEncodedContent(new Dictionary<string, string> { ["key"] = k }))).Content.ReadFromJsonAsync<JsonElement>();

        var active = await Introspect(key);
        Assert.IsTrue(active.GetProperty("active").GetBoolean());
        Assert.AreEqual(scopeName, active.GetProperty("scope").GetString());
        Assert.IsFalse((await Introspect(key + "x")).GetProperty("active").GetBoolean());
        Assert.AreEqual(HttpStatusCode.Unauthorized, (await _f.CreateClient().PostAsync("/api/apikeys/introspect", new FormUrlEncodedContent(new Dictionary<string, string> { ["key"] = key }))).StatusCode);

        // Rotate with immediate revocation of the old key, then revoke the new one.
        var rotated = await (await admin.PostAsJsonAsync($"/api/admin/api-keys/{keyId}/rotate", new { expiresInDays = 30, revokeOldAfterMinutes = 0 })).Content.ReadFromJsonAsync<JsonElement>();
        var newKey = rotated.GetProperty("key").GetString()!;
        Assert.IsFalse((await Introspect(key)).GetProperty("active").GetBoolean());
        Assert.IsTrue((await Introspect(newKey)).GetProperty("active").GetBoolean());
        await admin.PostAsync($"/api/admin/api-keys/{rotated.GetProperty("info").GetProperty("id").GetString()}/revoke", null);
        Assert.IsFalse((await Introspect(newKey)).GetProperty("active").GetBoolean());
    }

    [TestMethod]
    public async Task Rbac_AssignmentsAndSafeguards()
    {
        var admin = await AdminAsync();
        var app = await (await admin.PostAsJsonAsync("/api/admin/applications", new { name = SinereWebFactory.Unique("crm"), kind = "Oidc", qrLoginEnabled = false })).Content.ReadFromJsonAsync<JsonElement>();
        var appId = app.GetProperty("id").GetString();
        var role = await (await admin.PostAsJsonAsync("/api/admin/roles", new { applicationId = appId, name = "crm.editor" })).Content.ReadFromJsonAsync<JsonElement>();
        var perm = await (await admin.PostAsJsonAsync("/api/admin/permissions", new { applicationId = appId, name = "contacts:write" })).Content.ReadFromJsonAsync<JsonElement>();
        var setPerms = await admin.PutAsJsonAsync($"/api/admin/roles/{role.GetProperty("id").GetString()}/permissions", new { permissionIds = new[] { perm.GetProperty("id").GetString() } });
        Assert.AreEqual(HttpStatusCode.OK, setPerms.StatusCode);

        var user = await CreateUserAsync(_f);
        var assign = await admin.PostAsJsonAsync("/api/admin/role-assignments", new { roleId = role.GetProperty("id").GetString(), principalType = "User", principalId = user.Id });
        Assert.AreEqual(HttpStatusCode.Created, assign.StatusCode);
        var detail = await admin.GetFromJsonAsync<JsonElement>("/api/admin/users/" + user.Id);
        Assert.AreEqual("crm.editor", detail.GetProperty("roles")[0].GetProperty("roleName").GetString());

        // Platform roles cannot be edited/deleted; cross-app permission assignment is refused.
        Assert.AreEqual(HttpStatusCode.BadRequest, (await admin.DeleteAsync("/api/admin/roles/" + Platform.AdminRoleId)).StatusCode);
        var otherApp = await (await admin.PostAsJsonAsync("/api/admin/applications", new { name = SinereWebFactory.Unique("hr"), kind = "Oidc", qrLoginEnabled = false })).Content.ReadFromJsonAsync<JsonElement>();
        var otherRole = await (await admin.PostAsJsonAsync("/api/admin/roles", new { applicationId = otherApp.GetProperty("id").GetString(), name = "hr.viewer" })).Content.ReadFromJsonAsync<JsonElement>();
        var cross = await admin.PutAsJsonAsync($"/api/admin/roles/{otherRole.GetProperty("id").GetString()}/permissions", new { permissionIds = new[] { perm.GetProperty("id").GetString() } });
        Assert.AreEqual(HttpStatusCode.BadRequest, cross.StatusCode);

        // Disabling a user revokes their sessions.
        var userBrowser = _f.CreateClient();
        await LoginAsync(userBrowser, user, returnUrl: "/account");
        Assert.AreEqual(HttpStatusCode.OK, (await userBrowser.GetAsync("/account")).StatusCode);
        await admin.PostAsync($"/api/admin/users/{user.Id}/disable", null);
        await Task.Delay(50);
        var after = await userBrowser.GetAsync("/account");
        Assert.AreEqual(HttpStatusCode.Redirect, after.StatusCode, "disabled user's session must no longer be accepted");
    }

    [TestMethod]
    public async Task Keys_Rotation_PublishesThenRetires()
    {
        var admin = await AdminAsync();
        var pending = await (await admin.PostAsJsonAsync("/api/admin/keys", new { use = "Signing" })).Content.ReadFromJsonAsync<JsonElement>();
        var kid = pending.GetProperty("kid").GetString()!;
        StringAssert.Contains(await _f.CreateClient().GetStringAsync("/.well-known/jwks.json"), kid, "pending keys are pre-published for rollover");
        var oldActive = (await admin.GetFromJsonAsync<JsonElement>("/api/admin/keys")).EnumerateArray().First(k => k.GetProperty("use").GetString() == "Signing" && k.GetProperty("status").GetString() == "Active");
        var act = await admin.PostAsync($"/api/admin/keys/{pending.GetProperty("id").GetString()}/activate", null);
        Assert.AreEqual(HttpStatusCode.OK, act.StatusCode, await act.Content.ReadAsStringAsync());
        Assert.AreEqual(HttpStatusCode.OK, (await admin.PostAsync($"/api/admin/keys/{oldActive.GetProperty("id").GetString()}/retire", null)).StatusCode);
        var jwks = await _f.CreateClient().GetStringAsync("/.well-known/jwks.json");
        StringAssert.Contains(jwks, kid);
        Assert.IsFalse(jwks.Contains(oldActive.GetProperty("kid").GetString()!));

        // New tokens are signed with the new key.
        var client = await CreateClientAsync(_f, ClientType.Confidential, "client_credentials", extraScopes: "");
        var (_, tok) = await TokenAsync(_f.CreateClient(), new() { ["grant_type"] = "client_credentials", ["scope"] = client.ApiScope }, client.ClientId, client.Secret);
        Assert.AreEqual(kid, new Microsoft.IdentityModel.JsonWebTokens.JsonWebToken(tok.GetProperty("access_token").GetString()).Kid);
    }
}
