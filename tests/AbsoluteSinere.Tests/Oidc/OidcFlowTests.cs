using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text.Json;
using AbsoluteSinere.Data;
using AbsoluteSinere.Infrastructure;
using AbsoluteSinere.Tests.Infrastructure;
using Microsoft.EntityFrameworkCore;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;
using static AbsoluteSinere.Tests.Infrastructure.TestFlows;

namespace AbsoluteSinere.Tests.Oidc;

[TestClass]
public sealed class OidcFlowTests
{
    private static SinereWebFactory _f = null!;

    [ClassInitialize]
    public static void Init(TestContext _) => _f = new SinereWebFactory();

    [ClassCleanup]
    public static void Cleanup() => _f.Dispose();

    private static async Task<TokenValidationResult> ValidateAsync(string jwt, string audience, string type)
    {
        var jwks = new JsonWebKeySet(await _f.CreateClient().GetStringAsync("/.well-known/jwks.json"));
        return await new JsonWebTokenHandler().ValidateTokenAsync(jwt, new TokenValidationParameters
        {
            ValidIssuer = SinereWebFactory.Issuer, ValidAudience = audience, IssuerSigningKeys = jwks.GetSigningKeys(),
            ValidAlgorithms = ["RS256"], ValidTypes = [type],
        });
    }

    [TestMethod]
    public async Task Discovery_DescribesDeployedCapabilities()
    {
        var doc = await _f.CreateClient().GetFromJsonAsync<JsonElement>("/.well-known/openid-configuration");
        Assert.AreEqual(SinereWebFactory.Issuer, doc.GetProperty("issuer").GetString());
        CollectionAssert.AreEqual(new[] { "S256" }, doc.GetProperty("code_challenge_methods_supported").EnumerateArray().Select(x => x.GetString()).ToArray());
        CollectionAssert.AreEqual(new[] { "code" }, doc.GetProperty("response_types_supported").EnumerateArray().Select(x => x.GetString()).ToArray());
        Assert.IsTrue(doc.GetProperty("authorization_response_iss_parameter_supported").GetBoolean());
        var jwks = new JsonWebKeySet(await _f.CreateClient().GetStringAsync("/.well-known/jwks.json"));
        Assert.IsTrue(jwks.Keys.All(k => k.Kty == "RSA" && !k.HasPrivateKey && !string.IsNullOrEmpty(k.Kid)));
    }

    [TestMethod]
    public async Task AuthorizationCode_Pkce_IssuesValidTokens_AndUserInfo()
    {
        var user = await CreateUserAsync(_f);
        var client = await CreateClientAsync(_f, ClientType.Public, "authorization_code refresh_token");
        var browser = _f.CreateClient();
        var (code, verifier) = await AuthorizeAsync(browser, client, user, "openid profile email offline_access " + client.ApiScope);

        var (status, body) = await TokenAsync(_f.CreateClient(), CodeForm(client, code, verifier));
        Assert.AreEqual(HttpStatusCode.OK, status, body.ToString());
        Assert.AreEqual("Bearer", body.GetProperty("token_type").GetString());
        Assert.IsTrue(body.TryGetProperty("refresh_token", out _));

        var id = await ValidateAsync(body.GetProperty("id_token").GetString()!, client.ClientId, "JWT");
        Assert.IsTrue(id.IsValid, id.Exception?.Message);
        var idJwt = (JsonWebToken)id.SecurityToken;
        Assert.AreEqual(user.Id.ToString(), idJwt.Subject);
        Assert.AreEqual("n-456", idJwt.GetPayloadValue<string>("nonce"));
        Assert.AreEqual(user.Email, idJwt.GetPayloadValue<string>("email"));

        var at = await ValidateAsync(body.GetProperty("access_token").GetString()!, client.Audience, "at+jwt");
        Assert.IsTrue(at.IsValid, at.Exception?.Message);

        // With openid granted, the API token is also audience-bound to the issuer, so userinfo accepts it.
        var api = _f.CreateClient();
        api.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", body.GetProperty("access_token").GetString());
        Assert.AreEqual(HttpStatusCode.OK, (await api.GetAsync("/connect/userinfo")).StatusCode);

        // An API-only token (no openid) is rejected by userinfo.
        var m2m = await CreateClientAsync(_f, ClientType.Confidential, "client_credentials", extraScopes: "");
        var (_, m2mBody) = await TokenAsync(_f.CreateClient(), new() { ["grant_type"] = "client_credentials", ["scope"] = m2m.ApiScope }, m2m.ClientId, m2m.Secret);
        api.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", m2mBody.GetProperty("access_token").GetString());
        Assert.AreEqual(HttpStatusCode.Unauthorized, (await api.GetAsync("/connect/userinfo")).StatusCode);

        // An identity-only token works.
        var (code2, verifier2) = await AuthorizeAsync(browser, client, user, "openid profile email");
        var (_, body2) = await TokenAsync(_f.CreateClient(), CodeForm(client, code2, verifier2));
        api.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", body2.GetProperty("access_token").GetString());
        var info = await api.GetFromJsonAsync<JsonElement>("/connect/userinfo");
        Assert.AreEqual(user.Id.ToString(), info.GetProperty("sub").GetString());
        Assert.AreEqual(user.Email, info.GetProperty("email").GetString());
    }

    [TestMethod]
    public async Task AuthorizationCode_Replay_IsRejected_AndRevokesIssuedRefreshTokens()
    {
        var user = await CreateUserAsync(_f);
        var client = await CreateClientAsync(_f, ClientType.Public, "authorization_code refresh_token");
        var (code, verifier) = await AuthorizeAsync(_f.CreateClient(), client, user);
        var (s1, b1) = await TokenAsync(_f.CreateClient(), CodeForm(client, code, verifier));
        Assert.AreEqual(HttpStatusCode.OK, s1);
        var (s2, b2) = await TokenAsync(_f.CreateClient(), CodeForm(client, code, verifier));
        Assert.AreEqual(HttpStatusCode.BadRequest, s2);
        Assert.AreEqual("invalid_grant", b2.GetProperty("error").GetString());
        var (s3, _) = await TokenAsync(_f.CreateClient(), new() { ["grant_type"] = "refresh_token", ["refresh_token"] = b1.GetProperty("refresh_token").GetString()!, ["client_id"] = client.ClientId });
        Assert.AreEqual(HttpStatusCode.BadRequest, s3, "refresh token from a replayed code must be revoked");
    }

    [TestMethod]
    public async Task Pkce_WrongVerifier_And_RedirectMismatch_AreRejected()
    {
        var user = await CreateUserAsync(_f);
        var client = await CreateClientAsync(_f, ClientType.Public, "authorization_code");
        var (code, _) = await AuthorizeAsync(_f.CreateClient(), client, user, "openid profile");
        var (s, b) = await TokenAsync(_f.CreateClient(), CodeForm(client, code, Pkce().Verifier));
        Assert.AreEqual("invalid_grant", b.GetProperty("error").GetString(), s.ToString());

        var (code2, verifier2) = await AuthorizeAsync(_f.CreateClient(), client, user, "openid profile");
        var form = CodeForm(client, code2, verifier2);
        form["redirect_uri"] = "https://rp.example.test/other";
        Assert.AreEqual("invalid_grant", (await TokenAsync(_f.CreateClient(), form)).Body.GetProperty("error").GetString());
    }

    [TestMethod]
    public async Task Authorize_RejectsUnsafeRequests()
    {
        var client = await CreateClientAsync(_f, ClientType.Public, "authorization_code");
        var c = _f.CreateClient();
        var (_, challenge) = Pkce();

        // Unregistered redirect URI: never redirect to it.
        var r1 = await c.GetAsync(AuthorizeUrl(client.ClientId, challenge, redirectUri: "https://evil.example/cb"));
        StringAssert.StartsWith(r1.Headers.Location!.OriginalString, "/error?code=E2002");

        // Missing PKCE / plain method / implicit flow / missing state -> error to the registered redirect.
        var r2 = await c.GetAsync($"/connect/authorize?response_type=code&client_id={client.ClientId}&redirect_uri={Uri.EscapeDataString(RedirectUri)}&scope=openid&state=x");
        StringAssert.Contains(r2.Headers.Location!.OriginalString, "error=invalid_request");
        var r3 = await c.GetAsync(AuthorizeUrl(client.ClientId, challenge).Replace("code_challenge_method=S256", "code_challenge_method=plain"));
        StringAssert.Contains(r3.Headers.Location!.OriginalString, "error=invalid_request");
        var r4 = await c.GetAsync(AuthorizeUrl(client.ClientId, challenge).Replace("response_type=code", "response_type=token"));
        StringAssert.Contains(r4.Headers.Location!.OriginalString, "error=unsupported_response_type");
        var r5 = await c.GetAsync(AuthorizeUrl(client.ClientId, challenge, state: ""));
        StringAssert.Contains(r5.Headers.Location!.OriginalString, "error=invalid_request");
        var r6 = await c.GetAsync(AuthorizeUrl(client.ClientId, challenge, scope: "openid admin.everything"));
        StringAssert.Contains(r6.Headers.Location!.OriginalString, "error=invalid_scope");
        // Duplicate parameters are rejected without redirecting.
        var r7 = await c.GetAsync(AuthorizeUrl(client.ClientId, challenge) + "&state=dup");
        StringAssert.StartsWith(r7.Headers.Location!.OriginalString, "/error");
    }

    [TestMethod]
    public async Task PromptNone_WithoutSession_ReturnsLoginRequired_AndWithSession_IssuesCode()
    {
        var user = await CreateUserAsync(_f);
        var client = await CreateClientAsync(_f, ClientType.Public, "authorization_code");
        var browser = _f.CreateClient();
        var (_, challenge) = Pkce();
        var res = await browser.GetAsync(AuthorizeUrl(client.ClientId, challenge, "openid profile", prompt: "none"));
        StringAssert.Contains(res.Headers.Location!.OriginalString, "error=login_required");

        await AuthorizeAsync(browser, client, user, "openid profile"); // establishes the SSO session
        var silent = await FollowToRedirectUriAsync(browser, AuthorizeUrl(client.ClientId, Pkce().Challenge, "openid profile", prompt: "none"));
        Assert.IsTrue(silent.ContainsKey("code"));
    }

    [TestMethod]
    public async Task RefreshToken_Rotates_AndReuseRevokesFamily()
    {
        var user = await CreateUserAsync(_f);
        var client = await CreateClientAsync(_f, ClientType.Confidential, "authorization_code refresh_token");
        var (code, verifier) = await AuthorizeAsync(_f.CreateClient(), client, user);
        var (_, t1) = await TokenAsync(_f.CreateClient(), CodeForm(client, code, verifier), client.ClientId, client.Secret);
        var rt1 = t1.GetProperty("refresh_token").GetString()!;

        Dictionary<string, string> Refresh(string rt) => new() { ["grant_type"] = "refresh_token", ["refresh_token"] = rt };
        var (s2, t2) = await TokenAsync(_f.CreateClient(), Refresh(rt1), client.ClientId, client.Secret);
        Assert.AreEqual(HttpStatusCode.OK, s2, t2.ToString());
        var rt2 = t2.GetProperty("refresh_token").GetString()!;
        Assert.AreNotEqual(rt1, rt2);

        var (s3, t3) = await TokenAsync(_f.CreateClient(), Refresh(rt1), client.ClientId, client.Secret);
        Assert.AreEqual("invalid_grant", t3.GetProperty("error").GetString(), s3.ToString());
        var (s4, _) = await TokenAsync(_f.CreateClient(), Refresh(rt2), client.ClientId, client.Secret);
        Assert.AreEqual(HttpStatusCode.BadRequest, s4, "the whole family must be revoked after reuse");

        var audit = await _f.WithDbAsync(db => db.AuditEvents.CountAsync(e => e.EventType == AuditEvents.RefreshTokenReuse && e.ClientId == client.ClientId));
        for (var i = 0; i < 20 && audit == 0; i++)
        {
            await Task.Delay(100);
            audit = await _f.WithDbAsync(db => db.AuditEvents.CountAsync(e => e.EventType == AuditEvents.RefreshTokenReuse && e.ClientId == client.ClientId));
        }
        Assert.IsGreaterThan(0, audit);
    }

    [TestMethod]
    public async Task RefreshToken_ConcurrentRedemption_OnlyOneSucceeds()
    {
        var user = await CreateUserAsync(_f);
        var client = await CreateClientAsync(_f, ClientType.Public, "authorization_code refresh_token");
        var (code, verifier) = await AuthorizeAsync(_f.CreateClient(), client, user);
        var (_, t1) = await TokenAsync(_f.CreateClient(), CodeForm(client, code, verifier));
        var form = new Dictionary<string, string> { ["grant_type"] = "refresh_token", ["refresh_token"] = t1.GetProperty("refresh_token").GetString()!, ["client_id"] = client.ClientId };
        var results = await Task.WhenAll(Enumerable.Range(0, 5).Select(_ => TokenAsync(_f.CreateClient(), new(form))));
        Assert.AreEqual(1, results.Count(r => r.Status == HttpStatusCode.OK));
    }

    [TestMethod]
    public async Task ClientCredentials_IssuesAudienceBoundToken_AndEnforcesPolicy()
    {
        var client = await CreateClientAsync(_f, ClientType.Confidential, "client_credentials", extraScopes: "");
        var (s, b) = await TokenAsync(_f.CreateClient(), new() { ["grant_type"] = "client_credentials", ["scope"] = client.ApiScope }, client.ClientId, client.Secret);
        Assert.AreEqual(HttpStatusCode.OK, s, b.ToString());
        Assert.IsFalse(b.TryGetProperty("refresh_token", out _), "OA-05: no refresh token for client credentials");
        var at = await ValidateAsync(b.GetProperty("access_token").GetString()!, client.Audience, "at+jwt");
        Assert.IsTrue(at.IsValid);

        Assert.AreEqual("invalid_scope", (await TokenAsync(_f.CreateClient(), new() { ["grant_type"] = "client_credentials", ["scope"] = "openid" }, client.ClientId, client.Secret)).Body.GetProperty("error").GetString());
        var (s401, b401) = await TokenAsync(_f.CreateClient(), new() { ["grant_type"] = "client_credentials" }, client.ClientId, "wrong-secret");
        Assert.AreEqual(HttpStatusCode.Unauthorized, s401);
        Assert.AreEqual("invalid_client", b401.GetProperty("error").GetString());
        Assert.AreEqual("unauthorized_client", (await TokenAsync(_f.CreateClient(), new() { ["grant_type"] = "authorization_code", ["code"] = "x" }, client.ClientId, client.Secret)).Body.GetProperty("error").GetString());

        // Disabled clients can no longer obtain tokens (CM-07).
        await _f.WithDbAsync(db => db.OAuthClients.Where(c => c.Id == client.Id).ExecuteUpdateAsync(x => x.SetProperty(c => c.Status, EntityStatus.Disabled)));
        _f.Services.GetService(typeof(ClientStore)).As<ClientStore>().Invalidate(client.ClientId);
        Assert.AreEqual(HttpStatusCode.Unauthorized, (await TokenAsync(_f.CreateClient(), new() { ["grant_type"] = "client_credentials" }, client.ClientId, client.Secret)).Status);
    }

    [TestMethod]
    public async Task DeviceCode_FullFlow_WithPollingErrors_AndSingleUse()
    {
        var user = await CreateUserAsync(_f);
        var client = await CreateClientAsync(_f, ClientType.Public, "urn:ietf:params:oauth:grant-type:device_code refresh_token");
        var device = _f.CreateClient();
        var res = await device.PostAsync("/connect/deviceauthorization", new FormUrlEncodedContent(new Dictionary<string, string> { ["client_id"] = client.ClientId, ["scope"] = "openid profile offline_access" }));
        var da = await res.Content.ReadFromJsonAsync<JsonElement>();
        Assert.AreEqual(HttpStatusCode.OK, res.StatusCode, da.ToString());
        var userCode = da.GetProperty("user_code").GetString()!;
        StringAssert.Matches(userCode, new System.Text.RegularExpressions.Regex("^[BCDFGHJKLMNPQRSTVWXZ]{4}-[BCDFGHJKLMNPQRSTVWXZ]{4}$"));
        Assert.AreEqual(SinereWebFactory.Issuer + "/activate?user_code=" + userCode, da.GetProperty("verification_uri_complete").GetString());
        var poll = new Dictionary<string, string> { ["grant_type"] = "urn:ietf:params:oauth:grant-type:device_code", ["device_code"] = da.GetProperty("device_code").GetString()!, ["client_id"] = client.ClientId };

        Assert.AreEqual("authorization_pending", (await TokenAsync(device, poll)).Body.GetProperty("error").GetString());
        Assert.AreEqual("slow_down", (await TokenAsync(device, poll)).Body.GetProperty("error").GetString());

        // User approves on another device (phone browser).
        var phone = _f.CreateClient();
        var activate = await phone.GetAsync("/activate?user_code=" + userCode);
        StringAssert.StartsWith(activate.Headers.Location!.OriginalString, "/login?returnUrl=");
        await LoginAsync(phone, user, returnUrl: "/activate?user_code=" + userCode);
        var page = await phone.GetStringAsync("/activate?user_code=" + userCode);
        StringAssert.Contains(page, userCode);
        StringAssert.Contains(page, "Test Client");
        var token = await AntiforgeryTokenAsync(phone, "/activate?user_code=" + userCode);
        var decide = await phone.PostAsync("/activate?handler=Decide", new FormUrlEncodedContent(new Dictionary<string, string>
            { ["user_code"] = userCode, ["decision"] = "approve", ["__RequestVerificationToken"] = token }));
        StringAssert.Contains(await decide.Content.ReadAsStringAsync(), "Device connected");

        await _f.WithDbAsync(db => db.DeviceAuthorizations.ExecuteUpdateAsync(s => s.SetProperty(d => d.LastPolledAt, (DateTimeOffset?)null)));
        var (s, b) = await TokenAsync(device, poll);
        Assert.AreEqual(HttpStatusCode.OK, s, b.ToString());
        Assert.IsTrue(b.TryGetProperty("refresh_token", out _));
        await _f.WithDbAsync(db => db.DeviceAuthorizations.ExecuteUpdateAsync(x => x.SetProperty(d => d.LastPolledAt, (DateTimeOffset?)null)));
        Assert.AreEqual("invalid_grant", (await TokenAsync(device, poll)).Body.GetProperty("error").GetString(), "device_code is single-use");
    }

    [TestMethod]
    public async Task DeviceCode_Denied_And_UnauthorizedClient()
    {
        var user = await CreateUserAsync(_f);
        var noDevice = await CreateClientAsync(_f, ClientType.Public, "authorization_code");
        var r = await _f.CreateClient().PostAsync("/connect/deviceauthorization", new FormUrlEncodedContent(new Dictionary<string, string> { ["client_id"] = noDevice.ClientId, ["scope"] = "openid" }));
        Assert.AreEqual("unauthorized_client", (await r.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("error").GetString());

        var client = await CreateClientAsync(_f, ClientType.Public, "urn:ietf:params:oauth:grant-type:device_code");
        var da = await (await _f.CreateClient().PostAsync("/connect/deviceauthorization", new FormUrlEncodedContent(new Dictionary<string, string> { ["client_id"] = client.ClientId, ["scope"] = "openid" })))
            .Content.ReadFromJsonAsync<JsonElement>();
        var phone = _f.CreateClient();
        await LoginAsync(phone, user, returnUrl: "/account");
        var userCode = da.GetProperty("user_code").GetString()!;
        var token = await AntiforgeryTokenAsync(phone, "/activate?user_code=" + userCode);
        await phone.PostAsync("/activate?handler=Decide", new FormUrlEncodedContent(new Dictionary<string, string> { ["user_code"] = userCode, ["decision"] = "deny", ["__RequestVerificationToken"] = token }));
        var (_, b) = await TokenAsync(_f.CreateClient(), new() { ["grant_type"] = "urn:ietf:params:oauth:grant-type:device_code", ["device_code"] = da.GetProperty("device_code").GetString()!, ["client_id"] = client.ClientId });
        Assert.AreEqual("access_denied", b.GetProperty("error").GetString());

        // Wrong / guessed user codes are rejected generically.
        var page = await phone.GetStringAsync("/activate?user_code=BBBB-BBBB");
        StringAssert.Contains(page, "not valid or has expired");
    }

    [TestMethod]
    public async Task Revocation_And_Logout_EndRefreshAndSession()
    {
        var user = await CreateUserAsync(_f);
        var client = await CreateClientAsync(_f, ClientType.Public, "authorization_code refresh_token");
        var browser = _f.CreateClient();
        var (code, verifier) = await AuthorizeAsync(browser, client, user);
        var (_, t) = await TokenAsync(_f.CreateClient(), CodeForm(client, code, verifier));

        var rev = await _f.CreateClient().PostAsync("/connect/revoke", new FormUrlEncodedContent(new Dictionary<string, string> { ["token"] = t.GetProperty("refresh_token").GetString()!, ["client_id"] = client.ClientId }));
        Assert.AreEqual(HttpStatusCode.OK, rev.StatusCode);
        Assert.AreEqual("invalid_grant", (await TokenAsync(_f.CreateClient(), new() { ["grant_type"] = "refresh_token", ["refresh_token"] = t.GetProperty("refresh_token").GetString()!, ["client_id"] = client.ClientId })).Body.GetProperty("error").GetString());

        var logout = await browser.GetAsync("/connect/logout?id_token_hint=" + t.GetProperty("id_token").GetString() + "&post_logout_redirect_uri=" + Uri.EscapeDataString("https://rp.example.test/signed-out") + "&state=bye");
        Assert.AreEqual("https://rp.example.test/signed-out?state=bye", logout.Headers.Location!.OriginalString);
        var silent = await browser.GetAsync(AuthorizeUrl(client.ClientId, Pkce().Challenge, prompt: "none"));
        StringAssert.Contains(silent.Headers.Location!.OriginalString, "error=login_required");

        // Unregistered post-logout redirect is ignored.
        var other = _f.CreateClient();
        var l2 = await other.GetAsync("/connect/logout?client_id=" + client.ClientId + "&post_logout_redirect_uri=" + Uri.EscapeDataString("https://evil.example/"));
        Assert.AreEqual("/logged-out", l2.Headers.Location!.OriginalString);
    }

    [TestMethod]
    public async Task IdToken_IsNestedJwe_WhenClientRegistersEncryptionKey()
    {
        using var rsa = RSA.Create(2048);
        var jwk = JsonWebKeyConverter.ConvertFromRSASecurityKey(new RsaSecurityKey(rsa.ExportParameters(false)) { KeyId = "enc-1" });
        var user = await CreateUserAsync(_f);
        var client = await CreateClientAsync(_f, ClientType.Public, "authorization_code", idTokenJwk: JsonSerializer.Serialize(new { kty = "RSA", kid = "enc-1", n = jwk.N, e = jwk.E, use = "enc" }));
        var (code, verifier) = await AuthorizeAsync(_f.CreateClient(), client, user, "openid profile");
        var (_, t) = await TokenAsync(_f.CreateClient(), CodeForm(client, code, verifier));
        var idToken = t.GetProperty("id_token").GetString()!;
        Assert.AreEqual(5, idToken.Split('.').Length, "nested JWE has five segments");

        var jwks = new JsonWebKeySet(await _f.CreateClient().GetStringAsync("/.well-known/jwks.json"));
        var result = await new JsonWebTokenHandler().ValidateTokenAsync(idToken, new TokenValidationParameters
        {
            ValidIssuer = SinereWebFactory.Issuer, ValidAudience = client.ClientId, IssuerSigningKeys = jwks.GetSigningKeys(),
            TokenDecryptionKey = new RsaSecurityKey(rsa) { KeyId = "enc-1" },
        });
        Assert.IsTrue(result.IsValid, result.Exception?.Message);
        Assert.AreEqual(user.Id.ToString(), ((JsonWebToken)result.SecurityToken).Subject);
    }

    [TestMethod]
    public async Task Roles_AreIncludedOnlyForTheAudienceApplication()
    {
        var user = await CreateUserAsync(_f);
        var client = await CreateClientAsync(_f, ClientType.Public, "authorization_code", includeRoles: true);
        await _f.WithDbAsync(async db =>
        {
            var role = new Role { ApplicationId = client.ApplicationId, Name = "orders.reader" };
            var perm = new Permission { ApplicationId = client.ApplicationId, Name = "orders:read" };
            role.Permissions.Add(new RolePermission { RoleId = role.Id, PermissionId = perm.Id });
            db.Permissions.Add(perm);
            db.Roles.Add(role);
            db.PrincipalRoles.Add(new PrincipalRole { RoleId = role.Id, PrincipalId = user.Id, PrincipalType = PrincipalType.User });
            await db.SaveChangesAsync();
        });
        var (code, verifier) = await AuthorizeAsync(_f.CreateClient(), client, user, "openid " + client.ApiScope);
        var (_, t) = await TokenAsync(_f.CreateClient(), CodeForm(client, code, verifier));
        var at = new JsonWebToken(t.GetProperty("access_token").GetString());
        CollectionAssert.AreEqual(new[] { "orders.reader" }, at.GetPayloadValue<string[]>("roles"));
        CollectionAssert.AreEqual(new[] { "orders:read" }, at.GetPayloadValue<string[]>("permissions"));
        Assert.IsFalse(at.TryGetPayloadValue<string[]>("roles", out var r) && r.Contains(Platform.AdminRole));
    }
}

internal static class ObjectExtensions
{
    public static T As<T>(this object? o) where T : class => (T)o!;
}
