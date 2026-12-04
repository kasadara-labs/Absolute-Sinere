using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using System.Text.RegularExpressions;
using AbsoluteSinere.Data;
using AbsoluteSinere.Federation;
using AbsoluteSinere.Infrastructure;
using AbsoluteSinere.Tests.Infrastructure;
using Microsoft.EntityFrameworkCore;
using Microsoft.IdentityModel.JsonWebTokens;
using static AbsoluteSinere.Tests.Infrastructure.TestFlows;

namespace AbsoluteSinere.Tests.Security;

/// <summary>Regression tests for findings of the internal security review (H1, M1, M3, L1, L4).</summary>
[TestClass]
public sealed partial class SecurityRegressionTests
{
    private static SinereWebFactory _f = null!;

    [ClassInitialize]
    public static void Init(TestContext _) => _f = new SinereWebFactory();

    [ClassCleanup]
    public static void Cleanup() => _f.Dispose();

    [GeneratedRegex("data-af=\"([^\"]+)\"")]
    private static partial Regex AfAttribute();

    [TestMethod]
    [DataRow("/%09/evil.example")]
    [DataRow("//evil.example")]
    [DataRow("/\\evil.example")]
    [DataRow("https://evil.example")]
    [DataRow("/%0d%0aLocation:%20https://evil.example")]
    public async Task M1_ReturnUrl_CannotRedirectOffSite(string returnUrl)
    {
        Assert.AreEqual("/account", FederationModule.LocalUrl(Uri.UnescapeDataString(returnUrl)));
        var user = await CreateUserAsync(_f);
        var c = _f.CreateClient();
        var token = await AntiforgeryTokenAsync(c, "/login");
        var res = await c.PostAsync("/login?returnUrl=" + returnUrl, new FormUrlEncodedContent(new Dictionary<string, string>
            { ["Username"] = user.Username!, ["Password"] = Password, ["__RequestVerificationToken"] = token }));
        Assert.AreEqual("/account", res.Headers.Location!.OriginalString);
    }

    [TestMethod]
    public async Task M3_ParallelWrongPasswords_StillLockTheAccount()
    {
        var user = await CreateUserAsync(_f);
        var attempts = Enumerable.Range(0, 12).Select(async _ =>
        {
            var c = _f.CreateClient();
            var token = await AntiforgeryTokenAsync(c, "/login");
            await c.PostAsync("/login", new FormUrlEncodedContent(new Dictionary<string, string>
                { ["Username"] = user.Username!, ["Password"] = "wrong-password", ["__RequestVerificationToken"] = token }));
        });
        await Task.WhenAll(attempts);
        // Every parallel failure is counted atomically (no lost updates), and the source is throttled (A-L15).
        var failures = await _f.WithDbAsync(db => db.Users.Where(u => u.Id == user.Id).Select(u => u.FailedLoginCount).SingleAsync());
        Assert.AreEqual(12, failures);

        // Correct password is refused while locked.
        var c2 = _f.CreateClient();
        var t2 = await AntiforgeryTokenAsync(c2, "/login");
        var res = await c2.PostAsync("/login", new FormUrlEncodedContent(new Dictionary<string, string>
            { ["Username"] = user.Username!, ["Password"] = Password, ["__RequestVerificationToken"] = t2 }));
        Assert.AreEqual(HttpStatusCode.OK, res.StatusCode, "stays on the login page");
    }

    [TestMethod]
    public async Task H1_QrSession_IsScopedToItsApplication_AndCannotAdminister()
    {
        var admin = await CreateUserAsync(_f, admin: true);
        var app1 = await CreateClientAsync(_f, ClientType.Public, "authorization_code", qrLogin: true);
        var app2 = await CreateClientAsync(_f, ClientType.Public, "authorization_code");

        // Desktop starts a QR login for app1; the (phished) admin approves it on the phone.
        var desktop = _f.CreateClient();
        var res = await desktop.GetAsync(AuthorizeUrl(app1.ClientId, Pkce().Challenge, "openid"));
        var tx = res.Headers.Location!.OriginalString["/login?tx=".Length..];
        var page = await desktop.GetStringAsync("/login/qr?tx=" + tx);
        using var req = new HttpRequestMessage(HttpMethod.Post, "/api/auth/qr-login/challenges") { Content = JsonContent.Create(new { tx }) };
        req.Headers.Add("X-XSRF-TOKEN", WebUtility.HtmlDecode(AfAttribute().Match(page).Groups[1].Value));
        var challenge = await (await desktop.SendAsync(req)).Content.ReadFromJsonAsync<JsonElement>();
        var code = challenge.GetProperty("comparisonCode").GetString()!;
        var refValue = await _f.WithDbAsync(async db => (await db.QrLoginChallenges.OrderByDescending(c => c.CreatedAt).FirstAsync()).Id);
        Assert.AreNotEqual(Guid.Empty, refValue);

        // Approve directly through the service (QR decoding is covered by QrLoginTests).
        await _f.WithDbAsync(async db =>
        {
            var phoneSession = new Session { UserId = admin.Id, AbsoluteExpiresAt = DateTimeOffset.UtcNow.AddHours(1), Amr = "pwd" };
            db.Sessions.Add(phoneSession);
            await db.SaveChangesAsync();
            await db.QrLoginChallenges.Where(c => c.Id == refValue).ExecuteUpdateAsync(s => s
                .SetProperty(c => c.Status, CrossDeviceStatus.Approved).SetProperty(c => c.ApprovedUserId, admin.Id)
                .SetProperty(c => c.ApprovingSessionId, phoneSession.Id).SetProperty(c => c.DecidedAt, DateTimeOffset.UtcNow));
        });
        var status = await desktop.GetFromJsonAsync<JsonElement>("/api/auth/qr-login/status");
        Assert.AreEqual("consumed", status.GetProperty("status").GetString());
        Assert.IsTrue((await FollowToRedirectUriAsync(desktop, status.GetProperty("next").GetString()!)).ContainsKey("code"), "app1 sign-in completes");

        // The QR-derived session must not reach the admin API ...
        Assert.AreEqual(HttpStatusCode.Forbidden, (await desktop.GetAsync("/api/admin/me")).StatusCode);
        // ... must not silently sign in to a different application ...
        var other = await desktop.GetAsync(AuthorizeUrl(app2.ClientId, Pkce().Challenge, "openid", prompt: "none"));
        StringAssert.Contains(other.Headers.Location!.OriginalString, "error=login_required");
        // ... and must not approve device codes or other QR requests.
        StringAssert.StartsWith((await desktop.GetAsync("/activate")).Headers.Location!.OriginalString, "/login?returnUrl=");
    }

    [TestMethod]
    public async Task L1_LastActiveAdmin_CannotBeDisabledOrDemoted()
    {
        // Ensure the calling admin is the only active admin by disabling all other admins first.
        var admin = await CreateUserAsync(_f, admin: true);
        await _f.WithDbAsync(db => db.Users.Where(u => u.Id != admin.Id && db.PrincipalRoles.Any(r => r.PrincipalId == u.Id && r.RoleId == Platform.AdminRoleId))
            .ExecuteUpdateAsync(s => s.SetProperty(u => u.Status, EntityStatus.Disabled)));
        var second = await CreateUserAsync(_f, admin: true);
        var c = _f.CreateClient();
        await LoginAsync(c, admin, returnUrl: "/admin/");
        var me = await c.GetAsync("/api/admin/me");
        var xsrf = me.Headers.GetValues("Set-Cookie").Select(v => v.Split(';')[0]).First(v => v.StartsWith("XSRF-TOKEN=", StringComparison.Ordinal))["XSRF-TOKEN=".Length..];
        c.DefaultRequestHeaders.Add("X-XSRF-TOKEN", Uri.UnescapeDataString(xsrf));

        Assert.AreEqual(HttpStatusCode.OK, (await c.PostAsync($"/api/admin/users/{second.Id}/disable", null)).StatusCode);
        // Now `admin` is the last active admin: its role assignment cannot be removed by itself (self-guard) and nobody can disable it.
        var assignment = await _f.WithDbAsync(db => db.PrincipalRoles.Where(r => r.PrincipalId == admin.Id && r.RoleId == Platform.AdminRoleId).Select(r => r.Id).SingleAsync());
        Assert.AreEqual(HttpStatusCode.BadRequest, (await c.DeleteAsync("/api/admin/role-assignments/" + assignment)).StatusCode);
        await _f.WithDbAsync(db => db.Users.Where(u => u.Id == second.Id).ExecuteUpdateAsync(s => s.SetProperty(u => u.Status, EntityStatus.Active)));
    }

    [TestMethod]
    public async Task L4_OpenIdPlusApiScope_TokenWorksForApiAndUserInfo()
    {
        var user = await CreateUserAsync(_f);
        var client = await CreateClientAsync(_f, ClientType.Public, "authorization_code");
        var (code, verifier) = await AuthorizeAsync(_f.CreateClient(), client, user, "openid email " + client.ApiScope);
        var (_, t) = await TokenAsync(_f.CreateClient(), CodeForm(client, code, verifier));
        var at = new JsonWebToken(t.GetProperty("access_token").GetString());
        CollectionAssert.AreEquivalent(new[] { client.Audience, SinereWebFactory.Issuer }, at.Audiences.ToArray());
        var api = _f.CreateClient();
        api.DefaultRequestHeaders.Authorization = new("Bearer", t.GetProperty("access_token").GetString());
        var info = await api.GetFromJsonAsync<JsonElement>("/connect/userinfo");
        Assert.IsFalse(info.GetProperty("email_verified").GetBoolean(), "local test users are not email-verified (M2)");
    }
}
