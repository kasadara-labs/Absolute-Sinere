using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using AbsoluteSinere.Admin;
using AbsoluteSinere.Data;
using AbsoluteSinere.Infrastructure;
using AbsoluteSinere.Tests.Infrastructure;
using Microsoft.EntityFrameworkCore;
using static AbsoluteSinere.Tests.Infrastructure.TestFlows;

namespace AbsoluteSinere.Tests.Users;

/// <summary>Regression tests for the 2026-12-06 review of user management, device flow and permission overrides.</summary>
[TestClass]
public sealed class SecurityReviewFixesTests
{
    private const string NewPassword = "correct horse battery staple 42";
    private static SinereWebFactory _f = null!;

    [ClassInitialize]
    public static void Init(TestContext _) => _f = new SinereWebFactory();

    [ClassCleanup]
    public static void Cleanup() => _f.Dispose();

    internal static async Task<HttpClient> AdminClientAsync(SinereWebFactory f, User? admin = null)
    {
        var c = f.CreateClient();
        await LoginAsync(c, admin ?? await CreateUserAsync(f, admin: true), returnUrl: "/admin/");
        var me = await c.GetAsync("/api/admin/me");
        var xsrf = me.Headers.GetValues("Set-Cookie").Select(v => v.Split(';')[0]).First(v => v.StartsWith("XSRF-TOKEN=", StringComparison.Ordinal))["XSRF-TOKEN=".Length..];
        c.DefaultRequestHeaders.Add("X-XSRF-TOKEN", Uri.UnescapeDataString(xsrf));
        return c;
    }

    internal static async Task<(Guid Id, string Username, JsonElement Body)> CreateLocalAsync(HttpClient admin, string? delivery = null)
    {
        var username = SinereWebFactory.Unique("local").ToLowerInvariant();
        var res = await admin.PostAsJsonAsync("/api/admin/users", new { username, email = username + "@example.test", displayName = "Local Person", userType = "AppUser", mode = "invite", delivery });
        Assert.AreEqual(HttpStatusCode.Created, res.StatusCode, await res.Content.ReadAsStringAsync());
        var body = await res.Content.ReadFromJsonAsync<JsonElement>();
        return (Guid.Parse(body.GetProperty("user").GetProperty("id").GetString()!), username, body);
    }

    private static string PathOf(string absoluteUrl) => new Uri(absoluteUrl).PathAndQuery;

    private static async Task<bool> LinkWorksAsync(HttpClient c, string url)
    {
        var res = await c.GetAsync(PathOf(url));
        return res.StatusCode == HttpStatusCode.OK;
    }

    [TestMethod]
    public async Task LockedAdmins_DoNotCountAsActive_ForLastAdminChecks()
    {
        var keeper = await CreateUserAsync(_f, admin: true);
        await _f.WithDbAsync(async db =>
        {
            await using var tx = await db.Database.BeginTransactionAsync();
            var others = await db.PrincipalRoles.Where(r => r.RoleId == Platform.AdminRoleId && r.PrincipalId != keeper.Id).Select(r => r.PrincipalId).ToListAsync();
            await db.Users.Where(u => others.Contains(u.Id)).ExecuteUpdateAsync(s => s.SetProperty(u => u.LockedAt, DateTimeOffset.UtcNow));
            Assert.IsTrue(await AdminDirectory.IsLastActiveAdminAsync(db, keeper.Id, CancellationToken.None), "every other admin is locked, so keeper is the last one who can sign in");
            await tx.RollbackAsync();
        });
    }

    [TestMethod]
    public async Task BootstrapAdmin_ClearsAdministrativeLock()
    {
        var admin = await CreateUserAsync(_f, admin: true);
        await _f.WithDbAsync(db => db.Users.Where(u => u.Id == admin.Id).ExecuteUpdateAsync(s => s.SetProperty(u => u.LockedAt, DateTimeOffset.UtcNow).SetProperty(u => u.LockReason, "test")));
        Assert.IsTrue(await CommandLine.BootstrapAdminAsync(_f.Services, admin.Username!, NewPassword));
        var row = await _f.WithDbAsync(db => db.Users.AsNoTracking().SingleAsync(u => u.Id == admin.Id));
        Assert.IsNull(row.LockedAt);
        Assert.IsNull(row.LockReason);
    }

    [TestMethod]
    public async Task Lock_CancelsOutstandingLinks_SoUnlockDoesNotRevive_Them()
    {
        var admin = await AdminClientAsync(_f);
        var (id, _, body) = await CreateLocalAsync(admin);
        var invite = body.GetProperty("inviteUrl").GetString()!;
        var anon = _f.CreateClient();
        Assert.IsTrue(await LinkWorksAsync(anon, invite));

        Assert.AreEqual(HttpStatusCode.OK, (await admin.PostAsJsonAsync($"/api/admin/users/{id}/lock", new { reason = "suspected compromise" })).StatusCode);
        Assert.AreEqual(HttpStatusCode.OK, (await admin.PostAsync($"/api/admin/users/{id}/unlock", null)).StatusCode);
        Assert.IsFalse(await LinkWorksAsync(anon, invite), "a link issued before the lock must stay dead after unlock");
    }

    [TestMethod]
    public async Task RedeemingAnyLink_CancelsEveryOtherOutstandingLink()
    {
        var admin = await AdminClientAsync(_f);
        var (id, _, body) = await CreateLocalAsync(admin);
        var invite = body.GetProperty("inviteUrl").GetString()!;
        var reset = (await (await admin.PostAsJsonAsync($"/api/admin/users/{id}/password-reset", new { mode = "link" })).Content.ReadFromJsonAsync<JsonElement>()).GetProperty("url").GetString()!;

        var user = _f.CreateClient();
        var path = PathOf(reset);
        var token = await AntiforgeryTokenAsync(user, path);
        var res = await user.PostAsync(path, new FormUrlEncodedContent(new Dictionary<string, string>
            { ["NewPassword"] = NewPassword, ["ConfirmPassword"] = NewPassword, ["__RequestVerificationToken"] = token }));
        Assert.AreEqual(HttpStatusCode.Redirect, res.StatusCode);
        Assert.IsFalse(await LinkWorksAsync(_f.CreateClient(), invite), "the older invite link must not reset the new password");
    }

    [TestMethod]
    public async Task Admin_CannotSetCredentialsOfAnotherPlatformMember()
    {
        var admin = await AdminClientAsync(_f);
        var other = await CreateUserAsync(_f, admin: true);
        foreach (var (url, payload) in new (string, object)[]
        {
            ($"/api/admin/users/{other.Id}/password-reset", new { mode = "link" }),
            ($"/api/admin/users/{other.Id}/password-reset", new { mode = "temporary", password = NewPassword }),
            ($"/api/admin/users/{other.Id}/invite", new { }),
        })
        {
            var res = await admin.PostAsJsonAsync(url, payload);
            Assert.AreEqual(HttpStatusCode.BadRequest, res.StatusCode, url);
            StringAssert.Contains(await res.Content.ReadAsStringAsync(), Messages.ProtectedObject);
        }
    }

    [TestMethod]
    public async Task UserSearch_RejectsOverlongQuery()
    {
        var admin = await AdminClientAsync(_f);
        var res = await admin.GetAsync("/api/admin/users?q=" + new string('a', 201));
        Assert.AreEqual(HttpStatusCode.BadRequest, res.StatusCode);
    }
}
