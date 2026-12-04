using System.Net;
using System.Net.Http.Json;
using System.Text;
using System.Text.Json;
using AbsoluteSinere.Data;
using AbsoluteSinere.Infrastructure;
using AbsoluteSinere.Tests.Infrastructure;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using static AbsoluteSinere.Tests.Infrastructure.TestFlows;

namespace AbsoluteSinere.Tests.Users;

[TestClass]
public sealed class UserManagementTests
{
    private const string NewPassword = "correct horse battery staple 42";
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

    private static async Task<HttpResponseMessage> PasswordLoginAsync(HttpClient c, string username, string password, string returnUrl = "/account")
    {
        var query = "?returnUrl=" + Uri.EscapeDataString(returnUrl);
        var token = await AntiforgeryTokenAsync(c, "/login" + query);
        return await c.PostAsync("/login" + query, new FormUrlEncodedContent(new Dictionary<string, string>
            { ["Username"] = username, ["Password"] = password, ["ReturnUrl"] = returnUrl, ["__RequestVerificationToken"] = token }));
    }

    private static async Task<HttpResponseMessage> PostFormAsync(HttpClient c, string url, Dictionary<string, string> fields)
    {
        fields["__RequestVerificationToken"] = await AntiforgeryTokenAsync(c, url);
        return await c.PostAsync(url, new FormUrlEncodedContent(fields));
    }

    private static string PathOf(string absoluteUrl) => new Uri(absoluteUrl).PathAndQuery;

    private static async Task<(Guid Id, string Username, string? InviteUrl)> CreateLocalAsync(HttpClient admin, string mode = "invite", string? password = null, Guid[]? roleIds = null)
    {
        var username = SinereWebFactory.Unique("local").ToLowerInvariant();
        var res = await admin.PostAsJsonAsync("/api/admin/users", new { username, email = username + "@example.test", displayName = "Local Person", userType = "AppUser", mode, password, roleIds });
        Assert.AreEqual(HttpStatusCode.Created, res.StatusCode, await res.Content.ReadAsStringAsync());
        var body = await res.Content.ReadFromJsonAsync<JsonElement>();
        var url = body.TryGetProperty("inviteUrl", out var u) && u.ValueKind == JsonValueKind.String ? u.GetString() : null;
        return (Guid.Parse(body.GetProperty("user").GetProperty("id").GetString()!), username, url);
    }

    [TestMethod]
    public async Task Invite_SetsPassword_Once_ThenUserCanSignIn()
    {
        var admin = await AdminAsync();
        var (id, username, inviteUrl) = await CreateLocalAsync(admin);
        Assert.IsNotNull(inviteUrl);
        StringAssert.StartsWith(inviteUrl, SinereWebFactory.Issuer + "/invite?token=");
        Assert.IsNull(await _f.WithDbAsync(db => db.Users.Where(u => u.Id == id).Select(u => u.PasswordHash).SingleAsync()), "no password until the invite is accepted");

        var browser = _f.CreateClient();
        var page = await browser.GetStringAsync(PathOf(inviteUrl));
        StringAssert.Contains(page, username);
        // Policy: the username inside the password is refused, and the link stays usable.
        var weak = await PostFormAsync(browser, PathOf(inviteUrl), new() { ["Token"] = Token(inviteUrl), ["NewPassword"] = username + "-extra-1234", ["ConfirmPassword"] = username + "-extra-1234" });
        StringAssert.Contains(await weak.Content.ReadAsStringAsync(), Messages.PasswordPolicy);
        var ok = await PostFormAsync(browser, PathOf(inviteUrl), new() { ["Token"] = Token(inviteUrl), ["NewPassword"] = NewPassword, ["ConfirmPassword"] = NewPassword });
        Assert.AreEqual("/login?notice=" + Messages.PasswordSet, ok.Headers.Location!.OriginalString);

        // The link works once.
        var again = await browser.GetAsync(PathOf(inviteUrl));
        Assert.AreEqual("/error?code=" + Messages.LinkInvalid, again.Headers.Location!.OriginalString);

        var login = await PasswordLoginAsync(_f.CreateClient(), username, NewPassword);
        Assert.AreEqual("/account", login.Headers.Location!.OriginalString);
    }

    private static string Token(string url) => Uri.UnescapeDataString(url[(url.IndexOf("token=", StringComparison.Ordinal) + 6)..]);

    [TestMethod]
    public async Task TemporaryPassword_ForcesChange_BeforeAnySession()
    {
        var admin = await AdminAsync();
        var (_, username, _) = await CreateLocalAsync(admin, "password", "Temporary-Pass-9137");
        var browser = _f.CreateClient();
        var login = await PasswordLoginAsync(browser, username, "Temporary-Pass-9137", "/account");
        Assert.AreEqual("/password/change", login.Headers.Location!.OriginalString);
        // No session was created yet.
        Assert.AreEqual(HttpStatusCode.Redirect, (await browser.GetAsync("/account")).StatusCode);

        var same = await PostFormAsync(browser, "/password/change", new() { ["NewPassword"] = "Temporary-Pass-9137", ["ConfirmPassword"] = "Temporary-Pass-9137" });
        StringAssert.Contains(await same.Content.ReadAsStringAsync(), "different from the temporary one");
        var res = await PostFormAsync(browser, "/password/change", new() { ["NewPassword"] = NewPassword, ["ConfirmPassword"] = NewPassword });
        Assert.AreEqual("/account", res.Headers.Location!.OriginalString);
        Assert.AreEqual(HttpStatusCode.OK, (await browser.GetAsync("/account")).StatusCode);
        Assert.AreEqual("/account", (await PasswordLoginAsync(_f.CreateClient(), username, NewPassword)).Headers.Location!.OriginalString);
    }

    [TestMethod]
    public async Task ChangePassword_RequiresCurrent_AndSignsOutOtherSessions()
    {
        var user = await CreateUserAsync(_f);
        var other = _f.CreateClient();
        await LoginAsync(other, user, returnUrl: "/account");
        var me = _f.CreateClient();
        await LoginAsync(me, user, returnUrl: "/account");

        var wrong = await PostFormAsync(me, "/password/change", new() { ["CurrentPassword"] = "not-the-password", ["NewPassword"] = NewPassword, ["ConfirmPassword"] = NewPassword });
        StringAssert.Contains(await wrong.Content.ReadAsStringAsync(), Messages.CurrentPasswordWrong);
        var ok = await PostFormAsync(me, "/password/change", new() { ["CurrentPassword"] = Password, ["NewPassword"] = NewPassword, ["ConfirmPassword"] = NewPassword });
        StringAssert.Contains(await ok.Content.ReadAsStringAsync(), Messages.PasswordChanged);

        Assert.AreEqual(HttpStatusCode.OK, (await me.GetAsync("/account")).StatusCode, "the current session is kept");
        Assert.AreEqual(HttpStatusCode.Redirect, (await other.GetAsync("/account")).StatusCode, "other sessions are signed out");
    }

    [TestMethod]
    public async Task ResetLink_NewLinkCancelsOld_AndFederatedUsersAreRefused()
    {
        var admin = await AdminAsync();
        var user = await CreateUserAsync(_f);
        var first = await (await admin.PostAsJsonAsync($"/api/admin/users/{user.Id}/password-reset", new { mode = "link" })).Content.ReadFromJsonAsync<JsonElement>();
        var second = await (await admin.PostAsJsonAsync($"/api/admin/users/{user.Id}/password-reset", new { mode = "link" })).Content.ReadFromJsonAsync<JsonElement>();
        var browser = _f.CreateClient();
        Assert.AreEqual("/error?code=" + Messages.LinkInvalid, (await browser.GetAsync(PathOf(first.GetProperty("url").GetString()!))).Headers.Location!.OriginalString);
        var url = second.GetProperty("url").GetString()!;
        var res = await PostFormAsync(browser, PathOf(url), new() { ["Token"] = Token(url), ["NewPassword"] = NewPassword, ["ConfirmPassword"] = NewPassword });
        Assert.AreEqual("/login?notice=" + Messages.PasswordSet, res.Headers.Location!.OriginalString);

        var federated = new User { Username = null, Email = SinereWebFactory.Unique("f") + "@example.test", IsLocal = false };
        await _f.WithDbAsync(async db => { db.Users.Add(federated); await db.SaveChangesAsync(); });
        var refused = await admin.PostAsJsonAsync($"/api/admin/users/{federated.Id}/password-reset", new { mode = "link" });
        Assert.AreEqual(HttpStatusCode.BadRequest, refused.StatusCode);
        StringAssert.Contains(await refused.Content.ReadAsStringAsync(), Messages.NotLocalUser);
    }

    [TestMethod]
    public async Task Lock_BlocksSignIn_RevokesSessionsAndRefresh_UntilUnlocked()
    {
        var admin = await AdminAsync();
        var user = await CreateUserAsync(_f);
        var client = await CreateClientAsync(_f, ClientType.Public, "authorization_code refresh_token");
        var browser = _f.CreateClient();
        var (code, verifier) = await AuthorizeAsync(browser, client, user);
        var (_, tokens) = await TokenAsync(_f.CreateClient(), CodeForm(client, code, verifier));
        var refresh = tokens.GetProperty("refresh_token").GetString()!;

        Assert.AreEqual(HttpStatusCode.OK, (await admin.PostAsJsonAsync($"/api/admin/users/{user.Id}/lock", new { reason = "suspected compromise" })).StatusCode);
        Assert.AreEqual(HttpStatusCode.Redirect, (await browser.GetAsync("/account")).StatusCode, "session revoked");
        var (status, _) = await TokenAsync(_f.CreateClient(), new() { ["grant_type"] = "refresh_token", ["refresh_token"] = refresh, ["client_id"] = client.ClientId });
        Assert.AreEqual(HttpStatusCode.BadRequest, status, "refresh refused");
        var login = await PasswordLoginAsync(_f.CreateClient(), user.Username!, Password);
        Assert.AreEqual(HttpStatusCode.OK, login.StatusCode, "correct password still refused while locked");
        StringAssert.Contains(await login.Content.ReadAsStringAsync(), Messages.SignInFailed);

        Assert.AreEqual(HttpStatusCode.OK, (await admin.PostAsync($"/api/admin/users/{user.Id}/unlock", null)).StatusCode);
        Assert.AreEqual(HttpStatusCode.Redirect, (await PasswordLoginAsync(_f.CreateClient(), user.Username!, Password)).StatusCode);

        var me = await admin.GetFromJsonAsync<JsonElement>("/api/admin/me");
        Assert.AreEqual(HttpStatusCode.BadRequest, (await admin.PostAsJsonAsync($"/api/admin/users/{me.GetProperty("userId").GetString()}/lock", new { })).StatusCode, "cannot lock yourself");
    }

    [TestMethod]
    public async Task PermissionOverrides_DenyWinsOverRoles_AllowAddsPermission()
    {
        var admin = await AdminAsync();
        var user = await CreateUserAsync(_f);
        var app = new Application { Name = SinereWebFactory.Unique("perm-app"), Kind = ApplicationKind.Oidc };
        var read = new Permission { ApplicationId = app.Id, Name = "orders.read" };
        var write = new Permission { ApplicationId = app.Id, Name = "orders.write" };
        var export = new Permission { ApplicationId = app.Id, Name = "orders.export" };
        var role = new Role { ApplicationId = app.Id, Name = "orders.clerk" };
        await _f.WithDbAsync(async db =>
        {
            db.Applications.Add(app);
            db.Permissions.AddRange(read, write, export);
            db.Roles.Add(role);
            await db.SaveChangesAsync();
            db.RolePermissions.AddRange(new RolePermission { RoleId = role.Id, PermissionId = read.Id }, new RolePermission { RoleId = role.Id, PermissionId = write.Id });
            db.PrincipalRoles.Add(new PrincipalRole { RoleId = role.Id, PrincipalType = PrincipalType.User, PrincipalId = user.Id });
            await db.SaveChangesAsync();
        });

        async Task<IReadOnlyList<string>> Effective()
        {
            await using var scope = _f.Services.CreateAsyncScope();
            return (await scope.ServiceProvider.GetRequiredService<RbacService>().GetAsync(PrincipalType.User, user.Id, app.Id, CancellationToken.None)).Permissions;
        }
        CollectionAssert.AreEqual(new[] { "orders.read", "orders.write" }, (await Effective()).ToArray());

        var res = await admin.PutAsJsonAsync($"/api/admin/users/{user.Id}/permission-overrides", new
        {
            applicationId = app.Id,
            overrides = new object[] { new { permissionId = write.Id, effect = "Deny", reason = "read-only during audit" }, new { permissionId = export.Id, effect = "Allow" } },
        });
        Assert.AreEqual(HttpStatusCode.OK, res.StatusCode, await res.Content.ReadAsStringAsync());
        var access = await res.Content.ReadFromJsonAsync<JsonElement>();
        var byName = access.GetProperty("permissions").EnumerateArray().ToDictionary(p => p.GetProperty("name").GetString()!);
        Assert.IsFalse(byName["orders.write"].GetProperty("effective").GetBoolean());
        Assert.AreEqual("orders.clerk", byName["orders.write"].GetProperty("inheritedFrom")[0].GetString());
        Assert.IsTrue(byName["orders.export"].GetProperty("effective").GetBoolean());
        CollectionAssert.AreEqual(new[] { "orders.export", "orders.read" }, (await Effective()).ToArray());

        // Back to inheritance.
        await admin.PutAsJsonAsync($"/api/admin/users/{user.Id}/permission-overrides", new
        {
            applicationId = app.Id, overrides = new object?[] { new { permissionId = write.Id, effect = (string?)null }, new { permissionId = export.Id, effect = (string?)null } },
        });
        CollectionAssert.AreEqual(new[] { "orders.read", "orders.write" }, (await Effective()).ToArray());

        // A permission of another application is refused; platform access is not overridable.
        var foreign = await admin.PutAsJsonAsync($"/api/admin/users/{user.Id}/permission-overrides", new { applicationId = Platform.ApplicationId, overrides = Array.Empty<object>() });
        Assert.AreEqual(HttpStatusCode.BadRequest, foreign.StatusCode);
    }

    [TestMethod]
    public async Task Import_DryRunValidates_ThenCreatesUsersRolesAndInvites()
    {
        var admin = await AdminAsync();
        var existing = await CreateUserAsync(_f);
        var app = new Application { Name = SinereWebFactory.Unique("Import App"), Kind = ApplicationKind.Oidc };
        var role = new Role { ApplicationId = app.Id, Name = "viewer" };
        await _f.WithDbAsync(async db => { db.Applications.Add(app); db.Roles.Add(role); await db.SaveChangesAsync(); });
        var a = SinereWebFactory.Unique("imp").ToLowerInvariant();
        var b = SinereWebFactory.Unique("imp").ToLowerInvariant();
        var csv = new StringBuilder("username,email,displayName,userType,roles\r\n")
            .Append($"{a},{a}@example.test,\"Doe, Jane\",AppUser,{app.Name}/viewer\r\n")
            .Append($"{b},,,IdpUser,\r\n")
            .Append($"{existing.Username},,,,\r\n")
            .Append($"{a},,,,\r\n")
            .Append("x,not-an-email,,AppUser,\r\n")
            .Append($"{SinereWebFactory.Unique("imp")},,,2,\r\n")
            .ToString();

        var dry = await (await admin.PostAsJsonAsync("/api/admin/users/import", new { csv, dryRun = true, sendInvites = true })).Content.ReadFromJsonAsync<JsonElement>();
        Assert.AreEqual(2, dry.GetProperty("valid").GetInt32());
        Assert.AreEqual(1, dry.GetProperty("skipped").GetInt32());
        Assert.AreEqual(3, dry.GetProperty("errors").GetInt32(), dry.ToString());
        Assert.IsFalse(await _f.WithDbAsync(db => db.Users.AnyAsync(u => u.Username == a)), "dry run writes nothing");

        var run = await (await admin.PostAsJsonAsync("/api/admin/users/import", new { csv, dryRun = false, sendInvites = true })).Content.ReadFromJsonAsync<JsonElement>();
        Assert.AreEqual(2, run.GetProperty("created").GetInt32());
        var rowA = run.GetProperty("rows").EnumerateArray().First(r => r.GetProperty("username").GetString() == a);
        StringAssert.StartsWith(rowA.GetProperty("inviteUrl").GetString(), SinereWebFactory.Issuer + "/invite?token=");
        var created = await _f.WithDbAsync(db => db.Users.SingleAsync(u => u.Username == a));
        Assert.AreEqual("Doe, Jane", created.DisplayName);
        Assert.IsTrue(created.IsLocal);
        Assert.IsTrue(await _f.WithDbAsync(db => db.PrincipalRoles.AnyAsync(r => r.PrincipalId == created.Id && r.RoleId == role.Id)));
        Assert.AreEqual(UserType.IdpUser, await _f.WithDbAsync(db => db.Users.Where(u => u.Username == b).Select(u => u.UserType).SingleAsync()));
    }

    [TestMethod]
    public async Task Create_Validates_DuplicatesPolicyAndPlatformRoles()
    {
        var admin = await AdminAsync();
        var existing = await CreateUserAsync(_f);
        Assert.AreEqual(HttpStatusCode.BadRequest, (await admin.PostAsJsonAsync("/api/admin/users", new { username = existing.Username, userType = "AppUser", mode = "none" })).StatusCode);
        Assert.AreEqual(HttpStatusCode.BadRequest, (await admin.PostAsJsonAsync("/api/admin/users", new { username = SinereWebFactory.Unique("u"), userType = "AppUser", mode = "password", password = "short" })).StatusCode);
        Assert.AreEqual(HttpStatusCode.BadRequest, (await admin.PostAsJsonAsync("/api/admin/users",
            new { username = SinereWebFactory.Unique("u"), userType = "AppUser", mode = "none", roleIds = new[] { Platform.AdminRoleId } })).StatusCode, "platform role on an app user");
        Assert.AreEqual(HttpStatusCode.BadRequest, (await admin.PostAsync("/api/admin/users",
            new StringContent($"{{\"username\":\"{SinereWebFactory.Unique("u")}\",\"userType\":1,\"mode\":\"none\"}}", Encoding.UTF8, "application/json"))).StatusCode, "integer enum");
    }

    [TestMethod]
    public async Task Applications_HidePlatformByDefault_RolePickersCanIncludeIt()
    {
        var admin = await AdminAsync();
        var plain = await admin.GetFromJsonAsync<JsonElement>("/api/admin/applications?pageSize=100");
        Assert.IsFalse(plain.GetProperty("items").EnumerateArray().Any(a => a.GetProperty("id").GetString() == Platform.ApplicationId.ToString()));
        var withPlatform = await admin.GetFromJsonAsync<JsonElement>("/api/admin/applications?pageSize=100&includePlatform=true");
        Assert.IsTrue(withPlatform.GetProperty("items").EnumerateArray().Any(a => a.GetProperty("id").GetString() == Platform.ApplicationId.ToString()));
    }
}
