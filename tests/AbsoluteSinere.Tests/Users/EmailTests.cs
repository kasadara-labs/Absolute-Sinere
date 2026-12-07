using System.Net;
using System.Net.Http.Json;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using AbsoluteSinere.Data;
using AbsoluteSinere.Infrastructure;
using AbsoluteSinere.Tests.Infrastructure;
using AbsoluteSinere.Users;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using static AbsoluteSinere.Tests.Infrastructure.TestFlows;

namespace AbsoluteSinere.Tests.Users;

/// <summary>Email delivery through the outbox, using the pickup-directory transport (no SMTP server needed).</summary>
[TestClass]
public sealed class EmailTests
{
    private static SinereWebFactory _f = null!;
    private static string _pickup = "";

    [ClassInitialize]
    public static void Init(TestContext _)
    {
        _pickup = Path.Combine(Path.GetTempPath(), "sinere-mail-" + Guid.NewGuid().ToString("N")[..8]);
        _f = new SinereWebFactory(new Dictionary<string, string?>
        {
            ["Sinere:Email:Enabled"] = "true",
            ["Sinere:Email:FromAddress"] = "identity@example.test",
            ["Sinere:Email:FromName"] = "Identity",
            ["Sinere:Email:PickupDirectory"] = _pickup,
        });
    }

    [ClassCleanup]
    public static void Cleanup()
    {
        _f.Dispose();
        try { Directory.Delete(_pickup, recursive: true); } catch (IOException) { }
    }

    private static async Task<EmailMessage> WaitForSentAsync(Guid userId, string kind)
    {
        for (var i = 0; i < 100; i++)
        {
            var m = await _f.WithDbAsync(db => db.EmailMessages.AsNoTracking().Where(x => x.UserId == userId && x.Kind == kind).OrderByDescending(x => x.CreatedAt).FirstOrDefaultAsync());
            if (m?.Status == EmailStatus.Sent) return m;
            await Task.Delay(100);
        }
        throw new AssertFailedException($"No sent '{kind}' email for {userId}.");
    }

    /// <summary>The decoded text of the .eml written for this recipient (quoted-printable soft breaks removed).</summary>
    private static string MailFor(string address)
    {
        foreach (var file in Directory.GetFiles(_pickup, "*.eml"))
        {
            var raw = File.ReadAllText(file);
            if (!raw.Contains(address, StringComparison.OrdinalIgnoreCase)) continue;
            return DecodeQuotedPrintable(raw);
        }
        throw new AssertFailedException("No mail file for " + address);
    }

    /// <summary>
    /// Quoted-printable decode that does not depend on line endings: soft breaks may be "=CRLF" or "=LF"
    /// depending on the platform that wrote the pickup file (Windows vs Linux runners).
    /// </summary>
    private static string DecodeQuotedPrintable(string raw)
    {
        var unfolded = Regex.Replace(raw, "=\r?\n", "");
        var bytes = new List<byte>(unfolded.Length);
        for (var i = 0; i < unfolded.Length; i++)
        {
            if (unfolded[i] == '=' && i + 2 < unfolded.Length && Uri.IsHexDigit(unfolded[i + 1]) && Uri.IsHexDigit(unfolded[i + 2]))
            {
                bytes.Add(Convert.ToByte(unfolded.Substring(i + 1, 2), 16));
                i += 2;
            }
            else bytes.AddRange(Encoding.UTF8.GetBytes(unfolded[i].ToString()));
        }
        return Encoding.UTF8.GetString(bytes.ToArray());
    }

    /// <summary>The first link to <paramref name="path"/> in the mail; tokens are base64url, possibly percent-escaped.</summary>
    private static string ExtractLink(string mail, string path)
    {
        var m = Regex.Match(mail, Regex.Escape(SinereWebFactory.Issuer + path) + "[A-Za-z0-9_%-]+");
        Assert.IsTrue(m.Success, "link not found in the mail");
        return m.Value;
    }

    [TestMethod]
    public async Task Invite_IsEmailed_NotShownToAdmin_AndTheEmailedLinkWorks()
    {
        var admin = await SecurityReviewFixesTests.AdminClientAsync(_f);
        var (id, username, body) = await SecurityReviewFixesTests.CreateLocalAsync(admin);
        Assert.IsTrue(body.GetProperty("inviteEmailed").GetBoolean());
        Assert.AreEqual(JsonValueKind.Null, body.GetProperty("inviteUrl").ValueKind, "an emailed link is never shown to the administrator");

        var sent = await WaitForSentAsync(id, "invite");
        Assert.IsNull(sent.BodyProtected, "the stored body (with the link) is wiped once sent");
        var mail = MailFor(username + "@example.test");
        StringAssert.Contains(mail, username);
        var link = ExtractLink(mail, "/invite?token=");
        Assert.AreEqual(HttpStatusCode.OK, (await _f.CreateClient().GetAsync(new Uri(link).PathAndQuery)).StatusCode, "emailed link: " + link);
    }

    [TestMethod]
    public async Task LinkDelivery_StillHandsTheLinkToTheAdmin()
    {
        var admin = await SecurityReviewFixesTests.AdminClientAsync(_f);
        var (id, _, body) = await SecurityReviewFixesTests.CreateLocalAsync(admin, delivery: "link");
        StringAssert.StartsWith(body.GetProperty("inviteUrl").GetString(), SinereWebFactory.Issuer + "/invite?token=");
        var res = await (await admin.PostAsJsonAsync($"/api/admin/users/{id}/password-reset", new { mode = "link" })).Content.ReadFromJsonAsync<JsonElement>();
        Assert.AreEqual(Messages.LinkEmailed, res.GetProperty("code").GetString(), "email is the default delivery");
        Assert.IsFalse(res.TryGetProperty("url", out _));
    }

    [TestMethod]
    public async Task ForgotPassword_SameAnswerForEveryone_EmailsKnownUsers_Throttled()
    {
        var user = await CreateUserAsync(_f);
        var c = _f.CreateClient();
        StringAssert.Contains(await c.GetStringAsync("/login"), "/forgot-password");

        async Task<string> RequestAsync(string identifier)
        {
            var token = await AntiforgeryTokenAsync(c, "/forgot-password");
            var res = await c.PostAsync("/forgot-password", new FormUrlEncodedContent(new Dictionary<string, string> { ["Identifier"] = identifier, ["__RequestVerificationToken"] = token }));
            Assert.AreEqual(HttpStatusCode.OK, res.StatusCode);
            return await res.Content.ReadAsStringAsync();
        }

        var known = await RequestAsync(user.Email!);
        var unknown = await RequestAsync("nobody-" + Guid.NewGuid().ToString("N") + "@example.test");
        StringAssert.Contains(known, Messages.ResetRequested);
        StringAssert.Contains(unknown, Messages.ResetRequested);

        await WaitForSentAsync(user.Id, "password_reset");
        StringAssert.Contains(MailFor(user.Email!), "/reset-password?token=");

        // A second request inside the throttle window queues nothing more.
        var worker = _f.Services.GetServices<Microsoft.Extensions.Hosting.IHostedService>().OfType<ForgotPasswordWorker>().Single();
        await worker.ProcessAsync(user.Username!, CancellationToken.None);
        Assert.AreEqual(1, await _f.WithDbAsync(db => db.EmailMessages.CountAsync(m => m.UserId == user.Id && m.Kind == "password_reset")));
    }

    [TestMethod]
    public async Task Lock_AndPasswordChange_SendSecurityNotifications()
    {
        var admin = await SecurityReviewFixesTests.AdminClientAsync(_f);
        var user = await CreateUserAsync(_f);
        Assert.AreEqual(HttpStatusCode.OK, (await admin.PostAsJsonAsync($"/api/admin/users/{user.Id}/password-reset", new { mode = "temporary", password = "correct horse battery staple 42" })).StatusCode);
        await WaitForSentAsync(user.Id, "password_changed");
        Assert.AreEqual(HttpStatusCode.OK, (await admin.PostAsJsonAsync($"/api/admin/users/{user.Id}/lock", new { reason = "test" })).StatusCode);
        await WaitForSentAsync(user.Id, "account_locked");
    }

    [TestMethod]
    public async Task Me_ReportsEmailEnabled()
    {
        var admin = await SecurityReviewFixesTests.AdminClientAsync(_f);
        var me = await admin.GetFromJsonAsync<JsonElement>("/api/admin/me");
        Assert.IsTrue(me.GetProperty("emailEnabled").GetBoolean());
    }

    [TestMethod]
    public void Options_RejectImplicitTlsPort_AndPickupOutsideDevelopment()
    {
        var o = new EmailOptions { Enabled = true, FromAddress = "a@example.test", Host = "smtp.example.test", Port = 465 };
        StringAssert.Contains(o.Problem(allowPickup: false), "465");
        o.Port = 587;
        Assert.IsNull(o.Problem(allowPickup: false));
        o.PickupDirectory = "mail";
        Assert.IsNotNull(o.Problem(allowPickup: false));
        Assert.IsNull(o.Problem(allowPickup: true));
    }
}
