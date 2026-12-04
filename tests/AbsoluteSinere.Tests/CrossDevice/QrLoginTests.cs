using System.Net;
using System.Net.Http.Json;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Xml.Linq;
using AbsoluteSinere.Data;
using AbsoluteSinere.Tests.Infrastructure;
using AbsoluteSinere.Tests.Qr;
using Microsoft.EntityFrameworkCore;
using static AbsoluteSinere.Tests.Infrastructure.TestFlows;

namespace AbsoluteSinere.Tests.CrossDevice;

[TestClass]
public sealed partial class QrLoginTests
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

    private sealed record Challenge(string Tx, string Af, string ApproveUrl, string Code, string Verifier);

    /// <summary>Desktop browser starts an OIDC login and requests a QR challenge; the QR is decoded with the independent test decoder.</summary>
    private static async Task<Challenge> StartAsync(HttpClient desktop, SeededClient client)
    {
        var (verifier, challenge) = Pkce();
        var res = await desktop.GetAsync(AuthorizeUrl(client.ClientId, challenge, "openid profile"));
        var tx = res.Headers.Location!.OriginalString["/login?tx=".Length..];
        StringAssert.Contains(await desktop.GetStringAsync("/login?tx=" + tx), "Sign in with a QR code");
        var page = await desktop.GetStringAsync("/login/qr?tx=" + tx);
        var af = WebUtility.HtmlDecode(AfAttribute().Match(page).Groups[1].Value);

        using var req = new HttpRequestMessage(HttpMethod.Post, "/api/auth/qr-login/challenges") { Content = JsonContent.Create(new { tx }) };
        req.Headers.Add("X-XSRF-TOKEN", af);
        var created = await desktop.SendAsync(req);
        var body = await created.Content.ReadFromJsonAsync<JsonElement>();
        Assert.AreEqual(HttpStatusCode.OK, created.StatusCode, body.ToString());

        var svg = XDocument.Parse(body.GetProperty("svg").GetString()!);
        var url = DecodeSvg(svg);
        StringAssert.StartsWith(url, SinereWebFactory.Issuer + "/login/qr/approve?ref=");
        Assert.IsFalse(url.Contains(tx, StringComparison.OrdinalIgnoreCase), "QR must not expose the login transaction");
        return new Challenge(tx, af, url[SinereWebFactory.Issuer.Length..], body.GetProperty("comparisonCode").GetString()!, verifier);
    }

    internal static string DecodeSvg(XDocument svg)
    {
        XNamespace ns = "http://www.w3.org/2000/svg";
        var viewBox = svg.Root!.Attribute("viewBox")!.Value.Split(' ').Select(int.Parse).ToArray();
        var border = 4;
        var size = viewBox[2] - border * 2;
        var dark = new bool[size, size];
        var d = svg.Root.Element(ns + "path")!.Attribute("d")!.Value;
        foreach (Match m in Regex.Matches(d, "M(\\d+),(\\d+)h1v1h-1z")) dark[int.Parse(m.Groups[2].Value) - border, int.Parse(m.Groups[1].Value) - border] = true;
        return QrTestDecoder.Decode((x, y) => dark[y, x], size).Text;
    }

    private static async Task<JsonElement> StatusAsync(HttpClient c) => await c.GetFromJsonAsync<JsonElement>("/api/auth/qr-login/status");

    private static async Task<string> DecideAsync(HttpClient phone, string approveUrl, string decision, string? code)
    {
        var token = await AntiforgeryTokenAsync(phone, approveUrl);
        var form = new Dictionary<string, string> { ["decision"] = decision, ["__RequestVerificationToken"] = token, ["ref"] = approveUrl[(approveUrl.IndexOf("ref=", StringComparison.Ordinal) + 4)..] };
        if (code is not null) form["code"] = code;
        var res = await phone.PostAsync(approveUrl, new FormUrlEncodedContent(form));
        return await res.Content.ReadAsStringAsync();
    }

    [TestMethod]
    public async Task QrLogin_EndToEnd_ResumesOriginalOidcTransaction()
    {
        var user = await CreateUserAsync(_f);
        var client = await CreateClientAsync(_f, ClientType.Public, "authorization_code", qrLogin: true);
        var desktop = _f.CreateClient();
        var ch = await StartAsync(desktop, client);
        Assert.AreEqual("pending", (await StatusAsync(desktop)).GetProperty("status").GetString());

        // Phone: scanning alone requires sign-in and grants nothing.
        var phone = _f.CreateClient();
        var unauth = await phone.GetAsync(ch.ApproveUrl);
        StringAssert.StartsWith(unauth.Headers.Location!.OriginalString, "/login?returnUrl=");
        await LoginAsync(phone, user, returnUrl: ch.ApproveUrl);
        var approvePage = await phone.GetStringAsync(ch.ApproveUrl);
        var choices = CodeChoice().Matches(approvePage).Select(m => m.Groups[1].Value).ToList();
        Assert.AreEqual(3, choices.Count);
        CollectionAssert.Contains(choices, ch.Code);
        Assert.AreEqual("scanned", (await StatusAsync(desktop)).GetProperty("status").GetString());

        StringAssert.Contains(await DecideAsync(phone, ch.ApproveUrl, "approve", ch.Code), "Sign-in approved");

        // A different browser holding the copied URL / no binding cookie cannot complete the login.
        var attacker = _f.CreateClient();
        Assert.AreEqual("expired", (await StatusAsync(attacker)).GetProperty("status").GetString());

        var done = await StatusAsync(desktop);
        Assert.AreEqual("consumed", done.GetProperty("status").GetString());
        var query = await FollowToRedirectUriAsync(desktop, done.GetProperty("next").GetString()!);
        Assert.IsTrue(query.ContainsKey("code"));
        var (status, tokens) = await TokenAsync(_f.CreateClient(), CodeForm(client, query["code"], ch.Verifier));
        Assert.AreEqual(HttpStatusCode.OK, status, tokens.ToString());

        // Single use: the challenge cannot be approved or consumed again.
        StringAssert.Contains(await phone.GetStringAsync(ch.ApproveUrl), "Request expired");
        Assert.AreEqual("expired", (await StatusAsync(desktop)).GetProperty("status").GetString());
    }

    [TestMethod]
    public async Task QrLogin_WrongNumber_DeniesChallenge()
    {
        var user = await CreateUserAsync(_f);
        var client = await CreateClientAsync(_f, ClientType.Public, "authorization_code", qrLogin: true);
        var desktop = _f.CreateClient();
        var ch = await StartAsync(desktop, client);
        var phone = _f.CreateClient();
        await LoginAsync(phone, user, returnUrl: ch.ApproveUrl);
        var page = await phone.GetStringAsync(ch.ApproveUrl);
        var wrong = CodeChoice().Matches(page).Select(m => m.Groups[1].Value).First(c => c != ch.Code);
        StringAssert.Contains(await DecideAsync(phone, ch.ApproveUrl, "approve", wrong), "did not match");
        Assert.AreEqual("denied", (await StatusAsync(desktop)).GetProperty("status").GetString());
    }

    [TestMethod]
    public async Task QrLogin_Expired_And_NotOfferedWhenDisabled()
    {
        var user = await CreateUserAsync(_f);
        var client = await CreateClientAsync(_f, ClientType.Public, "authorization_code", qrLogin: true);
        var desktop = _f.CreateClient();
        var ch = await StartAsync(desktop, client);
        await _f.WithDbAsync(db => db.QrLoginChallenges.ExecuteUpdateAsync(s => s.SetProperty(c => c.ExpiresAt, DateTimeOffset.UtcNow.AddSeconds(-1))));
        Assert.AreEqual("expired", (await StatusAsync(desktop)).GetProperty("status").GetString());
        var phone = _f.CreateClient();
        await LoginAsync(phone, user, returnUrl: "/account");
        StringAssert.Contains(await phone.GetStringAsync(ch.ApproveUrl), "Request expired");

        var noQr = await CreateClientAsync(_f, ClientType.Public, "authorization_code");
        var res = await _f.CreateClient().GetAsync(AuthorizeUrl(noQr.ClientId, Pkce().Challenge, "openid"));
        var tx = res.Headers.Location!.OriginalString["/login?tx=".Length..];
        var other = _f.CreateClient();
        Assert.IsFalse((await other.GetStringAsync("/login?tx=" + tx)).Contains("Sign in with a QR code"));
        using var req = new HttpRequestMessage(HttpMethod.Post, "/api/auth/qr-login/challenges") { Content = new StringContent(JsonSerializer.Serialize(new { tx }), Encoding.UTF8, "application/json") };
        Assert.AreEqual(HttpStatusCode.BadRequest, (await other.SendAsync(req)).StatusCode, "no antiforgery token / QR disabled");
    }
}
