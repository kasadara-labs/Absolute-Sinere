using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text;
using System.Text.Json;
using AbsoluteSinere.Branding;
using AbsoluteSinere.Tests.Infrastructure;
using Microsoft.Extensions.DependencyInjection;
using static AbsoluteSinere.Tests.Infrastructure.TestFlows;

namespace AbsoluteSinere.Tests.Branding;

[TestClass]
public sealed class BrandingTests
{
    private static SinereWebFactory _f = null!;

    [ClassInitialize]
    public static void Init(TestContext _) => _f = new SinereWebFactory();

    [ClassCleanup]
    public static async Task Cleanup()
    {
        await _f.Services.GetRequiredService<BrandingService>().ResetAsync(CancellationToken.None);
        _f.Dispose();
    }

    private static async Task<HttpClient> AdminAsync()
    {
        var c = _f.CreateClient();
        await LoginAsync(c, await CreateUserAsync(_f, admin: true), returnUrl: "/admin/");
        var me = await c.GetAsync("/api/admin/me");
        var xsrf = me.Headers.GetValues("Set-Cookie").Select(v => v.Split(';')[0]).First(v => v.StartsWith("XSRF-TOKEN=", StringComparison.Ordinal))["XSRF-TOKEN=".Length..];
        c.DefaultRequestHeaders.Add("X-XSRF-TOKEN", Uri.UnescapeDataString(xsrf));
        return c;
    }

    private static object Settings(string name = "Contoso Identity", string primary = "#0F766E", string brand = "#1E293B", string accent = "#F59E0B", string? font = "Segoe UI") => new
    {
        productName = name, tagline = "Sign in to Contoso", signInText = "Use your Contoso account.", signInFooter = "Contoso Ltd.",
        securityNotice = "Contoso staff will never ask for your code.", supportUrl = "https://help.contoso.example", supportEmail = "it@contoso.example",
        primaryColor = primary, brandColor = brand, accentColor = accent, fontFamily = font, showPoweredBy = false,
    };

    [TestMethod]
    public async Task Branding_AppliesToSignInPages_Css_AndPublicApi()
    {
        var admin = await AdminAsync();
        var put = await admin.PutAsJsonAsync("/api/admin/branding", Settings());
        Assert.AreEqual(HttpStatusCode.OK, put.StatusCode, await put.Content.ReadAsStringAsync());

        var login = await _f.CreateClient().GetStringAsync("/login");
        StringAssert.Contains(login, "Contoso Identity</title>");
        StringAssert.Contains(login, "Sign in to Contoso");
        StringAssert.Contains(login, "Contoso staff will never ask for your code.");
        StringAssert.Contains(login, "https://help.contoso.example");
        Assert.IsFalse(login.Contains("AbsoluteSinere"), "no vendor branding on white-labelled sign-in pages");

        var css = await _f.CreateClient().GetStringAsync("/branding.css");
        StringAssert.Contains(css, "--color-primary: #0F766E");
        StringAssert.Contains(css, "--font-family: \"Segoe UI\"");
        var api = await _f.CreateClient().GetFromJsonAsync<JsonElement>("/api/branding");
        Assert.AreEqual("Contoso Identity", api.GetProperty("productName").GetString());
    }

    [TestMethod]
    public async Task Branding_RejectsCssInjection_AndRequiresAdmin()
    {
        var admin = await AdminAsync();
        var bad = await admin.PutAsJsonAsync("/api/admin/branding", Settings(primary: "red;}body{display:none", font: "x\";}*{color:red}"));
        Assert.AreEqual(HttpStatusCode.BadRequest, bad.StatusCode);
        var errors = (await bad.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("errors");
        Assert.IsTrue(errors.TryGetProperty("primaryColor", out _));
        Assert.IsTrue(errors.TryGetProperty("fontFamily", out _));

        var anon = _f.CreateClient();
        Assert.AreEqual(HttpStatusCode.Unauthorized, (await anon.PutAsJsonAsync("/api/admin/branding", Settings())).StatusCode);
    }

    [TestMethod]
    public void Theme_KeepsTextContrast_ForLightBrandColours()
    {
        // Yellow primary and very light brand surface: link and on-brand text must be adjusted for AA.
        var css = BrandingService.BuildCss(BrandingSettings.Default with { PrimaryColor = "#FACC15", BrandColor = "#F1F5F9" });
        StringAssert.Contains(css, "--color-primary-contrast: #0B1220");
        StringAssert.Contains(css, "--color-on-brand: #0B1220");
        var lightBlock = css[..css.IndexOf('}')];
        Assert.IsFalse(lightBlock.Contains("--color-link: #FACC15"), "light-theme link colour must be darkened for contrast");
        StringAssert.Contains(css[css.IndexOf("@media", StringComparison.Ordinal)..], "--color-link: #FACC15", "yellow is readable on the dark theme background");
    }

    [TestMethod]
    public async Task Logo_AcceptsSafeImages_RejectsActiveSvg_AndIsSandboxed()
    {
        var admin = await AdminAsync();
        async Task<HttpResponseMessage> Upload(byte[] bytes, string name)
        {
            var content = new MultipartFormDataContent { { new ByteArrayContent(bytes) { Headers = { ContentType = new MediaTypeHeaderValue("application/octet-stream") } }, "file", name } };
            return await admin.PostAsync("/api/admin/branding/logo", content);
        }

        var evil = new[]
        {
            "<svg xmlns=\"http://www.w3.org/2000/svg\"><script>alert(1)</script></svg>",
            "<svg xmlns=\"http://www.w3.org/2000/svg\" onload=\"alert(1)\"/>",
            "<svg xmlns=\"http://www.w3.org/2000/svg\" xmlns:xlink=\"http://www.w3.org/1999/xlink\"><image xlink:href=\"https://evil.example/x.png\"/></svg>",
            "<svg xmlns=\"http://www.w3.org/2000/svg\"><foreignObject><body xmlns=\"http://www.w3.org/1999/xhtml\">x</body></foreignObject></svg>",
            "<!DOCTYPE svg [<!ENTITY x SYSTEM \"file:///c:/windows/win.ini\">]><svg xmlns=\"http://www.w3.org/2000/svg\">&x;</svg>",
            "<html><body>not an image</body></html>",
        };
        foreach (var payload in evil)
            Assert.AreEqual(HttpStatusCode.BadRequest, (await Upload(Encoding.UTF8.GetBytes(payload), "logo.svg")).StatusCode, payload);
        Assert.AreEqual(HttpStatusCode.BadRequest, (await Upload(new byte[300 * 1024], "big.png")).StatusCode);

        var safe = "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 10 10\"><circle cx=\"5\" cy=\"5\" r=\"4\" fill=\"#0F766E\"/></svg>";
        Assert.AreEqual(HttpStatusCode.OK, (await Upload(Encoding.UTF8.GetBytes(safe), "logo.svg")).StatusCode);
        var png = Convert.FromBase64String("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==");
        Assert.AreEqual(HttpStatusCode.OK, (await Upload(png, "logo.png")).StatusCode);

        var logo = await _f.CreateClient().GetAsync("/branding/logo");
        Assert.AreEqual("image/png", logo.Content.Headers.ContentType?.MediaType);
        StringAssert.Contains(logo.Headers.GetValues("Content-Security-Policy").Single(), "sandbox");
        CollectionAssert.AreEqual(png, await logo.Content.ReadAsByteArrayAsync());

        Assert.AreEqual(HttpStatusCode.OK, (await admin.DeleteAsync("/api/admin/branding/logo")).StatusCode);
        var fallback = await _f.CreateClient().GetAsync("/branding/logo");
        Assert.AreEqual("image/png", fallback.Content.Headers.ContentType?.MediaType);
        CollectionAssert.AreNotEqual(png, await fallback.Content.ReadAsByteArrayAsync());
    }
}
