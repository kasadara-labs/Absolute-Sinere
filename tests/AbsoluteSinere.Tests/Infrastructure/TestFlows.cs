using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using AbsoluteSinere.Data;
using AbsoluteSinere.Infrastructure;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.DependencyInjection;

namespace AbsoluteSinere.Tests.Infrastructure;

/// <summary>Shared seeding and browser/client helpers for protocol integration tests.</summary>
internal static partial class TestFlows
{
    public const string RedirectUri = "https://rp.example.test/callback";
    public const string Password = "Correct-Horse-Battery-9";

    [GeneratedRegex("name=\"__RequestVerificationToken\" type=\"hidden\" value=\"([^\"]+)\"")]
    private static partial Regex AntiforgeryInput();

    public sealed record SeededClient(Guid Id, string ClientId, string? Secret, Guid ApplicationId, string Audience, string ApiScope);

    public static async Task<User> CreateUserAsync(SinereWebFactory f, bool admin = false, string? email = null)
    {
        var user = new User { Username = SinereWebFactory.Unique("user"), DisplayName = "Test User", Email = email ?? SinereWebFactory.Unique("u") + "@example.test", IsLocal = true, UserType = admin ? UserType.IdpUser : UserType.AppUser };
        user.PasswordHash = new PasswordHasher<User>().HashPassword(user, Password);
        await f.WithDbAsync(async db =>
        {
            db.Users.Add(user);
            if (admin) db.PrincipalRoles.Add(new PrincipalRole { PrincipalId = user.Id, PrincipalType = PrincipalType.User, RoleId = Platform.AdminRoleId });
            await db.SaveChangesAsync();
        });
        return user;
    }

    /// <summary>Creates an application with an API audience + scope and an OAuth client.</summary>
    public static async Task<SeededClient> CreateClientAsync(SinereWebFactory f, ClientType type, string grants, string extraScopes = "openid profile email offline_access",
        bool qrLogin = false, string? idTokenJwk = null, bool includeRoles = false)
    {
        var hasher = f.Services.GetRequiredService<SecretHasher>();
        var app = new Application { Name = SinereWebFactory.Unique("app"), Kind = ApplicationKind.Api, Audience = "https://api.example.test/" + Guid.NewGuid().ToString("N")[..8], QrLoginEnabled = qrLogin };
        var apiScope = SinereWebFactory.Unique("orders.read");
        var client = new OAuthClient
        {
            ApplicationId = app.Id,
            ClientId = SinereWebFactory.Unique("client"),
            DisplayName = "Test Client",
            ClientType = type,
            AllowedGrantTypes = grants,
            RedirectUris = RedirectUri,
            PostLogoutRedirectUris = "https://rp.example.test/signed-out",
            AllowedScopes = extraScopes + " " + apiScope,
            IdTokenEncryptionJwk = idTokenJwk,
            IdTokenEncryptionEnabled = idTokenJwk is not null,
            IncludeRolesInTokens = includeRoles,
        };
        string? secret = null;
        if (type == ClientType.Confidential)
        {
            secret = "cs_" + SecretHasher.NewToken(32);
            client.Secrets.Add(new ClientSecret { Verifier = hasher.Verifier(Purposes.ClientSecret, secret), Hint = "...test" });
        }
        await f.WithDbAsync(async db =>
        {
            db.Applications.Add(app);
            db.Scopes.Add(new Scope { Name = apiScope, Kind = ScopeKind.Resource, ApplicationId = app.Id, Description = "Read orders" });
            db.OAuthClients.Add(client);
            if (grants.Contains(GrantTypes.ClientCredentials)) db.ServicePrincipals.Add(new ServicePrincipal { Name = client.ClientId, OAuthClientId = client.Id });
            await db.SaveChangesAsync();
        });
        f.Services.GetRequiredService<ClientStore>().InvalidateScopes();
        return new SeededClient(client.Id, client.ClientId, secret, app.Id, app.Audience!, apiScope);
    }

    public static async Task<string> AntiforgeryTokenAsync(HttpClient c, string url)
    {
        var html = await c.GetStringAsync(url);
        var m = AntiforgeryInput().Match(html);
        Assert.IsTrue(m.Success, $"No antiforgery token on {url}");
        return WebUtility.HtmlDecode(m.Groups[1].Value);
    }

    /// <summary>Signs in via the local login form; returns the redirect target.</summary>
    public static async Task<string> LoginAsync(HttpClient c, User user, string? tx = null, string? returnUrl = null)
    {
        var query = tx is not null ? "?tx=" + tx : returnUrl is not null ? "?returnUrl=" + Uri.EscapeDataString(returnUrl) : "";
        var token = await AntiforgeryTokenAsync(c, "/login" + query);
        var form = new Dictionary<string, string> { ["Username"] = user.Username!, ["Password"] = Password, ["__RequestVerificationToken"] = token };
        if (tx is not null) form["Tx"] = tx;
        if (returnUrl is not null) form["ReturnUrl"] = returnUrl;
        var res = await c.PostAsync("/login" + query, new FormUrlEncodedContent(form));
        Assert.AreEqual(HttpStatusCode.Redirect, res.StatusCode, await res.Content.ReadAsStringAsync());
        return res.Headers.Location!.OriginalString;
    }

    public static (string Verifier, string Challenge) Pkce()
    {
        var verifier = Base64Url(RandomNumberGenerator.GetBytes(32));
        return (verifier, Base64Url(SHA256.HashData(Encoding.ASCII.GetBytes(verifier))));
    }

    public static string Base64Url(byte[] b) => Convert.ToBase64String(b).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    public static string AuthorizeUrl(string clientId, string challenge, string scope = "openid profile email offline_access", string state = "st-123",
        string? nonce = "n-456", string? prompt = null, string redirectUri = RedirectUri, string? extra = null)
    {
        var q = new Dictionary<string, string?>
        {
            ["response_type"] = "code", ["client_id"] = clientId, ["redirect_uri"] = redirectUri, ["scope"] = scope, ["state"] = state,
            ["code_challenge"] = challenge, ["code_challenge_method"] = "S256", ["nonce"] = nonce, ["prompt"] = prompt,
        };
        var url = QueryHelpers.AddQueryString("/connect/authorize", q.Where(kv => kv.Value is not null)!);
        return extra is null ? url : url + "&" + extra;
    }

    /// <summary>Follows same-origin redirects until the RP redirect URI is reached; returns its query parameters.</summary>
    public static async Task<Dictionary<string, string>> FollowToRedirectUriAsync(HttpClient c, string start)
    {
        var url = start;
        for (var i = 0; i < 10; i++)
        {
            if (url.StartsWith(RedirectUri, StringComparison.Ordinal) || url.StartsWith("https://rp.example.test", StringComparison.Ordinal))
                return QueryHelpers.ParseQuery(new Uri(url).Query).ToDictionary(k => k.Key, v => v.Value.ToString());
            var res = await c.GetAsync(url);
            Assert.AreEqual(HttpStatusCode.Redirect, res.StatusCode, $"GET {url}: {await res.Content.ReadAsStringAsync()}");
            url = res.Headers.Location!.OriginalString;
        }
        Assert.Fail("Too many redirects");
        return [];
    }

    public static async Task<(HttpStatusCode Status, JsonElement Body)> TokenAsync(HttpClient c, Dictionary<string, string> form, string? basicId = null, string? basicSecret = null)
    {
        using var req = new HttpRequestMessage(HttpMethod.Post, "/connect/token") { Content = new FormUrlEncodedContent(form) };
        if (basicId is not null)
            req.Headers.Authorization = new AuthenticationHeaderValue("Basic", Convert.ToBase64String(Encoding.UTF8.GetBytes(Uri.EscapeDataString(basicId) + ":" + Uri.EscapeDataString(basicSecret!))));
        var res = await c.SendAsync(req);
        return (res.StatusCode, await res.Content.ReadFromJsonAsync<JsonElement>());
    }

    public static async Task<(string Code, string Verifier)> AuthorizeAsync(HttpClient browser, SeededClient client, User user, string scope = "openid profile email offline_access")
    {
        var (verifier, challenge) = Pkce();
        var res = await browser.GetAsync(AuthorizeUrl(client.ClientId, challenge, scope));
        var location = res.Headers.Location!.OriginalString;
        if (location.StartsWith("/login?tx=", StringComparison.Ordinal))
            location = await LoginAsync(browser, user, tx: location["/login?tx=".Length..]);
        var query = await FollowToRedirectUriAsync(browser, location);
        Assert.IsTrue(query.ContainsKey("code"), string.Join(", ", query.Select(kv => kv.Key + "=" + kv.Value)));
        Assert.AreEqual("st-123", query["state"]);
        Assert.AreEqual(SinereWebFactory.Issuer, query["iss"]);
        return (query["code"], verifier);
    }

    public static Dictionary<string, string> CodeForm(SeededClient client, string code, string verifier) => new()
    {
        ["grant_type"] = "authorization_code", ["code"] = code, ["code_verifier"] = verifier, ["redirect_uri"] = RedirectUri, ["client_id"] = client.ClientId,
    };
}
