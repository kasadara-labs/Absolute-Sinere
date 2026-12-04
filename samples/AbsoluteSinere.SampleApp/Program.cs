// Sample relying party for testing AbsoluteSinere sign-in. Each configured app is a separate public OIDC client
// (authorization code + PKCE) with its own cookie, so signing in to the second app demonstrates single sign-on.
using System.IdentityModel.Tokens.Jwt;
using System.Net;
using System.Text;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Authentication.OpenIdConnect;
using Microsoft.IdentityModel.Protocols.OpenIdConnect;

var builder = WebApplication.CreateBuilder(args);
var authority = builder.Configuration["Authority"] ?? throw new InvalidOperationException("Authority is required.");
var apps = builder.Configuration.GetSection("Apps").Get<SampleApp[]>() ?? [];
if (apps.Length == 0) throw new InvalidOperationException("Configure at least one entry under Apps.");

var auth = builder.Services.AddAuthentication();
foreach (var app in apps)
{
    auth.AddCookie(app.CookieScheme, o =>
    {
        o.Cookie.Name = "sample." + app.Key;
        o.Cookie.SecurePolicy = CookieSecurePolicy.Always;
        o.Cookie.SameSite = SameSiteMode.Lax;
    });
    auth.AddOpenIdConnect(app.OidcScheme, o =>
    {
        o.SignInScheme = app.CookieScheme;
        o.Authority = authority;
        o.ClientId = app.ClientId;
        o.ResponseType = OpenIdConnectResponseType.Code;
        o.UsePkce = true;
        o.CallbackPath = "/signin-oidc-" + app.Key;
        o.SignedOutCallbackPath = "/signout-callback-oidc-" + app.Key;
        o.Scope.Clear();
        foreach (var s in new[] { "openid", "profile", "email" }) o.Scope.Add(s);
        o.SaveTokens = true;
        o.GetClaimsFromUserInfoEndpoint = true;
        o.MapInboundClaims = false;
        o.TokenValidationParameters.NameClaimType = "name";
        o.Events.OnRedirectToIdentityProvider = ctx =>
        {
            // ?prompt=login forces re-authentication; ?max_age=0 asks for fresh authentication.
            if (ctx.Properties.Items.TryGetValue("prompt", out var prompt) && prompt is "login") ctx.ProtocolMessage.Prompt = prompt;
            return Task.CompletedTask;
        };
        o.Events.OnRemoteFailure = ctx =>
        {
            ctx.Response.Redirect("/?error=" + Uri.EscapeDataString(ctx.Failure?.Message ?? "sign-in failed"));
            ctx.HandleResponse();
            return Task.CompletedTask;
        };
    });
}

builder.Services.AddHttpClient();
builder.Services.AddMemoryCache();
var deviceClientId = builder.Configuration["Device:ClientId"];

var web = builder.Build();
web.UseHttpsRedirection();
web.UseAuthentication();

web.MapGet("/", async (HttpContext ctx) =>
{
    var html = new StringBuilder();
    if (ctx.Request.Query["error"] is { Count: > 0 } err) html.Append($"<p class=\"err\">Error: {E(err.ToString())}</p>");
    foreach (var app in apps)
    {
        var result = await ctx.AuthenticateAsync(app.CookieScheme);
        html.Append($"<section><h2>{E(app.Name)} <small>client_id {E(app.ClientId)}</small></h2>");
        if (!result.Succeeded)
        {
            html.Append($"<p>Not signed in.</p><p><a class=\"btn\" href=\"/login/{app.Key}\">Sign in</a> <a href=\"/login/{app.Key}?prompt=login\">Sign in (force re-authentication)</a></p></section>");
            continue;
        }
        html.Append($"<p>Signed in as <b>{E(result.Principal!.Identity?.Name ?? "(no name)")}</b>. <a class=\"btn\" href=\"/logout/{app.Key}\">Sign out (single logout)</a> <a href=\"/local-logout/{app.Key}\">Sign out of this app only</a></p>");
        html.Append("<h3>Claims</h3><table>");
        foreach (var c in result.Principal.Claims) html.Append($"<tr><td>{E(c.Type)}</td><td>{E(c.Value)}</td></tr>");
        html.Append("</table>");
        foreach (var name in new[] { "id_token", "access_token" })
        {
            var token = result.Properties!.GetTokenValue(name);
            if (token is null) continue;
            var handler = new JwtSecurityTokenHandler();
            var body = handler.CanReadToken(token) && token.Count(ch => ch == '.') == 2
                ? handler.ReadJwtToken(token).Payload.SerializeToJson()
                : "(encrypted or opaque token)";
            html.Append($"<h3>{name} payload</h3><pre>{E(body)}</pre>");
        }
        html.Append("</section>");
    }
    if (deviceClientId is not null)
        html.Append($"<section><h2>Device sign-in <small>client_id {E(deviceClientId)}</small></h2><p>RFC 8628 device code flow, as used by TVs and CLIs. <a class=\"btn\" href=\"/device\">Open the device screen</a></p></section>");
    return Results.Content(Page(html.ToString()), "text/html; charset=utf-8");
});

if (deviceClientId is not null) DeviceFlow.Map(web, authority, deviceClientId, Page);

foreach (var app in apps)
{
    web.MapGet("/login/" + app.Key, (string? prompt) =>
    {
        var props = new AuthenticationProperties { RedirectUri = "/" };
        if (prompt == "login") props.Items["prompt"] = "login";
        return Results.Challenge(props, [app.OidcScheme]);
    });
    web.MapGet("/logout/" + app.Key, () => Results.SignOut(new AuthenticationProperties { RedirectUri = "/" }, [app.CookieScheme, app.OidcScheme]));
    web.MapGet("/local-logout/" + app.Key, () => Results.SignOut(new AuthenticationProperties { RedirectUri = "/" }, [app.CookieScheme]));
}

web.Run();

static string E(string s) => WebUtility.HtmlEncode(s);

static string Page(string body) => $$"""
<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>AbsoluteSinere sample apps</title>
<style>
body { font-family: system-ui, sans-serif; margin: 0 auto; max-width: 980px; padding: 24px 16px; color: #1f2937; }
section { border: 1px solid #d1d5db; border-radius: 8px; padding: 16px; margin-bottom: 24px; }
h2 small { font-weight: normal; color: #6b7280; font-size: 0.7em; }
table { border-collapse: collapse; width: 100%; font-size: 0.9em; } td { border-top: 1px solid #e5e7eb; padding: 4px 8px; vertical-align: top; word-break: break-all; }
pre { background: #f3f4f6; padding: 12px; overflow: auto; font-size: 0.85em; }
.btn { background: #0f766e; color: #fff; padding: 6px 12px; border-radius: 6px; text-decoration: none; }
.err { color: #b91c1c; }
.code { font: 600 2.5em ui-monospace, monospace; letter-spacing: 0.15em; margin: 16px 0; }
.muted { color: #6b7280; font-size: 0.9em; }
</style></head><body><h1>AbsoluteSinere sample apps</h1>{{body}}</body></html>
""";

internal sealed record SampleApp(string Key, string Name, string ClientId)
{
    public string CookieScheme => "cookie-" + Key;
    public string OidcScheme => "oidc-" + Key;
}
