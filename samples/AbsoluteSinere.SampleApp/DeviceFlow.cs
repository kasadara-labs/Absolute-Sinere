// RFC 8628 device authorization grant, as an input-constrained device (TV, CLI) would run it.
// The browser plays the device screen: it shows the user code and refreshes; each refresh polls the token endpoint at most once per interval.
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Protocols;
using Microsoft.IdentityModel.Protocols.OpenIdConnect;
using Microsoft.IdentityModel.Tokens;

internal static class DeviceFlow
{
    private const string CookieName = "sample.device";
    private const string GrantType = "urn:ietf:params:oauth:grant-type:device_code";

    private sealed class State
    {
        public required string DeviceCode { get; init; }
        public required string UserCode { get; init; }
        public required string VerificationUri { get; init; }
        public required string VerificationUriComplete { get; init; }
        public required DateTimeOffset ExpiresAt { get; init; }
        public int Interval { get; set; }
        public DateTimeOffset NextPollAt { get; set; }
        public string Status { get; set; } = "pending";
        public string? Error { get; set; }
        public int Polls { get; set; }
        public IReadOnlyList<KeyValuePair<string, string>> Claims { get; set; } = [];
        public string? AccessTokenPayload { get; set; }
        public readonly SemaphoreSlim Gate = new(1, 1);
    }

    public static void Map(WebApplication web, string authority, string clientId, Func<string, string> page)
    {
        var metadata = new ConfigurationManager<OpenIdConnectConfiguration>(authority + "/.well-known/openid-configuration",
            new OpenIdConnectConfigurationRetriever(), new HttpDocumentRetriever { RequireHttps = true });

        web.MapPost("/device/start", async (HttpContext ctx, IHttpClientFactory http, IMemoryCache cache) =>
        {
            var config = await metadata.GetConfigurationAsync(ctx.RequestAborted);
            using var res = await http.CreateClient().PostAsync(config.DeviceAuthorizationEndpoint, new FormUrlEncodedContent(new Dictionary<string, string>
                { ["client_id"] = clientId, ["scope"] = "openid profile email" }), ctx.RequestAborted);
            var json = await res.Content.ReadFromJsonAsync<JsonElement>(ctx.RequestAborted);
            if (!res.IsSuccessStatusCode)
                return Results.Content(page($"<p class=\"err\">Device authorization failed: {E(json.ToString())}</p><p><a href=\"/\">Back</a></p>"), "text/html; charset=utf-8");

            var interval = json.TryGetProperty("interval", out var i) ? i.GetInt32() : 5;
            var state = new State
            {
                DeviceCode = json.GetProperty("device_code").GetString()!,
                UserCode = json.GetProperty("user_code").GetString()!,
                VerificationUri = json.GetProperty("verification_uri").GetString()!,
                VerificationUriComplete = json.TryGetProperty("verification_uri_complete", out var c) ? c.GetString()! : json.GetProperty("verification_uri").GetString()!,
                ExpiresAt = DateTimeOffset.UtcNow.AddSeconds(json.GetProperty("expires_in").GetInt32()),
                Interval = interval,
                NextPollAt = DateTimeOffset.UtcNow.AddSeconds(interval),
            };
            var id = Convert.ToHexString(RandomNumberGenerator.GetBytes(16));
            cache.Set(CookieName + id, state, state.ExpiresAt.AddMinutes(10));
            ctx.Response.Cookies.Append(CookieName, id, new CookieOptions { HttpOnly = true, Secure = true, SameSite = SameSiteMode.Lax });
            return Results.Redirect("/device");
        });

        web.MapPost("/device/reset", (HttpContext ctx, IMemoryCache cache) =>
        {
            if (ctx.Request.Cookies[CookieName] is { } id) cache.Remove(CookieName + id);
            ctx.Response.Cookies.Delete(CookieName);
            return Results.Redirect("/device");
        });

        web.MapGet("/device", async (HttpContext ctx, IHttpClientFactory http, IMemoryCache cache) =>
        {
            const string Start = "<form method=\"post\" action=\"/device/start\"><button class=\"btn\">Start device sign-in</button></form>";
            if (ctx.Request.Cookies[CookieName] is not { } id || !cache.TryGetValue(CookieName + id, out State? state) || state is null)
                return Html(page(Header(clientId) + "<p>This page acts as a device without a keyboard (TV, CLI). It gets a code from AbsoluteSinere; you approve it on another device.</p>" + Start + Back));

            await state.Gate.WaitAsync(ctx.RequestAborted);
            try
            {
                var now = DateTimeOffset.UtcNow;
                if (state.Status == "pending" && now >= state.ExpiresAt) { state.Status = "failed"; state.Error = "expired_token (client-side expiry)"; }
                if (state.Status == "pending" && now >= state.NextPollAt) await PollAsync(state, http, metadata, authority, clientId, ctx.RequestAborted);
            }
            finally { state.Gate.Release(); }

            var html = new StringBuilder(Header(clientId));
            if (state.Status == "pending")
            {
                html.Append($"""
                    <div class="code">{E(state.UserCode)}</div>
                    <p>On your phone or another browser, open <a href="{E(state.VerificationUri)}" target="_blank" rel="noopener">{E(state.VerificationUri)}</a> and enter the code above,
                    or open <a href="{E(state.VerificationUriComplete)}" target="_blank" rel="noopener">the link with the code filled in</a>.</p>
                    <p class="muted">Waiting for approval. Polls: {state.Polls}. Interval: {state.Interval} s. Expires: {state.ExpiresAt.ToLocalTime():HH:mm:ss}. This page refreshes itself.</p>
                    """);
            }
            else if (state.Status == "approved")
            {
                html.Append("<p><b>Approved.</b> The ID token signature, issuer, audience and lifetime were validated against the JWKS.</p><h3>ID token claims</h3><table>");
                foreach (var (k, v) in state.Claims) html.Append($"<tr><td>{E(k)}</td><td>{E(v)}</td></tr>");
                html.Append("</table>");
                if (state.AccessTokenPayload is { } at) html.Append($"<h3>access_token payload</h3><pre>{E(at)}</pre>");
            }
            else html.Append($"<p class=\"err\">Device sign-in ended: {E(state.Error ?? "unknown")}</p>");
            html.Append("<form method=\"post\" action=\"/device/reset\"><button>Start over</button></form>" + Back);

            var body = page(html.ToString());
            // Pending: refresh at the poll interval (no script, works under any CSP).
            if (state.Status == "pending") body = body.Replace("<head>", $"<head><meta http-equiv=\"refresh\" content=\"{Math.Max(1, state.Interval)}\">", StringComparison.Ordinal);
            return Html(body);
        });
    }

    private static async Task PollAsync(State state, IHttpClientFactory http, ConfigurationManager<OpenIdConnectConfiguration> metadata,
        string authority, string clientId, CancellationToken ct)
    {
        var config = await metadata.GetConfigurationAsync(ct);
        using var res = await http.CreateClient().PostAsync(config.TokenEndpoint, new FormUrlEncodedContent(new Dictionary<string, string>
            { ["grant_type"] = GrantType, ["device_code"] = state.DeviceCode, ["client_id"] = clientId }), ct);
        var json = await res.Content.ReadFromJsonAsync<JsonElement>(ct);
        state.Polls++;
        state.NextPollAt = DateTimeOffset.UtcNow.AddSeconds(state.Interval);
        if (!res.IsSuccessStatusCode)
        {
            var error = json.TryGetProperty("error", out var e) ? e.GetString() : res.StatusCode.ToString();
            switch (error)
            {
                case "authorization_pending": return;
                case "slow_down": state.Interval += 5; state.NextPollAt = DateTimeOffset.UtcNow.AddSeconds(state.Interval); return;
                default:
                    state.Status = "failed";
                    state.Error = error + (json.TryGetProperty("error_description", out var d) ? ": " + d.GetString() : "");
                    return;
            }
        }

        // Never trust a token because it came back from the token endpoint: validate the ID token like any relying party.
        var idToken = json.GetProperty("id_token").GetString()!;
        var validation = await new JsonWebTokenHandler().ValidateTokenAsync(idToken, new TokenValidationParameters
        {
            ValidIssuer = authority,
            ValidAudience = clientId,
            IssuerSigningKeys = config.SigningKeys,
            ValidateLifetime = true,
        });
        if (!validation.IsValid)
        {
            state.Status = "failed";
            state.Error = "ID token validation failed: " + validation.Exception?.Message;
            return;
        }
        state.Claims = ((JsonWebToken)validation.SecurityToken).Claims.Select(c => new KeyValuePair<string, string>(c.Type, c.Value)).ToList();
        if (json.TryGetProperty("access_token", out var accessToken) && accessToken.GetString() is { } at && at.Count(ch => ch == '.') == 2)
        {
            var payload = new JsonWebToken(at).EncodedPayload;
            state.AccessTokenPayload = Encoding.UTF8.GetString(Base64UrlEncoder.DecodeBytes(payload));
        }
        state.Status = "approved";
    }

    private const string Back = "<p><a href=\"/\">Back to the sample apps</a></p>";
    private static string Header(string clientId) => $"<section><h2>Device sign-in <small>client_id {E(clientId)}</small></h2>";
    private static IResult Html(string s) => Results.Content(s, "text/html; charset=utf-8");
    private static string E(string s) => WebUtility.HtmlEncode(s);
}
