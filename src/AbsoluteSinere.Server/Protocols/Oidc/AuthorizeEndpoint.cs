using System.Globalization;
using System.Text.Encodings.Web;
using System.Text.RegularExpressions;
using AbsoluteSinere.Data;
using AbsoluteSinere.Infrastructure;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.Options;

namespace AbsoluteSinere.Protocols.Oidc;

/// <summary>Validated authorization request persisted in a login transaction while the user signs in.</summary>
public sealed record AuthorizeRequest(
    string ClientId, string RedirectUri, string ResponseMode, string[] Scopes, string State, string? Nonce,
    string CodeChallenge, string? Prompt, int? MaxAge, DateTimeOffset ReceivedAt);

/// <summary>OIDC Core section 3.1.2 authorization endpoint - authorization code flow with mandatory PKCE S256 (OI-02..06, SI-01).</summary>
public static partial class AuthorizeEndpoint
{
    [GeneratedRegex("^[A-Za-z0-9\\-._~]{43,128}$")]
    private static partial Regex PkceValue();

    public static async Task<IResult> HandleAsync(HttpContext ctx, ClientStore clients, TokenService tokens, SessionService sessions,
        LoginTransactionService transactions, AuthorizationCodeIssuer issuer, AuditLog audit, IOptions<SinereOptions> options)
    {
        var ct = ctx.RequestAborted;
        ctx.Response.NoStore();
        var p = ctx.Request.HasFormContentType ? (await ctx.Request.ReadFormAsync(ct)).ToDictionary(k => k.Key, v => v.Value) : ctx.Request.Query.ToDictionary(k => k.Key, v => v.Value);

        // Parameters MUST NOT be included more than once (RFC 6749 section 3.1).
        if (p.Values.Any(v => v.Count > 1)) return ErrorPage("invalid_request");
        string? Get(string name) => p.TryGetValue(name, out var v) ? v.ToString() : null;

        if (Get("request") is not null || Get("request_uri") is not null) return ErrorPage("request_not_supported");

        var clientId = Get("client_id");
        var client = string.IsNullOrEmpty(clientId) ? null : await clients.FindAsync(clientId, ct);
        if (client is null || !client.Enabled)
        {
            audit.Write(AuditEvents.AuthorizeFailed, "failure", clientId: clientId, details: new { reason = "unknown_client" });
            return ErrorPage("unknown_client");
        }

        var redirectUri = Get("redirect_uri");
        // Exact, pre-registered redirect URI matching before any redirect (CM-05, RFC 9700 section 4.1).
        if (string.IsNullOrEmpty(redirectUri) || !client.RedirectUris.Contains(redirectUri))
        {
            audit.Write(AuditEvents.AuthorizeFailed, "failure", clientId: clientId, details: new { reason = "invalid_redirect_uri" });
            return ErrorPage("invalid_redirect_uri");
        }

        var responseMode = Get("response_mode") ?? "query";
        if (responseMode is not ("query" or "form_post")) responseMode = "query";
        var state = Get("state");
        var o = options.Value;

        IResult Error(string error, string description)
        {
            audit.Write(AuditEvents.AuthorizeFailed, "failure", clientId: clientId, details: new { error });
            return Respond(ctx, redirectUri, responseMode, new() { ["error"] = error, ["error_description"] = description, ["state"] = state, ["iss"] = o.Issuer });
        }

        if (Get("response_type") != "code") return Error(OAuthErrors.UnsupportedResponseType, "Only response_type=code is supported.");
        if (!client.GrantTypes.Contains(GrantTypes.AuthorizationCode)) return Error(OAuthErrors.UnauthorizedClient, "The client is not allowed to use the authorization code grant.");
        if (string.IsNullOrEmpty(state) || state.Length > 1024) return Error(OAuthErrors.InvalidRequest, "A state parameter (max 1024 chars) is required.");

        var challenge = Get("code_challenge");
        var method = Get("code_challenge_method");
        if (string.IsNullOrEmpty(challenge))
        {
            // V1 policy: PKCE is mandatory for every client (RFC 9700 section 2.1.1).
            return Error(OAuthErrors.InvalidRequest, "code_challenge is required (PKCE S256).");
        }
        if (method != "S256") return Error(OAuthErrors.InvalidRequest, "Only code_challenge_method=S256 is supported.");
        if (challenge.Length != 43 || !PkceValue().IsMatch(challenge)) return Error(OAuthErrors.InvalidRequest, "Malformed code_challenge.");

        var nonce = Get("nonce");
        if (nonce is { Length: > 512 }) return Error(OAuthErrors.InvalidRequest, "nonce is too long.");

        var scopeCheck = await tokens.ValidateScopesAsync(client, Get("scope"), userContext: true, ct);
        if (!scopeCheck.IsValid) return Error(scopeCheck.Error!, scopeCheck.Description!);

        var prompt = Get("prompt");
        var prompts = SpaceList.Split(prompt);
        if (prompts.Any(x => x is not ("none" or "login" or "consent" or "select_account")))
            return Error(OAuthErrors.InvalidRequest, "Unsupported prompt value.");
        if (prompts.Contains("none") && prompts.Length > 1) return Error(OAuthErrors.InvalidRequest, "prompt=none cannot be combined with other values.");

        int? maxAge = null;
        if (Get("max_age") is { } ma)
        {
            if (!int.TryParse(ma, NumberStyles.None, CultureInfo.InvariantCulture, out var m)) return Error(OAuthErrors.InvalidRequest, "Invalid max_age.");
            maxAge = m;
        }

        var request = new AuthorizeRequest(client.ClientId, redirectUri, responseMode, scopeCheck.Scopes, state, nonce, challenge,
            prompt, maxAge, DateTimeOffset.UtcNow);

        var session = await sessions.GetCurrentForApplicationAsync(ctx, client.ApplicationId);
        var needsLogin = session is null || prompts.Contains("login") || prompts.Contains("select_account")
                         || (maxAge is { } age && session.AuthTime.AddSeconds(age) < DateTimeOffset.UtcNow);
        if (needsLogin)
        {
            if (prompts.Contains("none")) return Error(OAuthErrors.LoginRequired, "End-user authentication is required.");
            var tx = await transactions.CreateAsync("oidc", request, client.ApplicationName, client.ApplicationId, ct);
            return Results.Redirect("/login?tx=" + tx.Id.ToString("N"));
        }

        return await issuer.IssueAsync(ctx, client, request, session!, ct);
    }

    /// <summary>Continues a pending authorization after the user authenticated (LoginTransaction).</summary>
    public static async Task<IResult> ResumeAsync(HttpContext ctx, string? tx, ClientStore clients, SessionService sessions,
        LoginTransactionService transactions, AuthorizationCodeIssuer issuer)
    {
        var ct = ctx.RequestAborted;
        ctx.Response.NoStore();
        if (!Guid.TryParse(tx, out var txId)) return ErrorPage("expired_request");
        var transaction = await transactions.GetActiveAsync(txId, ct);
        if (transaction is null || transaction.Protocol != "oidc") return ErrorPage("expired_request");

        var request = LoginTransactionService.Read<AuthorizeRequest>(transaction);
        var session = transaction.ApplicationId is { } appId ? await sessions.GetCurrentForApplicationAsync(ctx, appId) : await sessions.GetCurrentAsync(ctx);
        var prompts = SpaceList.Split(request.Prompt);
        var freshRequired = prompts.Contains("login") || prompts.Contains("select_account") || request.MaxAge is not null;
        if (session is null || (freshRequired && session.AuthTime < transaction.CreatedAt.AddSeconds(-1)))
            return Results.Redirect("/login?tx=" + txId.ToString("N"));

        var client = await clients.FindAsync(request.ClientId, ct);
        if (client is null || !client.Enabled || !client.RedirectUris.Contains(request.RedirectUri)) return ErrorPage("unknown_client");
        if (!await transactions.CompleteAsync(txId, ct)) return ErrorPage("expired_request");

        return await issuer.IssueAsync(ctx, client, request, session, ct);
    }

    public static IResult Respond(HttpContext ctx, string redirectUri, string responseMode, Dictionary<string, string?> parameters)
    {
        var values = parameters.Where(kv => kv.Value is not null).ToDictionary(kv => kv.Key, kv => kv.Value);
        if (responseMode == "form_post") return FormPost(ctx, redirectUri, values!);
        return Results.Redirect(QueryHelpers.AddQueryString(redirectUri, values));
    }

    /// <summary>OAuth 2.0 Form Post Response Mode: auto-submitting form with a response-specific CSP.</summary>
    public static IResult FormPost(HttpContext ctx, string action, IDictionary<string, string> fields)
    {
        var nonce = SecurityHeadersMiddleware.Nonce(ctx);
        var origin = new Uri(action).GetLeftPart(UriPartial.Authority);
        ctx.Response.Headers.ContentSecurityPolicy = SecurityHeadersMiddleware.Csp(nonce, "'self' " + origin);
        var enc = HtmlEncoder.Default;
        var inputs = string.Concat(fields.Select(f => $"<input type=\"hidden\" name=\"{enc.Encode(f.Key)}\" value=\"{enc.Encode(f.Value)}\">"));
        var html = $"""
            <!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
            <title>Continuing...</title><link rel="stylesheet" href="/css/sinere.css"><link rel="stylesheet" href="/branding.css"></head>
            <body><main class="auth-main"><div class="auth-card card"><h1>Signing you in...</h1>
            <form method="post" action="{enc.Encode(action)}" id="f">{inputs}<noscript><p>JavaScript is disabled. Select Continue.</p></noscript>
            <button class="btn btn-primary btn-block" type="submit">Continue</button></form></div></main>
            <script nonce="{nonce}">document.getElementById('f').submit();</script></body></html>
            """;
        return Results.Content(html, "text/html; charset=utf-8");
    }

    public static IResult ErrorPage(string slugOrCode) => Results.Redirect("/error?code=" + Messages.Get(slugOrCode).Code);
}

/// <summary>Creates single-use authorization codes bound to client, redirect URI, PKCE challenge, nonce and session.</summary>
public sealed class AuthorizationCodeIssuer(SinereDbContext db, SecretHasher hasher, IOptions<SinereOptions> options, AuditLog audit)
{
    public async Task<IResult> IssueAsync(HttpContext ctx, ClientInfo client, AuthorizeRequest request, SessionInfo session, CancellationToken ct)
    {
        var o = options.Value;
        var code = SecretHasher.NewToken(32);
        db.AuthorizationCodes.Add(new AuthorizationCode
        {
            CodeHash = hasher.Verifier(Purposes.AuthorizationCode, code),
            OAuthClientId = client.Id,
            UserId = session.UserId,
            SessionId = session.SessionId,
            RedirectUri = request.RedirectUri,
            Scopes = SpaceList.Join(request.Scopes),
            Nonce = request.Nonce,
            CodeChallenge = request.CodeChallenge,
            AuthTime = session.AuthTime,
            Amr = session.Amr,
            ExpiresAt = DateTimeOffset.UtcNow.AddSeconds(o.AuthorizationCodeLifetimeSeconds),
        });
        await db.SaveChangesAsync(ct);
        audit.Write("AuthorizationCodeIssued", clientId: client.ClientId, targetType: "user", targetId: session.UserId.ToString());
        return AuthorizeEndpoint.Respond(ctx, request.RedirectUri, request.ResponseMode,
            new() { ["code"] = code, ["state"] = request.State, ["iss"] = o.Issuer });
    }
}
