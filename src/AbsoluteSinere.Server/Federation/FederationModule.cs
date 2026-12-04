using System.Security.Claims;
using AbsoluteSinere.Data;
using AbsoluteSinere.Infrastructure;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.OpenIdConnect;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Protocols.OpenIdConnect;

namespace AbsoluteSinere.Federation;

/// <summary>
/// Upstream OIDC federation (Entra ID, Okta, generic) - FE-01..09.
/// Each enabled provider is an ASP.NET Core OpenIdConnect scheme named "fed-{id:N}" registered at runtime.
/// </summary>
public static class FederationModule
{
    public const string SchemePrefix = "fed-";
    public const string ProviderClaim = "sinere_fed_provider";

    public static void AddFederation(IServiceCollection services)
    {
        services.AddSingleton<FederationSchemeManager>();
        services.AddHostedService(sp => sp.GetRequiredService<FederationSchemeManager>());
        services.AddScoped<FederationLoginService>();
    }

    public static void AddFederationAuthentication(IServiceCollection services)
    {
        // Provide the OpenIdConnect handler infrastructure without a static scheme.
        services.TryAddEnumerable(ServiceDescriptor.Singleton<IPostConfigureOptions<OpenIdConnectOptions>, OpenIdConnectPostConfigureOptions>());
        services.AddSingleton<IConfigureOptions<OpenIdConnectOptions>, FederationOptionsConfigurator>();
    }

    public static void MapFederation(IEndpointRouteBuilder app)
    {
        app.MapGet("/login/external/{providerId:guid}", async (HttpContext ctx, Guid providerId, string? tx, string? returnUrl, FederationSchemeManager schemes, LoginTransactionService transactions) =>
        {
            if (!await schemes.IsEnabledAsync(providerId)) return Results.Redirect("/error?code=" + Messages.FederationUnavailable);
            var callback = "/login/external/callback?" + (tx is not null ? "tx=" + Uri.EscapeDataString(tx) : "returnUrl=" + Uri.EscapeDataString(LocalUrl(returnUrl)));
            var props = new OpenIdConnectChallengeProperties { RedirectUri = callback };
            // Audit A-M2: when the relying party demands a fresh sign-in, demand it from the upstream IdP as well.
            if (Guid.TryParse(tx, out var txId) && await transactions.GetActiveAsync(txId, ctx.RequestAborted) is { } t && LoginTransactionService.RequiresFreshAuthentication(t))
            {
                props.Prompt = "login";
                props.MaxAge = TimeSpan.Zero;
            }
            return Results.Challenge(props, [SchemePrefix + providerId.ToString("N")]);
        }).RequireRateLimiting(RateLimits.Login);

        app.MapGet("/login/external/callback", async (HttpContext ctx, string? tx, string? returnUrl, FederationLoginService login) =>
            await login.CompleteAsync(ctx, tx, returnUrl)).RequireRateLimiting(RateLimits.Login);
    }

    /// <summary>Accepts only same-origin absolute paths; rejects protocol-relative forms, backslashes and control characters (open-redirect defence).</summary>
    public static string LocalUrl(string? url) =>
        !string.IsNullOrEmpty(url) && url.Length <= 2048 && url[0] == '/' && (url.Length == 1 || (url[1] != '/' && url[1] != '\\'))
        && !url.Any(c => char.IsControl(c) || c == '\\') ? url : "/account";
}

/// <summary>Builds OpenIdConnectOptions for "fed-{id}" schemes from the database (FE-02/03).</summary>
/// <summary>Optional backchannel override (integration testing / outbound proxy scenarios).</summary>
public sealed class FederationBackchannel(Func<HttpMessageHandler> factory)
{
    public HttpMessageHandler Create() => factory();
}

public sealed class FederationOptionsConfigurator(IServiceScopeFactory scopes, IDataProtectionProvider dp, IConfiguration config, FederationBackchannel? backchannel = null) : IConfigureNamedOptions<OpenIdConnectOptions>
{
    public void Configure(OpenIdConnectOptions options) { }

    public void Configure(string? name, OpenIdConnectOptions options)
    {
        if (name is null || !name.StartsWith(FederationModule.SchemePrefix, StringComparison.Ordinal)) return;
        if (!Guid.TryParseExact(name[FederationModule.SchemePrefix.Length..], "N", out var id)) return;

        using var scope = scopes.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<SinereDbContext>();
        var p = db.FederationProviders.AsNoTracking().FirstOrDefault(x => x.Id == id);
        if (p is null) return;

        options.Authority = p.Authority;
        options.ClientId = p.ClientId;
        options.ClientSecret = p.ClientSecretProtected is null ? null : dp.CreateProtector(FederationSchemeManager.SecretPurpose).Unprotect(p.ClientSecretProtected);
        options.ResponseType = OpenIdConnectResponseType.Code;
        options.ResponseMode = OpenIdConnectResponseMode.FormPost;
        options.UsePkce = true;
        options.CallbackPath = "/signin-fed/" + p.Id.ToString("N");
        options.SignInScheme = SinereSchemes.External;
        options.SaveTokens = false;
        options.MapInboundClaims = false;
        options.GetClaimsFromUserInfoEndpoint = p.Kind != "entra"; // Entra puts claims in the ID token
        options.RequireHttpsMetadata = true;
        options.DisableTelemetry = true;
        // Audit A-M4: discovery, JWKS and token calls use the hardened outbound handler (no redirects, no internal addresses).
        options.BackchannelHttpHandler = backchannel?.Create() ?? OutboundHttp.CreateHandler(OutboundHttp.AllowPrivate(config));
        options.Scope.Clear();
        foreach (var s in SpaceList.Split(p.Scopes)) options.Scope.Add(s);
        if (!options.Scope.Contains("openid")) options.Scope.Add("openid");
        options.TokenValidationParameters.NameClaimType = p.NameClaim;
        options.TokenValidationParameters.ValidateIssuer = true; // tenant-specific authority required (FE-03)
        options.CorrelationCookie.SameSite = SameSiteMode.None;
        options.CorrelationCookie.SecurePolicy = CookieSecurePolicy.Always;
        options.NonceCookie.SameSite = SameSiteMode.None;
        options.NonceCookie.SecurePolicy = CookieSecurePolicy.Always;
        options.Events.OnTokenValidated = ctx =>
        {
            if (ctx.Principal?.Identity is ClaimsIdentity identity)
                identity.AddClaim(new Claim(FederationModule.ProviderClaim, p.Id.ToString()));
            return Task.CompletedTask;
        };
        options.Events.OnRemoteFailure = ctx =>
        {
            ctx.HttpContext.RequestServices.GetRequiredService<AuditLog>().Write(AuditEvents.FederationFailed, "failure",
                targetType: "federation_provider", targetId: p.Id.ToString(), details: new { error = ctx.Failure?.GetType().Name });
            ctx.Response.Redirect("/error?code=" + Messages.FederationFailed);
            ctx.HandleResponse();
            return Task.CompletedTask;
        };
    }
}

/// <summary>Synchronises runtime authentication schemes with enabled providers (on startup and after admin changes).</summary>
public sealed class FederationSchemeManager(IAuthenticationSchemeProvider schemes, IOptionsMonitorCache<OpenIdConnectOptions> optionsCache,
    IServiceScopeFactory scopes, ILogger<FederationSchemeManager> logger) : IHostedService, IDisposable
{
    public const string SecretPurpose = "AbsoluteSinere.Federation.ClientSecret.v1";
    private readonly SemaphoreSlim _lock = new(1, 1);
    private readonly CancellationTokenSource _stopping = new();
    private string _version = "";

    public async Task StartAsync(CancellationToken cancellationToken)
    {
        await SyncAsync(cancellationToken);
        _ = Task.Run(() => PollAsync(_stopping.Token), CancellationToken.None);
    }

    public Task StopAsync(CancellationToken cancellationToken)
    {
        _stopping.Cancel();
        return Task.CompletedTask;
    }

    public void Dispose() => _stopping.Dispose();

    /// <summary>Security review M5: converge provider changes made on other instances (secret rotation, authority, enable/disable).</summary>
    private async Task PollAsync(CancellationToken ct)
    {
        using var timer = new PeriodicTimer(TimeSpan.FromSeconds(60));
        try
        {
            while (await timer.WaitForNextTickAsync(ct))
            {
                try
                {
                    if (await CurrentVersionAsync(ct) != _version) await SyncAsync(ct);
                }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    logger.LogError(ex, "Federation provider poll failed");
                }
            }
        }
        catch (OperationCanceledException) { }
    }

    private async Task<string> CurrentVersionAsync(CancellationToken ct)
    {
        using var scope = scopes.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<SinereDbContext>();
        var rows = await db.FederationProviders.AsNoTracking().OrderBy(p => p.Id).Select(p => new { p.Id, p.UpdatedAt, p.Status }).ToListAsync(ct);
        return string.Join(';', rows.Select(r => $"{r.Id:N}:{r.UpdatedAt.UtcTicks}:{r.Status}"));
    }

    public async Task SyncAsync(CancellationToken ct)
    {
        await _lock.WaitAsync(ct);
        try
        {
            using var scope = scopes.CreateScope();
            var db = scope.ServiceProvider.GetRequiredService<SinereDbContext>();
            var providers = await db.FederationProviders.AsNoTracking().OrderBy(p => p.Id).Select(p => new { p.Id, p.DisplayName, p.Status, p.UpdatedAt }).ToListAsync(ct);
            _version = string.Join(';', providers.Select(r => $"{r.Id:N}:{r.UpdatedAt.UtcTicks}:{r.Status}"));
            var existing = (await schemes.GetAllSchemesAsync()).Where(s => s.Name.StartsWith(FederationModule.SchemePrefix, StringComparison.Ordinal)).ToList();
            foreach (var s in existing)
            {
                schemes.RemoveScheme(s.Name);
                optionsCache.TryRemove(s.Name);
            }
            foreach (var p in providers.Where(p => p.Status == EntityStatus.Active))
            {
                var name = FederationModule.SchemePrefix + p.Id.ToString("N");
                schemes.TryAddScheme(new AuthenticationScheme(name, p.DisplayName, typeof(OpenIdConnectHandler)));
            }
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            logger.LogError(ex, "Federation scheme synchronisation failed");
        }
        finally
        {
            _lock.Release();
        }
    }

    public async Task<bool> IsEnabledAsync(Guid providerId) =>
        await schemes.GetSchemeAsync(FederationModule.SchemePrefix + providerId.ToString("N")) is not null;
}

/// <summary>Completes an upstream login: account linking by issuer+sub, JIT provisioning, role mapping, local session (FE-04..07).</summary>
public sealed class FederationLoginService(SinereDbContext db, SessionService sessions, LoginTransactionService transactions, AuditLog audit)
{
    public async Task<IResult> CompleteAsync(HttpContext ctx, string? tx, string? returnUrl)
    {
        var ct = ctx.RequestAborted;
        var result = await ctx.AuthenticateAsync(SinereSchemes.External);
        await ctx.SignOutAsync(SinereSchemes.External);
        if (!result.Succeeded || result.Principal is null) return Results.Redirect("/error?code=" + Messages.FederationFailed);

        var principal = result.Principal;
        if (!Guid.TryParse(principal.FindFirstValue(FederationModule.ProviderClaim), out var providerId)) return Results.Redirect("/error?code=" + Messages.FederationFailed);
        var provider = await db.FederationProviders.AsNoTracking().FirstOrDefaultAsync(p => p.Id == providerId, ct);
        // The OIDC handler removes the "iss" claim by default; every claim carries the validated token issuer instead.
        var subClaim = principal.FindFirst("sub");
        var subject = subClaim?.Value;
        var issuer = subClaim?.Issuer is { Length: > 0 } iss && iss != ClaimsIdentity.DefaultIssuer ? iss : principal.FindFirstValue("iss");
        if (provider is null || provider.Status != EntityStatus.Active || string.IsNullOrEmpty(issuer) || string.IsNullOrEmpty(subject))
        {
            audit.Write(AuditEvents.FederationFailed, "failure", targetType: "federation_provider", targetId: providerId.ToString(), details: new { reason = "missing_claims" });
            return Results.Redirect("/error?code=" + Messages.FederationFailed);
        }

        // Audit A-M1: identities are keyed on (configured provider, issuer, subject). A different provider asserting an issuer/subject
        // already owned by another provider is refused: it is either misconfigured or attempting an account takeover.
        if (await db.ExternalIdentities.AnyAsync(e => e.Issuer == issuer && e.Subject == subject && e.ProviderId != provider.Id, ct)
            || await db.FederationProviders.AnyAsync(p => p.Id != provider.Id && db.ExternalIdentities.Any(e => e.ProviderId == p.Id && e.Issuer == issuer), ct))
        {
            audit.Write(AuditEvents.FederationFailed, "failure", targetType: "federation_provider", targetId: provider.Id.ToString(),
                details: new { reason = "issuer_owned_by_other_provider" }, code: Messages.AccessDenied);
            return Results.Redirect("/error?code=" + Messages.AccessDenied);
        }
        var link = await db.ExternalIdentities.Include(e => e.User).FirstOrDefaultAsync(e => e.ProviderId == provider.Id && e.Issuer == issuer && e.Subject == subject, ct);
        // Security review M2: only release verified email addresses downstream; never fall back to preferred_username.
        var rawEmail = principal.FindFirstValue(provider.EmailClaim);
        var emailVerified = rawEmail is not null && (provider.TrustEmailWithoutVerification
            || string.Equals(principal.FindFirstValue("email_verified"), "true", StringComparison.OrdinalIgnoreCase));
        var email = emailVerified ? rawEmail : null;
        var name = principal.FindFirstValue(provider.NameClaim) ?? principal.FindFirstValue("name");
        User user;
        if (link is null)
        {
            if (!provider.AllowJitProvisioning)
            {
                audit.Write(AuditEvents.FederationFailed, "failure", targetType: "federation_provider", targetId: provider.Id.ToString(), details: new { reason = "not_provisioned" }, code: Messages.FederationNotProvisioned);
                return Results.Redirect("/error?code=" + Messages.FederationNotProvisioned);
            }
            // Never auto-link to an existing account by email (FE-04): a new local identity is created.
            user = new User
            {
                UserType = provider.ProvisionUserType,
                Email = email,
                EmailVerified = emailVerified,
                DisplayName = name ?? email,
                GivenName = principal.FindFirstValue("given_name"),
                FamilyName = principal.FindFirstValue("family_name"),
            };
            db.Users.Add(user);
            db.ExternalIdentities.Add(new ExternalIdentity { UserId = user.Id, ProviderId = provider.Id, Issuer = issuer, Subject = subject, Email = email, LastLoginAt = DateTimeOffset.UtcNow });
        }
        else
        {
            user = link.User!;
            if (!user.CanSignIn)
            {
                var locked = user.LockedAt is not null;
                audit.Write(AuditEvents.FederationFailed, "failure", targetType: "user", targetId: user.Id.ToString(),
                    details: new { reason = locked ? "user_locked" : "user_disabled" }, code: locked ? Messages.AccountLocked : Messages.AccountDisabled);
                return Results.Redirect("/error?code=" + (locked ? Messages.AccountLocked : Messages.AccountDisabled));
            }
            // Refresh profile attributes from the authoritative upstream (claims mapping, FE-05).
            user.Email = email;
            user.EmailVerified = emailVerified;
            user.DisplayName = name ?? user.DisplayName;
            user.GivenName = principal.FindFirstValue("given_name") ?? user.GivenName;
            user.FamilyName = principal.FindFirstValue("family_name") ?? user.FamilyName;
            link.Email = email;
            link.LastLoginAt = DateTimeOffset.UtcNow;
        }
        await db.SaveChangesAsync(ct);
        await SyncMappedRolesAsync(user.Id, provider, principal, ct);

        var amr = "fed";
        var upstreamAmr = principal.FindAll("amr").Select(c => c.Value).ToList();
        if (upstreamAmr.Contains("mfa")) amr += " mfa";
        // Audit A-M2: record when the user actually authenticated upstream (silent SSO keeps the original time).
        DateTimeOffset? upstreamAuthTime = long.TryParse(principal.FindFirstValue("auth_time"), System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out var at)
            ? DateTimeOffset.FromUnixTimeSeconds(at) : null;
        await sessions.CreateAndSignInAsync(ctx, user, amr, provider.Id, ct, authTime: upstreamAuthTime);
        audit.Write(AuditEvents.FederationLogin, targetType: "user", targetId: user.Id.ToString(), details: new { provider = provider.Name, jit = link is null });

        if (Guid.TryParse(tx, out var txId) && await transactions.GetActiveAsync(txId, ct) is { } transaction)
            return Results.Redirect(LoginTransactionService.ResumeUrl(transaction));
        return Results.Redirect(FederationModule.LocalUrl(returnUrl));
    }

    /// <summary>FE-06: group/claim values map only to pre-existing local roles; mapping-sourced assignments are re-synchronised on every login.</summary>
    private async Task SyncMappedRolesAsync(Guid userId, FederationProvider provider, ClaimsPrincipal principal, CancellationToken ct)
    {
        var mappings = await db.ExternalGroupRoleMappings.AsNoTracking().Where(m => m.ProviderId == provider.Id).ToListAsync(ct);
        var source = "federation:" + provider.Id.ToString("N");
        var values = principal.FindAll(provider.GroupsClaim).Select(c => c.Value).Concat(principal.FindAll("roles").Select(c => c.Value)).ToHashSet(StringComparer.Ordinal);
        var desired = mappings.Where(m => values.Contains(m.ClaimValue)).Select(m => m.RoleId).ToHashSet();
        var current = await db.PrincipalRoles.Where(r => r.PrincipalType == PrincipalType.User && r.PrincipalId == userId && r.Source == source).ToListAsync(ct);
        var manual = await db.PrincipalRoles.Where(r => r.PrincipalType == PrincipalType.User && r.PrincipalId == userId && r.Source != source).Select(r => r.RoleId).ToListAsync(ct);

        // Platform-administration roles are never granted through federation mapping (prevents role escalation via group claims).
        desired.Remove(Platform.AdminRoleId);
        desired.Remove(Platform.AuditorRoleId);

        var removed = current.Where(c => !desired.Contains(c.RoleId)).ToList();
        var added = desired.Where(r => current.All(c => c.RoleId != r) && !manual.Contains(r)).ToList();
        db.PrincipalRoles.RemoveRange(removed);
        foreach (var roleId in added)
            db.PrincipalRoles.Add(new PrincipalRole { RoleId = roleId, PrincipalType = PrincipalType.User, PrincipalId = userId, Source = source, GrantedBy = "federation" });
        if (removed.Count > 0 || added.Count > 0)
            audit.Write(AuditEvents.AdminChange, targetType: "user", targetId: userId.ToString(), actorType: "federation", actorName: provider.Name,
                details: new { action = "federation_role_sync", added, removed = removed.Select(r => r.RoleId) });
        await db.SaveChangesAsync(ct);
    }
}
