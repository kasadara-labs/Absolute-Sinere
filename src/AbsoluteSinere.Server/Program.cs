using AbsoluteSinere;
using System.Threading.Channels;
using System.Threading.RateLimiting;
using AbsoluteSinere.Data;
using AbsoluteSinere.Infrastructure;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.HttpOverrides;
using Microsoft.EntityFrameworkCore;

var builder = WebApplication.CreateBuilder(args);
var services = builder.Services;
var config = builder.Configuration;

services.AddOptions<SinereOptions>().Bind(config.GetSection(SinereOptions.Section)).ValidateDataAnnotations().ValidateOnStart();

// Persistence: pooled factory (also registers a scoped SinereDbContext).
services.AddPooledDbContextFactory<SinereDbContext>(o => o.UseSqlServer(
    config.GetConnectionString("Sinere") ?? throw new InvalidOperationException("ConnectionStrings:Sinere is required."),
    // A-I2: no automatic retries - a retried single-use consume could misreport a lost acknowledgement as token reuse.
    sql => sql.CommandTimeout(30)));
services.AddScoped(sp => sp.GetRequiredService<IDbContextFactory<SinereDbContext>>().CreateDbContext());

var dataProtection = services.AddDataProtection().SetApplicationName("AbsoluteSinere").PersistKeysToDbContext<SinereDbContext>();
// Security review M4 / audit A-M7: the key ring protects signing keys and federation secrets, so it must itself be encrypted at rest.
// Options: a PFX file + password (any OS, recommended for containers), a certificate thumbprint in the OS store, or Windows DPAPI.
var keyRingProtected = false;
string? keyRingWarning = null;
if (config["Sinere:DataProtectionCertificatePath"] is { Length: > 0 } pfxPath)
{
    var pfx = System.Security.Cryptography.X509Certificates.X509CertificateLoader.LoadPkcs12FromFile(pfxPath, config["Sinere:DataProtectionCertificatePassword"],
        System.Security.Cryptography.X509Certificates.X509KeyStorageFlags.EphemeralKeySet);
    dataProtection.ProtectKeysWithCertificate(pfx);
    keyRingProtected = true;
}
else if (config["Sinere:DataProtectionCertificateThumbprint"] is { Length: > 0 } thumbprint)
{
    var location = OperatingSystem.IsWindows() ? System.Security.Cryptography.X509Certificates.StoreLocation.LocalMachine : System.Security.Cryptography.X509Certificates.StoreLocation.CurrentUser;
    using var store = new System.Security.Cryptography.X509Certificates.X509Store(System.Security.Cryptography.X509Certificates.StoreName.My, location);
    store.Open(System.Security.Cryptography.X509Certificates.OpenFlags.ReadOnly);
    var cert = store.Certificates.Find(System.Security.Cryptography.X509Certificates.X509FindType.FindByThumbprint, thumbprint, validOnly: false)
        .OfType<System.Security.Cryptography.X509Certificates.X509Certificate2>().FirstOrDefault()
        ?? throw new InvalidOperationException($"Sinere:DataProtectionCertificateThumbprint was not found in {location}\\My.");
    dataProtection.ProtectKeysWithCertificate(cert);
    keyRingProtected = true;
}
else if (OperatingSystem.IsWindows() && config.GetValue("Sinere:ProtectKeysWithDpapi", false))
{
    dataProtection.ProtectKeysWithDpapi(protectToLocalMachine: true);
    keyRingProtected = true;
}
if (!keyRingProtected)
{
    if (builder.Environment.IsDevelopment()) keyRingWarning = "Development: the Data Protection key ring is not encrypted at rest.";
    else if (config.GetValue("Sinere:AllowUnprotectedKeyRing", false)) keyRingWarning = "Sinere:AllowUnprotectedKeyRing is set: signing keys and federation secrets can be decrypted by anyone who can read the database or its backups.";
    else throw new InvalidOperationException("Configure Sinere:DataProtectionCertificatePath (+Password), Sinere:DataProtectionCertificateThumbprint or Sinere:ProtectKeysWithDpapi to encrypt the key ring at rest.");
}

// A-L18: Development mode disables production safeguards, so it is only allowed for a loopback issuer.
if (builder.Environment.IsDevelopment() && Uri.TryCreate(config["Sinere:Issuer"], UriKind.Absolute, out var devIssuer) && !devIssuer.IsLoopback
    && !config.GetValue("Sinere:AllowNonLocalDevelopment", false))
    throw new InvalidOperationException("The Development environment is only allowed with a loopback issuer (localhost).");

// A-L20: strict transport security for one year including subdomains.
services.AddHsts(o => { o.MaxAge = TimeSpan.FromDays(365); o.IncludeSubDomains = true; });

services.AddMemoryCache();
services.AddHttpContextAccessor();
services.AddHttpClient();
OutboundHttp.Register(services, config);
services.AddSingleton(Channel.CreateBounded<AbsoluteSinere.Data.AuditEvent>(new BoundedChannelOptions(50_000) { FullMode = BoundedChannelFullMode.DropWrite }));
services.AddSingleton<AuditLog>();
services.AddHostedService<AuditWriter>();
services.AddSingleton<SecretHasher>();
services.AddSingleton<KeyStore>();
services.AddHostedService<KeyRefreshService>();
services.AddSingleton<ClientStore>();
services.AddScoped<SessionService>();
services.AddScoped<RbacService>();
services.AddScoped<AbsoluteSinere.Users.UserAccountService>();
EmailModule.AddEmail(services, config, builder.Environment);
services.AddSingleton<AbsoluteSinere.Users.ForgotPasswordQueue>();
services.AddHostedService<AbsoluteSinere.Users.ForgotPasswordWorker>();
services.AddScoped<LoginTransactionService>();
services.AddScoped<ReplayCache>();
services.AddSinereModules();

services.AddAuthentication(SinereSchemes.Session)
    .AddCookie(SinereSchemes.Session, o =>
    {
        o.Cookie.Name = SinereSchemes.SessionCookieName;
        o.Cookie.HttpOnly = true;
        o.Cookie.SecurePolicy = CookieSecurePolicy.Always;
        o.Cookie.SameSite = config.GetValue("Sinere:SessionCookieSameSite", SameSiteMode.Lax);
        o.Cookie.Path = "/";
        o.SlidingExpiration = false;
        o.LoginPath = "/login";
        o.AccessDeniedPath = "/error/access-denied";
        o.Events.OnValidatePrincipal = ctx => ctx.HttpContext.RequestServices.GetRequiredService<SessionService>().ValidatePrincipalAsync(ctx);
        o.Events.OnRedirectToLogin = ctx => ApiAwareRedirect(ctx, StatusCodes.Status401Unauthorized);
        o.Events.OnRedirectToAccessDenied = ctx => ApiAwareRedirect(ctx, StatusCodes.Status403Forbidden);
    })
    .AddCookie(SinereSchemes.External, o =>
    {
        o.Cookie.Name = SinereSchemes.ExternalCookieName;
        o.Cookie.HttpOnly = true;
        o.Cookie.SecurePolicy = CookieSecurePolicy.Always;
        o.Cookie.SameSite = SameSiteMode.Lax;
        o.ExpireTimeSpan = TimeSpan.FromMinutes(5);
    });
services.AddSinereAuthenticationModules();

services.AddAuthorizationBuilder()
    .AddPolicy(Platform.AdminPolicy, p => p.AddAuthenticationSchemes(SinereSchemes.Session).RequireAuthenticatedUser().AddRequirements(new PlatformRoleRequirement(Platform.AdminRole)))
    .AddPolicy(Platform.ReadPolicy, p => p.AddAuthenticationSchemes(SinereSchemes.Session).RequireAuthenticatedUser().AddRequirements(new PlatformRoleRequirement(Platform.AdminRole, Platform.AuditorRole)));
services.AddScoped<Microsoft.AspNetCore.Authorization.IAuthorizationHandler, PlatformRoleHandler>();

services.AddAntiforgery(o =>
{
    o.Cookie.Name = "__Host-sinere.af";
    o.Cookie.SecurePolicy = CookieSecurePolicy.Always;
    o.Cookie.SameSite = SameSiteMode.Strict;
    o.HeaderName = "X-XSRF-TOKEN";
});

services.AddRazorPages(o =>
{
    o.Conventions.AuthorizeFolder("/Account");
    o.Conventions.AddPageApplicationModelConvention("/Logout", m => m.EndpointMetadata.Add(new Microsoft.AspNetCore.RateLimiting.EnableRateLimitingAttribute(RateLimits.Logout)));
}).AddRazorPagesOptions(o => o.Conventions.ConfigureFilter(new Microsoft.AspNetCore.Mvc.AutoValidateAntiforgeryTokenAttribute()));

services.AddRateLimiter(o =>
{
    o.RejectionStatusCode = StatusCodes.Status429TooManyRequests;
    o.OnRejected = async (ctx, ct) =>
    {
        var http = ctx.HttpContext;
        if (http.Request.Path.StartsWithSegments("/api") || http.Request.Path.StartsWithSegments("/connect"))
            await Results.Problem(title: Messages.Get(Messages.RateLimited).Title, statusCode: 429,
                extensions: new Dictionary<string, object?> { ["code"] = Messages.RateLimited }).ExecuteAsync(http);
        else
            http.Response.Redirect("/error?code=" + Messages.RateLimited);
    };
    // Sinere:RateLimitScale multiplies every limit (default 1; integration tests raise it). Clamped to avoid overflow (A-I4).
    var scale = Math.Clamp(config.GetValue("Sinere:RateLimitScale", 1), 1, 1000);
    RateLimitPartition<string> PerIp(HttpContext ctx, int permits, int seconds) =>
        RateLimitPartition.GetFixedWindowLimiter(ctx.ClientPartition(),
            _ => new FixedWindowRateLimiterOptions { PermitLimit = permits * scale, Window = TimeSpan.FromSeconds(seconds), QueueLimit = 0 });
    o.AddPolicy(RateLimits.Token, ctx => PerIp(ctx, 300, 60));
    o.AddPolicy(RateLimits.Authorize, ctx => PerIp(ctx, 120, 60));
    o.AddPolicy(RateLimits.Login, ctx => PerIp(ctx, 20, 60));
    o.AddPolicy(RateLimits.UserCode, ctx => PerIp(ctx, 10, 60));
    o.AddPolicy(RateLimits.Qr, ctx => PerIp(ctx, 60, 60));
    o.AddPolicy(RateLimits.ApiKey, ctx => PerIp(ctx, 600, 60));
    o.AddPolicy(RateLimits.Admin, ctx => PerIp(ctx, 600, 60));
    o.AddPolicy(RateLimits.Export, ctx => PerIp(ctx, 10, 60));
    o.AddPolicy(RateLimits.Search, ctx => PerIp(ctx, 60, 60));
    o.AddPolicy(RateLimits.Logout, ctx => PerIp(ctx, 60, 60));
    o.AddPolicy(RateLimits.Health, ctx => PerIp(ctx, 120, 60));
});

services.Configure<ForwardedHeadersOptions>(o =>
{
    o.ForwardedHeaders = ForwardedHeaders.XForwardedFor | ForwardedHeaders.XForwardedProto;
    // Trusted proxies must be configured explicitly (Sinere:KnownProxies / Sinere:KnownNetworks); none are trusted by default.
    o.KnownProxies.Clear();
    o.KnownIPNetworks.Clear();
    foreach (var proxy in config.GetSection("Sinere:KnownProxies").Get<string[]>() ?? [])
        o.KnownProxies.Add(System.Net.IPAddress.Parse(proxy));
    // CIDR ranges for proxies without fixed addresses (Kubernetes ingress pods, Azure Container Apps, App Service front ends).
    foreach (var network in config.GetSection("Sinere:KnownNetworks").Get<string[]>() ?? [])
        o.KnownIPNetworks.Add(System.Net.IPNetwork.Parse(network));
});

services.AddHealthChecks().AddDbContextCheck<SinereDbContext>("database", tags: ["ready"]);
services.AddProblemDetails(o => o.CustomizeProblemDetails = c =>
{
    // Every API error carries a message-dictionary code that end users and admins can quote.
    var pd = c.ProblemDetails;
    if (!pd.Extensions.ContainsKey("code"))
    {
        var code = pd.Status switch
        {
            400 or 422 => Messages.ValidationFailed,
            401 => Messages.SessionExpired,
            403 => Messages.Forbidden,
            404 => Messages.NotFound,
            409 => Messages.Conflict,
            429 => Messages.RateLimited,
            503 => Messages.Unavailable,
            _ => Messages.Unexpected,
        };
        pd.Extensions["code"] = code;
        if (string.IsNullOrEmpty(pd.Title) || pd.Title.StartsWith("One or more validation", StringComparison.Ordinal) || pd.Title == "Bad Request" || pd.Title == "Not Found")
            pd.Title = Messages.Get(code).Title;
    }
});
services.ConfigureHttpJsonOptions(o => o.SerializerOptions.Converters.Add(new System.Text.Json.Serialization.JsonStringEnumConverter(allowIntegerValues: false)));

var app = builder.Build();

if (await CommandLine.TryRunAsync(app, args)) return;
await app.Services.InitializeSinereAsync(app.Configuration, app.Logger);

if (keyRingWarning is not null) app.Logger.LogWarning("{Warning}", keyRingWarning);
if (app.Configuration.GetValue("Sinere:RateLimitScale", 1) > 1) app.Logger.LogWarning("Sinere:RateLimitScale is above 1; rate limits are relaxed.");
// A-L20 / L7: behind a proxy the trusted proxies must be configured; direct exposure must be declared explicitly.
if (!app.Environment.IsDevelopment()
    && (app.Configuration.GetSection("Sinere:KnownProxies").Get<string[]>() ?? []).Length == 0
    && (app.Configuration.GetSection("Sinere:KnownNetworks").Get<string[]>() ?? []).Length == 0 && !app.Configuration.GetValue("Sinere:NoReverseProxy", false))
    throw new InvalidOperationException("Configure Sinere:KnownProxies or Sinere:KnownNetworks, or set Sinere:NoReverseProxy=true when Kestrel terminates TLS directly.");
app.UseForwardedHeaders();
if (!app.Environment.IsDevelopment())
{
    // APIs get problem+json (code E9001); pages get the coded error page.
    app.UseWhen(c => c.Request.Path.StartsWithSegments("/api"), b => b.UseExceptionHandler());
    app.UseWhen(c => !c.Request.Path.StartsWithSegments("/api"), b => b.UseExceptionHandler("/error?code=" + Messages.Unexpected));
    app.UseHsts();
}
app.UseWhen(c => c.Request.Path.StartsWithSegments("/api"), b => b.UseStatusCodePages());
app.UseHttpsRedirection();
app.UseMiddleware<SecurityHeadersMiddleware>();
// A-I3: the admin portal shell is only served through the authorised, nonce-injecting endpoint.
app.Use((ctx, next) => ctx.Request.Path.Equals("/admin/index.html", StringComparison.OrdinalIgnoreCase)
    ? Results.NotFound().ExecuteAsync(ctx) : next(ctx));
app.UseStaticFiles();
app.UseRouting();
app.UseRateLimiter();
app.UseAuthentication();
app.UseAuthorization();

// A-L22: health endpoints are throttled and can be bound to an internal host name.
var live = app.MapHealthChecks("/health/live", new() { Predicate = _ => false }).RequireRateLimiting(RateLimits.Health);
var ready = app.MapHealthChecks("/health/ready", new() { Predicate = c => c.Tags.Contains("ready") }).RequireRateLimiting(RateLimits.Health);
if (app.Configuration["Sinere:HealthHost"] is { Length: > 0 } healthHost)
{
    live.RequireHost(healthHost);
    ready.RequireHost(healthHost);
}
app.MapRazorPages();
app.MapSinereEndpoints();

app.Run();

static Task ApiAwareRedirect(Microsoft.AspNetCore.Authentication.RedirectContext<CookieAuthenticationOptions> ctx, int status)
{
    if (ctx.Request.Path.StartsWithSegments("/api") || ctx.Request.Path.StartsWithSegments("/connect"))
    {
        ctx.Response.StatusCode = status;
        return Task.CompletedTask;
    }
    ctx.Response.Redirect(ctx.RedirectUri);
    return Task.CompletedTask;
}

public partial class Program;
