using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography.X509Certificates;
using AbsoluteSinere.Data;
using AbsoluteSinere.Infrastructure;
using AbsoluteSinere.Protocols.Saml;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.Options;
using static AbsoluteSinere.Admin.AdminModule;

namespace AbsoluteSinere.Admin;

/// <summary>SAML service-provider registration (SA-02, SA-10, SW-07) and IdP metadata info.</summary>
public static class AdminSaml
{
    public static readonly string[] NameIdFormats =
    [
        "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent",
        "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress",
        "urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified",
    ];

    public sealed record SpUpsert(Guid? ApplicationId, string? NewApplicationName, string EntityId, string DisplayName, SamlAcs[] AcsEndpoints,
        string[] SigningCertificates, bool RequireSignedAuthnRequests, bool SignAssertion, bool SignResponse, string NameIdFormat,
        SamlAttributeRule[] AttributeRelease, bool IncludeRoles, int AssertionLifetimeSeconds, string? MetadataUrl);

    public sealed record ParseRequest(string? Xml, string? Url);

    public static void Map(RouteGroupBuilder api)
    {
        api.MapGet("/saml/service-providers", async (SinereDbContext db, string? q, Guid? applicationId, int? page, int? pageSize, CancellationToken ct) =>
        {
            var query = db.SamlServiceProviders.AsNoTracking().Include(s => s.Application).AsQueryable();
            if (applicationId is { } aid) query = query.Where(s => s.ApplicationId == aid);
            if (!string.IsNullOrWhiteSpace(q)) query = query.Where(s => s.EntityId.Contains(q) || s.DisplayName.Contains(q));
            var paged = await PageAsync(query.OrderBy(s => s.DisplayName), page, pageSize, ct);
            return Results.Json(new Paged<object>(paged.Items.Select(ToDetail).ToList(), paged.Total, paged.Page, paged.PageSize));
        });
        api.MapGet("/saml/service-providers/{id:guid}", async (Guid id, SinereDbContext db, CancellationToken ct) =>
            await db.SamlServiceProviders.AsNoTracking().Include(s => s.Application).FirstOrDefaultAsync(s => s.Id == id, ct) is { } sp ? Results.Json(ToDetail(sp)) : Results.NotFound());
        api.MapPost("/saml/service-providers", async (HttpContext ctx, SpUpsert body, SinereDbContext db, IMemoryCache cache, CancellationToken ct) =>
        {
            var (errors, normalized) = await ValidateAsync(db, body, null, ct);
            if (errors.Count > 0) return Invalid(errors);
            var sp = await db.InTransactionAsync<SamlServiceProvider?>(async c =>
            {
                var appId = await AdminApplications.ResolveApplicationAsync(db, body.ApplicationId, body.NewApplicationName, ApplicationKind.Saml, c);
                if (appId is null) return null;
                var created = new SamlServiceProvider { ApplicationId = appId.Value, EntityId = body.EntityId.Trim(), DisplayName = body.DisplayName.Trim() };
                Apply(created, body, normalized!);
                db.SamlServiceProviders.Add(created);
                await db.SaveChangesAsync(c);
                return created;
            }, ct);
            if (sp is null) return Invalid("applicationId", "Select an existing application or enter a new, unique application name.");
            SamlSpStore.InvalidateSp(cache, sp.EntityId);
            Audit(ctx, "create", "saml_sp", sp.Id, new { sp.EntityId });
            return Results.Json(ToDetail((await db.SamlServiceProviders.AsNoTracking().Include(s => s.Application).FirstAsync(s => s.Id == sp.Id, ct))), statusCode: 201);
        });
        api.MapPut("/saml/service-providers/{id:guid}", async (HttpContext ctx, Guid id, SpUpsert body, SinereDbContext db, IMemoryCache cache, CancellationToken ct) =>
        {
            var sp = await db.SamlServiceProviders.FirstOrDefaultAsync(s => s.Id == id, ct);
            if (sp is null) return Results.NotFound();
            var (errors, normalized) = await ValidateAsync(db, body, id, ct);
            if (errors.Count > 0) return Invalid(errors);
            var oldEntity = sp.EntityId;
            var before = SpSnapshot(sp);
            sp.EntityId = body.EntityId.Trim();
            sp.DisplayName = body.DisplayName.Trim();
            Apply(sp, body, normalized!);
            sp.UpdatedAt = DateTimeOffset.UtcNow;
            await db.SaveChangesAsync(ct);
            SamlSpStore.InvalidateSp(cache, oldEntity);
            SamlSpStore.InvalidateSp(cache, sp.EntityId);
            Audit(ctx, "update", "saml_sp", id, new { sp.EntityId, changes = Diff(before, SpSnapshot(sp)) });
            return Results.Json(ToDetail((await db.SamlServiceProviders.AsNoTracking().Include(s => s.Application).FirstAsync(s => s.Id == id, ct))));
        });
        api.MapPost("/saml/service-providers/{id:guid}/{action:regex(^(enable|disable)$)}", async (HttpContext ctx, Guid id, string action, SinereDbContext db, IMemoryCache cache, CancellationToken ct) =>
        {
            var sp = await db.SamlServiceProviders.FirstOrDefaultAsync(s => s.Id == id, ct);
            if (sp is null) return Results.NotFound();
            sp.Status = action == "enable" ? EntityStatus.Active : EntityStatus.Disabled;
            sp.UpdatedAt = DateTimeOffset.UtcNow;
            await db.SaveChangesAsync(ct);
            SamlSpStore.InvalidateSp(cache, sp.EntityId);
            Audit(ctx, action, "saml_sp", id);
            return Results.Json(ToDetail((await db.SamlServiceProviders.AsNoTracking().Include(s => s.Application).FirstAsync(s => s.Id == id, ct))));
        });
        api.MapDelete("/saml/service-providers/{id:guid}", async (HttpContext ctx, Guid id, SinereDbContext db, IMemoryCache cache, CancellationToken ct) =>
        {
            var sp = await db.SamlServiceProviders.FirstOrDefaultAsync(s => s.Id == id, ct);
            if (sp is null) return Results.NotFound();
            db.SamlServiceProviders.Remove(sp);
            await db.SaveChangesAsync(ct);
            SamlSpStore.InvalidateSp(cache, sp.EntityId);
            Audit(ctx, "delete", "saml_sp", id, new { sp.EntityId });
            return Results.NoContent();
        });

        api.MapPost("/saml/metadata/parse", async (ParseRequest body, SamlMetadataImporter importer, IConfiguration config, CancellationToken ct) =>
        {
            if (string.IsNullOrWhiteSpace(body.Xml) == string.IsNullOrWhiteSpace(body.Url)) return Invalid("xml", "Provide either metadata XML or an HTTPS URL.");
            if (!string.IsNullOrWhiteSpace(body.Url) && await OutboundHttp.CheckUrlAsync(body.Url, OutboundHttp.AllowPrivate(config), ct) is { } ssrf) return Invalid("url", ssrf);
            try
            {
                var d = await importer.ParseAsync(body.Xml, body.Url, ct);
                return Results.Json(new
                {
                    applicationId = (Guid?)null,
                    newApplicationName = d.DisplayName ?? d.EntityId,
                    entityId = d.EntityId,
                    displayName = d.DisplayName ?? d.EntityId,
                    acsEndpoints = d.AcsEndpoints,
                    signingCertificates = d.SigningCertificatesBase64,
                    requireSignedAuthnRequests = d.AuthnRequestsSigned || d.SigningCertificatesBase64.Count > 0,
                    signAssertion = true,
                    signResponse = false,
                    nameIdFormat = d.NameIdFormat is { } f && NameIdFormats.Contains(f) ? f : NameIdFormats[0],
                    attributeRelease = Array.Empty<object>(),
                    includeRoles = false,
                    assertionLifetimeSeconds = 300,
                    metadataUrl = body.Url,
                });
            }
            catch (SamlMetadataException ex)
            {
                return Invalid(string.IsNullOrWhiteSpace(body.Url) ? "xml" : "url", ex.Message);
            }
        });

        api.MapGet("/saml/idp", (KeyStore keys, IOptions<SinereOptions> o) => Results.Json(new
        {
            entityId = o.Value.IssuerUri("/saml/metadata"),
            metadataUrl = o.Value.IssuerUri("/saml/metadata"),
            downloadUrl = o.Value.IssuerUri("/saml/metadata?download=1"),
            ssoUrl = o.Value.IssuerUri("/saml/sso"),
            certificates = keys.Current.Published.Where(p => p.Use == KeyUse.Saml && p.Certificate is not null).Select(p => new
            {
                base64 = Convert.ToBase64String(p.Certificate!.RawData),
                subject = p.Certificate.Subject,
                notAfter = new DateTimeOffset(p.Certificate.NotAfter.ToUniversalTime()),
                thumbprint = p.Certificate.GetCertHashString(System.Security.Cryptography.HashAlgorithmName.SHA256),
                status = p.Status,
            }),
        }));
    }

    private static Dictionary<string, object?> SpSnapshot(SamlServiceProvider sp) => new()
    {
        ["entityId"] = sp.EntityId, ["acsEndpoints"] = sp.AcsEndpoints,
        ["signingCertificates"] = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(sp.SigningCertificates)))[..16],
        ["requireSignedAuthnRequests"] = sp.RequireSignedAuthnRequests, ["signAssertion"] = sp.SignAssertion, ["signResponse"] = sp.SignResponse,
        ["nameIdFormat"] = sp.NameIdFormat, ["attributeRelease"] = sp.AttributeRelease, ["includeRoles"] = sp.IncludeRoles, ["assertionLifetime"] = sp.AssertionLifetimeSeconds,
    };

    private sealed record Normalized(string Acs, string Certs, string Attributes);

    private static async Task<(Dictionary<string, string[]> Errors, Normalized? Value)> ValidateAsync(SinereDbContext db, SpUpsert b, Guid? id, CancellationToken ct)
    {
        var e = new Dictionary<string, string[]>();
        if (string.IsNullOrWhiteSpace(b.EntityId) || b.EntityId.Length > 400) e["entityId"] = ["Entity ID is required (max 400 characters)."];
        else if (await db.SamlServiceProviders.AnyAsync(s => s.EntityId == b.EntityId.Trim() && s.Id != id, ct)) e["entityId"] = ["This entity ID is already registered."];
        if (string.IsNullOrWhiteSpace(b.DisplayName) || b.DisplayName.Length > 200 || HasControl(b.DisplayName)) e["displayName"] = ["Display name is required (max 200 characters, no control characters)."];
        if (HasControl(b.EntityId)) e["entityId"] = ["Control characters are not allowed."];
        if (id is null && b.ApplicationId is null && string.IsNullOrWhiteSpace(b.NewApplicationName)) e["applicationId"] = ["Select an application or enter a new application name."];
        if (!NameIdFormats.Contains(b.NameIdFormat)) e["nameIdFormat"] = ["Unsupported NameID format."];
        if (b.AssertionLifetimeSeconds is < 30 or > 3600) e["assertionLifetimeSeconds"] = ["Between 30 and 3600 seconds."];
        if (b.MetadataUrl is { Length: > 0 } m && !Uri.TryCreate(m, UriKind.Absolute, out _)) e["metadataUrl"] = ["Must be an absolute URL."];

        string acs = "[]", certs = "[]", attrs = "[]";
        try
        {
            var list = (b.AcsEndpoints ?? []).ToList();
            if (list.Count == 0) throw new FormatException("At least one ACS endpoint is required.");
            acs = SamlSpConfig.Serialize(SamlSpConfig.ParseAcsEndpoints(SamlSpConfig.Serialize(list)));
        }
        catch (FormatException ex) { e["acsEndpoints"] = [ex.Message]; }
        try
        {
            var raw = (b.SigningCertificates ?? []).Select(PemToBase64).ToList();
            var parsed = SamlSpConfig.ParseSigningCertificates(SamlSpConfig.Serialize(raw));
            if (b.RequireSignedAuthnRequests && parsed.Count == 0) throw new FormatException("Signed AuthnRequests require at least one SP signing certificate.");
            certs = SamlSpConfig.Serialize(parsed);
        }
        catch (FormatException ex) { e["signingCertificates"] = [ex.Message]; }
        try { attrs = SamlSpConfig.Serialize(SamlSpConfig.ParseAttributeRelease(SamlSpConfig.Serialize(b.AttributeRelease ?? []))); }
        catch (FormatException ex) { e["attributeRelease"] = [ex.Message]; }
        return (e, new Normalized(acs, certs, attrs));
    }

    private static string PemToBase64(string value)
    {
        var v = value.Trim();
        if (v.StartsWith("-----BEGIN", StringComparison.Ordinal))
            v = string.Concat(v.Split('\n').Where(l => !l.StartsWith("-----", StringComparison.Ordinal)));
        return string.Concat(v.Where(c => !char.IsWhiteSpace(c)));
    }

    private static void Apply(SamlServiceProvider sp, SpUpsert b, Normalized n)
    {
        sp.AcsEndpoints = n.Acs;
        sp.SigningCertificates = n.Certs;
        sp.AttributeRelease = n.Attributes;
        sp.RequireSignedAuthnRequests = b.RequireSignedAuthnRequests;
        sp.SignAssertion = b.SignAssertion || !b.SignResponse; // V1 baseline: something is always signed; assertions by default
        sp.SignResponse = b.SignResponse;
        sp.NameIdFormat = b.NameIdFormat;
        sp.IncludeRoles = b.IncludeRoles;
        sp.AssertionLifetimeSeconds = b.AssertionLifetimeSeconds;
        sp.MetadataUrl = string.IsNullOrWhiteSpace(b.MetadataUrl) ? null : b.MetadataUrl.Trim();
    }

    private static object ToDetail(SamlServiceProvider sp)
    {
        IReadOnlyList<SamlAcs> acs; IReadOnlyList<string> certs; IReadOnlyList<SamlAttributeRule> attrs;
        try { acs = SamlSpConfig.ParseAcsEndpoints(sp.AcsEndpoints); } catch (FormatException) { acs = []; }
        try { certs = SamlSpConfig.ParseSigningCertificates(sp.SigningCertificates); } catch (FormatException) { certs = []; }
        try { attrs = SamlSpConfig.ParseAttributeRelease(sp.AttributeRelease); } catch (FormatException) { attrs = []; }
        return new
        {
            sp.Id, sp.ApplicationId, applicationName = sp.Application?.Name ?? "", sp.EntityId, sp.DisplayName, sp.Status,
            acsEndpoints = acs,
            signingCertificates = certs.Select(b64 =>
            {
                using var c = X509CertificateLoader.LoadCertificate(Convert.FromBase64String(b64));
                return new { base64 = b64, subject = c.Subject, notAfter = new DateTimeOffset(c.NotAfter.ToUniversalTime()), thumbprint = c.GetCertHashString(System.Security.Cryptography.HashAlgorithmName.SHA256) };
            }).ToList(),
            sp.RequireSignedAuthnRequests, sp.SignAssertion, sp.SignResponse, sp.NameIdFormat,
            attributeRelease = attrs, sp.IncludeRoles, sp.AssertionLifetimeSeconds, sp.MetadataUrl, sp.CreatedAt, sp.UpdatedAt,
        };
    }
}
