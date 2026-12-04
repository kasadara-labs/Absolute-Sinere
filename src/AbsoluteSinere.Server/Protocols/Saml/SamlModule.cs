using System.Text;
using AbsoluteSinere.Infrastructure;

namespace AbsoluteSinere.Protocols.Saml;

/// <summary>SAML 2.0 Identity Provider: SP-initiated Web Browser SSO (section 4.6). No SLO / IdP-initiated / artifact in V1 (SA-14/15).</summary>
public static class SamlModule
{
    public static void AddSamlIdp(IServiceCollection services)
    {
        services.AddMemoryCache();
        services.AddHttpClient();
        services.AddSingleton<SamlSpStore>();
        services.AddSingleton<SamlMetadataBuilder>();
        services.AddSingleton<SamlMetadataImporter>();
        services.AddScoped<SamlResponseIssuer>();
        services.AddScoped<SamlSsoHandler>();
    }

    public static void MapSamlIdp(IEndpointRouteBuilder app)
    {
        var saml = app.MapGroup("/saml");

        saml.MapGet("/metadata", (HttpContext ctx, SamlMetadataBuilder metadata) =>
        {
            ctx.Response.NoStore();
            if (ctx.Request.Query.ContainsKey("download"))
            {
                // Browser download as a plain XML file.
                ctx.Response.Headers.ContentDisposition = "attachment; filename=\"idp-metadata.xml\"";
                return Results.Text(metadata.GetMetadataXml(), "application/xml", Encoding.UTF8);
            }
            return Results.Text(metadata.GetMetadataXml(), "application/samlmetadata+xml", Encoding.UTF8);
        });

        saml.MapGet("/sso", (HttpContext ctx, SamlSsoHandler handler) => handler.SsoAsync(ctx))
            .RequireRateLimiting(RateLimits.Authorize);

        saml.MapGet("/resume", (HttpContext ctx, SamlSsoHandler handler) => handler.ResumeAsync(ctx))
            .RequireRateLimiting(RateLimits.Authorize);
    }
}
