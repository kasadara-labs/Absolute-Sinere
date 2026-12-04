using AbsoluteSinere.Infrastructure;

namespace AbsoluteSinere;

/// <summary>Composition root for protocol/domain modules (modular monolith, section 3).</summary>
public static class Modules
{
    public static IServiceCollection AddSinereModules(this IServiceCollection services)
    {
        services.AddHostedService<CleanupService>();
        Protocols.Oidc.OidcModule.AddOidc(services);
        Protocols.Saml.SamlModule.AddSamlIdp(services);
        Federation.FederationModule.AddFederation(services);
        CrossDevice.CrossDeviceModule.AddCrossDevice(services);
        ApiKeys.ApiKeyModule.AddApiKeys(services);
        Admin.AdminModule.AddAdmin(services);
        Branding.BrandingModule.AddBranding(services);
        return services;
    }

    public static IServiceCollection AddSinereAuthenticationModules(this IServiceCollection services)
    {
        Federation.FederationModule.AddFederationAuthentication(services);
        ApiKeys.ApiKeyModule.AddApiKeyAuthentication(services);
        return services;
    }

    public static IEndpointRouteBuilder MapSinereEndpoints(this IEndpointRouteBuilder app)
    {
        Protocols.Oidc.OidcModule.MapOidc(app);
        Protocols.Saml.SamlModule.MapSamlIdp(app);
        Federation.FederationModule.MapFederation(app);
        CrossDevice.CrossDeviceModule.MapCrossDevice(app);
        ApiKeys.ApiKeyModule.MapApiKeys(app);
        Admin.AdminModule.MapAdmin(app);
        Branding.BrandingModule.MapBranding(app);
        return app;
    }
}
