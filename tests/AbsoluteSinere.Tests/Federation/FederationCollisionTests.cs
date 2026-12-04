using System.Net;
using AbsoluteSinere.Data;
using AbsoluteSinere.Infrastructure;
using AbsoluteSinere.Tests.Infrastructure;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using static AbsoluteSinere.Tests.Infrastructure.TestFlows;

namespace AbsoluteSinere.Tests.Federation;

public sealed partial class FederationTests
{
    private static async Task<Guid> AddSelfProviderAsync(string name)
    {
        var providerId = Guid.NewGuid();
        var upstream = await CreateClientAsync(_f, ClientType.Confidential, "authorization_code", extraScopes: "openid profile email");
        await _f.WithDbAsync(db => db.OAuthClients.Where(c => c.Id == upstream.Id)
            .ExecuteUpdateAsync(s => s.SetProperty(c => c.RedirectUris, SinereWebFactory.Issuer + "/signin-fed/" + providerId.ToString("N"))));
        _f.Services.GetRequiredService<ClientStore>().Invalidate(upstream.ClientId);
        await _f.WithDbAsync(async db =>
        {
            db.FederationProviders.Add(new FederationProvider
            {
                Id = providerId, Name = name + "-" + providerId.ToString("N")[..6], DisplayName = name, Kind = "oidc",
                Authority = SinereWebFactory.Issuer, ClientId = upstream.ClientId,
                ClientSecretProtected = _f.Services.GetRequiredService<IDataProtectionProvider>().CreateProtector(AbsoluteSinere.Federation.FederationSchemeManager.SecretPurpose).Protect(upstream.Secret!),
                Scopes = "openid profile email", Status = EntityStatus.Active,
            });
            await db.SaveChangesAsync();
        });
        await _f.Services.GetRequiredService<AbsoluteSinere.Federation.FederationSchemeManager>().SyncAsync(CancellationToken.None);
        return providerId;
    }

    /// <summary>Runs the full upstream round trip and returns the redirect issued by the federation callback.</summary>
    private static async Task<string> FederateAsync(Guid providerId, User upstreamUser)
    {
        var browser = _f.CreateClient();
        var res = await browser.GetAsync($"/login/external/{providerId}?returnUrl=/account");
        res = await browser.GetAsync(res.Headers.Location!.ToString());
        var resume = await LoginAsync(browser, upstreamUser, tx: res.Headers.Location!.OriginalString["/login?tx=".Length..]);
        var formPage = await (await browser.GetAsync(resume)).Content.ReadAsStringAsync();
        var action = WebUtility.HtmlDecode(FormAction().Match(formPage).Groups[1].Value);
        var fields = HiddenInput().Matches(formPage).ToDictionary(m => m.Groups[1].Value, m => WebUtility.HtmlDecode(m.Groups[2].Value));
        res = await browser.PostAsync(action, new FormUrlEncodedContent(fields));
        res = await browser.GetAsync(res.Headers.Location!.OriginalString);
        return res.Headers.Location!.OriginalString;
    }

    [TestMethod]
    public async Task SecondProvider_WithSameIssuer_CannotTakeOverLinkedAccount()
    {
        // Audit A-M1: identities are namespaced by provider; another provider asserting the same issuer and subject is refused.
        var upstreamUser = await CreateUserAsync(_f);
        var trusted = await AddSelfProviderAsync("Trusted IdP");
        Assert.AreEqual("/account", await FederateAsync(trusted, upstreamUser));
        var linked = await _f.WithDbAsync(db => db.ExternalIdentities.SingleAsync(e => e.ProviderId == trusted));

        var rogue = await AddSelfProviderAsync("Rogue IdP");
        var location = await FederateAsync(rogue, upstreamUser);
        StringAssert.Contains(location, "/error?code=" + Messages.AccessDenied);
        Assert.IsFalse(await _f.WithDbAsync(db => db.ExternalIdentities.AnyAsync(e => e.ProviderId == rogue)), "no link created for the rogue provider");
        Assert.AreEqual(linked.UserId, (await _f.WithDbAsync(db => db.ExternalIdentities.SingleAsync(e => e.ProviderId == trusted))).UserId);
    }
}
