using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using System.Text.RegularExpressions;
using AbsoluteSinere.Data;
using AbsoluteSinere.Infrastructure;
using AbsoluteSinere.Tests.Infrastructure;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using static AbsoluteSinere.Tests.Infrastructure.TestFlows;

namespace AbsoluteSinere.Tests.Federation;

/// <summary>
/// End-to-end upstream federation: the platform federates to itself (as a stand-in for Entra/Okta) through the
/// ASP.NET Core OpenIdConnect handler, exercising discovery, code+PKCE, ID-token validation, issuer+sub linking,
/// JIT provisioning and group->role mapping (FE-01..07).
/// </summary>
[TestClass]
public sealed partial class FederationTests
{
    private static SinereWebFactory _f = null!;

    [ClassInitialize]
    public static void Init(TestContext _) => _f = new SinereWebFactory();

    [ClassCleanup]
    public static void Cleanup() => _f.Dispose();

    [GeneratedRegex("<form method=\"post\" action=\"([^\"]+)\"")]
    private static partial Regex FormAction();

    [GeneratedRegex("<input type=\"hidden\" name=\"([^\"]+)\" value=\"([^\"]*)\">")]
    private static partial Regex HiddenInput();

    // Every test provider points at this server, and the first provider to link an issuer owns it (A-M1); start each test unowned.
    [TestInitialize]
    public async Task ReleaseTestIssuer() =>
        await _f.WithDbAsync(db => db.ExternalIdentities.Where(e => e.Issuer == SinereWebFactory.Issuer).ExecuteDeleteAsync());

    [TestMethod]
    public async Task FederatedLogin_ProvisionsLinksAndMapsRoles()
    {
        // Upstream side: a confidential client registered for the federation callback, with role release.
        var providerId = Guid.NewGuid();
        var upstream = await CreateClientAsync(_f, ClientType.Confidential, "authorization_code", extraScopes: "openid profile email roles", includeRoles: true);
        await _f.WithDbAsync(db => db.OAuthClients.Where(c => c.Id == upstream.Id)
            .ExecuteUpdateAsync(s => s.SetProperty(c => c.RedirectUris, SinereWebFactory.Issuer + "/signin-fed/" + providerId.ToString("N"))));
        _f.Services.GetRequiredService<ClientStore>().Invalidate(upstream.ClientId);

        var upstreamUser = await CreateUserAsync(_f, email: "shared@example.test");
        // Upstream asserts email_verified=true, so the downstream identity may carry the email (security review M2).
        await _f.WithDbAsync(db => db.Users.Where(u => u.Id == upstreamUser.Id).ExecuteUpdateAsync(s => s.SetProperty(u => u.EmailVerified, true)));
        var downstreamRole = new Role { ApplicationId = upstream.ApplicationId, Name = "mapped.reader" };
        await _f.WithDbAsync(async db =>
        {
            var upstreamRole = new Role { ApplicationId = upstream.ApplicationId, Name = "grp-finance" };
            db.Roles.AddRange(upstreamRole, downstreamRole);
            db.PrincipalRoles.Add(new PrincipalRole { RoleId = upstreamRole.Id, PrincipalId = upstreamUser.Id, PrincipalType = PrincipalType.User });
            db.FederationProviders.Add(new FederationProvider
            {
                Id = providerId, Name = "self-" + providerId.ToString("N")[..6], DisplayName = "Contoso Entra", Kind = "oidc",
                Authority = SinereWebFactory.Issuer, ClientId = upstream.ClientId,
                ClientSecretProtected = _f.Services.GetRequiredService<IDataProtectionProvider>().CreateProtector(AbsoluteSinere.Federation.FederationSchemeManager.SecretPurpose)
                    .Protect(upstream.Secret!),
                Scopes = "openid profile email roles", Status = EntityStatus.Active, GroupsClaim = "groups",
            });
            db.ExternalGroupRoleMappings.Add(new ExternalGroupRoleMapping { ProviderId = providerId, ClaimValue = "grp-finance", RoleId = downstreamRole.Id });
            // A malicious mapping to platform admin must never take effect.
            db.ExternalGroupRoleMappings.Add(new ExternalGroupRoleMapping { ProviderId = providerId, ClaimValue = "grp-finance", RoleId = Platform.AdminRoleId });
            await db.SaveChangesAsync();
        });
        await _f.Services.GetRequiredService<AbsoluteSinere.Federation.FederationSchemeManager>().SyncAsync(CancellationToken.None);

        var browser = _f.CreateClient();
        StringAssert.Contains(await browser.GetStringAsync("/login?returnUrl=/account"), "Sign in with Contoso Entra");

        // 1. Challenge -> upstream authorize (same host) -> upstream login.
        var res = await browser.GetAsync($"/login/external/{providerId}?returnUrl=/account");
        var next = res.Headers.Location!.ToString();
        StringAssert.StartsWith(next, SinereWebFactory.Issuer + "/connect/authorize");
        StringAssert.Contains(next, "code_challenge_method=S256");
        res = await browser.GetAsync(next);
        var loginUrl = res.Headers.Location!.OriginalString;
        var resume = await LoginAsync(browser, upstreamUser, tx: loginUrl["/login?tx=".Length..]);

        // 2. Upstream issues the code via form_post to the federation callback.
        var formPage = await (await browser.GetAsync(resume)).Content.ReadAsStringAsync();
        var action = WebUtility.HtmlDecode(FormAction().Match(formPage).Groups[1].Value);
        StringAssert.EndsWith(action, "/signin-fed/" + providerId.ToString("N"));
        var fields = HiddenInput().Matches(formPage).ToDictionary(m => m.Groups[1].Value, m => WebUtility.HtmlDecode(m.Groups[2].Value));
        res = await browser.PostAsync(action, new FormUrlEncodedContent(fields));
        Assert.AreEqual(HttpStatusCode.Redirect, res.StatusCode, await res.Content.ReadAsStringAsync());

        // 3. Callback -> local identity, linked by issuer + sub, session created.
        res = await browser.GetAsync(res.Headers.Location!.OriginalString);
        Assert.AreEqual("/account", res.Headers.Location!.OriginalString, await res.Content.ReadAsStringAsync());
        StringAssert.Contains(await browser.GetStringAsync("/account"), "Organisation sign-in");

        var link = await _f.WithDbAsync(db => db.ExternalIdentities.Include(e => e.User).SingleAsync(e => e.ProviderId == providerId));
        Assert.AreEqual(SinereWebFactory.Issuer, link.Issuer);
        Assert.AreEqual(upstreamUser.Id.ToString(), link.Subject);
        Assert.AreNotEqual(upstreamUser.Id, link.UserId, "never auto-link to an existing account by email (FE-04)");
        Assert.AreEqual("shared@example.test", link.User!.Email);
        Assert.IsTrue(link.User.EmailVerified);

        var roles = await _f.WithDbAsync(db => db.PrincipalRoles.Where(r => r.PrincipalId == link.UserId).Select(r => new { r.RoleId, r.Source }).ToListAsync());
        Assert.IsTrue(roles.Any(r => r.RoleId == downstreamRole.Id && r.Source.StartsWith("federation:")), "group claim mapped to local role (FE-06)");
        Assert.IsFalse(roles.Any(r => r.RoleId == Platform.AdminRoleId), "platform roles are never granted via federation");

        // 4. Second login reuses the link (no duplicate user).
        var again = _f.CreateClient();
        res = await again.GetAsync($"/login/external/{providerId}?returnUrl=/account");
        res = await again.GetAsync(res.Headers.Location!.ToString());
        resume = await LoginAsync(again, upstreamUser, tx: res.Headers.Location!.OriginalString["/login?tx=".Length..]);
        formPage = await (await again.GetAsync(resume)).Content.ReadAsStringAsync();
        fields = HiddenInput().Matches(formPage).ToDictionary(m => m.Groups[1].Value, m => WebUtility.HtmlDecode(m.Groups[2].Value));
        res = await again.PostAsync(action, new FormUrlEncodedContent(fields));
        await again.GetAsync(res.Headers.Location!.OriginalString);
        Assert.AreEqual(1, await _f.WithDbAsync(db => db.ExternalIdentities.CountAsync(e => e.ProviderId == providerId)));

        // 5. Disabled provider is no longer offered or usable.
        await _f.WithDbAsync(db => db.FederationProviders.Where(p => p.Id == providerId).ExecuteUpdateAsync(s => s.SetProperty(p => p.Status, EntityStatus.Disabled)));
        await _f.Services.GetRequiredService<AbsoluteSinere.Federation.FederationSchemeManager>().SyncAsync(CancellationToken.None);
        var blocked = await _f.CreateClient().GetAsync($"/login/external/{providerId}?returnUrl=/account");
        StringAssert.Contains(blocked.Headers.Location!.OriginalString, "E6002");
    }
}
