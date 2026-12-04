using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Security.Cryptography.Xml;
using System.Text;
using System.Xml;
using AbsoluteSinere.Data;
using AbsoluteSinere.Infrastructure;
using AbsoluteSinere.Protocols.Saml;
using AbsoluteSinere.Tests.Infrastructure;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;

namespace AbsoluteSinere.Tests.Saml;

[TestClass]
public sealed class SamlIdpTests
{
    private static SinereWebFactory _factory = null!;
    private static HttpClient _client = null!;
    private static TestSp _sp = null!;          // requires signed requests
    private static TestSp _unsignedSp = null!;  // does not require signed requests, signs responses too

    [ClassInitialize]
    public static async Task InitAsync(TestContext _)
    {
        _factory = new SinereWebFactory();
        _client = _factory.CreateClient();
        _sp = new TestSp();
        await _sp.RegisterAsync(_factory);
        _unsignedSp = new TestSp();
        await _unsignedSp.RegisterAsync(_factory, sp =>
        {
            sp.RequireSignedAuthnRequests = false;
            sp.SignResponse = true;
            sp.IncludeRoles = true;
        });
    }

    [ClassCleanup]
    public static void Cleanup()
    {
        _client.Dispose();
        _factory.Dispose();
        _sp.Dispose();
        _unsignedSp.Dispose();
    }

    private static X509Certificate2 IdpCertificate => _factory.Services.GetRequiredService<KeyStore>().Current.SamlCertificate;

    private static Task<HttpResponseMessage> GetAsync(string url, string? cookie = null)
    {
        var req = new HttpRequestMessage(HttpMethod.Get, url);
        if (cookie is not null) req.Headers.Add("Cookie", cookie);
        return _client.SendAsync(req);
    }

    private static async Task AssertRejectedAsync(string query)
    {
        using var res = await GetAsync("/saml/sso" + query);
        Assert.AreEqual(HttpStatusCode.BadRequest, res.StatusCode);
        Assert.IsNull(res.Headers.Location);
        var body = await res.Content.ReadAsStringAsync();
        Assert.DoesNotContain("SAMLResponse", body);
        Assert.AreEqual("no-store", res.Headers.CacheControl?.ToString());
    }

    // ---------- metadata ----------

    [TestMethod]
    public async Task Metadata_IsSignedAndDescribesIdp()
    {
        using var res = await _client.GetAsync("/saml/metadata");
        Assert.AreEqual(HttpStatusCode.OK, res.StatusCode);
        Assert.AreEqual("application/samlmetadata+xml", res.Content.Headers.ContentType?.MediaType);
        Assert.AreEqual("no-store", res.Headers.CacheControl?.ToString());

        var doc = SamlAssert.Load(await res.Content.ReadAsStringAsync());
        var ed = doc.DocumentElement!;
        Assert.AreEqual("EntityDescriptor", ed.LocalName);
        Assert.AreEqual(SinereWebFactory.Issuer + "/saml/metadata", ed.GetAttribute("entityID"));
        Assert.IsTrue(SamlAssert.VerifyEnveloped(doc, ed, IdpCertificate));

        var ns = new XmlNamespaceManager(doc.NameTable);
        ns.AddNamespace("md", "urn:oasis:names:tc:SAML:2.0:metadata");
        ns.AddNamespace("ds", SignedXml.XmlDsigNamespaceUrl);
        var idp = (XmlElement)doc.SelectSingleNode("/md:EntityDescriptor/md:IDPSSODescriptor", ns)!;
        Assert.AreEqual("false", idp.GetAttribute("WantAuthnRequestsSigned"));
        var sso = (XmlElement)idp.SelectSingleNode("md:SingleSignOnService", ns)!;
        Assert.AreEqual("urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect", sso.GetAttribute("Binding"));
        Assert.AreEqual(SinereWebFactory.Issuer + "/saml/sso", sso.GetAttribute("Location"));
        var certs = idp.SelectNodes("md:KeyDescriptor[@use='signing']/ds:KeyInfo/ds:X509Data/ds:X509Certificate", ns)!.Cast<XmlElement>().Select(e => e.InnerText).ToList();
        CollectionAssert.Contains(certs, Convert.ToBase64String(IdpCertificate.RawData));
        Assert.AreEqual(3, idp.SelectNodes("md:NameIDFormat", ns)!.Count);
    }

    // ---------- AuthnRequest happy paths ----------

    [TestMethod]
    public async Task SignedRequest_WithoutSession_RedirectsToLoginWithTransaction()
    {
        using var res = await GetAsync("/saml/sso" + _sp.Query(_sp.AuthnRequest(), relayState: "state-123"));
        Assert.AreEqual(HttpStatusCode.Redirect, res.StatusCode);
        var location = res.Headers.Location!.OriginalString;
        StringAssert.StartsWith(location, "/login?tx=");
        var txId = Guid.ParseExact(location["/login?tx=".Length..], "N");
        var tx = await _factory.WithDbAsync(db => db.LoginTransactions.AsNoTracking().SingleAsync(t => t.Id == txId));
        Assert.AreEqual("saml", tx.Protocol);
        var pending = LoginTransactionService.Read<SamlPendingRequest>(tx);
        Assert.AreEqual(TestSp.Acs, pending.AcsUrl);
        Assert.AreEqual("state-123", pending.RelayState);

        // Resume without a session goes back to login and does not consume the transaction.
        using var resume = await GetAsync("/saml/resume?tx=" + txId.ToString("N"));
        Assert.AreEqual(HttpStatusCode.Redirect, resume.StatusCode);
        Assert.AreEqual("/login?tx=" + txId.ToString("N"), resume.Headers.Location!.OriginalString);
    }

    [TestMethod]
    public async Task SignedRequest_Sha512_IsAccepted()
    {
        using var res = await GetAsync("/saml/sso" + _sp.Query(_sp.AuthnRequest(), sigAlg: "http://www.w3.org/2001/04/xmldsig-more#rsa-sha512"));
        Assert.AreEqual(HttpStatusCode.Redirect, res.StatusCode);
    }

    [TestMethod]
    public async Task SignedRequest_WithSession_PostsSignedResponseToAcs()
    {
        var (user, _, cookie) = await TestSessions.CreateAsync(_factory);
        var requestId = TestSp.NewRequestId();
        using var res = await GetAsync("/saml/sso" + _sp.Query(_sp.AuthnRequest(id: requestId), relayState: "rs<&>\"x"), cookie);
        Assert.AreEqual(HttpStatusCode.OK, res.StatusCode);
        Assert.AreEqual("no-store", res.Headers.CacheControl?.ToString());
        var csp = res.Headers.GetValues("Content-Security-Policy").Single();
        StringAssert.Contains(csp, "form-action 'self' https://sp.example.test");
        var html = await res.Content.ReadAsStringAsync();
        StringAssert.Contains(html, "/css/sinere.css");
        StringAssert.Contains(html, "<script nonce=");

        var (action, xml, relay) = SamlAssert.ParseAutoPost(html);
        Assert.AreEqual(TestSp.Acs, action);
        Assert.AreEqual("rs<&>\"x", relay);
        AssertSuccessResponse(xml, _sp.EntityId, requestId, TestSp.Acs, SamlResponseIssuer.PersistentId(Microsoft.Extensions.DependencyInjection.ServiceProviderServiceExtensions.GetRequiredService<SecretHasher>(_factory.Services), _sp.EntityId, user.Id), expectResponseSignature: false);
    }

    [TestMethod]
    public async Task PredefinedEntityReferences_AreAccepted()
    {
        // MaxCharactersFromEntities must not break ordinary escaped content.
        var inner = "<samlp:Extensions><x xmlns=\"urn:test\">" + string.Concat(Enumerable.Repeat("&amp;&lt;", 1500)) + "</x></samlp:Extensions>";
        using var res = await GetAsync("/saml/sso" + _unsignedSp.Query(_unsignedSp.AuthnRequest(inner: inner), sigAlg: null));
        Assert.AreEqual(HttpStatusCode.Redirect, res.StatusCode);
    }

    [TestMethod]
    public async Task ForceAuthn_WithExistingSession_RequiresLogin()
    {
        var (_, _, cookie) = await TestSessions.CreateAsync(_factory, authTime: DateTimeOffset.UtcNow.AddMinutes(-10));
        using var res = await GetAsync("/saml/sso" + _sp.Query(_sp.AuthnRequest(extraAttributes: " ForceAuthn=\"true\"")), cookie);
        Assert.AreEqual(HttpStatusCode.Redirect, res.StatusCode);
        var location = res.Headers.Location!.OriginalString;
        StringAssert.StartsWith(location, "/login?tx=");

        // Old authentication cannot satisfy ForceAuthn on resume.
        using var resume = await GetAsync("/saml/resume?tx=" + location["/login?tx=".Length..], cookie);
        Assert.AreEqual(HttpStatusCode.Redirect, resume.StatusCode);
        StringAssert.StartsWith(resume.Headers.Location!.OriginalString, "/login?tx=");
    }

    [TestMethod]
    public async Task Resume_WithSession_IssuesOnceThenRejectsReplay()
    {
        using var first = await GetAsync("/saml/sso" + _sp.Query(_sp.AuthnRequest()));
        var tx = first.Headers.Location!.OriginalString["/login?tx=".Length..];
        var (_, _, cookie) = await TestSessions.CreateAsync(_factory);

        using var resume = await GetAsync("/saml/resume?tx=" + tx, cookie);
        Assert.AreEqual(HttpStatusCode.OK, resume.StatusCode);
        var (action, xml, _) = SamlAssert.ParseAutoPost(await resume.Content.ReadAsStringAsync());
        Assert.AreEqual(TestSp.Acs, action);
        StringAssert.Contains(xml, "urn:oasis:names:tc:SAML:2.0:status:Success");

        using var again = await GetAsync("/saml/resume?tx=" + tx, cookie);
        Assert.AreEqual(HttpStatusCode.BadRequest, again.StatusCode);
    }

    [TestMethod]
    public async Task IsPassive_WithoutSession_ReturnsSignedNoPassiveToAcs()
    {
        var id = TestSp.NewRequestId();
        using var res = await GetAsync("/saml/sso" + _sp.Query(_sp.AuthnRequest(id: id, acsUrl: null, extraAttributes: " IsPassive=\"true\" AssertionConsumerServiceIndex=\"1\"")));
        Assert.AreEqual(HttpStatusCode.OK, res.StatusCode);
        var (action, xml, _) = SamlAssert.ParseAutoPost(await res.Content.ReadAsStringAsync());
        Assert.AreEqual(TestSp.Acs2, action);
        var doc = SamlAssert.Load(xml);
        var root = doc.DocumentElement!;
        Assert.AreEqual(id, root.GetAttribute("InResponseTo"));
        Assert.AreEqual(TestSp.Acs2, root.GetAttribute("Destination"));
        Assert.AreEqual(0, doc.GetElementsByTagName("Assertion", SamlAssert.A).Count);
        var codes = doc.GetElementsByTagName("StatusCode", SamlAssert.P).Cast<XmlElement>().Select(e => e.GetAttribute("Value")).ToList();
        CollectionAssert.AreEqual(new[] { "urn:oasis:names:tc:SAML:2.0:status:Responder", "urn:oasis:names:tc:SAML:2.0:status:NoPassive" }, codes);
        Assert.IsTrue(SamlAssert.VerifyEnveloped(doc, root, IdpCertificate));
    }

    [TestMethod]
    public async Task UnsupportedNameIdPolicy_ReturnsInvalidNameIdPolicyToAcs()
    {
        var xml = _sp.AuthnRequest().Replace("nameid-format:persistent", "nameid-format:transient");
        using var res = await GetAsync("/saml/sso" + _sp.Query(xml));
        Assert.AreEqual(HttpStatusCode.OK, res.StatusCode);
        var (_, response, _) = SamlAssert.ParseAutoPost(await res.Content.ReadAsStringAsync());
        StringAssert.Contains(response, "urn:oasis:names:tc:SAML:2.0:status:InvalidNameIDPolicy");
    }

    // ---------- issuance (service level) ----------

    [TestMethod]
    public async Task Issuer_ProducesSignedAssertionAndResponse_WithStrictConditions()
    {
        var (user, session, _) = await TestSessions.CreateAsync(_factory);
        await using var scope = _factory.Services.CreateAsyncScope();
        var store = scope.ServiceProvider.GetRequiredService<SamlSpStore>();
        var issuer = scope.ServiceProvider.GetRequiredService<SamlResponseIssuer>();
        var sp = (await store.FindAsync(_unsignedSp.EntityId, bypassCache: true, CancellationToken.None))!;
        var requestId = TestSp.NewRequestId();
        var pending = new SamlPendingRequest(sp.EntityId, requestId, TestSp.Acs, "rs", false, false, [], null, DateTimeOffset.UtcNow);
        var info = new SessionInfo(session.Id, user.Id, session.AuthTime, "pwd", user.DisplayName);

        var outbound = await issuer.IssueAsync(sp, pending, info, CancellationToken.None);
        Assert.IsTrue(outbound.Success);
        var doc = AssertSuccessResponse(outbound.ResponseXml, sp.EntityId, requestId, TestSp.Acs,
            SamlResponseIssuer.PersistentId(Microsoft.Extensions.DependencyInjection.ServiceProviderServiceExtensions.GetRequiredService<SecretHasher>(_factory.Services), sp.EntityId, user.Id), expectResponseSignature: true);

        // Attribute release: only allowlisted attributes.
        var names = doc.GetElementsByTagName("Attribute", SamlAssert.A).Cast<XmlElement>().Select(e => e.GetAttribute("Name")).ToList();
        CollectionAssert.AreEquivalent(new[] { "urn:oid:0.9.2342.19200300.100.1.3", "displayName" }, names); // user has no roles
        Assert.DoesNotContain(user.Email!, doc.GetElementsByTagName("NameID", SamlAssert.A)[0]!.InnerText);
        Assert.AreEqual("urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport",
            doc.GetElementsByTagName("AuthnContextClassRef", SamlAssert.A)[0]!.InnerText);
    }

    [TestMethod]
    public async Task Issuer_TamperedOrWrappedAssertion_FailsVerification()
    {
        var (user, session, _) = await TestSessions.CreateAsync(_factory);
        await using var scope = _factory.Services.CreateAsyncScope();
        var sp = (await scope.ServiceProvider.GetRequiredService<SamlSpStore>().FindAsync(_sp.EntityId, true, CancellationToken.None))!;
        var issuer = scope.ServiceProvider.GetRequiredService<SamlResponseIssuer>();
        var pending = new SamlPendingRequest(sp.EntityId, TestSp.NewRequestId(), TestSp.Acs, null, false, false, [], null, DateTimeOffset.UtcNow);
        var xml = (await issuer.IssueAsync(sp, pending, new SessionInfo(session.Id, user.Id, session.AuthTime, "fed", null), CancellationToken.None)).ResponseXml;

        // The signature references exactly the (single) assertion element and sits right after its Issuer.
        var doc = SamlAssert.Load(xml);
        var assertions = doc.GetElementsByTagName("Assertion", SamlAssert.A);
        Assert.AreEqual(1, assertions.Count);
        var assertion = (XmlElement)assertions[0]!;
        var children = assertion.ChildNodes.OfType<XmlElement>().Select(e => e.LocalName).ToList();
        CollectionAssert.AreEqual(new[] { "Issuer", "Signature", "Subject", "Conditions", "AuthnStatement" }, children.Take(5).ToList());
        Assert.IsTrue(SamlAssert.VerifyEnveloped(doc, assertion, IdpCertificate));

        // Content tampering breaks the signature.
        var tampered = SamlAssert.Load(xml);
        var nameId = (XmlElement)tampered.GetElementsByTagName("NameID", SamlAssert.A)[0]!;
        nameId.InnerText = "attacker";
        Assert.IsFalse(SamlAssert.VerifyEnveloped(tampered, (XmlElement)tampered.GetElementsByTagName("Assertion", SamlAssert.A)[0]!, IdpCertificate));

        // Wrapping: an unsigned forged assertion inserted before the signed one carries no valid signature of its own.
        var wrapped = SamlAssert.Load(xml);
        var original = (XmlElement)wrapped.GetElementsByTagName("Assertion", SamlAssert.A)[0]!;
        var forged = (XmlElement)original.CloneNode(true);
        forged.SetAttribute("ID", "_forged");
        forged.RemoveChild(forged.ChildNodes.OfType<XmlElement>().Single(e => e.LocalName == "Signature"));
        ((XmlElement)forged.GetElementsByTagName("NameID", SamlAssert.A)[0]!).InnerText = "admin";
        original.ParentNode!.InsertBefore(forged, original);
        Assert.IsFalse(SamlAssert.VerifyEnveloped(wrapped, forged, IdpCertificate));
        Assert.AreEqual("urn:oasis:names:tc:SAML:2.0:ac:classes:unspecified",
            doc.GetElementsByTagName("AuthnContextClassRef", SamlAssert.A)[0]!.InnerText);
    }

    [TestMethod]
    public async Task Issuer_EmailFormatWithoutEmail_ReturnsInvalidNameIdPolicy()
    {
        var sp = new TestSp();
        await sp.RegisterAsync(_factory, s => s.NameIdFormat = "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress");
        var (user, session, _) = await TestSessions.CreateAsync(_factory);
        await _factory.WithDbAsync(db => db.Users.Where(u => u.Id == user.Id).ExecuteUpdateAsync(s => s.SetProperty(u => u.Email, (string?)null)));
        await using var scope = _factory.Services.CreateAsyncScope();
        var config = (await scope.ServiceProvider.GetRequiredService<SamlSpStore>().FindAsync(sp.EntityId, true, CancellationToken.None))!;
        var pending = new SamlPendingRequest(sp.EntityId, TestSp.NewRequestId(), TestSp.Acs, null, false, false, [], null, DateTimeOffset.UtcNow);
        var outbound = await scope.ServiceProvider.GetRequiredService<SamlResponseIssuer>()
            .IssueAsync(config, pending, new SessionInfo(session.Id, user.Id, session.AuthTime, "pwd", null), CancellationToken.None);
        Assert.IsFalse(outbound.Success);
        StringAssert.Contains(outbound.ResponseXml, "InvalidNameIDPolicy");
        Assert.DoesNotContain("Assertion", outbound.ResponseXml);
    }

    // ---------- negative: rejected before trust (plain error page, no POST) ----------

    [TestMethod]
    public Task UnknownIssuer_IsRejected() => AssertRejectedAsync(_sp.Query(_sp.AuthnRequest(issuer: "https://unknown.example.test")));

    [TestMethod]
    public Task UnregisteredAcsUrl_IsRejected() => AssertRejectedAsync(_sp.Query(_sp.AuthnRequest(acsUrl: "https://evil.example.test/acs")));

    [TestMethod]
    public Task UnregisteredAcsIndex_IsRejected() =>
        AssertRejectedAsync(_sp.Query(_sp.AuthnRequest(acsUrl: null, extraAttributes: " AssertionConsumerServiceIndex=\"7\"")));

    [TestMethod]
    public Task MissingSignature_WhenRequired_IsRejected() => AssertRejectedAsync(_sp.Query(_sp.AuthnRequest(), sigAlg: null));

    [TestMethod]
    public Task TamperedSignature_IsRejected() => AssertRejectedAsync(_sp.Query(_sp.AuthnRequest(), tamper: true));

    [TestMethod]
    public Task SignatureByUntrustedKey_IsRejected()
    {
        using var other = RSA.Create(2048);
        return AssertRejectedAsync(_sp.Query(_sp.AuthnRequest(), key: other));
    }

    [TestMethod]
    public Task InvalidOptionalSignature_IsRejected() => AssertRejectedAsync(_unsignedSp.Query(_unsignedSp.AuthnRequest(), tamper: true));

    [TestMethod]
    public Task Sha1SigAlg_IsRejected() => AssertRejectedAsync(_sp.Query(_sp.AuthnRequest(), sigAlg: TestSp.Sha1));

    [TestMethod]
    public Task SignedRequestWithoutDestination_IsRejected() => AssertRejectedAsync(_sp.Query(_sp.AuthnRequest(destination: null)));

    [TestMethod]
    public Task WrongDestination_IsRejected() => AssertRejectedAsync(_sp.Query(_sp.AuthnRequest(destination: "https://other.example.test/saml/sso")));

    [TestMethod]
    public Task ExpiredIssueInstant_IsRejected() => AssertRejectedAsync(_sp.Query(_sp.AuthnRequest(issueInstant: DateTimeOffset.UtcNow.AddMinutes(-10))));

    [TestMethod]
    public Task FutureIssueInstant_IsRejected() => AssertRejectedAsync(_sp.Query(_sp.AuthnRequest(issueInstant: DateTimeOffset.UtcNow.AddMinutes(10))));

    [TestMethod]
    public async Task ReplayedRequestId_IsRejected()
    {
        var query = _sp.Query(_sp.AuthnRequest());
        using var first = await GetAsync("/saml/sso" + query);
        Assert.AreEqual(HttpStatusCode.Redirect, first.StatusCode);
        await AssertRejectedAsync(query);
    }

    [TestMethod]
    public Task OversizedQuery_IsRejected()
    {
        var noise = Convert.ToBase64String(RandomNumberGenerator.GetBytes(13_000));
        return AssertRejectedAsync(_sp.QueryFromEncoded(noise, sigAlg: null));
    }

    [TestMethod]
    public Task OversizedInflatedXml_IsRejected()
    {
        var padding = "<samlp:Extensions><x xmlns=\"urn:test\">" + new string('a', 70_000) + "</x></samlp:Extensions>";
        var xml = _unsignedSp.AuthnRequest(inner: padding);
        var query = _unsignedSp.Query(xml, sigAlg: null);
        Assert.IsLessThan(SamlSsoHandler.MaxQueryLength, query.Length);
        return AssertRejectedAsync(query);
    }

    [TestMethod]
    public Task DtdAndXxe_AreRejected() =>
        AssertRejectedAsync(_unsignedSp.Query(_unsignedSp.AuthnRequest(prolog: "<!DOCTYPE r [<!ENTITY x SYSTEM \"file:///c:/windows/win.ini\">]>",
            inner: "<samlp:Extensions><x xmlns=\"urn:test\">&x;</x></samlp:Extensions>"), sigAlg: null));

    [TestMethod]
    public Task DuplicateIds_AreRejected()
    {
        var id = TestSp.NewRequestId();
        return AssertRejectedAsync(_unsignedSp.Query(_unsignedSp.AuthnRequest(id: id, inner: $"<samlp:Extensions><x xmlns=\"urn:test\" ID=\"{id}\"/></samlp:Extensions>"), sigAlg: null));
    }

    [TestMethod]
    public Task EmbeddedXmlSignature_IsNotTrusted() =>
        // A (bogus) enveloped ds:Signature must never substitute for the binding signature.
        AssertRejectedAsync(_sp.Query(_sp.AuthnRequest(inner: "<ds:Signature xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\"><ds:SignedInfo/></ds:Signature>"), sigAlg: null));

    [TestMethod]
    public Task RelayStateOver80Bytes_IsRejected() => AssertRejectedAsync(_sp.Query(_sp.AuthnRequest(), relayState: new string('r', 81)));

    [TestMethod]
    public Task DuplicateQueryParameter_IsRejected() => AssertRejectedAsync(_sp.Query(_sp.AuthnRequest()) + "&SigAlg=" + Uri.EscapeDataString(TestSp.Sha256));

    [TestMethod]
    public Task DeepNesting_IsRejected()
    {
        var deep = string.Concat(Enumerable.Repeat("<x xmlns=\"urn:test\">", 40)) + string.Concat(Enumerable.Repeat("</x>", 40));
        return AssertRejectedAsync(_unsignedSp.Query(_unsignedSp.AuthnRequest(inner: "<samlp:Extensions>" + deep + "</samlp:Extensions>"), sigAlg: null));
    }

    [TestMethod]
    public Task WrongVersion_IsRejected() => AssertRejectedAsync(_sp.Query(_sp.AuthnRequest().Replace("Version=\"2.0\"", "Version=\"1.1\"")));

    [TestMethod]
    public async Task DisabledSp_IsRejected()
    {
        var sp = new TestSp();
        await sp.RegisterAsync(_factory, s => s.Status = EntityStatus.Disabled);
        await AssertRejectedAsync(sp.Query(sp.AuthnRequest()));
    }

    [TestMethod]
    public async Task Resume_UnknownTransaction_IsRejected()
    {
        using var res = await GetAsync("/saml/resume?tx=" + Guid.NewGuid().ToString("N"));
        Assert.AreEqual(HttpStatusCode.BadRequest, res.StatusCode);
    }

    // ---------- metadata import ----------

    [TestMethod]
    public async Task Importer_ParsesSpMetadata()
    {
        var importer = _factory.Services.GetRequiredService<SamlMetadataImporter>();
        var draft = await importer.ParseAsync(SpMetadata(_sp, "https://sp.example.test/acs", "http://localhost:5000/acs", "http://evil.example.test/acs"), null, CancellationToken.None);
        Assert.AreEqual(_sp.EntityId, draft.EntityId);
        Assert.AreEqual("Example SP", draft.DisplayName);
        Assert.IsTrue(draft.AuthnRequestsSigned);
        Assert.AreEqual("urn:oasis:names:tc:SAML:2.0:nameid-format:persistent", draft.NameIdFormat);
        CollectionAssert.AreEqual(new[] { "https://sp.example.test/acs", "http://localhost:5000/acs" }, draft.AcsEndpoints.Select(a => a.Url).ToList());
        Assert.IsTrue(draft.AcsEndpoints[0].IsDefault);
        CollectionAssert.AreEqual(new[] { Convert.ToBase64String(_sp.Certificate.RawData) }, draft.SigningCertificatesBase64.ToList());
        // Round-trips through the JSON column helpers used by the admin API.
        Assert.HasCount(2, SamlSpConfig.ParseAcsEndpoints(SamlSpConfig.Serialize(draft.AcsEndpoints)));
    }

    [TestMethod]
    public async Task Importer_RejectsDtdAndHttpUrls()
    {
        var importer = _factory.Services.GetRequiredService<SamlMetadataImporter>();
        await Assert.ThrowsExactlyAsync<SamlMetadataException>(() =>
            importer.ParseAsync("<!DOCTYPE x [<!ENTITY e \"boom\">]>" + SpMetadata(_sp, "https://sp.example.test/acs"), null, CancellationToken.None));
        await Assert.ThrowsExactlyAsync<SamlMetadataException>(() => importer.ParseAsync(null, "http://sp.example.test/metadata", CancellationToken.None));
        await Assert.ThrowsExactlyAsync<SamlMetadataException>(() => importer.ParseAsync(SpMetadata(_sp, "http://evil.example.test/acs"), null, CancellationToken.None));
    }

    // ---------- helpers ----------

    private static XmlDocument AssertSuccessResponse(string xml, string audience, string requestId, string acs, string expectedNameId, bool expectResponseSignature)
    {
        var doc = SamlAssert.Load(xml);
        var response = doc.DocumentElement!;
        Assert.AreEqual("Response", response.LocalName);
        Assert.AreEqual(requestId, response.GetAttribute("InResponseTo"));
        Assert.AreEqual(acs, response.GetAttribute("Destination"));
        Assert.AreEqual("urn:oasis:names:tc:SAML:2.0:status:Success",
            ((XmlElement)doc.GetElementsByTagName("StatusCode", SamlAssert.P)[0]!).GetAttribute("Value"));
        Assert.AreEqual(expectResponseSignature, SamlAssert.VerifyEnveloped(doc, response, IdpCertificate));

        var assertions = doc.GetElementsByTagName("Assertion", SamlAssert.A);
        Assert.AreEqual(1, assertions.Count);
        var assertion = (XmlElement)assertions[0]!;
        Assert.IsTrue(SamlAssert.VerifyEnveloped(doc, assertion, IdpCertificate), "assertion signature");
        Assert.AreEqual(SinereWebFactory.Issuer + "/saml/metadata", assertion.GetElementsByTagName("Issuer", SamlAssert.A)[0]!.InnerText);
        Assert.AreEqual(audience, assertion.GetElementsByTagName("Audience", SamlAssert.A)[0]!.InnerText);
        Assert.AreEqual(expectedNameId, assertion.GetElementsByTagName("NameID", SamlAssert.A)[0]!.InnerText);

        var scd = (XmlElement)assertion.GetElementsByTagName("SubjectConfirmationData", SamlAssert.A)[0]!;
        Assert.AreEqual(acs, scd.GetAttribute("Recipient"));
        Assert.AreEqual(requestId, scd.GetAttribute("InResponseTo"));
        var notOnOrAfter = DateTimeOffset.Parse(scd.GetAttribute("NotOnOrAfter"), System.Globalization.CultureInfo.InvariantCulture);
        Assert.IsGreaterThan(DateTimeOffset.UtcNow, notOnOrAfter);
        Assert.IsLessThanOrEqualTo(DateTimeOffset.UtcNow.AddSeconds(305), notOnOrAfter);
        var conditions = (XmlElement)assertion.GetElementsByTagName("Conditions", SamlAssert.A)[0]!;
        Assert.AreEqual(scd.GetAttribute("NotOnOrAfter"), conditions.GetAttribute("NotOnOrAfter"));
        Assert.IsLessThan(DateTimeOffset.UtcNow, DateTimeOffset.Parse(conditions.GetAttribute("NotBefore"), System.Globalization.CultureInfo.InvariantCulture));
        return doc;
    }

    private static string SpMetadata(TestSp sp, params string[] acsUrls)
    {
        var acs = new StringBuilder();
        for (var i = 0; i < acsUrls.Length; i++)
            acs.Append($"<md:AssertionConsumerService Binding=\"urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST\" Location=\"{acsUrls[i]}\" index=\"{i}\"{(i == 0 ? " isDefault=\"true\"" : "")}/>");
        return $"""
            <md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" xmlns:mdui="urn:oasis:names:tc:SAML:metadata:ui" entityID="{sp.EntityId}">
              <!-- comment allowed in metadata -->
              <md:SPSSODescriptor AuthnRequestsSigned="true" protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
                <md:Extensions><mdui:UIInfo><mdui:DisplayName xml:lang="en">Example SP</mdui:DisplayName></mdui:UIInfo></md:Extensions>
                <md:KeyDescriptor use="signing"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>{Convert.ToBase64String(sp.Certificate.RawData)}</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>
                <md:NameIDFormat>urn:oasis:names:tc:SAML:2.0:nameid-format:persistent</md:NameIDFormat>
                {acs}
              </md:SPSSODescriptor>
            </md:EntityDescriptor>
            """;
    }
}
