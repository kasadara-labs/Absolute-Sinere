using System.Buffers.Text;
using System.Security.Cryptography;
using System.Text;
using System.Xml;
using AbsoluteSinere.Data;
using AbsoluteSinere.Infrastructure;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;

namespace AbsoluteSinere.Protocols.Saml;

/// <summary>Validated AuthnRequest persisted in a login transaction while the user authenticates.</summary>
public sealed record SamlPendingRequest(
    string SpEntityId, string RequestId, string AcsUrl, string? RelayState, bool ForceAuthn, bool IsPassive,
    string[] RequestedAuthnContexts, string? AuthnContextComparison, DateTimeOffset ReceivedAt);

/// <summary>A SAML protocol message ready for HTTP-POST delivery to a registered ACS.</summary>
public sealed record SamlOutbound(string AcsUrl, string ResponseXml, string? RelayState, bool Success, string? ResponseId);

/// <summary>Builds and signs SAML 2.0 Responses / Assertions (SA-06..09, SA-11/12/14, SW-06).</summary>
public sealed class SamlResponseIssuer(SinereDbContext db, RbacService rbac, KeyStore keys, SecretHasher hasher, IOptions<SinereOptions> options, AuditLog audit)
{
    private const string SessionIndexPurpose = "saml_session_index";
    /// <summary>NotBefore back-dating tolerance for SP clock drift.</summary>
    public static readonly TimeSpan NotBeforeSkew = TimeSpan.FromSeconds(30);

    public string IdpEntityId => options.Value.IssuerUri("/saml/metadata");

    public async Task<SamlOutbound> IssueAsync(SamlSpConfig sp, SamlPendingRequest request, SessionInfo session, CancellationToken ct)
    {
        var user = await db.Users.AsNoTracking().FirstOrDefaultAsync(u => u.Id == session.UserId, ct);
        if (user is null || !user.CanSignIn)
            return Error(sp, request, SamlConstants.StatusResponder, SamlConstants.StatusAuthnFailed, "user_inactive");

        var amr = SpaceList.Split(session.Amr);
        var classRef = amr.Contains("pwd") && !amr.Contains("qr") ? SamlConstants.AcPasswordProtectedTransport : SamlConstants.AcUnspecified;
        if (!AuthnContextSatisfied(request, classRef))
            return Error(sp, request, SamlConstants.StatusRequester, SamlConstants.StatusNoAuthnContext, "authn_context_unsatisfied");

        var nameId = NameIdFor(sp, user);
        if (nameId is null)
            return Error(sp, request, SamlConstants.StatusResponder, SamlConstants.StatusInvalidNameIdPolicy, "nameid_unavailable");

        var access = NeedsRbac(sp) ? await rbac.GetAsync(PrincipalType.User, user.Id, sp.ApplicationId, ct) : EffectiveAccess.Empty;
        var attributes = ReleaseAttributes(sp, user, access);

        var now = DateTimeOffset.UtcNow;
        var notOnOrAfter = now.AddSeconds(sp.AssertionLifetimeSeconds);
        var (doc, response) = NewResponse(request, now, out var responseId);
        AppendStatus(doc, response, SamlConstants.StatusSuccess, null);

        var assertionId = SamlXml.NewId();
        var assertion = El(doc, response, "saml", "Assertion", SamlConstants.Assertion);
        assertion.SetAttribute("xmlns:xs", SamlConstants.Xs);
        assertion.SetAttribute("xmlns:xsi", SamlConstants.Xsi);
        assertion.SetAttribute("ID", assertionId);
        assertion.SetAttribute("Version", "2.0");
        assertion.SetAttribute("IssueInstant", SamlXml.Instant(now));
        El(doc, assertion, "saml", "Issuer", SamlConstants.Assertion, IdpEntityId);

        var subject = El(doc, assertion, "saml", "Subject", SamlConstants.Assertion);
        var nameIdEl = El(doc, subject, "saml", "NameID", SamlConstants.Assertion, nameId.Value.Value);
        nameIdEl.SetAttribute("Format", nameId.Value.Format);
        if (nameId.Value.Format == SamlConstants.NameIdPersistent)
        {
            nameIdEl.SetAttribute("NameQualifier", IdpEntityId);
            nameIdEl.SetAttribute("SPNameQualifier", sp.EntityId);
        }
        var confirmation = El(doc, subject, "saml", "SubjectConfirmation", SamlConstants.Assertion);
        confirmation.SetAttribute("Method", SamlConstants.CmBearer);
        var scd = El(doc, confirmation, "saml", "SubjectConfirmationData", SamlConstants.Assertion);
        scd.SetAttribute("InResponseTo", request.RequestId);
        scd.SetAttribute("NotOnOrAfter", SamlXml.Instant(notOnOrAfter));
        scd.SetAttribute("Recipient", request.AcsUrl);

        var conditions = El(doc, assertion, "saml", "Conditions", SamlConstants.Assertion);
        conditions.SetAttribute("NotBefore", SamlXml.Instant(now - NotBeforeSkew));
        conditions.SetAttribute("NotOnOrAfter", SamlXml.Instant(notOnOrAfter));
        var restriction = El(doc, conditions, "saml", "AudienceRestriction", SamlConstants.Assertion);
        El(doc, restriction, "saml", "Audience", SamlConstants.Assertion, sp.EntityId);

        var authn = El(doc, assertion, "saml", "AuthnStatement", SamlConstants.Assertion);
        authn.SetAttribute("AuthnInstant", SamlXml.Instant(session.AuthTime));
        // Opaque, per-session and per-SP: keyed HMAC so the internal session id is never exposed.
        authn.SetAttribute("SessionIndex", "_" + hasher.Verifier(SessionIndexPurpose, session.SessionId.ToString("N") + "|" + sp.EntityId));
        var authnContext = El(doc, authn, "saml", "AuthnContext", SamlConstants.Assertion);
        El(doc, authnContext, "saml", "AuthnContextClassRef", SamlConstants.Assertion, classRef);

        if (attributes.Count > 0)
        {
            var statement = El(doc, assertion, "saml", "AttributeStatement", SamlConstants.Assertion);
            foreach (var (name, values) in attributes)
            {
                var attr = El(doc, statement, "saml", "Attribute", SamlConstants.Assertion);
                attr.SetAttribute("Name", name);
                attr.SetAttribute("NameFormat", Uri.IsWellFormedUriString(name, UriKind.Absolute) ? SamlConstants.AttrNameFormatUri : SamlConstants.AttrNameFormatBasic);
                foreach (var v in values)
                {
                    var av = El(doc, attr, "saml", "AttributeValue", SamlConstants.Assertion, v);
                    var type = doc.CreateAttribute("xsi", "type", SamlConstants.Xsi);
                    type.Value = "xs:string";
                    av.Attributes.Append(type);
                }
            }
        }

        // V1 baseline: assertions are always signed (SA-08). Assertion first, then the enclosing Response.
        var cert = keys.Current.SamlCertificate;
        SamlXml.SignEnveloped(doc, assertion, cert);
        if (sp.SignResponse) SamlXml.SignEnveloped(doc, response, cert);

        audit.Write(AuditEvents.SamlResponseIssued, targetType: "user", targetId: user.Id.ToString(), clientId: sp.EntityId,
            details: new { sp = sp.EntityId, responseId, assertionId, nameIdFormat = nameId.Value.Format, signedResponse = sp.SignResponse });
        return new SamlOutbound(request.AcsUrl, doc.OuterXml, request.RelayState, true, responseId);
    }

    /// <summary>Signed SAML error Response (no assertion) for a trusted SP/ACS (SA-13). Details stay in the audit log only.</summary>
    public SamlOutbound Error(SamlSpConfig sp, SamlPendingRequest request, string topStatus, string? subStatus, string reason)
    {
        var (doc, response) = NewResponse(request, DateTimeOffset.UtcNow, out var responseId);
        AppendStatus(doc, response, topStatus, subStatus);
        SamlXml.SignEnveloped(doc, response, keys.Current.SamlCertificate);
        audit.Write(AuditEvents.SamlRequestRejected, "failure", targetType: "saml_sp", targetId: sp.EntityId, clientId: sp.EntityId,
            details: new { reason, status = subStatus ?? topStatus, responseId });
        return new SamlOutbound(request.AcsUrl, doc.OuterXml, request.RelayState, false, responseId);
    }

    private (XmlDocument Doc, XmlElement Response) NewResponse(SamlPendingRequest request, DateTimeOffset now, out string responseId)
    {
        var doc = new XmlDocument { PreserveWhitespace = true, XmlResolver = null };
        var response = doc.CreateElement("samlp", "Response", SamlConstants.Protocol);
        doc.AppendChild(response);
        response.SetAttribute("xmlns:saml", SamlConstants.Assertion);
        responseId = SamlXml.NewId();
        response.SetAttribute("ID", responseId);
        response.SetAttribute("Version", "2.0");
        response.SetAttribute("IssueInstant", SamlXml.Instant(now));
        response.SetAttribute("Destination", request.AcsUrl);
        response.SetAttribute("InResponseTo", request.RequestId);
        var issuer = El(doc, response, "saml", "Issuer", SamlConstants.Assertion, IdpEntityId);
        issuer.SetAttribute("Format", SamlConstants.NameIdEntity);
        return (doc, response);
    }

    private static void AppendStatus(XmlDocument doc, XmlElement response, string top, string? sub)
    {
        var status = El(doc, response, "samlp", "Status", SamlConstants.Protocol);
        var code = El(doc, status, "samlp", "StatusCode", SamlConstants.Protocol);
        code.SetAttribute("Value", top);
        if (sub is not null) El(doc, code, "samlp", "StatusCode", SamlConstants.Protocol).SetAttribute("Value", sub);
    }

    private static XmlElement El(XmlDocument doc, XmlElement parent, string prefix, string name, string ns, string? text = null)
    {
        var e = doc.CreateElement(prefix, name, ns);
        if (text is not null) e.AppendChild(doc.CreateTextNode(text));
        parent.AppendChild(e);
        return e;
    }

    /// <summary>Pairwise, stable, opaque persistent identifier (SA-11). Never the e-mail address.</summary>
    /// <remarks>Keyed with the server pepper (audit A-L11) so knowing a user id does not reveal the identifier at other SPs.</remarks>
    public static string PersistentId(SecretHasher hasher, string spEntityId, Guid userId) =>
        Base64Url.EncodeToString(Convert.FromHexString(hasher.Verifier("saml-persistent", spEntityId + "|" + userId.ToString("D"))));

    private (string Format, string Value)? NameIdFor(SamlSpConfig sp, User user) => sp.NameIdFormat switch
    {
        SamlConstants.NameIdPersistent => (SamlConstants.NameIdPersistent, PersistentId(hasher, sp.EntityId, user.Id)),
        SamlConstants.NameIdEmail => string.IsNullOrWhiteSpace(user.Email) || !user.EmailVerified ? null : (SamlConstants.NameIdEmail, user.Email),
        SamlConstants.NameIdUnspecified => (SamlConstants.NameIdUnspecified, user.Id.ToString("D")),
        _ => null,
    };

    private static bool AuthnContextSatisfied(SamlPendingRequest request, string classRef)
    {
        if (request.RequestedAuthnContexts.Length == 0) return true;
        return (request.AuthnContextComparison ?? "exact") switch
        {
            "exact" or "minimum" => request.RequestedAuthnContexts.Contains(classRef, StringComparer.Ordinal)
                                    || request.RequestedAuthnContexts.Contains(SamlConstants.AcUnspecified, StringComparer.Ordinal),
            _ => false,
        };
    }

    private static bool NeedsRbac(SamlSpConfig sp) => sp.IncludeRoles || sp.AttributeRelease.Any(r => r.Claim is "roles" or "permissions");

    /// <summary>Minimum disclosure: only allowlisted rules produce attributes; empty values are omitted (SA-12, RB-05).</summary>
    private static List<(string Name, IReadOnlyList<string> Values)> ReleaseAttributes(SamlSpConfig sp, User user, EffectiveAccess access)
    {
        var result = new List<(string, IReadOnlyList<string>)>();
        foreach (var rule in sp.AttributeRelease)
        {
            IReadOnlyList<string> values = rule.Claim switch
            {
                "email" => One(user.EmailVerified ? user.Email : null),
                "name" => One(user.DisplayName),
                "given_name" => One(user.GivenName),
                "family_name" => One(user.FamilyName),
                "username" => One(user.Username),
                "sub" => [user.Id.ToString("D")],
                "roles" => access.Roles,
                "permissions" => access.Permissions,
                _ => [],
            };
            if (values.Count > 0) result.Add((rule.Name, values));
        }
        if (sp.IncludeRoles && !sp.AttributeRelease.Any(r => r.Claim == "roles") && access.Roles.Count > 0
            && !result.Any(r => r.Item1 == "roles"))
            result.Add(("roles", access.Roles));
        return result;

        static IReadOnlyList<string> One(string? v) => string.IsNullOrWhiteSpace(v) ? [] : [v];
    }
}
