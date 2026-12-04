using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Security.Cryptography.Xml;
using System.Xml;

namespace AbsoluteSinere.Protocols.Saml;

public static class SamlConstants
{
    public const string Protocol = "urn:oasis:names:tc:SAML:2.0:protocol";
    public const string Assertion = "urn:oasis:names:tc:SAML:2.0:assertion";
    public const string Metadata = "urn:oasis:names:tc:SAML:2.0:metadata";
    public const string MdUi = "urn:oasis:names:tc:SAML:metadata:ui";
    public const string DSig = SignedXml.XmlDsigNamespaceUrl;
    public const string Xsi = "http://www.w3.org/2001/XMLSchema-instance";
    public const string Xs = "http://www.w3.org/2001/XMLSchema";
    public const string HttpRedirect = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect";
    public const string HttpPost = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST";

    public const string NameIdPersistent = "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent";
    public const string NameIdEmail = "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress";
    public const string NameIdUnspecified = "urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified";
    public const string NameIdEntity = "urn:oasis:names:tc:SAML:2.0:nameid-format:entity";
    public static readonly string[] SupportedNameIdFormats = [NameIdPersistent, NameIdEmail, NameIdUnspecified];

    public const string CmBearer = "urn:oasis:names:tc:SAML:2.0:cm:bearer";
    public const string AcPasswordProtectedTransport = "urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport";
    public const string AcUnspecified = "urn:oasis:names:tc:SAML:2.0:ac:classes:unspecified";
    public const string AttrNameFormatUri = "urn:oasis:names:tc:SAML:2.0:attrname-format:uri";
    public const string AttrNameFormatBasic = "urn:oasis:names:tc:SAML:2.0:attrname-format:basic";

    /// <summary>Redirect-binding signature algorithm allowlist (SA-09). SHA-1 is rejected.</summary>
    public const string SigRsaSha256 = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256";
    public const string SigRsaSha512 = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha512";

    public const string StatusSuccess = "urn:oasis:names:tc:SAML:2.0:status:Success";
    public const string StatusRequester = "urn:oasis:names:tc:SAML:2.0:status:Requester";
    public const string StatusResponder = "urn:oasis:names:tc:SAML:2.0:status:Responder";
    public const string StatusNoPassive = "urn:oasis:names:tc:SAML:2.0:status:NoPassive";
    public const string StatusInvalidNameIdPolicy = "urn:oasis:names:tc:SAML:2.0:status:InvalidNameIDPolicy";
    public const string StatusNoAuthnContext = "urn:oasis:names:tc:SAML:2.0:status:NoAuthnContext";
    public const string StatusRequestUnsupported = "urn:oasis:names:tc:SAML:2.0:status:RequestUnsupported";
    public const string StatusAuthnFailed = "urn:oasis:names:tc:SAML:2.0:status:AuthnFailed";
}

/// <summary>Raised for any XML that fails the hardened parsing profile (SW-01/SW-03).</summary>
public sealed class SamlXmlException(string reason) : Exception(reason);

/// <summary>Hardened XML parsing and XML-DSig signing built on System.Xml / System.Security.Cryptography.Xml.</summary>
public static class SamlXml
{
    public const int MaxDepth = 32;

    /// <summary>
    /// Parses untrusted XML: DTDs prohibited, no resolver (no XXE / external fetches), bounded size and depth,
    /// duplicate ID attributes rejected. When <paramref name="strict"/> is set, comments and processing
    /// instructions are rejected too (protocol messages; avoids comment-truncation tricks).
    /// </summary>
    public static XmlDocument LoadSecure(byte[] xml, int maxChars, bool strict)
    {
        var settings = new XmlReaderSettings
        {
            DtdProcessing = DtdProcessing.Prohibit,
            XmlResolver = null,
            MaxCharactersInDocument = maxChars,
            // 0 would mean "unlimited"; with DTDs prohibited no entities can be declared, so keep a small hard cap.
            MaxCharactersFromEntities = 1024,
            CloseInput = true,
        };
        try
        {
            // Pass 1: structural limits on a forward-only reader (cheap, no DOM yet).
            using (var reader = XmlReader.Create(new MemoryStream(xml, writable: false), settings))
            {
                while (reader.Read())
                {
                    if (reader.Depth > MaxDepth) throw new SamlXmlException("xml_too_deep");
                    if (strict && reader.NodeType is XmlNodeType.Comment or XmlNodeType.ProcessingInstruction)
                        throw new SamlXmlException("xml_unexpected_node");
                }
            }

            var doc = new XmlDocument { XmlResolver = null, PreserveWhitespace = true };
            using (var reader = XmlReader.Create(new MemoryStream(xml, writable: false), settings))
                doc.Load(reader);
            EnsureUniqueIds(doc);
            return doc;
        }
        catch (XmlException)
        {
            throw new SamlXmlException("xml_malformed");
        }
    }

    /// <summary>Rejects documents in which any ID-typed attribute value (ID/Id/id/xml:id) occurs twice (signature-wrapping defence).</summary>
    public static void EnsureUniqueIds(XmlDocument doc)
    {
        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (XmlElement e in doc.GetElementsByTagName("*"))
        {
            foreach (XmlAttribute a in e.Attributes)
            {
                var isId = (a.NamespaceURI.Length == 0 && a.LocalName is "ID" or "Id" or "id")
                           || (a.NamespaceURI == "http://www.w3.org/XML/1998/namespace" && a.LocalName == "id");
                if (isId && !seen.Add(a.Value)) throw new SamlXmlException("duplicate_id");
            }
        }
    }

    public static IEnumerable<XmlElement> Children(XmlElement parent, string ns, string localName) =>
        parent.ChildNodes.OfType<XmlElement>().Where(e => e.LocalName == localName && e.NamespaceURI == ns);

    /// <summary>Returns the single child element or null; throws when it occurs more than once.</summary>
    public static XmlElement? SingleChild(XmlElement parent, string ns, string localName)
    {
        XmlElement? found = null;
        foreach (var e in Children(parent, ns, localName))
        {
            if (found is not null) throw new SamlXmlException("duplicate_" + localName);
            found = e;
        }
        return found;
    }

    /// <summary>Text content of a simple element; rejects mixed/element content.</summary>
    public static string Text(XmlElement e)
    {
        var sb = new System.Text.StringBuilder();
        foreach (XmlNode n in e.ChildNodes)
        {
            if (n.NodeType is XmlNodeType.Text or XmlNodeType.Whitespace or XmlNodeType.SignificantWhitespace or XmlNodeType.CDATA) sb.Append(n.Value);
            else if (n.NodeType != XmlNodeType.Comment) throw new SamlXmlException("unexpected_content");
        }
        return sb.ToString().Trim();
    }

    public static string? Attr(XmlElement e, string name) => e.HasAttribute(name) ? e.GetAttribute(name) : null;

    public static bool? Bool(XmlElement e, string name) => Attr(e, name)?.Trim() switch
    {
        null => null,
        "true" or "1" => true,
        "false" or "0" => false,
        _ => throw new SamlXmlException("invalid_boolean_" + name),
    };

    public static string Instant(DateTimeOffset t) => t.UtcDateTime.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", System.Globalization.CultureInfo.InvariantCulture);

    public static string NewId() => "_" + Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(16));

    /// <summary>
    /// Enveloped XML-DSig (exc-c14n, RSA-SHA256, SHA-256 digest) over <paramref name="target"/> referenced by its ID,
    /// inserted immediately after the target's saml:Issuer child as required by the SAML schema.
    /// </summary>
    public static void SignEnveloped(XmlDocument doc, XmlElement target, X509Certificate2 cert)
    {
        var id = target.GetAttribute("ID");
        if (string.IsNullOrEmpty(id)) throw new InvalidOperationException("Element to sign has no ID.");
        using var key = cert.GetRSAPrivateKey() ?? throw new InvalidOperationException("SAML signing certificate has no RSA private key.");

        var signed = new SignedXml(doc) { SigningKey = key };
        signed.SignedInfo!.CanonicalizationMethod = SignedXml.XmlDsigExcC14NTransformUrl;
        signed.SignedInfo.SignatureMethod = SignedXml.XmlDsigRSASHA256Url;
        var reference = new Reference("#" + id) { DigestMethod = SignedXml.XmlDsigSHA256Url };
        reference.AddTransform(new XmlDsigEnvelopedSignatureTransform());
        reference.AddTransform(new XmlDsigExcC14NTransform());
        signed.AddReference(reference);
        var keyInfo = new KeyInfo();
        keyInfo.AddClause(new KeyInfoX509Data(cert));
        signed.KeyInfo = keyInfo;
        signed.ComputeSignature();

        var signature = (XmlElement)doc.ImportNode(signed.GetXml(), deep: true);
        var issuer = target.ChildNodes.OfType<XmlElement>().FirstOrDefault(e => e.LocalName == "Issuer" && e.NamespaceURI == SamlConstants.Assertion);
        if (issuer is null) target.PrependChild(signature);
        else target.InsertAfter(signature, issuer);
    }
}
