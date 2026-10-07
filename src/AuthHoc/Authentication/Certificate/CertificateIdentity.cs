using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace AuthHoc.Authentication;

/// <summary>
/// What a request proved about its client: a full certificate (subject + thumbprints) or, on the
/// subject-assertion path, the subject DN alone. <see cref="Subject"/> is normalized through
/// <see cref="X500DistinguishedName"/> so both paths produce the same string for the same DN.
/// </summary>
/// <param name="Email">
/// The address the issuing CA attested: a SAN <c>rfc822Name</c>, else the subject's <c>emailAddress</c>. Trusted only
/// as far as the certificate is — which is what lets <see cref="CertificateOptions.AutoRegisterEmailDomains"/> rely on it.
/// </param>
public sealed record CertificateIdentity(string Subject, string? CommonName, string? ThumbprintSha1, string? ThumbprintSha256, string? Email = null)
{
    private const string CommonNameOid = "2.5.4.3";
    private const string EmailAddressOid = "1.2.840.113549.1.9.1";
    private const string SubjectAltNameOid = "2.5.29.17";

    public bool HasCertificate => ThumbprintSha256 is not null;

    /// <summary>Username for a newly created account: the CN, or the whole subject when there is none.</summary>
    public string PreferredUsername => string.IsNullOrWhiteSpace(CommonName) ? Subject : CommonName;

    public static CertificateIdentity FromCertificate(X509Certificate2 certificate) => new(
        certificate.SubjectName.Name,
        CommonNameOf(certificate.SubjectName),
        certificate.GetCertHashString(HashAlgorithmName.SHA1),
        certificate.GetCertHashString(HashAlgorithmName.SHA256),
        SanEmailOf(certificate) ?? EmailOf(certificate.SubjectName));

    /// <summary>Parses an RFC 2253 DN (<c>CN=alice,O=Example</c>) or OpenSSL's legacy slash form (<c>/O=Example/CN=alice</c>).</summary>
    /// <exception cref="CryptographicException">When the DN cannot be parsed.</exception>
    public static CertificateIdentity FromSubject(string distinguishedName)
    {
        var text = distinguishedName.Trim();
        if (text.StartsWith('/'))
            text = string.Join(", ", text.Split('/', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).Reverse());

        // Round-trip through DER: the string constructor keeps the input verbatim, decoding canonicalizes it.
        var name = new X500DistinguishedName(new X500DistinguishedName(text).RawData);
        return new CertificateIdentity(name.Name, CommonNameOf(name), null, null, EmailOf(name));
    }

    private static string? CommonNameOf(X500DistinguishedName name) => LastValueOf(name, CommonNameOid);

    private static string? EmailOf(X500DistinguishedName name) => LastValueOf(name, EmailAddressOid);

    private static string? LastValueOf(X500DistinguishedName name, string oid)
    {
        string? value = null;
        foreach (var rdn in name.EnumerateRelativeDistinguishedNames())
        {
            if (!rdn.HasMultipleElements && rdn.GetSingleElementType().Value == oid)
                value = rdn.GetSingleElementValue();
        }
        return value;
    }

    /// <summary>The first <c>rfc822Name</c> in the subject-alternative-name extension (RFC 5280 §4.2.1.6).</summary>
    private static string? SanEmailOf(X509Certificate2 certificate)
    {
        if (certificate.Extensions[SubjectAltNameOid] is not { } extension)
            return null;

        try
        {
            var names = new AsnReader(extension.RawData, AsnEncodingRules.DER).ReadSequence();
            var rfc822Name = new Asn1Tag(TagClass.ContextSpecific, 1);
            while (names.HasData)
            {
                if (names.PeekTag() == rfc822Name)
                    return names.ReadCharacterString(UniversalTagNumber.IA5String, rfc822Name);
                names.ReadEncodedValue();
            }
        }
        catch (AsnContentException)
        {
            // A malformed extension yields no address rather than failing an otherwise valid certificate.
        }

        return null;
    }
}
