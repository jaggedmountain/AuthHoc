using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace AuthHoc.Authentication;

/// <summary>
/// What a request proved about its client: a full certificate (subject + thumbprints) or, on the
/// subject-assertion path, the subject DN alone. <see cref="Subject"/> is normalized through
/// <see cref="X500DistinguishedName"/> so both paths produce the same string for the same DN.
/// </summary>
public sealed record CertificateIdentity(string Subject, string? CommonName, string? ThumbprintSha1, string? ThumbprintSha256)
{
    private const string CommonNameOid = "2.5.4.3";

    public bool HasCertificate => ThumbprintSha256 is not null;

    /// <summary>Username for a newly created account: the CN, or the whole subject when there is none.</summary>
    public string PreferredUsername => string.IsNullOrWhiteSpace(CommonName) ? Subject : CommonName;

    public static CertificateIdentity FromCertificate(X509Certificate2 certificate) => new(
        certificate.SubjectName.Name,
        CommonNameOf(certificate.SubjectName),
        certificate.GetCertHashString(HashAlgorithmName.SHA1),
        certificate.GetCertHashString(HashAlgorithmName.SHA256));

    /// <summary>Parses an RFC 2253 DN (<c>CN=alice,O=Example</c>) or OpenSSL's legacy slash form (<c>/O=Example/CN=alice</c>).</summary>
    /// <exception cref="CryptographicException">When the DN cannot be parsed.</exception>
    public static CertificateIdentity FromSubject(string distinguishedName)
    {
        var text = distinguishedName.Trim();
        if (text.StartsWith('/'))
            text = string.Join(", ", text.Split('/', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).Reverse());

        // Round-trip through DER: the string constructor keeps the input verbatim, decoding canonicalizes it.
        var name = new X500DistinguishedName(new X500DistinguishedName(text).RawData);
        return new CertificateIdentity(name.Name, CommonNameOf(name), null, null);
    }

    private static string? CommonNameOf(X500DistinguishedName name)
    {
        string? commonName = null;
        foreach (var rdn in name.EnumerateRelativeDistinguishedNames())
        {
            if (!rdn.HasMultipleElements && rdn.GetSingleElementType().Value == CommonNameOid)
                commonName = rdn.GetSingleElementValue();
        }
        return commonName;
    }
}
