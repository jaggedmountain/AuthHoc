using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace AuthHoc.Tests.Authentication;

/// <summary>
/// Test CA and leaves generated in-process (no fixtures on disk). Validity brackets <see cref="FakeTime.Epoch"/> (2026-01-01).
/// </summary>
public static class TestCertificates
{
    public static readonly DateTimeOffset CaNotBefore = new(2025, 1, 1, 0, 0, 0, TimeSpan.Zero);
    public static readonly DateTimeOffset CaNotAfter = new(2036, 1, 1, 0, 0, 0, TimeSpan.Zero);
    public static readonly DateTimeOffset LeafNotBefore = new(2025, 12, 1, 0, 0, 0, TimeSpan.Zero);
    public static readonly DateTimeOffset LeafNotAfter = new(2027, 1, 1, 0, 0, 0, TimeSpan.Zero);

    private static readonly Lazy<X509Certificate2> LazyCa = new(() => CreateCa("CN=AuthHoc Test CA, O=AuthHoc"));
    private static readonly Lazy<X509Certificate2> LazyOtherCa = new(() => CreateCa("CN=Unrelated CA, O=Elsewhere"));
    private static readonly Lazy<X509Certificate2> LazyLeaf = new(() => NewLeaf("alice", Ca));

    public static X509Certificate2 Ca => LazyCa.Value;
    public static X509Certificate2 OtherCa => LazyOtherCa.Value;

    /// <summary>Leaf <c>CN=alice, O=Example</c> issued by <see cref="Ca"/>, valid at <see cref="FakeTime.Epoch"/>.</summary>
    public static X509Certificate2 Leaf => LazyLeaf.Value;

    public static X509Certificate2 NewLeaf(string commonName, X509Certificate2? issuer = null,
        DateTimeOffset? notBefore = null, DateTimeOffset? notAfter = null, string? sanEmail = null, string? subjectEmail = null)
    {
        using var key = RSA.Create(2048);
        var subject = subjectEmail is null ? $"CN={commonName}, O=Example" : $"E={subjectEmail}, CN={commonName}, O=Example";
        var request = new CertificateRequest(subject, key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        if (sanEmail is not null)
        {
            var san = new SubjectAlternativeNameBuilder();
            san.AddDnsName("client.example");   // a non-email entry first, so the parser has to skip it
            san.AddEmailAddress(sanEmail);
            request.CertificateExtensions.Add(san.Build());
        }
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([new Oid("1.3.6.1.5.5.7.3.2")], false));
        request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(request.PublicKey, false));

        var ca = issuer ?? Ca;
        request.CertificateExtensions.Add(X509AuthorityKeyIdentifierExtension.CreateFromCertificate(ca, true, false));

        var serial = RandomNumberGenerator.GetBytes(16);
        serial[0] &= 0x7F;
        return request.Create(ca, notBefore ?? LeafNotBefore, notAfter ?? LeafNotAfter, serial);
    }

    public static string Pem(X509Certificate2 cert) => cert.ExportCertificatePem();

    /// <summary>What nginx's <c>$ssl_client_escaped_cert</c> produces.</summary>
    public static string UrlEncodedPem(X509Certificate2 cert) => Uri.EscapeDataString(Pem(cert));

    public static string Base64Der(X509Certificate2 cert) => Convert.ToBase64String(cert.RawData);

    public static string WriteTrustStoreFile(params X509Certificate2[] anchors)
    {
        var path = Path.Combine(Path.GetTempPath(), $"authhoc-trust-{Guid.NewGuid():n}.pem");
        File.WriteAllText(path, string.Join('\n', anchors.Select(Pem)));
        return path;
    }

    private static X509Certificate2 CreateCa(string subject)
    {
        using var key = RSA.Create(2048);
        var request = new CertificateRequest(subject, key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
        request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(request.PublicKey, false));
        return request.CreateSelfSigned(CaNotBefore, CaNotAfter);
    }
}
