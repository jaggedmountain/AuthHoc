using System.Security.Cryptography;
using AuthHoc.Authentication;

namespace AuthHoc.Tests.Authentication;

public class CertificateIdentityTests
{
    [Fact]
    public void From_certificate_captures_subject_cn_and_both_thumbprints()
    {
        var identity = CertificateIdentity.FromCertificate(TestCertificates.Leaf);

        identity.Subject.Should().Be(TestCertificates.Leaf.Subject);
        identity.CommonName.Should().Be("alice");
        identity.PreferredUsername.Should().Be("alice");
        identity.HasCertificate.Should().BeTrue();
        identity.ThumbprintSha1.Should().Be(TestCertificates.Leaf.Thumbprint);
        identity.ThumbprintSha256.Should().Be(TestCertificates.Leaf.GetCertHashString(HashAlgorithmName.SHA256));
    }

    [Theory]
    [InlineData("CN=alice,O=Example")]
    [InlineData("CN=alice, O=Example")]
    [InlineData("/O=Example/CN=alice")]
    public void From_subject_normalizes_to_the_certificates_subject_string(string header)
    {
        var identity = CertificateIdentity.FromSubject(header);

        identity.Subject.Should().Be(TestCertificates.Leaf.Subject);
        identity.CommonName.Should().Be("alice");
        identity.HasCertificate.Should().BeFalse();
        identity.ThumbprintSha1.Should().BeNull();
    }

    [Fact]
    public void Without_a_cn_the_whole_subject_is_the_preferred_username()
    {
        var identity = CertificateIdentity.FromSubject("O=Example, OU=Robots");

        identity.CommonName.Should().BeNull();
        identity.PreferredUsername.Should().Be(identity.Subject);
    }

    [Fact]
    public void Garbage_subject_throws()
    {
        var act = () => CertificateIdentity.FromSubject("not a dn at all");

        act.Should().Throw<CryptographicException>();
    }
}
