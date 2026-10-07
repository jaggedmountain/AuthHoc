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

    [Fact]
    public void Email_comes_from_the_subject_alternative_name()
    {
        using var cert = TestCertificates.NewLeaf("bob", sanEmail: "bob@example.com");

        CertificateIdentity.FromCertificate(cert).Email.Should().Be("bob@example.com");
    }

    [Fact]
    public void Email_falls_back_to_the_subject_email_address()
    {
        using var cert = TestCertificates.NewLeaf("bob", subjectEmail: "bob@example.org");

        CertificateIdentity.FromCertificate(cert).Email.Should().Be("bob@example.org");
    }

    [Fact]
    public void The_subject_alternative_name_wins_over_the_subject()
    {
        using var cert = TestCertificates.NewLeaf("bob", sanEmail: "bob@san.example", subjectEmail: "bob@subject.example");

        CertificateIdentity.FromCertificate(cert).Email.Should().Be("bob@san.example");
    }

    [Fact]
    public void A_certificate_without_an_email_has_none() =>
        CertificateIdentity.FromCertificate(TestCertificates.Leaf).Email.Should().BeNull();

    [Fact]
    public void A_subject_assertion_carries_its_email_address() =>
        CertificateIdentity.FromSubject("E=carol@example.com, CN=carol, O=Example").Email.Should().Be("carol@example.com");
}
