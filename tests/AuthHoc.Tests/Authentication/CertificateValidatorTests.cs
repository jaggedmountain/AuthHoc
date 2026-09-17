using System.Security.Cryptography.X509Certificates;
using AuthHoc.Authentication;

namespace AuthHoc.Tests.Authentication;

public class CertificateValidatorTests
{
    private static CertificateValidator Validator(DateTimeOffset? now = null, params X509Certificate2[] anchors) =>
        new(new TrustStore([.. anchors]), new CertificateOptions(), FakeTime.At(now));

    [Fact]
    public void Leaf_issued_by_a_trusted_ca_is_valid()
    {
        var result = Validator(null, TestCertificates.Ca).Validate(TestCertificates.Leaf);

        result.Should().Be(CertificateValidationResult.Valid);
    }

    [Fact]
    public void Leaf_issued_by_an_unrelated_ca_is_rejected()
    {
        using var leaf = TestCertificates.NewLeaf("mallory", TestCertificates.OtherCa);

        var result = Validator(null, TestCertificates.Ca).Validate(leaf);

        result.IsValid.Should().BeFalse();
        result.Failure.Should().NotBeNullOrEmpty();
    }

    [Fact]
    public void Trusted_ca_itself_is_not_a_client_certificate_chain_for_another_root()
    {
        var result = Validator(null, TestCertificates.OtherCa).Validate(TestCertificates.Ca);

        result.IsValid.Should().BeFalse();
    }

    [Fact]
    public void Expired_leaf_is_rejected_at_the_providers_time()
    {
        var afterExpiry = TestCertificates.LeafNotAfter.AddDays(1);

        var result = Validator(afterExpiry, TestCertificates.Ca).Validate(TestCertificates.Leaf);

        result.IsValid.Should().BeFalse();
        result.Failure.Should().ContainEquivalentOf("expired");
    }

    [Fact]
    public void Leaf_not_yet_valid_is_rejected()
    {
        var beforeIssue = TestCertificates.LeafNotBefore.AddDays(-1);

        var result = Validator(beforeIssue, TestCertificates.Ca).Validate(TestCertificates.Leaf);

        result.IsValid.Should().BeFalse();
    }

    [Fact]
    public void Verification_time_comes_from_the_time_provider_not_the_clock()
    {
        // A leaf that was only ever valid for ten days in January 2025: long expired by the wall clock.
        var issued = TestCertificates.CaNotBefore.AddDays(1);
        using var shortLived = TestCertificates.NewLeaf("short-lived", notBefore: issued, notAfter: issued.AddDays(10));

        Validator(issued.AddDays(5), TestCertificates.Ca).Validate(shortLived).IsValid.Should().BeTrue();
        Validator(FakeTime.Epoch, TestCertificates.Ca).Validate(shortLived).IsValid.Should().BeFalse();
    }

    [Fact]
    public void Empty_trust_store_rejects_everything()
    {
        var result = Validator().Validate(TestCertificates.Leaf);

        result.IsValid.Should().BeFalse();
        result.Failure.Should().Contain("no trust anchors");
    }
}
