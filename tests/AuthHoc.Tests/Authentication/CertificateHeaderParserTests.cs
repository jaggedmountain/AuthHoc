using AuthHoc.Authentication;

namespace AuthHoc.Tests.Authentication;

public class CertificateHeaderParserTests
{
    [Fact]
    public void Parses_pem()
    {
        CertificateHeaderParser.TryParse(TestCertificates.Pem(TestCertificates.Leaf), out var cert).Should().BeTrue();

        cert!.Thumbprint.Should().Be(TestCertificates.Leaf.Thumbprint);
    }

    [Fact]
    public void Parses_url_encoded_pem_as_nginx_sends_it()
    {
        var header = TestCertificates.UrlEncodedPem(TestCertificates.Leaf);
        header.Should().StartWith("-----BEGIN%20CERTIFICATE-----%0A");

        CertificateHeaderParser.TryParse(header, out var cert).Should().BeTrue();

        cert!.Thumbprint.Should().Be(TestCertificates.Leaf.Thumbprint);
    }

    [Fact]
    public void Parses_base64_der()
    {
        CertificateHeaderParser.TryParse(TestCertificates.Base64Der(TestCertificates.Leaf), out var cert).Should().BeTrue();

        cert!.Thumbprint.Should().Be(TestCertificates.Leaf.Thumbprint);
    }

    [Fact]
    public void Parses_pem_with_newlines_replaced_by_spaces()
    {
        var header = TestCertificates.Pem(TestCertificates.Leaf).Replace('\n', ' ');

        CertificateHeaderParser.TryParse(header, out var cert).Should().BeTrue();

        cert!.Thumbprint.Should().Be(TestCertificates.Leaf.Thumbprint);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData("not a certificate")]
    [InlineData("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----")]
    [InlineData("QUJD")]
    public void Rejects_garbage(string? header)
    {
        CertificateHeaderParser.TryParse(header, out var cert).Should().BeFalse();

        cert.Should().BeNull();
    }
}
