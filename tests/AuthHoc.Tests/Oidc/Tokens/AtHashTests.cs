using System.Security.Cryptography;
using System.Text;
using AuthHoc.Oidc.Tokens;

namespace AuthHoc.Tests.Oidc.Tokens;

public class AtHashTests
{
    [Fact]
    public void Matches_the_oidc_core_example_vector() =>
        AtHash.Compute("jHkWEdUXMU1BwAsC4vtUsZwnNvTIxEl0z9K3vx5KF0Y").Should().Be("77QmUPtjPfzWtF2AnpK9RQ");

    [Fact]
    public void Is_base64url_of_the_left_128_bits_of_sha256()
    {
        const string token = "eyJhbGciOiJSUzI1NiJ9.payload.signature";
        var expected = Convert.ToBase64String(SHA256.HashData(Encoding.ASCII.GetBytes(token))[..16]).TrimEnd('=').Replace('+', '-').Replace('/', '_');

        AtHash.Compute(token).Should().Be(expected).And.HaveLength(22);
    }
}
