using System.Security.Cryptography;
using System.Text.Json;
using AuthHoc.Oidc.Keys;

namespace AuthHoc.Tests.Oidc.Keys;

public class PublicJwkTests
{
    [Fact]
    public void Serializes_with_the_exact_jwks_member_names()
    {
        using var rsa = RSA.Create(2048);
        var jwk = PublicJwk.FromRsa(rsa, "kid-1");

        using var doc = JsonDocument.Parse(jwk.ToJson());
        doc.RootElement.EnumerateObject().Select(p => p.Name).Should().Equal("kty", "use", "kid", "alg", "n", "e");
        doc.RootElement.GetProperty("kty").GetString().Should().Be("RSA");
        doc.RootElement.GetProperty("use").GetString().Should().Be("sig");
        doc.RootElement.GetProperty("alg").GetString().Should().Be("RS256");
        doc.RootElement.GetProperty("e").GetString().Should().Be("AQAB");
    }

    [Fact]
    public void Round_trips_through_json_and_JsonWebKey()
    {
        using var rsa = RSA.Create(2048);
        var jwk = PublicJwk.FromRsa(rsa, "kid-1");

        PublicJwk.Parse(jwk.ToJson()).Should().Be(jwk);
        PublicJwk.FromJsonWebKey(jwk.ToJsonWebKey()).Should().Be(jwk);
    }

    [Fact]
    public void Thumbprint_is_deterministic_per_key_and_distinct_between_keys()
    {
        using var a = RSA.Create(2048);
        using var b = RSA.Create(2048);

        PublicJwk.Thumbprint(a).Should().Be(PublicJwk.Thumbprint(a)).And.HaveLength(43);
        PublicJwk.Thumbprint(a).Should().NotBe(PublicJwk.Thumbprint(b));
    }

    [Fact]
    public void Thumbprint_matches_rfc7638_computation_by_IdentityModel()
    {
        using var rsa = RSA.Create(2048);
        var expected = AuthHoc.Oidc.Extensions.StringHashing.Base64Url(PublicJwk.FromRsa(rsa, "k").ToJsonWebKey().ComputeJwkThumbprint());

        PublicJwk.Thumbprint(rsa).Should().Be(expected);
    }
}
