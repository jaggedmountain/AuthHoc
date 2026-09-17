using AuthHoc.Oidc.Extensions;

namespace AuthHoc.Tests.Oidc.Extensions;

public class StringHashingTests
{
    [Fact]
    public void Sha256Hex_is_lowercase_hex_of_utf8() =>
        "abc".Sha256Hex().Should().Be("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");

    [Fact]
    public void Sha256Base64Url_matches_rfc7636_appendix_b_example() =>
        // RFC 7636 §B: verifier "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk" → this challenge
        "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk".Sha256Base64Url()
            .Should().Be("E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM");

    [Fact]
    public void RandomHandle_is_url_safe_and_unique()
    {
        var a = StringHashing.RandomHandle();
        var b = StringHashing.RandomHandle();
        a.Should().NotBe(b);
        a.Should().MatchRegex("^[A-Za-z0-9_-]+$");
        a.Length.Should().Be(43); // 32 bytes base64url without padding
    }

    [Theory]
    [InlineData("secret", "secret", true)]
    [InlineData("secret", "secre7", false)]
    [InlineData("secret", "secret!", false)]
    public void FixedTimeEquals_compares_content(string a, string b, bool expected) =>
        StringHashing.FixedTimeEquals(a, b).Should().Be(expected);
}
