using AuthHoc.Oidc.Authorize;

namespace AuthHoc.Tests.Oidc.Authorize;

public class PkceTests
{
    // RFC 7636 Appendix B
    private const string Verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    private const string Challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

    [Fact]
    public void S256_verifier_matches_challenge() =>
        Pkce.Verify(Challenge, "S256", Verifier).Should().BeTrue();

    [Fact]
    public void Wrong_verifier_fails() =>
        Pkce.Verify(Challenge, "S256", Verifier[..^1] + "X").Should().BeFalse();

    [Fact]
    public void Plain_method_is_rejected_even_when_values_match() =>
        Pkce.Verify(Verifier, "plain", Verifier).Should().BeFalse();

    [Fact]
    public void Missing_method_is_rejected() =>
        Pkce.Verify(Challenge, null, Verifier).Should().BeFalse();

    [Fact]
    public void Missing_verifier_fails() =>
        Pkce.Verify(Challenge, "S256", null).Should().BeFalse();

    [Theory]
    [InlineData("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk", true)]
    [InlineData("abc", false)]
    [InlineData("", false)]
    [InlineData(null, false)]
    [InlineData("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjX!", false)]
    public void IsWellFormed_enforces_length_and_alphabet(string? value, bool expected) =>
        Pkce.IsWellFormed(value).Should().Be(expected);

    [Fact]
    public void IsWellFormed_rejects_more_than_128_characters() =>
        Pkce.IsWellFormed(new string('a', 129)).Should().BeFalse();
}
