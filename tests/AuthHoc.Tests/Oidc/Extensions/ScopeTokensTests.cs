using AuthHoc.Oidc.Extensions;

namespace AuthHoc.Tests.Oidc.Extensions;

public class ScopeTokensTests
{
    [Fact]
    public void Tokens_splits_and_trims() =>
        "  openid   profile ".Tokens().Should().Equal("openid", "profile");

    [Fact]
    public void Tokens_of_null_is_empty() =>
        ((string?)null).Tokens().Should().BeEmpty();

    [Theory]
    [InlineData("openid profile", "openid", true)]
    [InlineData("openid profile", "email", false)]
    [InlineData("openid profile", "open", false)]
    public void HasToken_is_exact_match(string s, string token, bool expected) =>
        s.HasToken(token).Should().Be(expected);

    [Theory]
    [InlineData("openid", "openid profile", true)]
    [InlineData("", "openid", true)]
    [InlineData("openid email", "openid profile", false)]
    public void IsSubsetOf(string requested, string allowed, bool expected) =>
        requested.IsSubsetOf(allowed).Should().Be(expected);

    [Fact]
    public void Intersect_preserves_left_order_and_dedupes() =>
        "a b c b".Intersect("c b z").Should().Be("b c");

    [Fact]
    public void Join_dedupes() =>
        ScopeTokens.Join(["a", "b", "a"]).Should().Be("a b");
}
