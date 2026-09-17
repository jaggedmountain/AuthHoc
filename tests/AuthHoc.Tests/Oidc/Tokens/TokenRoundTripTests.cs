using AuthHoc.Oidc.Tokens;
using AuthHoc.Tests.Oidc.Keys;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;

namespace AuthHoc.Tests.Oidc.Tokens;

/// <summary>Tokens issued through the real ring validate against the ring's published JWKS, including across rotation.</summary>
public class TokenRoundTripTests
{
    private static TokenDescriptor Descriptor() =>
        new("https://auth.example", "alice", "spa", ["api"], "openid api.read", [], TimeSpan.FromHours(1), null, null, null);

    private static async Task<TokenValidationResult> ValidateAsync(string token, ISigningKeyRing ring, string[]? validTypes = null) =>
        await new JsonWebTokenHandler().ValidateTokenAsync(token, new TokenValidationParameters
        {
            ValidIssuer = "https://auth.example",
            ValidateAudience = false,
            IssuerSigningKeys = await ring.GetPublicKeysAsync(CancellationToken.None),
            ValidTypes = validTypes ?? ["at+jwt"],
            LifetimeValidator = (_, _, _, _) => true,
        });

    [Fact]
    public async Task Access_token_validates_against_the_published_keys()
    {
        using var h = new RingHarness();
        var issuer = new TokenIssuer(h.Ring, h.Time);

        var token = await issuer.IssueAccessTokenAsync(Descriptor(), CancellationToken.None);
        var result = await ValidateAsync(token, h.Ring);

        result.IsValid.Should().BeTrue(result.Exception?.ToString());
        result.ClaimsIdentity.FindFirst("sub")!.Value.Should().Be("alice");
        result.ClaimsIdentity.FindFirst("client_id")!.Value.Should().Be("spa");
    }

    [Fact]
    public async Task Id_token_validates_against_the_published_keys()
    {
        using var h = new RingHarness();
        var issuer = new TokenIssuer(h.Ring, h.Time);

        var token = await issuer.IssueIdTokenAsync(Descriptor(), null, CancellationToken.None);
        var result = await ValidateAsync(token, h.Ring, ["JWT"]);

        result.IsValid.Should().BeTrue(result.Exception?.ToString());
    }

    [Fact]
    public async Task Tokens_issued_before_rotation_still_validate_after_it()
    {
        using var h = new RingHarness();
        var issuer = new TokenIssuer(h.Ring, h.Time);
        var oldToken = await issuer.IssueAccessTokenAsync(Descriptor(), CancellationToken.None);

        h.Time.Advance(h.Lifetime);
        await h.Ring.RotateIfDueAsync(CancellationToken.None);
        var newToken = await issuer.IssueAccessTokenAsync(Descriptor(), CancellationToken.None);

        new JsonWebToken(newToken).Kid.Should().NotBe(new JsonWebToken(oldToken).Kid);
        (await ValidateAsync(oldToken, h.Ring)).IsValid.Should().BeTrue("the retired key is still published during grace");
        (await ValidateAsync(newToken, h.Ring)).IsValid.Should().BeTrue();
    }

    [Fact]
    public async Task Token_from_a_foreign_key_is_rejected()
    {
        using var ours = new RingHarness();
        using var theirs = new RingHarness();
        var token = await new TokenIssuer(theirs.Ring, theirs.Time).IssueAccessTokenAsync(Descriptor(), CancellationToken.None);
        await ours.Ring.GetCurrentAsync(CancellationToken.None);

        var result = await ValidateAsync(token, ours.Ring);

        result.IsValid.Should().BeFalse();
    }
}
