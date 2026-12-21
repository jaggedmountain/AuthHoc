using AuthHoc.Oidc.Token;
using NSubstitute;

namespace AuthHoc.Tests.Oidc.Grants;

/// <summary>
/// Two requests redeeming the same code or refresh token at once. Each read sees the grant unconsumed; the database
/// (ConsumedAt as a concurrency token) must let exactly one of them save.
/// </summary>
public class ConcurrentRedemptionTests : IDisposable
{
    private readonly GrantsHarness _h = new();
    private readonly Client _client;

    public ConcurrentRedemptionTests()
    {
        _client = _h.AddClient(Builders.AClient().Build());
        _h.AddResource(Builders.AResource().Build());
    }

    public void Dispose() => _h.Dispose();

    /// <summary>
    /// The competing request wins inside our window: token minting runs after the handler has read the grant and
    /// before it saves, so consuming the grant from a second context there is exactly the losing interleaving.
    /// </summary>
    private void RaceAgainstAnotherRedemption(string grantId)
    {
        _h.Issuer.IssueAccessTokenAsync(Arg.Any<TokenDescriptor>(), Arg.Any<CancellationToken>()).Returns(_ =>
        {
            using var other = DbContextFactory.Create(_h.DbName);
            other.Grants.Single(g => g.Id == grantId).ConsumedAt = _h.Now;
            other.SaveChanges();
            return "access";
        });
    }

    [Fact]
    public async Task The_losing_code_redemption_fails_and_revokes_the_chain()
    {
        var (grant, code) = _h.AddCode(_client);
        RaceAgainstAnotherRedemption(grant.Id);

        var act = () => _h.CodeHandler.HandleAsync(_client,
            new TokenRequest { GrantType = "authorization_code", Code = code, CodeVerifier = GrantsHarness.Verifier, RedirectUri = "https://client.example/cb" },
            GrantsHarness.IssuerUrl, default);

        (await act.Should().ThrowAsync<TokenError>()).Which.Error.Should().Be("invalid_grant");
        using var check = DbContextFactory.Create(_h.DbName);
        check.Grants.Single(g => g.Id == grant.Id).RevokedAt.Should().Be(_h.Now, "the winner's tokens hang off the root");
        check.Grants.Where(g => g.Kind == GrantKind.Refresh).Should().OnlyContain(g => g.RevokedAt != null);
    }

    [Fact]
    public async Task The_losing_refresh_redemption_fails_and_revokes_the_chain()
    {
        var (grant, token) = _h.AddRefresh(_client);
        RaceAgainstAnotherRedemption(grant.Id);

        var act = () => _h.RefreshHandler.HandleAsync(_client,
            new TokenRequest { GrantType = "refresh_token", RefreshToken = token }, GrantsHarness.IssuerUrl, default);

        (await act.Should().ThrowAsync<TokenError>()).Which.Error.Should().Be("invalid_grant");
        using var check = DbContextFactory.Create(_h.DbName);
        check.Grants.Where(g => g.ChainId == grant.ChainId).Should().OnlyContain(g => g.RevokedAt != null);
    }
}
