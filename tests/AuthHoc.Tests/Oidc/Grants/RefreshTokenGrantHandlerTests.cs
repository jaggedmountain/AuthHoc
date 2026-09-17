using AuthHoc.Oidc.Token;

namespace AuthHoc.Tests.Oidc.Grants;

public class RefreshTokenGrantHandlerTests : IDisposable
{
    private readonly GrantsHarness _h = new();
    private readonly Client _client;

    public RefreshTokenGrantHandlerTests()
    {
        // Sliding 15d, absolute 30d (builder defaults).
        _client = _h.AddClient(Builders.AClient().Build());
    }

    public void Dispose() => _h.Dispose();

    private static TokenRequest Request(string token, string? scope = null) =>
        new() { GrantType = "refresh_token", RefreshToken = token, Scope = scope };

    private Task<TokenResponse> Refresh(string token, string? scope = null, Client? client = null) =>
        _h.RefreshHandler.HandleAsync(client ?? _client, Request(token, scope), GrantsHarness.IssuerUrl, default);

    private async Task<TokenError> FailsWith(string token, string error, string? scope = null)
    {
        var act = () => Refresh(token, scope);
        var thrown = await act.Should().ThrowAsync<TokenError>();
        thrown.Which.Error.Should().Be(error);
        return thrown.Which;
    }

    [Theory]
    [InlineData(UserStatus.Disabled)]
    [InlineData(UserStatus.PendingReview)]
    [InlineData(null)]
    public async Task Refreshing_for_an_account_that_is_no_longer_active_fails(UserStatus? status)
    {
        // The refresh token outlives the account: disabling (or deleting) a user has to stop token issuance at once.
        var (_, token) = _h.AddRefresh(_client);
        _h.SetUserStatus(status);

        await FailsWith(token, "invalid_grant");
    }

    [Fact]
    public async Task A_refusal_leaves_the_refresh_token_usable_once_the_account_is_active_again()
    {
        // Refusing to issue must not burn the token: otherwise one attempt during a suspension would
        // consume it, and the retry afterwards would look like reuse and revoke the whole chain.
        var (_, token) = _h.AddRefresh(_client);
        _h.SetUserStatus(UserStatus.Disabled);
        await FailsWith(token, "invalid_grant");

        _h.SetUserStatus(UserStatus.Active);

        var response = await Refresh(token);

        response.AccessToken.Should().NotBeNullOrEmpty();
        response.RefreshToken.Should().NotBeNullOrEmpty().And.NotBe(token);
        _h.RefreshGrantFor(token).ConsumedAt.Should().NotBeNull();
    }

    [Fact]
    public async Task Rotation_consumes_the_old_token_and_continues_the_chain()
    {
        var (original, token) = _h.AddRefresh(_client);
        _h.Time.Advance(TimeSpan.FromDays(1));

        var response = await Refresh(token);

        response.RefreshToken.Should().NotBeNullOrEmpty().And.NotBe(token);
        response.AccessToken.Should().Be("access-for-alice");
        response.IdToken.Should().Be("id-token");
        response.Scope.Should().Be(original.Scope);
        original.ConsumedAt.Should().Be(_h.Now);

        var successor = _h.RefreshGrantFor(response.RefreshToken!);
        successor.ChainId.Should().Be(original.Id);
        successor.ChainStartedAt.Should().Be(original.ChainStartedAt);
        successor.UserId.Should().Be("alice");
        successor.SessionId.Should().Be("sid-1");
        successor.AuthTime.Should().Be(original.AuthTime);
        _h.LastIdDescriptor().Nonce.Should().BeNull();
    }

    [Fact]
    public async Task Sliding_window_extends_until_the_absolute_limit_from_the_chain_start()
    {
        var start = _h.Now;
        var (original, token) = _h.AddRefresh(_client);
        original.ExpiresAt.Should().Be(start + TimeSpan.FromDays(15));

        _h.Time.Advance(TimeSpan.FromDays(10));
        var second = await Refresh(token);
        _h.RefreshGrantFor(second.RefreshToken!).ExpiresAt.Should().Be(start + TimeSpan.FromDays(25)); // now + 15d

        _h.Time.Advance(TimeSpan.FromDays(10));
        var third = await Refresh(second.RefreshToken!);
        _h.RefreshGrantFor(third.RefreshToken!).ExpiresAt.Should().Be(start + TimeSpan.FromDays(30)); // capped by absolute

        _h.Time.Advance(TimeSpan.FromDays(9));
        var fourth = await Refresh(third.RefreshToken!);
        _h.RefreshGrantFor(fourth.RefreshToken!).ExpiresAt.Should().Be(start + TimeSpan.FromDays(30));

        _h.Time.Advance(TimeSpan.FromDays(1));
        await FailsWith(fourth.RefreshToken!, "invalid_grant");
    }

    [Fact]
    public async Task Reusing_a_consumed_token_revokes_the_whole_chain()
    {
        var (_, first) = _h.AddRefresh(_client);
        var second = await Refresh(first);
        var third = await Refresh(second.RefreshToken!);
        _h.Time.Advance(TimeSpan.FromMinutes(1));

        var error = await FailsWith(first, "invalid_grant");

        error.Description.Should().Contain("already been used");
        _h.RefreshGrantFor(second.RefreshToken!).RevokedAt.Should().Be(_h.Now);
        _h.RefreshGrantFor(third.RefreshToken!).RevokedAt.Should().Be(_h.Now);
        await FailsWith(third.RefreshToken!, "invalid_grant");
    }

    [Fact]
    public async Task Other_chains_of_the_same_user_survive_a_reuse()
    {
        var (_, a) = _h.AddRefresh(_client);
        var (_, b) = _h.AddRefresh(_client);
        await Refresh(a);

        await FailsWith(a, "invalid_grant");

        (await Refresh(b)).RefreshToken.Should().NotBeNull();
    }

    [Fact]
    public async Task Token_of_another_client_is_invalid_grant()
    {
        var other = _h.AddClient(Builders.AClient().WithId("other").Build());
        var (_, token) = _h.AddRefresh(other);

        await FailsWith(token, "invalid_grant");
    }

    [Fact]
    public async Task Revoked_token_is_invalid_grant()
    {
        var (_, token) = _h.AddRefresh(_client, configure: g => g.RevokedAt = g.CreatedAt);

        await FailsWith(token, "invalid_grant");
    }

    [Fact]
    public async Task Unknown_or_missing_token_is_rejected()
    {
        await FailsWith("nope", "invalid_grant");
        await FailsWith("", "invalid_request");
    }

    [Fact]
    public async Task Scope_may_be_narrowed_but_not_widened()
    {
        var (_, token) = _h.AddRefresh(_client, scope: "openid offline_access api.read");

        await FailsWith(token, "invalid_scope", scope: "openid offline_access api.read email");

        var response = await Refresh(token, scope: "api.read");
        response.Scope.Should().Be("api.read");
        response.IdToken.Should().BeNull();
        response.RefreshToken.Should().BeNull(); // offline_access dropped
    }

    [Fact]
    public async Task Legacy_grant_without_chain_columns_uses_its_own_id_and_creation_time()
    {
        var (original, token) = _h.AddRefresh(_client, configure: g =>
        {
            g.ChainId = null;
            g.ChainStartedAt = null;
            g.ExpiresAt = g.CreatedAt + TimeSpan.FromDays(30);
        });
        _h.Time.Advance(TimeSpan.FromDays(20));

        var response = await Refresh(token);

        var successor = _h.RefreshGrantFor(response.RefreshToken!);
        successor.ChainId.Should().Be(original.Id);
        successor.ChainStartedAt.Should().Be(original.CreatedAt);
        successor.ExpiresAt.Should().Be(original.CreatedAt + TimeSpan.FromDays(30));
    }
}
