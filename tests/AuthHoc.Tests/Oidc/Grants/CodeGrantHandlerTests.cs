using System.Security.Claims;
using AuthHoc.Oidc.Token;
using NSubstitute;

namespace AuthHoc.Tests.Oidc.Grants;

public class CodeGrantHandlerTests : IDisposable
{
    private readonly GrantsHarness _h = new();
    private readonly Client _client;

    public CodeGrantHandlerTests()
    {
        _client = _h.AddClient(Builders.AClient().Build());
        _h.AddResource(Builders.AResource().Build()); // api: api.read → role
    }

    public void Dispose() => _h.Dispose();

    private static TokenRequest Request(string code, string? verifier = GrantsHarness.Verifier, string? redirectUri = "https://client.example/cb") =>
        new() { GrantType = "authorization_code", Code = code, CodeVerifier = verifier, RedirectUri = redirectUri };

    private async Task<TokenError> FailsWith(TokenRequest request, string error)
    {
        var act = () => _h.CodeHandler.HandleAsync(_client, request, GrantsHarness.IssuerUrl, default);
        var thrown = await act.Should().ThrowAsync<TokenError>();
        thrown.Which.Error.Should().Be(error);
        return thrown.Which;
    }

    [Theory]
    [InlineData(UserStatus.Disabled)]
    [InlineData(UserStatus.PendingReview)]
    [InlineData(null)]
    public async Task Redeeming_a_code_for_an_account_that_is_no_longer_active_fails(UserStatus? status)
    {
        // Codes live for minutes; an account can be disabled between authorize and the token call.
        var (_, code) = _h.AddCode(_client);
        _h.SetUserStatus(status);

        await FailsWith(Request(code), "invalid_grant");
    }

    [Fact]
    public async Task Valid_code_yields_tokens_and_is_consumed()
    {
        var (grant, code) = _h.AddCode(_client);

        var response = await _h.CodeHandler.HandleAsync(_client, Request(code), GrantsHarness.IssuerUrl, default);

        response.AccessToken.Should().Be("access-for-alice");
        response.TokenType.Should().Be("Bearer");
        response.ExpiresIn.Should().Be(3600);
        response.IdToken.Should().Be("id-token");
        response.RefreshToken.Should().NotBeNullOrEmpty();
        response.Scope.Should().Be(grant.Scope);
        grant.ConsumedAt.Should().Be(_h.Now);

        var refresh = _h.RefreshGrantFor(response.RefreshToken!);
        refresh.ChainId.Should().Be(grant.Id);
        refresh.ChainStartedAt.Should().Be(_h.Now);
        refresh.UserId.Should().Be("alice");
        refresh.SessionId.Should().Be("sid-1");
        refresh.ExpiresAt.Should().Be(_h.Now + TimeSpan.FromDays(15));
    }

    [Fact]
    public async Task Access_token_descriptor_carries_audience_scope_session_and_composed_claims()
    {
        var (grant, code) = _h.AddCode(_client);
        _h.Composer.ComposeAsync("alice", _client.Id, Arg.Any<IEnumerable<string>>(), Arg.Any<CancellationToken>())
            .Returns([new Claim("role", "admin"), new Claim("name", "Alice"), new Claim("email", "a@x")]);

        await _h.CodeHandler.HandleAsync(_client, Request(code), GrantsHarness.IssuerUrl, default);

        await _h.Composer.Received(1).ComposeAsync("alice", _client.Id,
            Arg.Is<IEnumerable<string>>(t => t.Contains("role") && t.Contains("name") && t.Contains("given_name") && !t.Contains("email")),
            Arg.Any<CancellationToken>());

        var access = _h.LastAccessDescriptor();
        access.Issuer.Should().Be(GrantsHarness.IssuerUrl);
        access.Subject.Should().Be("alice");
        access.ClientId.Should().Be(_client.Id);
        access.Audiences.Should().Equal("api");
        access.Scope.Should().Be(grant.Scope);
        access.SessionId.Should().Be("sid-1");
        access.AuthTime.Should().Be(grant.AuthTime);
        // Only granted claim types reach the token, even if a composer returns more (email was not granted).
        access.Claims.Select(c => c.Type).Should().BeEquivalentTo("role", "name");
        access.GrantChain.Should().Be(grant.Id, "bearer validation finds the chain through this");

        var id = _h.LastIdDescriptor();
        id.Audiences.Should().Equal(_client.Id);
        id.Nonce.Should().Be("n-1");
        id.Lifetime.Should().Be(TimeSpan.FromMinutes(5));
        // OIDC Core §5.4: an access token is issued, so scope claims come from userinfo, not the ID token.
        id.Claims.Should().BeEmpty();
        await _h.Issuer.Received(1).IssueIdTokenAsync(Arg.Any<TokenDescriptor>(), "access-for-alice", Arg.Any<CancellationToken>());
    }

    [Fact]
    public async Task No_openid_means_no_id_token_and_no_offline_access_means_no_refresh_token()
    {
        var (_, code) = _h.AddCode(_client, scope: "api.read");

        var response = await _h.CodeHandler.HandleAsync(_client, Request(code), GrantsHarness.IssuerUrl, default);

        response.IdToken.Should().BeNull();
        response.RefreshToken.Should().BeNull();
        _h.Db.Grants.Count(g => g.Kind == GrantKind.Refresh).Should().Be(0);
    }

    [Fact]
    public async Task Client_that_may_not_refresh_gets_no_refresh_token()
    {
        var client = _h.AddClient(Builders.AClient().WithId("no-refresh").WithGrants("authorization_code").Build());
        var (_, code) = _h.AddCode(client);

        var response = await _h.CodeHandler.HandleAsync(client, Request(code), GrantsHarness.IssuerUrl, default);

        response.RefreshToken.Should().BeNull();
    }

    [Fact]
    public async Task Composer_is_not_asked_when_no_claim_types_are_granted()
    {
        var (_, code) = _h.AddCode(_client, scope: "openid");

        await _h.CodeHandler.HandleAsync(_client, Request(code), GrantsHarness.IssuerUrl, default);

        await _h.Composer.DidNotReceiveWithAnyArgs().ComposeAsync(default!, default!, default!, default);
    }

    [Fact]
    public async Task Missing_code_is_invalid_request() =>
        await FailsWith(Request(code: ""), "invalid_request");

    [Fact]
    public async Task Unknown_code_is_invalid_grant() =>
        await FailsWith(Request("not-a-code"), "invalid_grant");

    [Fact]
    public async Task Replayed_code_is_rejected_and_revokes_the_refresh_chain()
    {
        var (grant, code) = _h.AddCode(_client);
        var first = await _h.CodeHandler.HandleAsync(_client, Request(code), GrantsHarness.IssuerUrl, default);
        _h.Time.Advance(TimeSpan.FromSeconds(10));

        var error = await FailsWith(Request(code), "invalid_grant");

        error.Description.Should().Contain("already been used");
        var refresh = _h.RefreshGrantFor(first.RefreshToken!);
        refresh.ChainId.Should().Be(grant.Id);
        refresh.RevokedAt.Should().Be(_h.Now);
        // The root too: access tokens name it, and bearer validation refuses them once it is revoked.
        grant.RevokedAt.Should().Be(_h.Now);
    }

    [Fact]
    public async Task Code_grant_amr_and_claims_request_follow_the_chain_into_refresh()
    {
        var (_, code) = _h.AddCode(_client, configure: g => { g.Amr = "pwd otp"; g.ClaimsRequest = """{"id_token":["name"],"userinfo":[]}"""; });

        var response = await _h.CodeHandler.HandleAsync(_client, Request(code), GrantsHarness.IssuerUrl, default);

        var refresh = _h.RefreshGrantFor(response.RefreshToken!);
        refresh.Amr.Should().Be("pwd otp");
        refresh.ClaimsRequest.Should().Contain("name");
        _h.LastIdDescriptor().Amr.Should().Equal("pwd", "otp");
    }

    [Fact]
    public async Task Code_issued_to_another_client_is_invalid_grant()
    {
        var other = _h.AddClient(Builders.AClient().WithId("other").Build());
        var (_, code) = _h.AddCode(other);

        await FailsWith(Request(code), "invalid_grant");
    }

    [Fact]
    public async Task Expired_code_is_invalid_grant()
    {
        var (_, code) = _h.AddCode(_client);
        _h.Time.Advance(TimeSpan.FromMinutes(5));

        await FailsWith(Request(code), "invalid_grant");
    }

    [Fact]
    public async Task Redirect_uri_must_match_the_authorization_request()
    {
        var (_, code) = _h.AddCode(_client);

        await FailsWith(Request(code, redirectUri: "https://client.example/other"), "invalid_grant");
        await FailsWith(Request(code, redirectUri: null), "invalid_grant");
    }

    [Fact]
    public async Task Wrong_or_missing_verifier_fails_pkce()
    {
        var (_, code) = _h.AddCode(_client);

        await FailsWith(Request(code, verifier: GrantsHarness.Verifier[..^1] + "Z"), "invalid_grant");
        await FailsWith(Request(code, verifier: null), "invalid_grant");
    }

    [Fact]
    public async Task Public_client_code_without_challenge_is_rejected()
    {
        var (_, code) = _h.AddCode(_client, configure: g => { g.CodeChallenge = null; g.CodeChallengeMethod = null; });

        await FailsWith(Request(code, verifier: null), "invalid_grant");
    }

    [Fact]
    public async Task Confidential_client_without_pkce_requirement_may_redeem_a_challenge_less_code()
    {
        var client = _h.AddClient(Builders.AClient().WithId("conf").WithSecretHash("hash").WithPkce(false).Build());
        var (_, code) = _h.AddCode(client, configure: g => { g.CodeChallenge = null; g.CodeChallengeMethod = null; });

        var response = await _h.CodeHandler.HandleAsync(client, Request(code, verifier: null), GrantsHarness.IssuerUrl, default);

        response.AccessToken.Should().Be("access-for-alice");
    }
}
