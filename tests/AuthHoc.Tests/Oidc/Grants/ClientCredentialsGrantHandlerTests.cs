using AuthHoc.Oidc.Token;
using NSubstitute;

namespace AuthHoc.Tests.Oidc.Grants;

public class ClientCredentialsGrantHandlerTests : IDisposable
{
    private readonly GrantsHarness _h = new();
    private readonly Client _client;

    public ClientCredentialsGrantHandlerTests()
    {
        _client = _h.AddClient(Builders.AClient().WithId("svc").WithSecretHash("hash").WithScopes("openid api.read api.write").Build());
        _h.AddResource(Builders.AResource().WithScope("api.write", "role").Build());
        _h.AddResource(Builders.AResource().WithId("other").WithoutScopes().WithScope("other.read").Build());
    }

    public void Dispose() => _h.Dispose();

    private Task<TokenResponse> Handle(Client client, string? scope = null) =>
        _h.ClientCredentialsHandler.HandleAsync(client, new TokenRequest { GrantType = "client_credentials", Scope = scope }, GrantsHarness.IssuerUrl, default);

    [Fact]
    public async Task Issues_a_client_token_with_no_user_artifacts()
    {
        var response = await Handle(_client, "api.read");

        response.AccessToken.Should().Be("access-for-svc");
        response.Scope.Should().Be("api.read");
        response.IdToken.Should().BeNull();
        response.RefreshToken.Should().BeNull();

        var descriptor = _h.LastAccessDescriptor();
        descriptor.Subject.Should().Be("svc");
        descriptor.Audiences.Should().Equal("api");
        descriptor.Claims.Should().BeEmpty();
        descriptor.AuthTime.Should().BeNull();
        await _h.Composer.DidNotReceiveWithAnyArgs().ComposeAsync(default!, default!, default!, default);
        _h.Db.Grants.Should().BeEmpty();
    }

    [Fact]
    public async Task Omitted_scope_defaults_to_the_client_scopes_minus_user_only_ones()
    {
        var response = await Handle(_client);

        response.Scope.Should().Be("api.read api.write");
    }

    [Fact]
    public async Task Scope_outside_the_client_allowance_is_invalid_scope()
    {
        var act = () => Handle(_client, "api.read other.read");

        (await act.Should().ThrowAsync<TokenError>()).Which.Error.Should().Be("invalid_scope");
    }

    [Fact]
    public async Task Public_client_is_unauthorized()
    {
        var pub = _h.AddClient(Builders.AClient().WithId("pub").Build());

        var act = () => Handle(pub, "api.read");

        (await act.Should().ThrowAsync<TokenError>()).Which.Error.Should().Be("unauthorized_client");
    }
}
