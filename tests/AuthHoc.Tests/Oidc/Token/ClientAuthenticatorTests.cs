using AuthHoc.Data;
using AuthHoc.Oidc.Extensions;
using AuthHoc.Oidc.Token;
using Microsoft.Extensions.Time.Testing;

namespace AuthHoc.Tests.Oidc.Token;

public class ClientAuthenticatorTests : IDisposable
{
    private const string Secret = "s3cret-value";

    private readonly AuthHocDbContext _db = DbContextFactory.Create();
    private readonly FakeTimeProvider _time = FakeTime.At();
    private readonly ClientAuthenticator _auth;

    public ClientAuthenticatorTests()
    {
        _auth = new ClientAuthenticator(_db, _time);
        _db.Clients.Add(Builders.AClient().WithId("conf").WithSecretHash(Secret.Sha256Hex()).Build());
        _db.Clients.Add(Builders.AClient().WithId("pub").Build());
        _db.Clients.Add(Builders.AClient().WithId("off").WithSecretHash(Secret.Sha256Hex()).Disabled().Build());

        var rotated = Builders.AClient().WithId("rotated").Build();
        rotated.Secrets.Add(new ClientSecret { Value = "old".Sha256Hex(), ExpiresAt = _time.GetUtcNow() - TimeSpan.FromDays(1) });
        rotated.Secrets.Add(new ClientSecret { Value = "new".Sha256Hex(), ExpiresAt = _time.GetUtcNow() + TimeSpan.FromDays(1) });
        _db.Clients.Add(rotated);
        _db.SaveChanges();
    }

    public void Dispose() => _db.Dispose();

    private static BasicCredentials Basic(string id, string secret) => new(id, secret);

    private async Task<TokenError> FailsWith(TokenRequest request, string error)
    {
        var act = () => _auth.AuthenticateAsync(request, default);
        var thrown = await act.Should().ThrowAsync<TokenError>();
        thrown.Which.Error.Should().Be(error);
        return thrown.Which;
    }

    [Fact]
    public async Task Basic_credentials_authenticate() =>
        (await _auth.AuthenticateAsync(new TokenRequest { Basic = Basic("conf", Secret) }, default)).Id.Should().Be("conf");

    [Fact]
    public async Task Post_body_credentials_authenticate() =>
        (await _auth.AuthenticateAsync(new TokenRequest { ClientId = "conf", ClientSecret = Secret }, default)).Id.Should().Be("conf");

    [Fact]
    public async Task Basic_plus_matching_client_id_in_body_is_fine() =>
        (await _auth.AuthenticateAsync(new TokenRequest { Basic = Basic("conf", Secret), ClientId = "conf" }, default)).Id.Should().Be("conf");

    [Fact]
    public async Task Wrong_secret_is_invalid_client() =>
        await FailsWith(new TokenRequest { ClientId = "conf", ClientSecret = "nope" }, "invalid_client");

    [Fact]
    public async Task Unknown_client_is_invalid_client() =>
        await FailsWith(new TokenRequest { ClientId = "ghost", ClientSecret = Secret }, "invalid_client");

    [Fact]
    public async Task Disabled_client_is_invalid_client() =>
        await FailsWith(new TokenRequest { ClientId = "off", ClientSecret = Secret }, "invalid_client");

    [Fact]
    public async Task Missing_client_id_is_invalid_client() =>
        await FailsWith(new TokenRequest { ClientSecret = Secret }, "invalid_client");

    [Fact]
    public async Task Confidential_client_without_a_secret_is_invalid_client() =>
        await FailsWith(new TokenRequest { ClientId = "conf" }, "invalid_client");

    [Fact]
    public async Task Public_client_without_a_secret_passes() =>
        (await _auth.AuthenticateAsync(new TokenRequest { ClientId = "pub" }, default)).IsPublic.Should().BeTrue();

    [Fact]
    public async Task Public_client_presenting_a_secret_is_invalid_client() =>
        await FailsWith(new TokenRequest { ClientId = "pub", ClientSecret = "anything" }, "invalid_client");

    [Fact]
    public async Task Body_client_id_disagreeing_with_basic_is_invalid_request() =>
        await FailsWith(new TokenRequest { Basic = Basic("conf", Secret), ClientId = "pub" }, "invalid_request");

    [Fact]
    public async Task Secret_in_both_header_and_body_is_invalid_request() =>
        await FailsWith(new TokenRequest { Basic = Basic("conf", Secret), ClientSecret = Secret }, "invalid_request");

    [Fact]
    public async Task Expired_secret_is_rejected_but_a_live_sibling_works()
    {
        await FailsWith(new TokenRequest { ClientId = "rotated", ClientSecret = "old" }, "invalid_client");
        (await _auth.AuthenticateAsync(new TokenRequest { ClientId = "rotated", ClientSecret = "new" }, default)).Id.Should().Be("rotated");
    }
}
