using System.Net;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using AuthHoc.Data;
using AuthHoc.Oidc.Extensions;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Time.Testing;
using NSubstitute;

namespace AuthHoc.Tests.Oidc.Token;

public class TokenEndpointTests : IDisposable
{
    private const string Secret = "svc-secret";

    private readonly FakeTimeProvider _time = FakeTime.At();
    private readonly ITokenIssuer _issuer = Substitute.For<ITokenIssuer>();
    private readonly IClaimsComposer _composer = Substitute.For<IClaimsComposer>();
    private readonly AppFactory _factory;
    private readonly HttpClient _http;
    private readonly string _svc = "svc-" + Guid.NewGuid().ToString("n")[..8];
    private readonly string _spa = "spa-" + Guid.NewGuid().ToString("n")[..8];

    public TokenEndpointTests()
    {
        _issuer.IssueAccessTokenAsync(Arg.Any<TokenDescriptor>(), Arg.Any<CancellationToken>()).Returns("fixed-access-token");
        _issuer.IssueIdTokenAsync(Arg.Any<TokenDescriptor>(), Arg.Any<string?>(), Arg.Any<CancellationToken>()).Returns("fixed-id-token");
        _composer.ComposeAsync(Arg.Any<string>(), Arg.Any<string>(), Arg.Any<IEnumerable<string>>(), Arg.Any<CancellationToken>())
            .Returns([]);

        _factory = new AppFactory
        {
            ConfigureServices = s =>
            {
                s.AddSingleton(_issuer);
                s.AddSingleton(_composer);
                s.AddSingleton<TimeProvider>(_time);
            },
        };
        _http = _factory.CreateClient();

        using var scope = _factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<AuthHocDbContext>();
        db.Clients.Add(Builders.AClient().WithId(_svc).WithSecretHash(Secret.Sha256Hex()).WithScopes("api.read api.write").Build());
        db.Clients.Add(Builders.AClient().WithId(_spa).Build());
        // Token issuance re-reads the account behind a grant, so the subject of the seeded grants must exist.
        db.Users.Add(Builders.AUser().WithId("alice").WithUsername("alice-" + Guid.NewGuid().ToString("n")[..8]).Build());
        db.SaveChanges();
    }

    public void Dispose()
    {
        _http.Dispose();
        _factory.Dispose();
    }

    private static HttpRequestMessage Post(Dictionary<string, string> form, string? basicUser = null, string? basicSecret = null)
    {
        var request = new HttpRequestMessage(HttpMethod.Post, "/oidc/token") { Content = new FormUrlEncodedContent(form) };
        if (basicUser is not null)
            request.Headers.Authorization = new AuthenticationHeaderValue("Basic", Convert.ToBase64String(Encoding.UTF8.GetBytes($"{basicUser}:{basicSecret}")));
        return request;
    }

    private static async Task<JsonElement> Json(HttpResponseMessage response) =>
        JsonDocument.Parse(await response.Content.ReadAsStringAsync()).RootElement;

    [Fact]
    public async Task Client_credentials_with_basic_auth_returns_a_token()
    {
        var response = await _http.SendAsync(Post(new() { ["grant_type"] = "client_credentials", ["scope"] = "api.read" }, _svc, Secret));

        response.StatusCode.Should().Be(HttpStatusCode.OK);
        response.Headers.CacheControl!.NoStore.Should().BeTrue();
        response.Headers.Pragma.ToString().Should().Be("no-cache");
        response.Content.Headers.ContentType!.MediaType.Should().Be("application/json");

        var json = await Json(response);
        json.GetProperty("access_token").GetString().Should().Be("fixed-access-token");
        json.GetProperty("token_type").GetString().Should().Be("Bearer");
        json.GetProperty("expires_in").GetInt32().Should().Be(3600);
        json.GetProperty("scope").GetString().Should().Be("api.read");
        json.TryGetProperty("id_token", out _).Should().BeFalse();
        json.TryGetProperty("refresh_token", out _).Should().BeFalse();

        await _issuer.Received(1).IssueAccessTokenAsync(
            Arg.Is<TokenDescriptor>(d => d.Subject == _svc && d.ClientId == _svc && d.Issuer == "http://localhost"),
            Arg.Any<CancellationToken>());
    }

    [Fact]
    public async Task Client_credentials_with_post_body_auth_returns_a_token()
    {
        var response = await _http.SendAsync(Post(new()
        {
            ["grant_type"] = "client_credentials",
            ["client_id"] = _svc,
            ["client_secret"] = Secret,
        }));

        response.StatusCode.Should().Be(HttpStatusCode.OK);
        (await Json(response)).GetProperty("scope").GetString().Should().Be("api.read api.write");
    }

    [Fact]
    public async Task Wrong_secret_is_401_with_basic_challenge()
    {
        var response = await _http.SendAsync(Post(new() { ["grant_type"] = "client_credentials" }, _svc, "wrong"));

        response.StatusCode.Should().Be(HttpStatusCode.Unauthorized);
        response.Headers.WwwAuthenticate.ToString().Should().StartWith("Basic");
        response.Headers.CacheControl!.NoStore.Should().BeTrue();
        var json = await Json(response);
        json.GetProperty("error").GetString().Should().Be("invalid_client");
        json.GetProperty("error_description").GetString().Should().NotBeNullOrEmpty();
    }

    [Fact]
    public async Task Public_client_cannot_use_client_credentials()
    {
        var response = await _http.SendAsync(Post(new() { ["grant_type"] = "client_credentials", ["client_id"] = _spa }));

        response.StatusCode.Should().Be(HttpStatusCode.BadRequest);
        (await Json(response)).GetProperty("error").GetString().Should().Be("unauthorized_client");
    }

    [Theory]
    [InlineData("password", "unsupported_grant_type")]
    [InlineData("", "invalid_request")]
    public async Task Unsupported_or_missing_grant_type_is_400(string grantType, string error)
    {
        var response = await _http.SendAsync(Post(new() { ["grant_type"] = grantType }, _svc, Secret));

        response.StatusCode.Should().Be(HttpStatusCode.BadRequest);
        (await Json(response)).GetProperty("error").GetString().Should().Be(error);
    }

    [Fact]
    public async Task Grant_type_not_allowed_for_the_client_is_unauthorized_client()
    {
        using (var scope = _factory.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<AuthHocDbContext>();
            db.Clients.Add(Builders.AClient().WithId(_svc + "-code-only").WithSecretHash(Secret.Sha256Hex()).WithGrants("authorization_code").Build());
            db.SaveChanges();
        }

        var response = await _http.SendAsync(Post(new() { ["grant_type"] = "client_credentials" }, _svc + "-code-only", Secret));

        response.StatusCode.Should().Be(HttpStatusCode.BadRequest);
        (await Json(response)).GetProperty("error").GetString().Should().Be("unauthorized_client");
    }

    [Fact]
    public async Task Public_client_redeems_a_code_then_rotates_and_reuse_is_rejected()
    {
        const string verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        const string challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
        var code = StringHashing.RandomHandle();
        using (var scope = _factory.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<AuthHocDbContext>();
            db.Grants.Add(new Grant
            {
                Kind = GrantKind.Code,
                ClientId = _spa,
                UserId = "alice",
                HandleHash = code.Sha256Hex(),
                Scope = "openid offline_access",
                RedirectUri = "https://client.example/cb",
                CodeChallenge = challenge,
                CodeChallengeMethod = "S256",
                CreatedAt = _time.GetUtcNow(),
                ExpiresAt = _time.GetUtcNow() + TimeSpan.FromMinutes(5),
            });
            db.SaveChanges();
        }

        var redeemed = await _http.SendAsync(Post(new()
        {
            ["grant_type"] = "authorization_code",
            ["client_id"] = _spa,
            ["code"] = code,
            ["code_verifier"] = verifier,
            ["redirect_uri"] = "https://client.example/cb",
        }));
        redeemed.StatusCode.Should().Be(HttpStatusCode.OK);
        var first = await Json(redeemed);
        first.GetProperty("id_token").GetString().Should().Be("fixed-id-token");
        var refreshToken = first.GetProperty("refresh_token").GetString()!;

        var rotated = await _http.SendAsync(Post(new() { ["grant_type"] = "refresh_token", ["client_id"] = _spa, ["refresh_token"] = refreshToken }));
        rotated.StatusCode.Should().Be(HttpStatusCode.OK);
        (await Json(rotated)).GetProperty("refresh_token").GetString().Should().NotBe(refreshToken);

        var reused = await _http.SendAsync(Post(new() { ["grant_type"] = "refresh_token", ["client_id"] = _spa, ["refresh_token"] = refreshToken }));
        reused.StatusCode.Should().Be(HttpStatusCode.BadRequest);
        (await Json(reused)).GetProperty("error").GetString().Should().Be("invalid_grant");
    }
}
