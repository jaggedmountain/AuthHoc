using System.Net;
using System.Security.Claims;
using System.Text.Json;
using AuthHoc.Data;
using Microsoft.Extensions.DependencyInjection;
using NSubstitute;

namespace AuthHoc.Tests.Oidc.UserInfo;

public class UserInfoEndpointTests : IDisposable
{
    private readonly IClaimsComposer _composer = Substitute.For<IClaimsComposer>();
    private readonly AppFactory _factory;
    private readonly HttpClient _http;
    private readonly string _resourceId = "api-" + Guid.NewGuid().ToString("n")[..8];

    public UserInfoEndpointTests()
    {
        _composer.ComposeAsync(Arg.Any<string>(), Arg.Any<string>(), Arg.Any<IEnumerable<string>>(), Arg.Any<CancellationToken>())
            .Returns([
                new Claim("name", "Alice"),
                new Claim("role", "admin"),
                new Claim("role", "editor"),
                new Claim("email_verified", "true"),
            ]);

        _factory = new AppFactory
        {
            ConfigureServices = s =>
            {
                s.AddTestScheme(AuthHocSchemes.Bearer);
                s.AddSingleton(_composer);
            },
        };
        _http = _factory.CreateClient();

        using var scope = _factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<AuthHocDbContext>();
        db.Resources.Add(Builders.AResource().WithId(_resourceId).WithoutScopes().WithScope("api." + _resourceId, "role").Build());
        db.SaveChanges();
    }

    public void Dispose()
    {
        _http.Dispose();
        _factory.Dispose();
    }

    private HttpRequestMessage Request(HttpMethod method, string? claims)
    {
        var request = new HttpRequestMessage(method, "/oidc/userinfo");
        if (claims is not null)
            request.Headers.Add(TestAuth.HeaderName, claims);
        return request;
    }

    [Fact]
    public async Task Without_a_bearer_principal_userinfo_is_401()
    {
        var response = await _http.SendAsync(Request(HttpMethod.Get, null));

        response.StatusCode.Should().Be(HttpStatusCode.Unauthorized);
    }

    [Fact]
    public async Task Returns_claims_composed_for_the_token_subject_and_client_filtered_by_scope()
    {
        var scope = "openid profile api." + _resourceId;
        var response = await _http.SendAsync(Request(HttpMethod.Get, TestAuth.ClaimsHeader(("sub", "alice"), ("client_id", "spa"), ("scope", scope))));

        response.StatusCode.Should().Be(HttpStatusCode.OK);
        var json = JsonDocument.Parse(await response.Content.ReadAsStringAsync()).RootElement;
        json.GetProperty("sub").GetString().Should().Be("alice");
        json.GetProperty("name").GetString().Should().Be("Alice");
        json.GetProperty("role").EnumerateArray().Select(e => e.GetString()).Should().Equal("admin", "editor");
        json.GetProperty("email_verified").GetBoolean().Should().BeTrue();

        await _composer.Received(1).ComposeAsync("alice", "spa",
            Arg.Is<IEnumerable<string>>(t => t.Contains("role") && t.Contains("name") && !t.Contains("email")),
            Arg.Any<CancellationToken>());
    }

    [Fact]
    public async Task Post_is_accepted_too()
    {
        var response = await _http.SendAsync(Request(HttpMethod.Post, TestAuth.ClaimsHeader(("sub", "alice"), ("client_id", "spa"), ("scope", "profile"))));

        response.StatusCode.Should().Be(HttpStatusCode.OK);
    }

    [Fact]
    public async Task Scope_releasing_no_claim_types_returns_only_sub()
    {
        var response = await _http.SendAsync(Request(HttpMethod.Get, TestAuth.ClaimsHeader(("sub", "alice"), ("client_id", "spa"), ("scope", "openid"))));

        var json = JsonDocument.Parse(await response.Content.ReadAsStringAsync()).RootElement;
        json.EnumerateObject().Select(p => p.Name).Should().Equal("sub");
        await _composer.DidNotReceiveWithAnyArgs().ComposeAsync(default!, default!, default!, default);
    }

    [Fact]
    public async Task Principal_without_sub_or_client_id_is_401()
    {
        var response = await _http.SendAsync(Request(HttpMethod.Get, TestAuth.ClaimsHeader(("sub", "alice"))));

        response.StatusCode.Should().Be(HttpStatusCode.Unauthorized);
        response.Headers.WwwAuthenticate.ToString().Should().Contain("invalid_token");
    }
}
