using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using AuthHoc.Data;
using AuthHoc.Oidc.Device;
using AuthHoc.Oidc.Extensions;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;

namespace AuthHoc.Tests.Oidc.Device;

/// <summary>POST {Oidc:Path}/device_authorization over the real pipeline.</summary>
public class DeviceAuthorizationEndpointTests : IDisposable
{
    private const string Path = "/oidc/device_authorization";

    private readonly AppFactory _factory;
    private readonly HttpClient _http;
    private readonly string _tv = "tv-" + Guid.NewGuid().ToString("n")[..8];
    private readonly string _spa = "spa-" + Guid.NewGuid().ToString("n")[..8];

    public DeviceAuthorizationEndpointTests()
    {
        _factory = new AppFactory();
        _http = _factory.CreateClient();

        using var scope = _factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<AuthHocDbContext>();
        db.Clients.Add(Builders.AClient().WithId(_tv)
            .WithGrants(Constants.GrantTypes.DeviceCode)
            .WithScopes("openid profile api.read")
            .Build());
        db.Clients.Add(Builders.AClient().WithId(_spa).WithGrants(Constants.GrantTypes.AuthorizationCode).Build());
        db.SaveChanges();
    }

    public void Dispose()
    {
        _http.Dispose();
        _factory.Dispose();
    }

    private Task<HttpResponseMessage> Post(params (string Key, string Value)[] form) =>
        _http.PostAsync(Path, new FormUrlEncodedContent(form.Select(f => new KeyValuePair<string, string>(f.Key, f.Value))));

    private static async Task<JsonElement> Json(HttpResponseMessage response) =>
        await response.Content.ReadFromJsonAsync<JsonElement>();

    [Fact]
    public async Task A_device_receives_a_code_pair_and_where_to_send_the_user()
    {
        var response = await Post(("client_id", _tv), ("scope", "openid api.read"));

        response.StatusCode.Should().Be(HttpStatusCode.OK);
        response.Headers.CacheControl!.NoStore.Should().BeTrue();

        var body = await Json(response);
        var userCode = body.GetProperty("user_code").GetString()!;
        var verificationUri = body.GetProperty("verification_uri").GetString()!;

        body.GetProperty("device_code").GetString().Should().NotBeNullOrEmpty();
        UserCode.Normalize(userCode).Should().NotBeNull();
        verificationUri.Should().EndWith("/Device");
        body.GetProperty("verification_uri_complete").GetString()
            .Should().Be($"{verificationUri}?user_code={Uri.EscapeDataString(userCode)}");
        body.GetProperty("expires_in").GetInt32().Should().Be(600);
        body.GetProperty("interval").GetInt32().Should().Be(5);
    }

    [Fact]
    public async Task Only_the_hashes_are_stored()
    {
        var body = await Json(await Post(("client_id", _tv)));
        var deviceCode = body.GetProperty("device_code").GetString()!;
        var userCode = body.GetProperty("user_code").GetString()!;

        using var scope = _factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<AuthHocDbContext>();
        var grant = await db.Grants.SingleAsync(g => g.Kind == GrantKind.Device && g.ClientId == _tv);

        grant.HandleHash.Should().Be(deviceCode.Sha256Hex()).And.NotBe(deviceCode);
        grant.UserCodeHash.Should().Be(UserCode.Normalize(userCode)!.Sha256Hex());
        grant.UserId.Should().BeNull();       // nobody has approved it
        grant.LastPolledAt.Should().BeNull(); // and it has never been polled
    }

    [Fact]
    public async Task Omitting_scope_falls_back_to_everything_the_client_may_request()
    {
        var body = await Json(await Post(("client_id", _tv)));

        using var scope = _factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<AuthHocDbContext>();
        var grant = await db.Grants.SingleAsync(g => g.Kind == GrantKind.Device && g.ClientId == _tv);

        grant.Scope.Should().Be("openid profile api.read");
        body.GetProperty("device_code").GetString().Should().NotBeNullOrEmpty();
    }

    [Fact]
    public async Task A_client_without_the_device_grant_is_refused()
    {
        var response = await Post(("client_id", _spa));

        response.StatusCode.Should().Be(HttpStatusCode.BadRequest);
        (await Json(response)).GetProperty("error").GetString().Should().Be("unauthorized_client");
    }

    [Fact]
    public async Task Asking_for_more_scope_than_allowed_is_refused()
    {
        var response = await Post(("client_id", _tv), ("scope", "openid api.write"));

        response.StatusCode.Should().Be(HttpStatusCode.BadRequest);
        (await Json(response)).GetProperty("error").GetString().Should().Be("invalid_scope");
    }

    [Fact]
    public async Task An_unknown_client_is_refused()
    {
        var response = await Post(("client_id", "nobody"));

        response.StatusCode.Should().Be(HttpStatusCode.Unauthorized);
        (await Json(response)).GetProperty("error").GetString().Should().Be("invalid_client");
    }

    [Fact]
    public async Task Each_request_gets_its_own_codes()
    {
        var first = await Json(await Post(("client_id", _tv)));
        var second = await Json(await Post(("client_id", _tv)));

        first.GetProperty("device_code").GetString().Should().NotBe(second.GetProperty("device_code").GetString());
        first.GetProperty("user_code").GetString().Should().NotBe(second.GetProperty("user_code").GetString());
    }

    [Fact]
    public async Task Discovery_advertises_the_endpoint_and_the_grant()
    {
        var doc = await Json(await _http.GetAsync("/.well-known/openid-configuration"));

        doc.GetProperty("device_authorization_endpoint").GetString().Should().EndWith(Path);
        doc.GetProperty("grant_types_supported").EnumerateArray().Select(e => e.GetString())
            .Should().Contain(Constants.GrantTypes.DeviceCode);
    }
}
