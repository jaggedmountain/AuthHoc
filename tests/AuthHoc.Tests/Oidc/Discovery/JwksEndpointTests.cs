using System.Net;
using System.Text.Json;
using Microsoft.Extensions.DependencyInjection;

namespace AuthHoc.Tests.Oidc.Discovery;

public class JwksEndpointTests
{
    [Fact]
    public async Task Publishes_the_ring_keys_in_jwks_shape()
    {
        using var factory = new AppFactory();
        using var client = factory.CreateClient();
        var current = await factory.Services.GetRequiredService<ISigningKeyRing>().GetCurrentAsync(CancellationToken.None);

        using var response = await client.GetAsync("/.well-known/jwks");

        response.StatusCode.Should().Be(HttpStatusCode.OK);
        using var json = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        json.RootElement.EnumerateObject().Select(p => p.Name).Should().Equal("keys");

        var keys = json.RootElement.GetProperty("keys").EnumerateArray().ToList();
        keys.Should().NotBeEmpty();
        var key = keys.Single(k => k.GetProperty("kid").GetString() == current.Key.KeyId);
        key.EnumerateObject().Select(p => p.Name).Should().Equal("kty", "use", "kid", "alg", "n", "e");
        key.GetProperty("kty").GetString().Should().Be("RSA");
        key.GetProperty("use").GetString().Should().Be("sig");
        key.GetProperty("alg").GetString().Should().Be("RS256");
        key.GetProperty("n").GetString().Should().NotBeNullOrEmpty();
        key.GetProperty("e").GetString().Should().Be("AQAB");
    }

    [Fact]
    public async Task Generates_a_key_automatically_on_first_request()
    {
        using var factory = new AppFactory();
        using var client = factory.CreateClient();

        using var response = await client.GetAsync("/.well-known/jwks");

        using var json = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        json.RootElement.GetProperty("keys").GetArrayLength().Should().BeGreaterThanOrEqualTo(1);
    }
}
