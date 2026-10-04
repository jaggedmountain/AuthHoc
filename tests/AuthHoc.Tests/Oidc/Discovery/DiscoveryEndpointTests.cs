using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using AuthHoc.Data;
using AuthHoc.Oidc;
using AuthHoc.Oidc.Discovery;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.Extensions.DependencyInjection;

namespace AuthHoc.Tests.Oidc.Discovery;

public class DiscoveryEndpointTests
{
    private static string Host() => $"{Guid.NewGuid():n}.example.test";

    /// <summary>
    /// <c>AppSettings</c> is bound in Program.cs before <see cref="AppFactory.Settings"/> reaches configuration, so Oidc
    /// options are overridden at the DI level instead (every Oidc service resolves the <see cref="OidcOptions"/> singleton).
    /// </summary>
    private static AppFactory Factory(Action<OidcOptions>? oidc = null, string? pathBase = null) => new()
    {
        ConfigureServices = services =>
        {
            if (oidc is not null)
            {
                var options = new OidcOptions { RequireHttps = false };
                oidc(options);
                services.AddSingleton(options);
            }

            if (pathBase is not null)
                services.AddTransient<IStartupFilter>(_ => new PathBaseStartupFilter(pathBase));
        },
    };

    private static async Task<DiscoveryDocument> GetAsync(HttpClient client, string host, string path = "/.well-known/openid-configuration")
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, path);
        request.Headers.Host = host;
        using var response = await client.SendAsync(request);
        response.StatusCode.Should().Be(HttpStatusCode.OK);
        response.Content.Headers.ContentType!.MediaType.Should().Be("application/json");
        return (await response.Content.ReadFromJsonAsync<DiscoveryDocument>())!;
    }

    [Fact]
    public async Task Issuer_and_endpoints_reflect_the_request_host()
    {
        using var factory = Factory();
        using var client = factory.CreateClient();
        var host = Host();

        var doc = await GetAsync(client, host);

        doc.Issuer.Should().Be($"http://{host}");
        doc.TokenEndpoint.Should().Be($"http://{host}/oidc/token");
        doc.JwksUri.Should().Be($"http://{host}/.well-known/jwks");
        doc.ScopesSupported.Should().Contain("openid");
    }

    [Fact]
    public async Task Request_features_are_advertised_explicitly()
    {
        using var factory = Factory();
        using var client = factory.CreateClient();

        // Read raw: an absent request_uri_parameter_supported means true (Discovery §3), so presence is the point.
        using var json = JsonDocument.Parse(await client.GetStringAsync("/.well-known/openid-configuration"));
        var root = json.RootElement;

        root.GetProperty("request_parameter_supported").GetBoolean().Should().BeFalse();
        root.GetProperty("request_uri_parameter_supported").GetBoolean().Should().BeFalse();
        root.GetProperty("claims_parameter_supported").GetBoolean().Should().BeTrue();
        root.GetProperty("acr_values_supported").EnumerateArray().Select(e => e.GetString())
            .Should().Equal("urn:authhoc:acr:single-factor", "urn:authhoc:acr:multi-factor");
        root.GetProperty("authorization_response_iss_parameter_supported").GetBoolean().Should().BeTrue();
    }

    [Fact]
    public async Task Issuer_reflects_path_base()
    {
        using var factory = Factory(pathBase: "/auth");
        using var client = factory.CreateClient();
        var host = Host();

        var doc = await GetAsync(client, host, "/auth/.well-known/openid-configuration");

        doc.Issuer.Should().Be($"http://{host}/auth");
        doc.AuthorizationEndpoint.Should().Be($"http://{host}/auth/oidc/authorize");
        doc.JwksUri.Should().Be($"http://{host}/auth/.well-known/jwks");
    }

    [Fact]
    public async Task Fixed_issuer_wins_over_the_request_host()
    {
        using var factory = Factory(o => o.Issuer = "https://fixed.example/");
        using var client = factory.CreateClient();

        var doc = await GetAsync(client, Host());

        doc.Issuer.Should().Be("https://fixed.example");
        doc.TokenEndpoint.Should().Be("https://fixed.example/oidc/token");
    }

    [Fact]
    public async Task Oidc_path_is_honored()
    {
        using var factory = Factory(o => o.Path = "/connect");
        using var client = factory.CreateClient();
        var host = Host();

        var doc = await GetAsync(client, host);

        doc.TokenEndpoint.Should().Be($"http://{host}/connect/token");
    }

    [Fact]
    public async Task Document_is_cached_per_issuer()
    {
        using var factory = Factory();
        using var client = factory.CreateClient();
        var hostA = Host();
        var hostB = Host();
        var scopeName = $"scope.{Guid.NewGuid():n}";

        var before = await GetAsync(client, hostA);
        before.ScopesSupported.Should().NotContain(scopeName);

        using (var scope = factory.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<AuthHocDbContext>();
            db.Resources.Add(Builders.AResource().WithId($"res-{Guid.NewGuid():n}").WithoutScopes().WithScope(scopeName, "custom_claim").Build());
            await db.SaveChangesAsync();
        }

        var cachedA = await GetAsync(client, hostA);
        cachedA.ScopesSupported.Should().NotContain(scopeName, "the document for this issuer is served from cache");

        var freshB = await GetAsync(client, hostB);
        freshB.Issuer.Should().Be($"http://{hostB}");
        freshB.ScopesSupported.Should().Contain(scopeName, "a new issuer builds its own document");
        freshB.ClaimsSupported.Should().Contain("custom_claim");

        factory.Services.GetRequiredService<DiscoveryDocumentCache>().Invalidate($"http://{hostA}");
        (await GetAsync(client, hostA)).ScopesSupported.Should().Contain(scopeName);
    }

    /// <summary>Stands in for Program.cs's <c>UsePathBase(settings.PathBase)</c>, which the factory's settings cannot reach.</summary>
    private sealed class PathBaseStartupFilter(string pathBase) : IStartupFilter
    {
        public Action<IApplicationBuilder> Configure(Action<IApplicationBuilder> next) => app =>
        {
            app.UsePathBase(pathBase);
            next(app);
        };
    }
}
