using System.Net;
using System.Net.Http.Headers;
using System.Security.Claims;
using AuthHoc.Oidc;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Time.Testing;

namespace AuthHoc.Tests.Oidc.Bearer;

/// <summary>End-to-end: a token from <see cref="ITokenIssuer"/> authenticates against the <c>AuthHoc.Bearer</c> scheme over HTTP.</summary>
public class BearerAuthenticationTests
{
    private const string ProtectedPath = "/__test/bearer";

    /// <summary>Oidc options are overridden at the DI level because Program.cs binds <c>AppSettings</c> before factory settings apply.</summary>
    private static AppFactory Factory(FakeTimeProvider time, Action<OidcOptions>? oidc = null) => new()
    {
        ConfigureServices = services =>
        {
            services.AddSingleton<TimeProvider>(time);
            services.AddTransient<IStartupFilter, ProtectedEndpointStartupFilter>();
            if (oidc is not null)
            {
                var options = new OidcOptions { RequireHttps = false };
                oidc(options);
                services.AddSingleton(options);
            }
        },
    };

    private static TokenDescriptor Descriptor(string issuer = "http://localhost", string subject = "alice") =>
        new(issuer, subject, "spa", ["api"], "openid api.read", [new Claim("role", "editor")], TimeSpan.FromHours(1), null, null, "sid-1");

    private static async Task<HttpResponseMessage> CallAsync(HttpClient client, string? token)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, ProtectedPath);
        if (token is not null)
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        return await client.SendAsync(request);
    }

    [Fact]
    public async Task Issued_access_token_is_accepted()
    {
        var time = FakeTime.At();
        using var factory = Factory(time);
        using var client = factory.CreateClient();
        var token = await factory.Services.GetRequiredService<ITokenIssuer>().IssueAccessTokenAsync(Descriptor(), CancellationToken.None);

        using var response = await CallAsync(client, token);

        response.StatusCode.Should().Be(HttpStatusCode.OK);
        (await response.Content.ReadAsStringAsync()).Should().Be("alice|spa|openid api.read|editor");
    }

    [Fact]
    public async Task Missing_token_is_challenged()
    {
        using var factory = Factory(FakeTime.At());
        using var client = factory.CreateClient();

        using var response = await CallAsync(client, null);

        response.StatusCode.Should().Be(HttpStatusCode.Unauthorized);
        response.Headers.WwwAuthenticate.ToString().Should().Contain("Bearer");
    }

    [Fact]
    public async Task Token_for_another_issuer_is_rejected()
    {
        var time = FakeTime.At();
        using var factory = Factory(time);
        using var client = factory.CreateClient();
        var token = await factory.Services.GetRequiredService<ITokenIssuer>().IssueAccessTokenAsync(Descriptor(issuer: "http://other.example"), CancellationToken.None);

        using var response = await CallAsync(client, token);

        response.StatusCode.Should().Be(HttpStatusCode.Unauthorized);
    }

    [Fact]
    public async Task Issuer_is_derived_from_the_request_host()
    {
        var time = FakeTime.At();
        using var factory = Factory(time);
        using var client = factory.CreateClient();
        var token = await factory.Services.GetRequiredService<ITokenIssuer>().IssueAccessTokenAsync(Descriptor(issuer: "http://auth.example.test"), CancellationToken.None);

        using var request = new HttpRequestMessage(HttpMethod.Get, ProtectedPath);
        request.Headers.Host = "auth.example.test";
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        using var response = await client.SendAsync(request);

        response.StatusCode.Should().Be(HttpStatusCode.OK);
    }

    [Fact]
    public async Task Fixed_issuer_is_used_when_configured()
    {
        var time = FakeTime.At();
        using var factory = Factory(time, o => o.Issuer = "https://fixed.example");
        using var client = factory.CreateClient();
        var issuer = factory.Services.GetRequiredService<ITokenIssuer>();
        var good = await issuer.IssueAccessTokenAsync(Descriptor(issuer: "https://fixed.example"), CancellationToken.None);
        var bad = await issuer.IssueAccessTokenAsync(Descriptor(issuer: "http://localhost"), CancellationToken.None);

        (await CallAsync(client, good)).StatusCode.Should().Be(HttpStatusCode.OK);
        (await CallAsync(client, bad)).StatusCode.Should().Be(HttpStatusCode.Unauthorized);
    }

    [Fact]
    public async Task Id_token_is_not_accepted_as_a_bearer_token()
    {
        var time = FakeTime.At();
        using var factory = Factory(time);
        using var client = factory.CreateClient();
        var idToken = await factory.Services.GetRequiredService<ITokenIssuer>().IssueIdTokenAsync(Descriptor(), null, CancellationToken.None);

        using var response = await CallAsync(client, idToken);

        response.StatusCode.Should().Be(HttpStatusCode.Unauthorized);
    }

    [Fact]
    public async Task Expired_token_is_rejected_using_the_TimeProvider()
    {
        var time = FakeTime.At();
        using var factory = Factory(time);
        using var client = factory.CreateClient();
        var token = await factory.Services.GetRequiredService<ITokenIssuer>().IssueAccessTokenAsync(Descriptor(), CancellationToken.None);

        (await CallAsync(client, token)).StatusCode.Should().Be(HttpStatusCode.OK);
        time.Advance(TimeSpan.FromHours(1) + TimeSpan.FromMinutes(2));
        (await CallAsync(client, token)).StatusCode.Should().Be(HttpStatusCode.Unauthorized);
    }

    [Fact]
    public async Task Token_signed_by_an_unknown_key_is_rejected()
    {
        var time = FakeTime.At();
        using var factory = Factory(time);
        using var other = new AuthHoc.Tests.Oidc.Keys.RingHarness();
        using var client = factory.CreateClient();
        var token = await new AuthHoc.Oidc.Tokens.TokenIssuer(other.Ring, time).IssueAccessTokenAsync(Descriptor(), CancellationToken.None);

        using var response = await CallAsync(client, token);

        response.StatusCode.Should().Be(HttpStatusCode.Unauthorized);
    }

    /// <summary>Maps a bearer-only endpoint ahead of the app's own pipeline so the scheme can be exercised without another slice's routes.</summary>
    private sealed class ProtectedEndpointStartupFilter : IStartupFilter
    {
        public Action<IApplicationBuilder> Configure(Action<IApplicationBuilder> next) => app =>
        {
            app.UseRouting();
            app.UseAuthentication();
            app.UseAuthorization();
            app.UseEndpoints(endpoints =>
            {
                endpoints.MapGet(ProtectedPath, (HttpContext ctx) =>
                {
                    var user = ctx.User;
                    var roles = string.Join(',', user.FindAll("role").Select(c => c.Value));
                    return Results.Text($"{user.FindFirst("sub")?.Value}|{user.FindFirst("client_id")?.Value}|{user.FindFirst("scope")?.Value}|{roles}");
                }).RequireAuthorization(p => p.AddAuthenticationSchemes(AuthHocSchemes.Bearer).RequireAuthenticatedUser());
            });
            next(app);
        };
    }
}
