using System.Net;
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.DependencyInjection;
using NSubstitute;

namespace AuthHoc.Tests.Pages;

/// <summary>Boots the real app (services the pages depend on are substituted) and checks status + key markup. No browser.</summary>
public class PageRenderTests
{
    private static AppFactory Factory() => new()
    {
        ConfigureServices = s =>
        {
            s.AddSingleton(Substitute.For<IPasswordSignIn>());
            s.AddSingleton(Substitute.For<ITotpService>());
            s.AddSingleton(Substitute.For<ISessionPrincipalFactory>());
            s.AddSingleton(Substitute.For<IConsentStore>());
            s.AddSingleton(Substitute.For<IClaimsComposer>());
        },
    };

    private static HttpClient Client(AppFactory factory) =>
        factory.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false });

    [Fact]
    public async Task Landing_renders_logo_wordmark_and_sign_in()
    {
        using var factory = Factory();
        using var client = Client(factory);

        var response = await client.GetAsync("/");
        var html = await response.Content.ReadAsStringAsync();

        response.StatusCode.Should().Be(HttpStatusCode.OK);
        html.Should().Contain("authhoc-lockup-stacked-light.svg").And.Contain("authhoc-lockup-stacked-dark.svg")
            .And.Contain("alt=\"AuthHoc\"").And.Contain("href=\"/Login\"").And.Contain("css/app.css");
    }

    [Fact]
    public async Task Login_renders_form_with_antiforgery_and_preserves_local_return_url()
    {
        using var factory = Factory();
        using var client = Client(factory);

        var response = await client.GetAsync("/Login?returnUrl=%2Foidc%2Fauthorize%3Fclient_id%3Dspa");
        var html = await response.Content.ReadAsStringAsync();

        response.StatusCode.Should().Be(HttpStatusCode.OK);
        html.Should().Contain("method=\"post\"").And.Contain("__RequestVerificationToken")
            .And.Contain("name=\"Username\"").And.Contain("name=\"Password\"").And.Contain("type=\"password\"")
            .And.Contain("value=\"/oidc/authorize?client_id=spa\"");
    }

    [Fact]
    public async Task Login_drops_a_foreign_return_url()
    {
        using var factory = Factory();
        using var client = Client(factory);

        var html = await client.GetStringAsync("/Login?returnUrl=https%3A%2F%2Fevil.example");

        html.Should().NotContain("evil.example");
    }

    [Fact]
    public async Task Login_totp_without_challenge_redirects_to_login()
    {
        using var factory = Factory();
        using var client = Client(factory);

        var response = await client.GetAsync("/Login/Totp");

        response.StatusCode.Should().Be(HttpStatusCode.Redirect);
        response.Headers.Location!.ToString().Should().EndWith("/Login");
    }

    [Fact]
    public async Task Pending_renders()
    {
        using var factory = Factory();
        using var client = Client(factory);

        var response = await client.GetAsync("/Login/Pending");
        var html = await response.Content.ReadAsStringAsync();

        response.StatusCode.Should().Be(HttpStatusCode.OK);
        html.Should().Contain("Awaiting review");
    }

    [Fact]
    public async Task Error_renders_friendly_copy_and_echoes_description_encoded()
    {
        using var factory = Factory();
        using var client = Client(factory);

        var response = await client.GetAsync("/Error?error=invalid_scope&error_description=%3Cb%3Ex%3C%2Fb%3E");
        var html = await response.Content.ReadAsStringAsync();

        response.StatusCode.Should().Be(HttpStatusCode.OK);
        html.Should().Contain("Invalid scope").And.Contain("&lt;b&gt;x&lt;/b&gt;").And.NotContain("<b>x</b>");
    }

    [Theory]
    [InlineData("/Account")]
    [InlineData("/Account/Totp")]
    [InlineData("/Account/Claims")]
    [InlineData("/Consent?client_id=spa&scope=openid&returnUrl=%2Foidc%2Fauthorize")]
    public async Task Protected_pages_challenge_anonymous_users_to_login(string path)
    {
        using var factory = Factory();
        using var client = Client(factory);

        var response = await client.GetAsync(path);

        response.StatusCode.Should().Be(HttpStatusCode.Redirect);
        response.Headers.Location!.ToString().Should().Contain("/Login");
    }

    [Fact]
    public async Task Logout_renders_signed_out_state_for_anonymous_users()
    {
        using var factory = Factory();
        using var client = Client(factory);

        var response = await client.GetAsync("/Logout");
        var html = await response.Content.ReadAsStringAsync();

        response.StatusCode.Should().Be(HttpStatusCode.OK);
        html.Should().Contain("signed out");
    }

    [Fact]
    public async Task Every_brand_asset_the_page_references_is_served()
    {
        using var factory = Factory();
        using var client = Client(factory);
        var html = await (await client.GetAsync("/")).Content.ReadAsStringAsync();

        // Lifted from the rendered page rather than listed here, so renaming or dropping a
        // file in wwwroot fails this test instead of shipping a broken image.
        var assets = Regex.Matches(html, @"(?:src|srcset|href)=""(/(?:img/[^""]+|favicon\.[a-z]+))""")
            .Select(m => m.Groups[1].Value).Distinct().ToList();

        assets.Should().Contain(["/favicon.ico", "/favicon.svg",
            "/img/authhoc-lockup-stacked-light.svg", "/img/authhoc-lockup-stacked-dark.svg",
            "/img/authhoc-wordmark-light.svg", "/img/authhoc-wordmark-dark.svg"]);
        foreach (var path in assets)
        {
            var response = await client.GetAsync(path);
            response.StatusCode.Should().Be(HttpStatusCode.OK, path);
            if (path.EndsWith(".svg"))
                response.Content.Headers.ContentType!.MediaType.Should().Be("image/svg+xml", path);
        }
    }
}
