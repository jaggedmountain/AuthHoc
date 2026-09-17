using AuthHoc.Authentication;
using AuthHoc.Oidc;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Http;

namespace AuthHoc.Tests.Authentication;

public class SessionCookieConfiguratorTests
{
    private static CookieAuthenticationOptions Configure(bool requireHttps, string? schemeName = AuthHocSchemes.Cookie)
    {
        var configurator = new SessionCookieConfigurator(
            new AuthenticationOptions { CookieLifetimeMinutes = 90 },
            new OidcOptions { RequireHttps = requireHttps },
            FakeTime.At());
        var options = new CookieAuthenticationOptions();
        configurator.PostConfigure(schemeName, options);
        return options;
    }

    [Fact]
    public void Shapes_the_session_cookie_from_options()
    {
        var options = Configure(requireHttps: true);

        options.LoginPath.Value.Should().Be("/Login");
        options.LogoutPath.Value.Should().Be("/Logout");
        options.SlidingExpiration.Should().BeTrue();
        options.ExpireTimeSpan.Should().Be(TimeSpan.FromMinutes(90));
        options.Cookie.Name.Should().Be("AuthHoc.Session");
        options.Cookie.SameSite.Should().Be(SameSiteMode.Lax);
        options.Cookie.HttpOnly.Should().BeTrue();
        options.Cookie.SecurePolicy.Should().Be(CookieSecurePolicy.Always);
    }

    [Fact]
    public void Secure_policy_follows_the_request_when_https_is_not_required()
    {
        Configure(requireHttps: false).Cookie.SecurePolicy.Should().Be(CookieSecurePolicy.SameAsRequest);
    }

    [Fact]
    public void Ignores_other_cookie_schemes()
    {
        Configure(requireHttps: true, schemeName: "Other").LoginPath.Value.Should().NotBe("/Login");
    }
}
