using Microsoft.AspNetCore.Authentication;
using Microsoft.Extensions.DependencyInjection;

namespace AuthHoc.Tests.Oidc.Authorize;

/// <summary>
/// The Phase-0 stub already registers the real cookie handler under <see cref="AuthHocSchemes.Cookie"/>, and
/// <c>AddAuthentication().AddScheme</c> throws on a duplicate name. Swap the handler type in place instead, so
/// <c>X-Test-Claims</c> drives the cookie scheme exactly like <see cref="TestAuth.AddTestScheme"/> would.
/// </summary>
public static class CookieTestScheme
{
    public static IServiceCollection UseTestCookieScheme(this IServiceCollection services)
    {
        services.AddTransient<TestAuthHandler>();
        services.PostConfigure<AuthenticationOptions>(o =>
        {
            if (o.SchemeMap.TryGetValue(AuthHocSchemes.Cookie, out var scheme))
                scheme.HandlerType = typeof(TestAuthHandler);
            else
                o.AddScheme<TestAuthHandler>(AuthHocSchemes.Cookie, null);

            o.DefaultAuthenticateScheme = AuthHocSchemes.Cookie;
            o.DefaultChallengeScheme = AuthHocSchemes.Cookie;
        });
        return services;
    }
}
