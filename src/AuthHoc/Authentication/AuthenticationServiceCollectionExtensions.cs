using AuthHoc.Abstractions;
using AuthHoc.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;

namespace Microsoft.Extensions.DependencyInjection;

public static class AuthenticationServiceCollectionExtensions
{
    /// <summary>
    /// Phase-0 stub: cookie scheme only so pages can use [Authorize]. Agent E adds password/TOTP/certificate
    /// services, the certificate schemes, and the policy scheme that routes pages→cookie and APIs→bearer.
    /// </summary>
    public static IServiceCollection AddAuthHocAuthentication(this IServiceCollection services, AuthenticationOptions options)
    {
        services.AddSingleton(options);

        services
            .AddAuthentication(AuthHocSchemes.Cookie)
            .AddCookie(AuthHocSchemes.Cookie, cookie =>
            {
                cookie.LoginPath = "/Login";
                cookie.LogoutPath = "/Logout";
                cookie.SlidingExpiration = true;
                cookie.ExpireTimeSpan = TimeSpan.FromMinutes(options.CookieLifetimeMinutes);
            });

        services.AddAuthorization();
        return services;
    }
}
