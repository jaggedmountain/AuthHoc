using AuthHoc.Abstractions;
using AuthHoc.Oidc;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Options;

namespace AuthHoc.Authentication;

/// <summary>
/// Shapes the <see cref="AuthHocSchemes.Cookie"/> scheme from <see cref="AuthenticationOptions"/> and
/// <see cref="OidcOptions.RequireHttps"/>. Runs as a post-configure so the Oidc singleton is resolved lazily from DI.
/// </summary>
public sealed class SessionCookieConfigurator(AuthenticationOptions authentication, OidcOptions oidc, TimeProvider time)
    : IPostConfigureOptions<CookieAuthenticationOptions>
{
    public const string CookieName = "AuthHoc.Session";

    /// <summary>Paths under which an unauthenticated request gets a status code instead of a login redirect.</summary>
    private static readonly PathString ApiPrefix = new("/api");

    public void PostConfigure(string? name, CookieAuthenticationOptions options)
    {
        if (name != AuthHocSchemes.Cookie)
            return;

        options.TimeProvider = time;
        options.LoginPath = "/Login";
        options.LogoutPath = "/Logout";
        options.SlidingExpiration = true;
        options.ExpireTimeSpan = TimeSpan.FromMinutes(authentication.CookieLifetimeMinutes);
        options.Cookie.Name = CookieName;
        options.Cookie.HttpOnly = true;
        options.Cookie.SameSite = SameSiteMode.Lax;
        options.Cookie.SecurePolicy = oidc.RequireHttps ? CookieSecurePolicy.Always : CookieSecurePolicy.SameAsRequest;

        options.Events.OnRedirectToLogin = ctx => StatusOrRedirect(ctx, StatusCodes.Status401Unauthorized);
        options.Events.OnRedirectToAccessDenied = ctx => StatusOrRedirect(ctx, StatusCodes.Status403Forbidden);
    }

    private static Task StatusOrRedirect(RedirectContext<CookieAuthenticationOptions> ctx, int apiStatus)
    {
        if (ctx.Request.Path.StartsWithSegments(ApiPrefix))
            ctx.Response.StatusCode = apiStatus;
        else
            ctx.Response.Redirect(ctx.RedirectUri);
        return Task.CompletedTask;
    }
}
