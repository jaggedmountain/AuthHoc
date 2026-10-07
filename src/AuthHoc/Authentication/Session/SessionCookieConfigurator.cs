using System.Security.Claims;
using AuthHoc.Abstractions;
using AuthHoc.Data;
using AuthHoc.Domain;
using AuthHoc.Oidc;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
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
        options.Events.OnValidatePrincipal = RejectUnusableAccounts;
    }

    /// <summary>
    /// Re-reads the account on every request carrying a session: disabling or deleting a user — or switching on
    /// <see cref="AuthenticationOptions.RequireTotp"/> — has to take effect immediately, not when their sliding
    /// cookie eventually lapses. PendingReview keeps its session — certificate
    /// sign-in mints one deliberately so the UI can show the waiting page — but carries no capability of its own.
    /// </summary>
    private static async Task RejectUnusableAccounts(CookieValidatePrincipalContext ctx)
    {
        var subject = ctx.Principal?.FindFirstValue(Constants.ClaimTypes.Subject);
        if (string.IsNullOrEmpty(subject))
            return;

        var db = ctx.HttpContext.RequestServices.GetRequiredService<AuthHocDbContext>();
        var status = await db.FindStatusAsync(subject, ctx.HttpContext.RequestAborted);

        // RequireTotp takes effect at once: a single-factor session from before it was switched on ends here,
        // rather than lasting until its sliding cookie lapses.
        var options = ctx.HttpContext.RequestServices.GetRequiredService<AuthenticationOptions>();
        var singleFactor = options.RequireTotp &&
                           !SecondFactor.Satisfied(ctx.Principal!.FindAll(Constants.ClaimTypes.Amr).Select(c => c.Value));

        if (status is null || status == UserStatus.Disabled || singleFactor)
        {
            ctx.RejectPrincipal();
            await ctx.HttpContext.SignOutAsync(AuthHocSchemes.Cookie);
        }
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
