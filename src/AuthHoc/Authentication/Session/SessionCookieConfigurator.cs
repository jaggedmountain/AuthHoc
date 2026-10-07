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
        options.AccessDeniedPath = "/AccessDenied";
        options.SlidingExpiration = true;
        options.ExpireTimeSpan = TimeSpan.FromMinutes(authentication.CookieLifetimeMinutes);
        options.Cookie.Name = CookieName;
        options.Cookie.HttpOnly = true;
        options.Cookie.SameSite = SameSiteMode.Lax;
        options.Cookie.SecurePolicy = oidc.RequireHttps ? CookieSecurePolicy.Always : CookieSecurePolicy.SameAsRequest;

        options.Events.OnRedirectToLogin = ctx => StatusOrRedirect(ctx, StatusCodes.Status401Unauthorized);
        options.Events.OnRedirectToAccessDenied = ctx => StatusOrRedirect(ctx, StatusCodes.Status403Forbidden);
        options.Events.OnValidatePrincipal = RejectUnusableAccounts;
        options.Events.OnSignedIn = ctx =>
            Recorder(ctx.HttpContext).StartedAsync(ctx.HttpContext, ctx.Principal!, ctx.HttpContext.RequestAborted);
        options.Events.OnSigningOut = RecordSignOut;
    }

    private static SessionRecorder Recorder(HttpContext http) => http.RequestServices.GetRequiredService<SessionRecorder>();

    /// <summary>
    /// Signing out names no principal, so the session is taken from <c>HttpContext.User</c>, which the
    /// authentication middleware has set on every sign-out path (logout page, end-session, authorize).
    /// Deliberately never re-authenticates the cookie here: during validation that would re-enter
    /// <see cref="RejectUnusableAccounts"/>, whose sign-out lands back here — an endless loop. That path records
    /// the end itself before signing out.
    /// </summary>
    private static Task RecordSignOut(CookieSigningOutContext ctx) =>
        ctx.HttpContext.User.FindFirst(Constants.ClaimTypes.SessionId) is null
            ? Task.CompletedTask
            : Recorder(ctx.HttpContext).EndedAsync(ctx.HttpContext.User, ctx.HttpContext.RequestAborted);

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

        var recorder = Recorder(ctx.HttpContext);
        if (status is null || status == UserStatus.Disabled || singleFactor)
        {
            await recorder.EndedAsync(ctx.Principal!, ctx.HttpContext.RequestAborted);
            ctx.RejectPrincipal();
            await ctx.HttpContext.SignOutAsync(AuthHocSchemes.Cookie);
            return;
        }

        // Keeps the session's last-seen time current; an ended session's cookie is refused.
        if (!await recorder.SeenAsync(ctx.Principal!, ctx.HttpContext.RequestAborted))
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
