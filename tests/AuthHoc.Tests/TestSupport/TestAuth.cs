using System.Security.Claims;
using System.Text.Encodings.Web;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authorization;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace AuthHoc.Tests.TestSupport;

/// <summary>
/// Header-driven authentication for endpoint tests that run before the real schemes exist in a worktree.
/// Send <c>X-Test-Claims: sub=alice;client_id=spa;scope=api.read</c> to be authenticated under the test scheme.
/// </summary>
public static class TestAuth
{
    public const string HeaderName = "X-Test-Claims";

    /// <summary>
    /// Registers <paramref name="schemeName"/> as a header-driven scheme and makes it the default.
    /// Replaces a real scheme of the same name (e.g. the JwtBearer <c>AuthHoc.Bearer</c>) when one is already registered.
    /// </summary>
    public static IServiceCollection AddTestScheme(this IServiceCollection services, string schemeName)
    {
        // Options callbacks run in registration order: the app's AddJwtBearer/AddCookie registered the scheme
        // earlier, so by the time this runs we can either retarget that scheme's handler or add a fresh one.
        services.AddAuthentication();
        services.AddTransient<TestAuthHandler>();
        services.Configure<AuthenticationOptions>(o =>
        {
            o.DefaultAuthenticateScheme = schemeName;
            o.DefaultChallengeScheme = schemeName;
            if (o.SchemeMap.TryGetValue(schemeName, out var existing))
                existing.HandlerType = typeof(TestAuthHandler);
            else
                o.AddScheme<TestAuthHandler>(schemeName, schemeName);
        });
        return services;
    }

    /// <summary>Registers a policy that only requires an authenticated user under <paramref name="schemeName"/>.</summary>
    public static IServiceCollection AddTestPolicy(this IServiceCollection services, string policyName, string schemeName)
    {
        services.AddAuthorization(o =>
            o.AddPolicy(policyName, p => p.AddAuthenticationSchemes(schemeName).RequireAuthenticatedUser()));
        return services;
    }

    public static string ClaimsHeader(params (string Type, string Value)[] claims) =>
        string.Join(';', claims.Select(c => $"{c.Type}={c.Value}"));
}

public sealed class TestAuthHandler(
    IOptionsMonitor<AuthenticationSchemeOptions> options,
    ILoggerFactory logger,
    UrlEncoder encoder)
    : AuthenticationHandler<AuthenticationSchemeOptions>(options, logger, encoder), IAuthenticationSignOutHandler
{
    /// <summary>Claims come from a header, so there is no ticket to drop — but the scheme has to accept a sign-out
    /// the way the cookie scheme it stands in for does, instead of throwing.</summary>
    public Task SignOutAsync(AuthenticationProperties? properties) => Task.CompletedTask;

    protected override Task<AuthenticateResult> HandleAuthenticateAsync()
    {
        if (!Request.Headers.TryGetValue(TestAuth.HeaderName, out var raw) || string.IsNullOrWhiteSpace(raw))
            return Task.FromResult(AuthenticateResult.NoResult());

        var claims = raw.ToString()
            .Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Select(pair => pair.Split('=', 2))
            .Where(kv => kv.Length == 2)
            .Select(kv => new Claim(kv[0], kv[1]));

        var identity = new ClaimsIdentity(claims, Scheme.Name, "sub", "role");
        var ticket = new AuthenticationTicket(new ClaimsPrincipal(identity), Scheme.Name);
        return Task.FromResult(AuthenticateResult.Success(ticket));
    }
}
