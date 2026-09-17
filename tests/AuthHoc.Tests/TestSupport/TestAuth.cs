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

    /// <summary>Registers <paramref name="schemeName"/> as a header-driven scheme and makes it the default.</summary>
    public static IServiceCollection AddTestScheme(this IServiceCollection services, string schemeName)
    {
        services
            .AddAuthentication(o =>
            {
                o.DefaultAuthenticateScheme = schemeName;
                o.DefaultChallengeScheme = schemeName;
            })
            .AddScheme<AuthenticationSchemeOptions, TestAuthHandler>(schemeName, _ => { });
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
    : AuthenticationHandler<AuthenticationSchemeOptions>(options, logger, encoder)
{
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
