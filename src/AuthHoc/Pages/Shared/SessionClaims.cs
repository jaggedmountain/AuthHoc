using System.Security.Claims;
using AuthHoc.Domain;

namespace AuthHoc.Pages.Shared;

/// <summary>Typed readers for the cookie principal produced by <see cref="Abstractions.ISessionPrincipalFactory"/>.</summary>
public static class SessionClaims
{
    public static string? UserId(this ClaimsPrincipal principal) =>
        principal.FindFirst(Constants.ClaimTypes.Subject)?.Value;

    /// <summary>The subject claim, or throws — for handlers that sit behind <c>[Authorize]</c>.</summary>
    public static string RequiredUserId(this ClaimsPrincipal principal) =>
        principal.UserId() ?? throw new InvalidOperationException("Authenticated principal has no 'sub' claim.");

    public static string? Username(this ClaimsPrincipal principal) =>
        principal.FindFirst(Constants.ClaimTypes.Name)?.Value ?? principal.Identity?.Name;

    public static IReadOnlyList<string> Roles(this ClaimsPrincipal principal) =>
        principal.FindAll(Constants.ClaimTypes.Role).Select(c => c.Value).Distinct().ToList();

    public static IReadOnlyList<string> Amr(this ClaimsPrincipal principal) =>
        principal.FindAll(Constants.ClaimTypes.Amr).Select(c => c.Value).Distinct().ToList();

    public static string? SessionId(this ClaimsPrincipal principal) =>
        principal.FindFirst(Constants.ClaimTypes.SessionId)?.Value;

    public static DateTimeOffset? AuthTime(this ClaimsPrincipal principal)
    {
        var raw = principal.FindFirst(Constants.ClaimTypes.AuthTime)?.Value;
        return long.TryParse(raw, out var unix) ? DateTimeOffset.FromUnixTimeSeconds(unix) : null;
    }
}
