using System.Security.Claims;
using AuthHoc.Domain;

namespace AuthHoc.Oidc.Authorize;

/// <summary>The cookie session as Authorize sees it: <c>sub</c>, <c>auth_time</c> (unix seconds), <c>sid</c> and <c>amr</c>.</summary>
public sealed record AuthenticatedSession(string Subject, DateTimeOffset? AuthTime, string? SessionId, IReadOnlyList<string> Amr)
{
    /// <summary>Null when the principal is not authenticated or carries no subject.</summary>
    public static AuthenticatedSession? From(ClaimsPrincipal user)
    {
        if (user.Identity?.IsAuthenticated != true)
            return null;

        var subject = user.FindFirstValue(Constants.ClaimTypes.Subject) ?? user.FindFirstValue(ClaimTypes.NameIdentifier);
        if (string.IsNullOrEmpty(subject))
            return null;

        DateTimeOffset? authTime = long.TryParse(user.FindFirstValue(Constants.ClaimTypes.AuthTime), out var seconds)
            ? DateTimeOffset.FromUnixTimeSeconds(seconds)
            : null;

        var amr = user.FindAll(Constants.ClaimTypes.Amr).Select(c => c.Value).Distinct(StringComparer.Ordinal).ToArray();
        return new AuthenticatedSession(subject, authTime, user.FindFirstValue(Constants.ClaimTypes.SessionId), amr);
    }
}
