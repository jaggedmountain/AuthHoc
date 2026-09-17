using System.Security.Claims;
using AuthHoc.Abstractions;
using AuthHoc.Domain;
using AuthHoc.Oidc.Extensions;

namespace AuthHoc.Authentication;

/// <summary>Builds the cookie principal: <c>sub, name, auth_time, amr[], sid, role[]</c>.</summary>
public sealed class SessionPrincipalFactory : ISessionPrincipalFactory
{
    public ClaimsPrincipal Create(User user, IEnumerable<string> amr, DateTimeOffset authTime, string sessionId)
    {
        var claims = new List<Claim>
        {
            new(Constants.ClaimTypes.Subject, user.Id),
            new(Constants.ClaimTypes.Name, user.Username),
            new(Constants.ClaimTypes.AuthTime, authTime.ToUnixTimeSeconds().ToString(), ClaimValueTypes.Integer64),
            new(Constants.ClaimTypes.SessionId, sessionId),
        };
        claims.AddRange(amr.Distinct(StringComparer.Ordinal).Select(m => new Claim(Constants.ClaimTypes.Amr, m)));
        claims.AddRange(user.Roles.Tokens().Select(r => new Claim(Constants.ClaimTypes.Role, r)));

        var identity = new ClaimsIdentity(claims, AuthHocSchemes.Cookie, Constants.ClaimTypes.Name, Constants.ClaimTypes.Role);
        return new ClaimsPrincipal(identity);
    }
}
