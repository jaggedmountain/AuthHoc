using System.Security.Claims;
using AuthHoc.Abstractions;
using AuthHoc.Domain;
using AuthHoc.Oidc.Extensions;

namespace AuthHoc.Authentication;

/// <summary>
/// Admin rule: a session identity (authentication type <see cref="AuthHocSchemes.Cookie"/>) needs the
/// <see cref="Constants.AdminRole"/> role; any other identity is a token and needs the admin scope.
/// The split matters: access tokens carry composed user claims, so a <c>role=admin</c> claim set through the
/// Claims API must never grant admin access on its own.
/// </summary>
public static class AdminAccess
{
    public static bool IsAdmin(ClaimsPrincipal user, string adminScope) =>
        user.Identities.Any(identity => identity.IsAuthenticated && IsAdmin(identity, adminScope));

    private static bool IsAdmin(ClaimsIdentity identity, string adminScope) =>
        identity.AuthenticationType == AuthHocSchemes.Cookie
            ? identity.HasClaim(Constants.ClaimTypes.Role, Constants.AdminRole)
            : identity.FindAll(Constants.ClaimTypes.Scope).Any(c => c.Value.HasToken(adminScope));
}
