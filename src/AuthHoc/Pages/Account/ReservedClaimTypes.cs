using AuthHoc.Domain;

namespace AuthHoc.Pages.Account;

/// <summary>
/// Claim types a user may not self-assert through the UI: identity, session, token-envelope, and authorization claims
/// that the server itself is authoritative for.
/// </summary>
public static class ReservedClaimTypes
{
    private static readonly HashSet<string> Reserved = new(StringComparer.OrdinalIgnoreCase)
    {
        Constants.ClaimTypes.Subject,
        Constants.ClaimTypes.Name,
        Constants.ClaimTypes.AuthTime,
        Constants.ClaimTypes.Amr,
        Constants.ClaimTypes.SessionId,
        Constants.ClaimTypes.ClientId,
        Constants.ClaimTypes.Scope,
        Constants.ClaimTypes.Role,
        "roles", "iss", "aud", "exp", "iat", "nbf", "jti", "nonce", "at_hash", "c_hash", "azp", "acr",
        "preferred_username",
    };

    public static bool IsReserved(string type) => Reserved.Contains(type.Trim());
}
