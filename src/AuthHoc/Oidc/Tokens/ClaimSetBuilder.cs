using System.Security.Claims;
using AuthHoc.Domain;

namespace AuthHoc.Oidc.Tokens;

/// <summary>
/// Folds <see cref="Claim"/>s into a JWT payload dictionary, typed per <see cref="StandardClaimValues"/>: one value →
/// scalar, several → array (standard claims stay scalar). Reserved names are never overwritten.
/// </summary>
public static class ClaimSetBuilder
{
    /// <summary>
    /// Names the token envelope owns. Composed claims are user and client data — an admin- or client-set claim
    /// called <c>exp</c> or <c>aud</c> must never reach the payload, where it would contradict the real value.
    /// </summary>
    private static readonly HashSet<string> Protocol = new(StringComparer.Ordinal)
    {
        "iss", "sub", "aud", "exp", "nbf", "iat", "jti", "typ", "cnf", "azp", "nonce", "at_hash", "c_hash",
        Constants.ClaimTypes.AuthTime, Constants.ClaimTypes.SessionId, Constants.ClaimTypes.Amr, Constants.ClaimTypes.Acr,
        Constants.ClaimTypes.ClientId, Constants.ClaimTypes.Scope, Constants.ClaimTypes.GrantChain,
    };

    public static void AddClaims(IDictionary<string, object> payload, IEnumerable<Claim> claims, Func<string, bool>? typeFilter = null)
    {
        foreach (var group in claims.Where(c => typeFilter is null || typeFilter(c.Type)).GroupBy(c => c.Type, StringComparer.Ordinal))
        {
            if (payload.ContainsKey(group.Key) || Protocol.Contains(group.Key))
                continue;

            var values = group.Select(c => c.Value).Distinct(StringComparer.Ordinal).ToArray();
            payload[group.Key] = StandardClaimValues.Shape(group.Key, values);
        }
    }
}
