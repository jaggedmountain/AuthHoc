using System.Security.Claims;

namespace AuthHoc.Oidc.Tokens;

/// <summary>Folds <see cref="Claim"/>s into a JWT payload dictionary: one value → string, several → array. Reserved names are never overwritten.</summary>
public static class ClaimSetBuilder
{
    public static void AddClaims(IDictionary<string, object> payload, IEnumerable<Claim> claims, Func<string, bool>? typeFilter = null)
    {
        foreach (var group in claims.Where(c => typeFilter is null || typeFilter(c.Type)).GroupBy(c => c.Type, StringComparer.Ordinal))
        {
            if (payload.ContainsKey(group.Key))
                continue;

            var values = group.Select(c => c.Value).Distinct(StringComparer.Ordinal).ToArray();
            payload[group.Key] = values.Length == 1 ? values[0] : values;
        }
    }
}
