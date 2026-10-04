using System.Security.Claims;
using AuthHoc.Oidc.Tokens;

namespace AuthHoc.Oidc.UserInfo;

/// <summary>
/// Shapes composed claims as the OIDC userinfo JSON object: <c>sub</c> first, values typed per
/// <see cref="StandardClaimValues"/> — the same rule the ID token uses.
/// </summary>
public static class UserInfoResponse
{
    public static IReadOnlyDictionary<string, object> Build(string subject, IEnumerable<Claim> claims)
    {
        var result = new Dictionary<string, object>(StringComparer.Ordinal) { ["sub"] = subject };

        foreach (var group in claims.Where(c => c.Type != "sub").GroupBy(c => c.Type, StringComparer.Ordinal))
        {
            var values = group.Select(c => c.Value).Distinct(StringComparer.Ordinal).ToArray();
            result[group.Key] = StandardClaimValues.Shape(group.Key, values);
        }

        return result;
    }
}
