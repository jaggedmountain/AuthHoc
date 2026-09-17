using System.Security.Claims;

namespace AuthHoc.Oidc.UserInfo;

/// <summary>
/// Shapes composed claims as the OIDC userinfo JSON object: <c>sub</c> first, repeated types become arrays,
/// <c>email_verified</c> becomes a boolean.
/// </summary>
public static class UserInfoResponse
{
    public static IReadOnlyDictionary<string, object> Build(string subject, IEnumerable<Claim> claims)
    {
        var result = new Dictionary<string, object>(StringComparer.Ordinal) { ["sub"] = subject };

        foreach (var group in claims.Where(c => c.Type != "sub").GroupBy(c => c.Type, StringComparer.Ordinal))
        {
            var values = group.Select(c => Convert(group.Key, c.Value)).ToArray();
            result[group.Key] = values.Length == 1 ? values[0] : values;
        }

        return result;
    }

    private static object Convert(string type, string value)
    {
        if (type == "email_verified" && bool.TryParse(value, out var verified))
            return verified;

        return value;
    }
}
