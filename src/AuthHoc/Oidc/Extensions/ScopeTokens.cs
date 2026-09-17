namespace AuthHoc.Oidc.Extensions;

/// <summary>Helpers for space-delimited token lists (scopes, grant types, claim types, roles).</summary>
public static class ScopeTokens
{
    public static string[] Tokens(this string? s) =>
        string.IsNullOrWhiteSpace(s) ? [] : s.Split(' ', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);

    public static bool HasToken(this string? s, string token) => s.Tokens().Contains(token, StringComparer.Ordinal);

    /// <summary>True when every token in <paramref name="requested"/> appears in <paramref name="allowed"/>.</summary>
    public static bool IsSubsetOf(this string? requested, string? allowed)
    {
        var allowedSet = allowed.Tokens().ToHashSet(StringComparer.Ordinal);
        return requested.Tokens().All(allowedSet.Contains);
    }

    public static string Intersect(this string? a, string? b) =>
        string.Join(' ', a.Tokens().Intersect(b.Tokens(), StringComparer.Ordinal).Distinct());

    public static string Join(IEnumerable<string> tokens) => string.Join(' ', tokens.Distinct(StringComparer.Ordinal));
}
