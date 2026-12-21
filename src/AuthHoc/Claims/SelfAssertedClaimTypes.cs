using AuthHoc.Oidc.Grants;

namespace AuthHoc.Claims;

/// <summary>
/// Which claim types a user may set about themselves. An allowlist, not a denylist: a self-asserted claim is
/// released to relying parties, so the question is not "is this one dangerous" but "has the user any standing to
/// assert it at all". Clients and administrators are unaffected — they may store any claim type for a user.
/// </summary>
/// <remarks>
/// Derived from the standard claims AuthHoc's own scopes release, so a user can set exactly what can reach a
/// client and nothing that could never be released. Adding a scope later widens this automatically.
/// </remarks>
public static class SelfAssertedClaimTypes
{
    /// <summary>
    /// Standard claims the server is authoritative for, so the user is not:
    /// <list type="bullet">
    ///   <item><c>preferred_username</c> — an identifier clients key on; the server owns the username.</item>
    ///   <item><c>email_verified</c>, <c>phone_number_verified</c> — these mean "the provider checked this".
    ///     Self-asserting one is a claim about the server's own actions, which clients would then trust.</item>
    ///   <item><c>updated_at</c> — maintained by whoever writes the profile, not stated by hand.</item>
    /// </list>
    /// </summary>
    private static readonly string[] ServerOwned =
        ["preferred_username", "email_verified", "phone_number_verified", "updated_at"];

    /// <summary>The claim types a user may set, in a stable order for display.</summary>
    public static readonly IReadOnlyList<string> Allowed =
        ScopeResolver.StandardClaimTypes.Values
            .SelectMany(types => types)
            .Except(ServerOwned, StringComparer.Ordinal)
            .Distinct(StringComparer.Ordinal)
            .Order(StringComparer.Ordinal)
            .ToArray();

    private static readonly HashSet<string> Lookup = new(Allowed, StringComparer.OrdinalIgnoreCase);

    public static bool IsAllowed(string? type) => type is not null && Lookup.Contains(type.Trim());

    /// <summary>
    /// Every allowed type is a standard claim, and OIDC Core §5.1 makes those single-valued — the token and
    /// userinfo writers keep only the first. A second value would show in the UI but never reach a client.
    /// </summary>
    public static bool IsSingleValued(string? type) => IsAllowed(type);
}
