namespace AuthHoc.Oidc.Grants;

/// <param name="Audiences">Ids of resources having at least one scope in the granted scope.</param>
/// <param name="ClaimTypes">Union of the matched resource scopes' claim types plus the standard <c>profile</c>/<c>email</c> types.</param>
public sealed record ScopeResolution(IReadOnlyList<string> Audiences, IReadOnlyList<string> ClaimTypes);
