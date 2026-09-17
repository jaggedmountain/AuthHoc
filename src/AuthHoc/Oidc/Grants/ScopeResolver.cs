using AuthHoc.Data;
using AuthHoc.Domain;
using AuthHoc.Oidc.Extensions;
using Microsoft.EntityFrameworkCore;

namespace AuthHoc.Oidc.Grants;

/// <summary>Maps a granted scope to token audiences and releasable claim types (resources + standard OIDC scopes).</summary>
public sealed class ScopeResolver(AuthHocDbContext db)
{
    public static readonly IReadOnlyDictionary<string, string[]> StandardClaimTypes = new Dictionary<string, string[]>(StringComparer.Ordinal)
    {
        [Constants.Scopes.Profile] = ["name", "given_name", "family_name", "preferred_username", "picture", "updated_at"],
        [Constants.Scopes.Email] = ["email", "email_verified"],
    };

    /// <summary>Claim types released by the standard scopes present in <paramref name="scope"/>.</summary>
    public static IEnumerable<string> StandardClaimTypesFor(string? scope) =>
        scope.Tokens().Where(StandardClaimTypes.ContainsKey).SelectMany(s => StandardClaimTypes[s]);

    public async Task<ScopeResolution> ResolveAsync(string? scope, CancellationToken ct)
    {
        var granted = scope.Tokens().ToHashSet(StringComparer.Ordinal);
        if (granted.Count == 0)
            return new ScopeResolution([], []);

        // Scopes live in a JSON column, so the match happens in memory; the resource table is small by design.
        var resources = await db.Resources.AsNoTracking().ToListAsync(ct);

        var audiences = new List<string>();
        var claimTypes = new List<string>();

        foreach (var resource in resources)
        {
            var matched = resource.Scopes.Where(s => granted.Contains(s.Name)).ToArray();
            if (matched.Length == 0)
                continue;

            audiences.Add(resource.Id);
            claimTypes.AddRange(matched.SelectMany(s => s.ClaimTypes.Tokens()));
        }

        claimTypes.AddRange(StandardClaimTypesFor(scope));

        return new ScopeResolution(
            audiences.Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal).ToArray(),
            claimTypes.Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal).ToArray());
    }
}
