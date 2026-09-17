// Composition rule
// ----------------
// A client's view of a user is built in two layers:
//   1. Start with the user's own claims (ClientId == Constants.AuthHocClientId, "__authhoc__").
//   2. Layer the client's claims on top: for every claim the client holds, the SAME Type REPLACES ALL
//      of the user's values of that type; types the user does not have are ADDED.
// When claimTypes is non-empty the result is filtered to those types. When clientId is "__authhoc__"
// the user's own claims are returned as-is. The result is ordered by (Type, Value) with ordinal
// comparison so callers (token builders, userinfo, UI) get a deterministic list.

using System.Security.Claims;
using AuthHoc.Abstractions;
using AuthHoc.Data;
using AuthHoc.Domain;
using Microsoft.EntityFrameworkCore;

namespace AuthHoc.Claims;

public sealed class ClaimsComposer(AuthHocDbContext db) : IClaimsComposer
{
    public async Task<IReadOnlyList<Claim>> ComposeAsync(string userId, string clientId, IEnumerable<string> claimTypes, CancellationToken ct)
    {
        var types = claimTypes.Where(t => !string.IsNullOrWhiteSpace(t)).ToHashSet(StringComparer.Ordinal);

        var query = db.UserClaims.AsNoTracking()
            .Where(c => c.UserId == userId && (c.ClientId == Constants.AuthHocClientId || c.ClientId == clientId));
        if (types.Count > 0)
            query = query.Where(c => types.Contains(c.Type));

        var rows = await query.ToListAsync(ct);

        return Compose(rows, clientId);
    }

    /// <summary>Pure composition over already-loaded rows; exposed for direct unit testing.</summary>
    public static IReadOnlyList<Claim> Compose(IEnumerable<UserClaim> rows, string clientId)
    {
        var byLayer = rows.ToLookup(c => c.ClientId, StringComparer.Ordinal);
        var own = byLayer[Constants.AuthHocClientId];
        var client = clientId == Constants.AuthHocClientId ? [] : byLayer[clientId];

        var overriddenTypes = client.Select(c => c.Type).ToHashSet(StringComparer.Ordinal);

        return own.Where(c => !overriddenTypes.Contains(c.Type))
            .Concat(client)
            .Select(c => (c.Type, c.Value))
            .Distinct()
            .OrderBy(c => c.Type, StringComparer.Ordinal)
            .ThenBy(c => c.Value, StringComparer.Ordinal)
            .Select(c => new Claim(c.Type, c.Value))
            .ToList();
    }
}
