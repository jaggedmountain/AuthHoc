using AuthHoc.Data;
using AuthHoc.Domain;
using Microsoft.EntityFrameworkCore;

namespace AuthHoc.Claims;

/// <summary>
/// CRUD over <see cref="UserClaim"/> scoped to one (user, client) pair. Every mutation is a single
/// <c>SaveChangesAsync</c> so the set changes atomically. Results come back ordered by (Type, Value).
/// </summary>
public sealed class ClaimsStore(AuthHocDbContext db, TimeProvider time)
{
    /// <summary>Resolves a route segment as a user Id first, then as a username.</summary>
    public async Task<User?> FindUserAsync(string idOrUsername, CancellationToken ct) =>
        await db.Users.AsNoTracking().FirstOrDefaultAsync(u => u.Id == idOrUsername, ct)
        ?? await db.Users.AsNoTracking().FirstOrDefaultAsync(u => u.NormalizedUsername == User.Normalize(idOrUsername), ct);

    public async Task<IReadOnlyList<UserClaim>> ListAsync(string userId, string clientId, CancellationToken ct)
    {
        var rows = await Scoped(userId, clientId).AsNoTracking().ToListAsync(ct);
        return Sorted(rows);
    }

    /// <summary>Makes the stored set equal to <paramref name="claims"/>: removes what is absent, adds what is missing.</summary>
    public async Task<IReadOnlyList<UserClaim>> ReplaceAsync(string userId, string clientId, IEnumerable<(string Type, string Value)> claims, CancellationToken ct)
    {
        var wanted = claims.ToHashSet();
        var existing = await Scoped(userId, clientId).ToListAsync(ct);

        db.UserClaims.RemoveRange(existing.Where(c => !wanted.Contains((c.Type, c.Value))));

        var present = existing.Select(c => (c.Type, c.Value)).ToHashSet();
        AddRows(userId, clientId, wanted.Where(w => !present.Contains(w)));

        await db.SaveChangesAsync(ct);
        return await ListAsync(userId, clientId, ct);
    }

    /// <summary>Adds claims that are not already present; duplicates (by Type and Value) are ignored.</summary>
    public async Task<IReadOnlyList<UserClaim>> AddAsync(string userId, string clientId, IEnumerable<(string Type, string Value)> claims, CancellationToken ct)
    {
        var existing = await Scoped(userId, clientId).AsNoTracking().ToListAsync(ct);
        var present = existing.Select(c => (c.Type, c.Value)).ToHashSet();

        AddRows(userId, clientId, claims.Distinct().Where(c => !present.Contains(c)));

        await db.SaveChangesAsync(ct);
        return await ListAsync(userId, clientId, ct);
    }

    /// <summary>Removes every claim of <paramref name="type"/>, or only the one matching <paramref name="value"/> when given.</summary>
    public async Task<int> RemoveAsync(string userId, string clientId, string type, string? value, CancellationToken ct)
    {
        var query = Scoped(userId, clientId).Where(c => c.Type == type);
        if (value is not null)
            query = query.Where(c => c.Value == value);

        var rows = await query.ToListAsync(ct);
        db.UserClaims.RemoveRange(rows);
        await db.SaveChangesAsync(ct);
        return rows.Count;
    }

    private IQueryable<UserClaim> Scoped(string userId, string clientId) =>
        db.UserClaims.Where(c => c.UserId == userId && c.ClientId == clientId);

    private void AddRows(string userId, string clientId, IEnumerable<(string Type, string Value)> claims)
    {
        var now = time.GetUtcNow();
        db.UserClaims.AddRange(claims.Select(c => new UserClaim
        {
            UserId = userId,
            ClientId = clientId,
            Type = c.Type,
            Value = c.Value,
            CreatedAt = now,
        }));
    }

    private static List<UserClaim> Sorted(IEnumerable<UserClaim> rows) =>
        rows.OrderBy(c => c.Type, StringComparer.Ordinal).ThenBy(c => c.Value, StringComparer.Ordinal).ToList();
}
