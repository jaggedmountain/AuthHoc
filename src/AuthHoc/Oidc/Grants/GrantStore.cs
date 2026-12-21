using AuthHoc.Data;
using AuthHoc.Domain;
using AuthHoc.Oidc.Extensions;
using Microsoft.EntityFrameworkCore;

namespace AuthHoc.Oidc.Grants;

/// <summary>Thin EF wrapper over <see cref="Grant"/>. Handles are hashed here; callers pass the plaintext code/token.</summary>
public sealed class GrantStore(AuthHocDbContext db)
{
    public Task<Grant?> FindByHandleAsync(GrantKind kind, string handle, CancellationToken ct)
    {
        var hash = handle.Sha256Hex();
        return db.Grants.FirstOrDefaultAsync(g => g.Kind == kind && g.HandleHash == hash, ct);
    }

    public async Task AddAsync(Grant grant, CancellationToken ct)
    {
        db.Grants.Add(grant);
        await db.SaveChangesAsync(ct);
    }

    /// <summary>Stages a grant without saving, so a caller can persist it together with other changes.</summary>
    public void Add(Grant grant) => db.Grants.Add(grant);

    public Task SaveAsync(CancellationToken ct) => db.SaveChangesAsync(ct);

    /// <summary>
    /// Drops every pending change and tracked entity, so the context can be used again after a save that lost a
    /// concurrency race.
    /// </summary>
    public void DiscardChanges() => db.ChangeTracker.Clear();

    /// <summary>Revokes a chain: every live refresh grant in it, and its root. Returns how many grants were revoked.</summary>
    public async Task<int> RevokeChainAsync(string chainId, DateTimeOffset now, CancellationToken ct)
    {
        // A grant in the chain can be consumed between the read and the save (ConsumedAt is a concurrency token).
        // Revocation must still land, so re-read and try again rather than give up on a stolen chain.
        const int attempts = 3;
        for (var attempt = 1; ; attempt++)
        {
            try
            {
                return await RevokeChainOnceAsync(chainId, now, ct);
            }
            catch (DbUpdateConcurrencyException) when (attempt < attempts)
            {
                DiscardChanges();
            }
        }
    }

    private async Task<int> RevokeChainOnceAsync(string chainId, DateTimeOffset now, CancellationToken ct)
    {
        // The root — the code or device grant the chain started from — is revoked too: access tokens name it in their
        // GrantChain claim, and bearer validation refuses them once it is revoked. That covers clients that never
        // received a refresh token, where the root is the only grant in the chain.
        var live = await db.Grants
            .Where(g => g.RevokedAt == null &&
                        ((g.Kind == GrantKind.Refresh && g.ChainId == chainId) || g.Id == chainId))
            .ToListAsync(ct);

        foreach (var grant in live)
            grant.RevokedAt = now;

        await db.SaveChangesAsync(ct);
        return live.Count;
    }

    /// <summary>
    /// The pending device authorization for a normalized user code (tracked, so the verification page can approve or
    /// deny it and <see cref="SaveAsync"/>). Codes are stored hashed, so the lookup is by hash.
    /// </summary>
    public Task<Grant?> FindByUserCodeAsync(string normalizedUserCode, CancellationToken ct)
    {
        var hash = normalizedUserCode.Sha256Hex();
        return db.Grants.FirstOrDefaultAsync(g => g.Kind == GrantKind.Device && g.UserCodeHash == hash, ct);
    }

    /// <summary>Non-revoked consent grants for a user/client pair (tracked, so callers may mutate and <see cref="SaveAsync"/>).</summary>
    public Task<List<Grant>> ConsentsAsync(string userId, string clientId, CancellationToken ct) =>
        db.Grants
            .Where(g => g.Kind == GrantKind.Consent && g.UserId == userId && g.ClientId == clientId && g.RevokedAt == null)
            .ToListAsync(ct);
}
