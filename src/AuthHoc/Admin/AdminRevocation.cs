using AuthHoc.Authentication;
using AuthHoc.Data;
using AuthHoc.Domain;
using AuthHoc.Oidc.Grants;
using Microsoft.EntityFrameworkCore;

namespace AuthHoc.Admin;

/// <summary>Revoking grants and ending sessions on an administrator's say-so.</summary>
public sealed class AdminRevocation(AuthHocDbContext db, GrantStore grants, SessionRecorder sessions, TimeProvider time)
{
    /// <summary>
    /// Revokes a grant. A refresh token takes its whole rotation chain with it — and so every access token issued
    /// from the chain, which bearer validation refuses once the chain's root is revoked: exactly what detected reuse
    /// does. Anything else (a code, a consent, a device request) is revoked on its own. False when there is no
    /// such grant.
    /// </summary>
    public async Task<bool> RevokeGrantAsync(string grantId, CancellationToken ct)
    {
        var grant = await db.Grants.AsNoTracking().FirstOrDefaultAsync(g => g.Id == grantId, ct);
        if (grant is null)
            return false;

        var chain = grant.Kind == GrantKind.Refresh ? grant.ChainId ?? grant.Id : grant.Id;
        await grants.RevokeChainAsync(chain, time.GetUtcNow(), ct);
        return true;
    }

    /// <summary>
    /// Ends a session: its cookie is refused from the next request, and the grants issued during it are revoked —
    /// otherwise a refresh token from the session would keep the user signed in to the app after the session
    /// itself was ended. Clients that took part in it are told over the back channel. Null when there is no such
    /// session; otherwise how many grant chains were revoked.
    /// </summary>
    public async Task<int?> EndSessionAsync(string sessionId, CancellationToken ct)
    {
        var session = await db.Sessions.FirstOrDefaultAsync(s => s.Id == sessionId, ct);
        if (session is null)
            return null;

        var now = time.GetUtcNow();
        var wasLive = session.EndedAt is null;
        session.EndedAt ??= now;
        await db.SaveChangesAsync(ct);
        if (wasLive)
            await sessions.NotifyEndedAsync(session, ct);

        var chains = await db.Grants.AsNoTracking()
            .Where(g => g.SessionId == sessionId && g.RevokedAt == null)
            .Select(g => g.Kind == GrantKind.Refresh ? g.ChainId ?? g.Id : g.Id)
            .Distinct()
            .ToListAsync(ct);
        foreach (var chain in chains)
            await grants.RevokeChainAsync(chain, now, ct);

        return chains.Count;
    }
}
