using AuthHoc.Data;
using AuthHoc.Domain;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.EntityFrameworkCore;

namespace AuthHoc.Oidc.Session;

/// <summary>
/// Telling clients that a session ended (OIDC Front-Channel and Back-Channel Logout 1.0). A client took part in a
/// session when it was issued anything during it — every grant records the session it came from — so those are the
/// clients told, and only the enabled ones that registered a logout URI.
/// </summary>
public sealed class ClientLogout(AuthHocDbContext db, BackchannelLogoutQueue queue)
{
    /// <summary>
    /// The URIs to load in hidden iframes for a browser sign-out, each with <c>iss</c> and <c>sid</c> (§2). Must be read
    /// before the cookie is signed out: afterwards there is no session to name.
    /// </summary>
    public async Task<IReadOnlyList<string>> FrontchannelUrisAsync(string? sessionId, string issuer, CancellationToken ct)
    {
        if (string.IsNullOrEmpty(sessionId))
            return [];

        return (await ParticipantsAsync(sessionId, ct))
            .Where(c => c.FrontchannelLogoutUri is not null)
            .Select(c => QueryHelpers.AddQueryString(c.FrontchannelLogoutUri!, new Dictionary<string, string?>
            {
                ["iss"] = issuer,
                ["sid"] = sessionId,
            }))
            .ToList();
    }

    /// <summary>Queues a logout token for every participating client with a back-channel URI. Returns how many.</summary>
    public async Task<int> NotifyBackchannelAsync(string sessionId, string userId, string issuer, CancellationToken ct)
    {
        var notices = (await ParticipantsAsync(sessionId, ct))
            .Where(c => c.BackchannelLogoutUri is not null)
            .Select(c => new BackchannelLogoutNotice(c.Id, c.BackchannelLogoutUri!, issuer, userId, sessionId))
            .ToList();

        foreach (var notice in notices)
            queue.Enqueue(notice);
        return notices.Count;
    }

    private async Task<List<Client>> ParticipantsAsync(string sessionId, CancellationToken ct)
    {
        var clientIds = await db.Grants.AsNoTracking()
            .Where(g => g.SessionId == sessionId)
            .Select(g => g.ClientId)
            .Distinct()
            .ToListAsync(ct);
        if (clientIds.Count == 0)
            return [];

        return await db.Clients.AsNoTracking()
            .Where(c => clientIds.Contains(c.Id) && c.Enabled)
            .OrderBy(c => c.Id)
            .ToListAsync(ct);
    }
}
