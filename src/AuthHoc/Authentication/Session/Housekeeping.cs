using AuthHoc.Data;
using AuthHoc.Domain;
using AuthHoc.Oidc.Extensions;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace AuthHoc.Authentication;

/// <summary>
/// Hourly cleanup; failures are logged, never fatal. Deletes session rows that are ended, or idle past the cookie
/// lifetime, for longer than <see cref="Retention"/> — and grants nothing can use or check any more: see
/// <see cref="PruneGrantsAsync"/> — and setup links spent or expired for longer than <see cref="Retention"/>.
/// </summary>
public sealed class Housekeeping(
    IServiceScopeFactory scopes,
    AuthenticationOptions options,
    TimeProvider time,
    ILogger<Housekeeping> logger) : BackgroundService
{
    public static readonly TimeSpan Interval = TimeSpan.FromHours(1);

    /// <summary>Kept a while after they stop mattering, so recent history is still visible to administrators.</summary>
    public static readonly TimeSpan Retention = TimeSpan.FromDays(7);

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                var sessions = await PruneSessionsAsync(stoppingToken);
                var grants = await PruneGrantsAsync(stoppingToken);
                var tokens = await PruneUserTokensAsync(stoppingToken);
                if (sessions + grants + tokens > 0)
                    logger.LogInformation("Removed {Sessions} old session records, {Grants} old grants and {Tokens} old setup links",
                        sessions, grants, tokens);
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                return;
            }
            catch (Exception ex)
            {
                logger.LogError(ex, "Session housekeeping failed; will retry in {Interval}", Interval);
            }

            try
            {
                await Task.Delay(Interval, time, stoppingToken);
            }
            catch (OperationCanceledException)
            {
                return;
            }
        }
    }

    public async Task<int> PruneSessionsAsync(CancellationToken ct)
    {
        using var scope = scopes.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<AuthHocDbContext>();
        var cutoff = time.GetUtcNow() - Retention;
        var idleCutoff = cutoff - TimeSpan.FromMinutes(options.CookieLifetimeMinutes);

        var stale = await db.Sessions
            .Where(s => (s.EndedAt != null && s.EndedAt < cutoff) || s.LastSeenAt < idleCutoff)
            .ToListAsync(ct);
        db.Sessions.RemoveRange(stale);
        await db.SaveChangesAsync(ct);
        return stale.Count;
    }

    /// <summary>Spent or expired user tokens are only history once <see cref="Retention"/> has passed.</summary>
    public async Task<int> PruneUserTokensAsync(CancellationToken ct)
    {
        using var scope = scopes.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<AuthHocDbContext>();
        var cutoff = time.GetUtcNow() - Retention;

        var stale = await db.UserTokens
            .Where(t => t.ConsumedAt < cutoff || t.ExpiresAt < cutoff)
            .ToListAsync(ct);
        db.UserTokens.RemoveRange(stale);
        await db.SaveChangesAsync(ct);
        return stale.Count;
    }

    private const int GrantBatchSize = 1000;

    /// <summary>
    /// Deletes grants nothing can use or check any more. A grant is revocation's record — an access token names
    /// its chain's root grant, and bearer validation refuses it once that root is revoked — so a grant stays until
    /// <see cref="Retention"/> plus the longest access-token lifetime any client has, past its own expiry. A root
    /// also stays while any grant in its chain does: later refresh tokens keep issuing access tokens that name it,
    /// and deleting it would make revoking that chain silently stop working. A consent is kept until it expires or,
    /// once superseded or revoked, for <see cref="Retention"/> after.
    /// </summary>
    public async Task<int> PruneGrantsAsync(CancellationToken ct)
    {
        using var scope = scopes.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<AuthHocDbContext>();

        var now = time.GetUtcNow();
        var cutoff = now - Retention - await LongestAccessTokenAsync(db, ct);
        var consentCutoff = now - Retention;

        var removed = 0;
        while (true)
        {
            var batch = await db.Grants
                .Where(g => (g.Kind == GrantKind.Consent && (g.RevokedAt < consentCutoff || g.ExpiresAt < consentCutoff))
                         || (g.Kind != GrantKind.Consent && g.ExpiresAt < cutoff))
                .Where(g => !db.Grants.Any(member => member.ChainId == g.Id && member.ExpiresAt >= cutoff))
                .Take(GrantBatchSize)
                .ToListAsync(ct);
            if (batch.Count == 0)
                return removed;

            db.Grants.RemoveRange(batch);
            await db.SaveChangesAsync(ct);
            removed += batch.Count;
            if (batch.Count < GrantBatchSize)
                return removed;
        }
    }

    private static async Task<TimeSpan> LongestAccessTokenAsync(AuthHocDbContext db, CancellationToken ct)
    {
        var longest = TimeSpan.Zero;
        foreach (var client in await db.Clients.AsNoTracking().ToListAsync(ct))
        {
            // Unparseable durations come back as zero, so they never shorten the window.
            var lifetime = client.Durations.AccessToken.ParseTimeSpan();
            if (lifetime > longest)
                longest = lifetime;
        }
        return longest;
    }
}
