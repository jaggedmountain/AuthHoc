using AuthHoc.Data;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace AuthHoc.Authentication;

/// <summary>
/// Deletes session rows nobody needs any more: ended, or idle past the cookie lifetime (so the cookie can no longer
/// be valid), for longer than <see cref="Retention"/>. Hourly; failures are logged, never fatal.
/// </summary>
public sealed class SessionHousekeeping(
    IServiceScopeFactory scopes,
    AuthenticationOptions options,
    TimeProvider time,
    ILogger<SessionHousekeeping> logger) : BackgroundService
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
                var removed = await PruneAsync(stoppingToken);
                if (removed > 0)
                    logger.LogInformation("Removed {Count} old session records", removed);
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

    public async Task<int> PruneAsync(CancellationToken ct)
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
}
