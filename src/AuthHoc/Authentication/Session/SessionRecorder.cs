using System.Security.Claims;
using AuthHoc.Data;
using AuthHoc.Domain;
using AuthHoc.Oidc;
using AuthHoc.Oidc.Extensions;
using AuthHoc.Oidc.Session;
using Microsoft.AspNetCore.Http;
using Microsoft.EntityFrameworkCore;

namespace AuthHoc.Authentication;

/// <summary>
/// Keeps <see cref="Session"/> rows in step with session cookies, driven by the cookie scheme's events so every way
/// of signing in is covered — password, TOTP, passkey and certificate all end in one cookie sign-in. Ending a session
/// also queues back-channel logout for the clients that took part in it (<see cref="ClientLogout"/>).
/// </summary>
public sealed class SessionRecorder(
    AuthHocDbContext db,
    TimeProvider time,
    ClientLogout? logout = null,
    OidcOptions? oidc = null)
{
    /// <summary>
    /// How stale <see cref="Session.LastSeenAt"/> may get. Writing on every request would turn each page view into a
    /// database write; five minutes is precise enough to tell a current session from an abandoned cookie.
    /// </summary>
    public static readonly TimeSpan TouchInterval = TimeSpan.FromMinutes(5);

    public async Task StartedAsync(HttpContext http, ClaimsPrincipal principal, CancellationToken ct)
    {
        var sid = principal.FindFirstValue(Constants.ClaimTypes.SessionId);
        var userId = principal.FindFirstValue(Constants.ClaimTypes.Subject);
        if (string.IsNullOrEmpty(sid) || string.IsNullOrEmpty(userId))
            return;

        var now = time.GetUtcNow();
        db.Sessions.Add(new Session
        {
            Id = sid,
            UserId = userId,
            Amr = string.Join(' ', principal.FindAll(Constants.ClaimTypes.Amr).Select(c => c.Value)),
            CreatedAt = now,
            LastSeenAt = now,
            Issuer = oidc is null ? null : RequestIssuer.From(http.Request, oidc),
            UserAgent = Truncate(http.Request.Headers.UserAgent.ToString(), Data.Configurations.SessionRecorderLimits.UserAgent),
            RemoteIp = http.Connection.RemoteIpAddress?.ToString(),
        });
        await db.SaveChangesAsync(ct);
    }

    public async Task EndedAsync(ClaimsPrincipal principal, CancellationToken ct)
    {
        var sid = principal.FindFirstValue(Constants.ClaimTypes.SessionId);
        if (string.IsNullOrEmpty(sid))
            return;

        var session = await db.Sessions.FirstOrDefaultAsync(s => s.Id == sid, ct);
        if (session is null || session.EndedAt is not null)
            return;

        session.EndedAt = time.GetUtcNow();
        await db.SaveChangesAsync(ct);
        await NotifyEndedAsync(session, ct);
    }

    /// <summary>
    /// Back-channel logout for a session that has just been ended, by whichever path. A session recorded before its
    /// issuer was has nobody to sign the notice as, so it goes unannounced.
    /// </summary>
    public async Task NotifyEndedAsync(Session session, CancellationToken ct)
    {
        if (logout is not null && session.Issuer is { } issuer)
            await logout.NotifyBackchannelAsync(session.Id, session.UserId, issuer, ct);
    }

    /// <summary>
    /// False when the session was ended. A missing row is not an ended one: cookies issued before sessions were
    /// recorded, or by a database since reset, carry on until they lapse as they always did.
    /// </summary>
    public async Task<bool> SeenAsync(ClaimsPrincipal principal, CancellationToken ct)
    {
        var sid = principal.FindFirstValue(Constants.ClaimTypes.SessionId);
        if (string.IsNullOrEmpty(sid))
            return true;

        var session = await db.Sessions.FirstOrDefaultAsync(s => s.Id == sid, ct);
        if (session is null)
            return true;
        if (session.EndedAt is not null)
            return false;

        var now = time.GetUtcNow();
        if (now - session.LastSeenAt >= TouchInterval)
        {
            session.LastSeenAt = now;
            await db.SaveChangesAsync(ct);
        }
        return true;
    }

    private static string? Truncate(string value, int max) =>
        string.IsNullOrEmpty(value) ? null : value.Length <= max ? value : value[..max];
}
