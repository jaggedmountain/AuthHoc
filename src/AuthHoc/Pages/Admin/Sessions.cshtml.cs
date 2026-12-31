using AuthHoc.Admin;
using AuthHoc.Authentication;
using AuthHoc.Data;
using AuthHoc.Domain;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.EntityFrameworkCore;

namespace AuthHoc.Pages.Admin;

public class AdminSessionsModel(
    AuthHocDbContext db,
    AdminRevocation revocation,
    AuthenticationOptions authentication,
    TimeProvider time,
    ILogger<AdminSessionsModel> logger) : PageModel
{
    public const int Limit = 200;

    public IReadOnlyList<Session> Sessions { get; private set; } = [];
    public IReadOnlyDictionary<string, string> Usernames { get; private set; } = new Dictionary<string, string>();
    public int Total { get; private set; }
    public DateTimeOffset Now { get; private set; }

    /// <summary>The viewer's own session, marked in the list.</summary>
    public string? CurrentSessionId => User.FindFirst(Constants.ClaimTypes.SessionId)?.Value;

    /// <summary>
    /// Not signed out, and used recently enough that the sliding cookie can still be valid. Shared with the overview
    /// count. Last-seen lags by up to <see cref="SessionRecorder.TouchInterval"/>, which the window allows for.
    /// </summary>
    public static IQueryable<Session> Active(AuthHocDbContext db, DateTimeOffset now, AuthenticationOptions authentication)
    {
        var since = now - TimeSpan.FromMinutes(authentication.CookieLifetimeMinutes) - SessionRecorder.TouchInterval;
        return db.Sessions.AsNoTracking().Where(s => s.EndedAt == null && s.LastSeenAt > since);
    }

    public async Task OnGetAsync(CancellationToken ct)
    {
        Now = time.GetUtcNow();
        var active = Active(db, Now, authentication);
        Total = await active.CountAsync(ct);
        Sessions = await active.OrderByDescending(s => s.LastSeenAt).Take(Limit).ToListAsync(ct);
        Usernames = await AdminFormat.UsernamesAsync(db, Sessions.Select(s => (string?)s.UserId), ct);
    }

    /// <summary>Confirmation of the last action, carried across the redirect back to this page.</summary>
    [TempData]
    public string? Message { get; set; }

    public async Task<IActionResult> OnPostEndAsync(string id, CancellationToken ct)
    {
        var revoked = await revocation.EndSessionAsync(id, ct);
        if (revoked is null)
        {
            Message = "That session no longer exists.";
            return RedirectToPage();
        }

        logger.LogInformation("Admin {Admin} ended session {SessionId}, revoking {Count} grant chain(s)",
            User.Identity?.Name, id, revoked);

        // Ending your own session invalidates the cookie this request came with.
        if (id == CurrentSessionId)
            return RedirectToPage("/Login/Index");

        Message = $"Session ended; {revoked} grant(s) issued during it were revoked.";
        return RedirectToPage();
    }

    public static string DescribeAmr(string amr) =>
        string.Join(", ", amr.Split(' ', StringSplitOptions.RemoveEmptyEntries).Select(Account.AccountModel.DescribeAmr));
}
