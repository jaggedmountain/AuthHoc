using AuthHoc.Authentication;
using AuthHoc.Data;
using AuthHoc.Domain;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.EntityFrameworkCore;

namespace AuthHoc.Pages.Admin;

/// <summary>Counts for each admin area, each linking to its page.</summary>
public class AdminIndexModel(AuthHocDbContext db, AuthenticationOptions authentication, TimeProvider time) : PageModel
{
    public int Users { get; private set; }
    public int Clients { get; private set; }
    public int Resources { get; private set; }
    public int LiveGrants { get; private set; }
    public int ActiveSessions { get; private set; }
    public int OpenInvitations { get; private set; }
    public int AwaitingReview { get; private set; }

    public async Task OnGetAsync(CancellationToken ct)
    {
        var now = time.GetUtcNow();
        Users = await db.Users.CountAsync(ct);
        Clients = await db.Clients.CountAsync(ct);
        Resources = await db.Resources.CountAsync(ct);
        LiveGrants = await AdminGrantsModel.Live(db, now).CountAsync(ct);
        ActiveSessions = await AdminSessionsModel.Active(db, now, authentication).CountAsync(ct);
        OpenInvitations = await db.Invitations.CountAsync(i => i.RevokedAt == null && i.UsesRemaining > 0 && (i.ExpiresAt == null || i.ExpiresAt > now), ct);
        AwaitingReview = await db.Users.CountAsync(u => u.Status == UserStatus.PendingReview, ct);
    }
}
