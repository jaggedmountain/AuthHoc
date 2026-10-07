using AuthHoc.Admin;
using AuthHoc.Data;
using AuthHoc.Domain;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.EntityFrameworkCore;

namespace AuthHoc.Pages.Admin;

public class AdminGrantsModel(AuthHocDbContext db, AdminRevocation revocation, TimeProvider time, ILogger<AdminGrantsModel> logger) : PageModel
{
    /// <summary>Newest first; the page is a view of what is current, not an archive.</summary>
    public const int Limit = 200;

    public IReadOnlyList<Grant> Grants { get; private set; } = [];
    public IReadOnlyDictionary<string, string> Usernames { get; private set; } = new Dictionary<string, string>();
    public int Total { get; private set; }
    public DateTimeOffset Now { get; private set; }

    /// <summary>Confirmation of the last action, carried across the redirect back to this page.</summary>
    [TempData]
    public string? Message { get; set; }

    /// <summary>Still usable: not spent, not revoked, not expired. Shared with the overview count.</summary>
    public static IQueryable<Grant> Live(AuthHocDbContext db, DateTimeOffset now) =>
        db.Grants.AsNoTracking().Where(g => g.ConsumedAt == null && g.RevokedAt == null && g.ExpiresAt > now);

    public async Task OnGetAsync(CancellationToken ct)
    {
        Now = time.GetUtcNow();
        var live = Live(db, Now);
        Total = await live.CountAsync(ct);
        Grants = await live.OrderByDescending(g => g.CreatedAt).Take(Limit).ToListAsync(ct);
        Usernames = await AdminFormat.UsernamesAsync(db, Grants.Select(g => g.UserId), ct);
    }

    public async Task<IActionResult> OnPostRevokeAsync(string id, CancellationToken ct)
    {
        if (await revocation.RevokeGrantAsync(id, ct))
        {
            logger.LogInformation("Admin {Admin} revoked grant {GrantId}", User.Identity?.Name, id);
            Message = "Grant revoked. A refresh token takes its whole chain, and the access tokens issued from it.";
        }
        else
        {
            Message = "That grant no longer exists.";
        }

        return RedirectToPage();
    }

    public static string Describe(Grant g) => g.Kind switch
    {
        GrantKind.Code => "Authorization code",
        GrantKind.Refresh => "Refresh token",
        GrantKind.Consent => "Consent",
        GrantKind.Device => g.UserId is null ? "Device code (awaiting approval)" : "Device code (approved)",
        _ => g.Kind.ToString(),
    };
}
