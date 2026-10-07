using System.ComponentModel.DataAnnotations;
using AuthHoc.Authentication.Invitations;
using AuthHoc.Data;
using AuthHoc.Domain;
using AuthHoc.Pages.Shared;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.EntityFrameworkCore;

namespace AuthHoc.Pages.Admin;

/// <summary>Lists invitations and issues new ones; a new token is shown once, as the Admin API does.</summary>
public class AdminInvitationsModel(AuthHocDbContext db, InvitationService invitations, TimeProvider time) : PageModel
{
    public const int Limit = 200;

    public IReadOnlyList<Invitation> Invitations { get; private set; } = [];
    public IReadOnlyDictionary<string, string> Usernames { get; private set; } = new Dictionary<string, string>();
    public DateTimeOffset Now { get; private set; }

    /// <summary>Set only on the response to Generate: the token, and the registration link that carries it.</summary>
    public string? IssuedToken { get; private set; }
    public string? IssuedLink { get; private set; }

    [BindProperty]
    [Range(1, InvitationService.MaxUses, ErrorMessage = "Uses must be between 1 and 1000.")]
    public int Uses { get; set; } = 1;

    /// <summary>Empty never expires.</summary>
    [BindProperty]
    [Range(1, 3650, ErrorMessage = "Expiry must be between 1 and 3650 days, or empty for none.")]
    public int? ExpiresInDays { get; set; } = 7;

    [BindProperty]
    [StringLength(InvitationService.MaxLabelLength)]
    public string? Label { get; set; }

    public Task OnGetAsync(CancellationToken ct) => LoadAsync(ct);

    public async Task<IActionResult> OnPostGenerateAsync(CancellationToken ct)
    {
        if (ModelState.IsValid)
        {
            var now = time.GetUtcNow();
            var label = string.IsNullOrWhiteSpace(Label) ? null : Label.Trim();
            var issued = invitations.Issue(Uses, ExpiresInDays is { } days ? now.AddDays(days) : null, label, User.UserId());
            await db.SaveChangesAsync(ct);

            IssuedToken = issued.Token;
            IssuedLink = $"{Request.Scheme}://{Request.Host}{Request.PathBase}/Register?invite={Uri.EscapeDataString(issued.Token)}";
            Label = null;
        }

        await LoadAsync(ct);
        return Page();
    }

    public string Status(Invitation i) =>
        i.RevokedAt is not null ? "revoked"
        : i.UsesRemaining <= 0 ? "used up"
        : i.ExpiresAt is { } e && e <= Now ? "expired"
        : "open";

    private async Task LoadAsync(CancellationToken ct)
    {
        Now = time.GetUtcNow();
        Invitations = await db.Invitations.AsNoTracking().OrderByDescending(i => i.CreatedAt).Take(Limit).ToListAsync(ct);
        Usernames = await AdminFormat.UsernamesAsync(db, Invitations.Select(i => i.CreatedByUserId), ct);
    }
}
