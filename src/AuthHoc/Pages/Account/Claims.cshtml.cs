using System.ComponentModel.DataAnnotations;
using System.Security.Claims;
using AuthHoc.Abstractions;
using AuthHoc.Claims;
using AuthHoc.Data;
using AuthHoc.Domain;
using AuthHoc.Pages.Shared;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.EntityFrameworkCore;

namespace AuthHoc.Pages.Account;

/// <summary>
/// Self-service claims: list/add/remove the user's own (<c>__authhoc__</c>) claims, and a read-only composed view
/// per client (what that client sees after its own claims are layered on top).
/// </summary>
[Authorize]
public class AccountClaimsModel(AuthHocDbContext db, IClaimsComposer composer, TimeProvider time) : PageModel
{
    public const int MaxClaimsPerUser = 100;

    [BindProperty(SupportsGet = true, Name = "client_id")]
    public string? ClientId { get; set; }

    [BindProperty]
    [Required(ErrorMessage = "Enter a claim type.")]
    [StringLength(128, ErrorMessage = "Claim type is too long.")]
    [RegularExpression("^[A-Za-z0-9_.:/-]+$", ErrorMessage = "Use letters, digits, and _ . : / - only.")]
    public string? NewType { get; set; }

    [BindProperty]
    [Required(ErrorMessage = "Enter a value.")]
    [StringLength(1024, ErrorMessage = "Value is too long.")]
    public string? NewValue { get; set; }

    public IReadOnlyList<UserClaim> OwnClaims { get; private set; } = [];
    public IReadOnlyList<(string Id, string Name)> Clients { get; private set; } = [];
    public IReadOnlyList<Claim>? Composed { get; private set; }
    public string? ComposedClientName { get; private set; }

    public async Task<IActionResult> OnGetAsync(CancellationToken ct)
    {
        await LoadAsync(ct);
        return Page();
    }

    public async Task<IActionResult> OnPostAddAsync(CancellationToken ct)
    {
        var userId = User.RequiredUserId();
        var type = NewType?.Trim() ?? string.Empty;
        var value = NewValue?.Trim() ?? string.Empty;

        if (ModelState.IsValid && ReservedClaimTypes.IsReserved(type))
            ModelState.AddModelError(nameof(NewType), $"'{type}' is managed by the server and can't be set here.");

        if (ModelState.IsValid && await CountOwnAsync(userId, ct) >= MaxClaimsPerUser)
            ModelState.AddModelError(string.Empty, $"You can keep at most {MaxClaimsPerUser} claims.");

        if (ModelState.IsValid && await ExistsAsync(userId, type, value, ct))
            ModelState.AddModelError(string.Empty, "You already have that claim.");

        if (!ModelState.IsValid)
        {
            await LoadAsync(ct);
            return Page();
        }

        db.UserClaims.Add(new UserClaim
        {
            UserId = userId,
            ClientId = Constants.AuthHocClientId,
            Type = type,
            Value = value,
            CreatedAt = time.GetUtcNow(),
        });
        await db.SaveChangesAsync(ct);

        return RedirectToSelf();
    }

    public async Task<IActionResult> OnPostRemoveAsync(string id, CancellationToken ct)
    {
        var userId = User.RequiredUserId();
        var claim = await db.UserClaims.SingleOrDefaultAsync(
            c => c.Id == id && c.UserId == userId && c.ClientId == Constants.AuthHocClientId, ct);

        if (claim is not null)
        {
            db.UserClaims.Remove(claim);
            await db.SaveChangesAsync(ct);
        }

        return RedirectToSelf();
    }

    private IActionResult RedirectToSelf() =>
        RedirectToPage("/Account/Claims", string.IsNullOrEmpty(ClientId) ? null : new { client_id = ClientId });

    private async Task LoadAsync(CancellationToken ct)
    {
        var userId = User.RequiredUserId();

        OwnClaims = await db.UserClaims.AsNoTracking()
            .Where(c => c.UserId == userId && c.ClientId == Constants.AuthHocClientId)
            .OrderBy(c => c.Type).ThenBy(c => c.Value)
            .ToListAsync(ct);

        Clients = (await db.Clients.AsNoTracking()
                .OrderBy(c => c.Name).ThenBy(c => c.Id)
                .Select(c => new { c.Id, c.Name })
                .ToListAsync(ct))
            .Select(c => (c.Id, string.IsNullOrWhiteSpace(c.Name) ? c.Id : c.Name))
            .ToList();

        if (!string.IsNullOrEmpty(ClientId))
        {
            var match = Clients.FirstOrDefault(c => c.Id == ClientId);
            if (match.Id is not null)
            {
                ComposedClientName = match.Name;
                Composed = await composer.ComposeAsync(userId, ClientId, [], ct);
            }
            else
            {
                ClientId = null;
            }
        }
    }

    private Task<int> CountOwnAsync(string userId, CancellationToken ct) =>
        db.UserClaims.CountAsync(c => c.UserId == userId && c.ClientId == Constants.AuthHocClientId, ct);

    private Task<bool> ExistsAsync(string userId, string type, string value, CancellationToken ct) =>
        db.UserClaims.AnyAsync(c => c.UserId == userId && c.ClientId == Constants.AuthHocClientId && c.Type == type && c.Value == value, ct);
}
