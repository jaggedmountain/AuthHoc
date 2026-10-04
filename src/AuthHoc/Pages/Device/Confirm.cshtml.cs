using AuthHoc.Data;
using AuthHoc.Domain;
using AuthHoc.Oidc.Device;
using AuthHoc.Oidc.Extensions;
using AuthHoc.Oidc.Grants;
using AuthHoc.Pages.Consent;
using AuthHoc.Pages.Shared;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.EntityFrameworkCore;

namespace AuthHoc.Pages.Device;

/// <summary>
/// Shows what the device is asking for and records the answer. Approving attaches this user to the pending device
/// grant, which is what the device's next poll turns into tokens; denying revokes it so the device stops waiting.
/// </summary>
[Authorize]
public class DeviceConfirmModel(AuthHocDbContext db, GrantStore grants, TimeProvider time) : PageModel
{
    [BindProperty(SupportsGet = true, Name = "user_code")]
    public string? Code { get; set; }

    public string ClientName { get; private set; } = string.Empty;
    public string Scope { get; private set; } = string.Empty;
    public IReadOnlyList<ScopeDescription> Scopes { get; private set; } = [];

    public async Task<IActionResult> OnGetAsync(CancellationToken ct)
    {
        var (grant, failure) = await PendingAsync(ct);
        if (grant is null)
            return failure!;

        var client = await db.Clients.AsNoTracking().SingleOrDefaultAsync(c => c.Id == grant.ClientId, ct);
        if (client is null || !client.Enabled)
            return RedirectToPage("/Error", new { error = "invalid_client" });

        ClientName = string.IsNullOrWhiteSpace(client.Name) ? client.Id : client.Name;
        Scope = grant.Scope;
        Scopes = ScopeDescriptions.Describe(grant.Scope.Tokens(), await db.Resources.AsNoTracking().ToListAsync(ct));
        return Page();
    }

    public async Task<IActionResult> OnPostAllowAsync(CancellationToken ct)
    {
        var (grant, failure) = await PendingAsync(ct);
        if (grant is null)
            return failure!;

        var now = time.GetUtcNow();
        grant.UserId = User.RequiredUserId();
        grant.AuthTime = User.AuthTime() ?? now;
        grant.SessionId = User.SessionId();
        var amr = User.Amr();
        grant.Amr = amr.Count > 0 ? string.Join(' ', amr) : null;
        await grants.SaveAsync(ct);

        return RedirectToPage("Done", new { result = DeviceDoneModel.Approved });
    }

    public async Task<IActionResult> OnPostDenyAsync(CancellationToken ct)
    {
        var (grant, failure) = await PendingAsync(ct);
        if (grant is null)
            return failure!;

        grant.RevokedAt = time.GetUtcNow();
        await grants.SaveAsync(ct);

        return RedirectToPage("Done", new { result = DeviceDoneModel.Denied });
    }

    /// <summary>
    /// The still-answerable device grant for <see cref="Code"/>, or the page to show instead. A code that is
    /// unknown, expired, or already answered goes back to the entry page rather than leaking which of those it was.
    /// </summary>
    private async Task<(Grant? Grant, IActionResult? Failure)> PendingAsync(CancellationToken ct)
    {
        var normalized = UserCode.Normalize(Code);
        if (normalized is null)
            return (null, RedirectToPage("Index"));

        var grant = await grants.FindByUserCodeAsync(normalized, ct);
        if (grant is null || grant.RevokedAt is not null || grant.UserId is not null || grant.ConsumedAt is not null)
            return (null, RedirectToPage("Index"));

        if (grant.ExpiresAt <= time.GetUtcNow())
            return (null, RedirectToPage("Done", new { result = DeviceDoneModel.Expired }));

        return (grant, null);
    }
}
