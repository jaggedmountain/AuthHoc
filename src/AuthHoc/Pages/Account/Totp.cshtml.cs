using System.ComponentModel.DataAnnotations;
using AuthHoc.Abstractions;
using AuthHoc.Data;
using AuthHoc.Domain;
using AuthHoc.Pages.Shared;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.EntityFrameworkCore;

namespace AuthHoc.Pages.Account;

/// <summary>
/// TOTP enrollment and removal. GET shows a QR + manual key for a fresh secret (or a Disable button when already on);
/// POST Confirm verifies the first code and stores the secret; POST Disable clears it.
/// </summary>
[Authorize]
public class AccountTotpModel(ITotpService totp, AuthHocDbContext db) : PageModel
{
    public const string Issuer = "AuthHoc";
    public const string ConfirmFailed = "That code didn't match. A new key was generated - scan it again and enter the current code.";

    public bool Enabled { get; private set; }
    public TotpEnrollment? Enrollment { get; private set; }

    /// <summary>Base32 secret from <see cref="Enrollment"/>, round-tripped through the form.</summary>
    [BindProperty]
    public string? Secret { get; set; }

    [BindProperty]
    [RegularExpression("^[0-9]{6}$", ErrorMessage = "The code is 6 digits.")]
    public string? Code { get; set; }

    public async Task<IActionResult> OnGetAsync(CancellationToken ct)
    {
        var user = await LoadUserAsync(ct);
        if (user is null)
            return NotFound();

        Present(user);
        return Page();
    }

    public async Task<IActionResult> OnPostConfirmAsync(CancellationToken ct)
    {
        var user = await LoadUserAsync(ct);
        if (user is null)
            return NotFound();

        if (user.TotpEnabled)
            return RedirectToPage("/Account/Index");

        if (string.IsNullOrWhiteSpace(Secret) || string.IsNullOrWhiteSpace(Code) || !ModelState.IsValid)
        {
            ModelState.AddModelError(string.Empty, "Enter the 6-digit code from your app.");
            Present(user);
            return Page();
        }

        var confirmed = await TryConfirmAsync(user, Secret.Trim(), Code.Trim(), ct);
        if (!confirmed)
        {
            ModelState.AddModelError(string.Empty, ConfirmFailed);
            Present(user);
            return Page();
        }

        return RedirectToPage("/Account/Index");
    }

    public async Task<IActionResult> OnPostDisableAsync(CancellationToken ct)
    {
        var user = await LoadUserAsync(ct);
        if (user is null)
            return NotFound();

        user.TotpSecretProtected = null;
        user.TotpEnabled = false;
        await db.SaveChangesAsync(ct);
        return RedirectToPage("/Account/Index");
    }

    private Task<User?> LoadUserAsync(CancellationToken ct)
    {
        var userId = User.RequiredUserId();
        return db.Users.SingleOrDefaultAsync(u => u.Id == userId, ct);
    }

    private void Present(User user)
    {
        Enabled = user.TotpEnabled;
        Code = null;
        if (!Enabled)
        {
            Enrollment = totp.BeginEnrollment(user, Issuer);
            Secret = Enrollment.Secret;
        }
    }

    /// <summary>
    /// The contract does not say how <see cref="ITotpService.ConfirmEnrollmentAsync"/> reports a bad code, so both
    /// signals are honored: an argument/state exception, or returning without enabling TOTP on the user.
    /// </summary>
    private async Task<bool> TryConfirmAsync(User user, string secret, string code, CancellationToken ct)
    {
        try
        {
            await totp.ConfirmEnrollmentAsync(user, secret, code, ct);
        }
        catch (ArgumentException)
        {
            return false;
        }
        catch (InvalidOperationException)
        {
            return false;
        }

        return user.TotpEnabled;
    }
}
