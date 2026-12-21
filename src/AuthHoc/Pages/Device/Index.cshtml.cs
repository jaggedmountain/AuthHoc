using System.ComponentModel.DataAnnotations;
using AuthHoc.Oidc.Device;
using AuthHoc.Oidc.Grants;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.AspNetCore.RateLimiting;

namespace AuthHoc.Pages.Device;

/// <summary>
/// Where a person lands after reading a code off a device (RFC 8628 §3.3). Requires a session, so an anonymous
/// visitor signs in first and comes back — which also means codes can only be guessed at by authenticated users.
/// A <c>user_code</c> in the query (from <c>verification_uri_complete</c>) is confirmed, never approved outright.
/// </summary>
[Authorize]
[EnableRateLimiting(AuthHoc.Security.SignInRateLimiting.Policy)]
public class DeviceModel(GrantStore grants, TimeProvider time) : PageModel
{
    public const string UnknownCode = "That code is not valid. Check the device and try again.";
    public const string ExpiredCode = "That code has expired. Start again on the device for a fresh one.";

    [BindProperty(SupportsGet = true, Name = "user_code")]
    [Display(Name = "Code")]
    public string? Code { get; set; }

    public IActionResult OnGet() => Page();

    public async Task<IActionResult> OnPostAsync(CancellationToken ct)
    {
        var normalized = UserCode.Normalize(Code);
        if (normalized is null)
        {
            ModelState.AddModelError(nameof(Code), UnknownCode);
            return Page();
        }

        var grant = await grants.FindByUserCodeAsync(normalized, ct);
        if (grant is null)
        {
            ModelState.AddModelError(nameof(Code), UnknownCode);
            return Page();
        }

        if (grant.ExpiresAt <= time.GetUtcNow())
        {
            ModelState.AddModelError(nameof(Code), ExpiredCode);
            return Page();
        }

        // The code is only ever a lookup key here; approving it is a separate, deliberate POST on the next page.
        return RedirectToPage("Confirm", new { user_code = UserCode.Format(normalized) });
    }
}
