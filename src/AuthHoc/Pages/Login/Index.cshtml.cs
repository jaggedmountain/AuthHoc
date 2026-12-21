using System.ComponentModel.DataAnnotations;
using AuthHoc.Abstractions;
using AuthHoc.Domain;
using AuthHoc.Pages.Shared;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.AspNetCore.RateLimiting;

namespace AuthHoc.Pages.Login;

/// <summary>Password step. Always renders the form (Authorize may send an already-signed-in user here for <c>prompt=login</c>).</summary>
[EnableRateLimiting(AuthHoc.Security.SignInRateLimiting.Policy)]
public class LoginModel(
    IPasswordSignIn passwordSignIn,
    ISessionPrincipalFactory principals,
    IDataProtectionProvider protection,
    AuthHoc.Authentication.PasskeyOptions passkeys,
    AuthHoc.Authentication.RegistrationOptions registration,
    TimeProvider time) : PageModel
{
    public const string GenericFailure = "Incorrect username or password.";

    /// <summary>Whether to offer the passkey button; the script hides it again if the browser cannot do WebAuthn.</summary>
    public bool PasskeysEnabled => passkeys.Enabled;

    /// <summary>Whether to offer a link to self-registration.</summary>
    public bool RegistrationEnabled => registration.Enabled;

    [BindProperty(SupportsGet = true)]
    public string? ReturnUrl { get; set; }

    [BindProperty]
    [Required(ErrorMessage = "Enter your username.")]
    [StringLength(256)]
    public string Username { get; set; } = string.Empty;

    [BindProperty]
    [Required(ErrorMessage = "Enter your password.")]
    [DataType(DataType.Password)]
    [StringLength(1024)]
    public string Password { get; set; } = string.Empty;

    public void OnGet() => ReturnUrl = LocalReturnUrl.LocalOrNull(Url, ReturnUrl);

    public async Task<IActionResult> OnPostAsync(CancellationToken ct)
    {
        ReturnUrl = LocalReturnUrl.LocalOrNull(Url, ReturnUrl);

        if (!ModelState.IsValid)
            return Page();

        var result = await passwordSignIn.VerifyAsync(Username.Trim(), Password, ct);

        switch (result.Status)
        {
            case SignInStatus.Ok when result.User is not null:
                await SessionSignIn.SignInAsync(HttpContext, principals, time, result.User, [Constants.Amr.Password]);
                return LocalRedirect(LocalReturnUrl.LocalOr(Url, ReturnUrl));

            case SignInStatus.TotpRequired when result.User is not null:
                TotpChallengeCookie.Issue(HttpContext, protection, new TotpChallenge(result.User.Id, ReturnUrl, time.GetUtcNow()));
                return RedirectToPage("/Login/Totp");

            case SignInStatus.TotpEnrollmentRequired when result.User is not null:
                // Same sealed "password verified" challenge as the code step; the setup step enrols, then signs in.
                TotpChallengeCookie.Issue(HttpContext, protection, new TotpChallenge(result.User.Id, ReturnUrl, time.GetUtcNow()));
                return RedirectToPage("/Login/TotpSetup");

            case SignInStatus.PendingReview:
                return RedirectToPage("/Login/Pending");

            default:
                // InvalidCredentials and Disabled share one message: no username enumeration, no status leakage.
                ModelState.AddModelError(string.Empty, GenericFailure);
                Password = string.Empty;
                return Page();
        }
    }
}
