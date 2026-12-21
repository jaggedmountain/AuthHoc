using System.ComponentModel.DataAnnotations;
using AuthHoc.Abstractions;
using AuthHoc.Data;
using AuthHoc.Domain;
using AuthHoc.Pages.Shared;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.EntityFrameworkCore;

namespace AuthHoc.Pages.Login;

/// <summary>
/// Enrollment during sign-in, for <c>Authentication:RequireTotp</c>: the password was right but the user has no
/// authenticator, so they set one up before getting a session — then sign in with both factors. Only reachable with
/// the <see cref="TotpChallengeCookie"/> the password step issues, and only for an active user without TOTP.
/// </summary>
public class LoginTotpSetupModel(
    ITotpService totp,
    ISessionPrincipalFactory principals,
    AuthHocDbContext db,
    IDataProtectionProvider protection,
    AuthHoc.Authentication.AuthenticationOptions authentication,
    TimeProvider time) : PageModel
{
    public const string ConfirmFailed = "That code didn't match. A new key was generated - scan it again and enter the current code.";

    public TotpEnrollmentForm? Form { get; private set; }

    /// <summary>Base32 secret being enrolled, round-tripped through the form.</summary>
    [BindProperty]
    public string? Secret { get; set; }

    [BindProperty]
    [Required(ErrorMessage = "Enter the 6-digit code.")]
    [RegularExpression("^[0-9]{6}$", ErrorMessage = "The code is 6 digits.")]
    public string? Code { get; set; }

    public async Task<IActionResult> OnGetAsync(CancellationToken ct)
    {
        var (user, elsewhere) = await EnrollingUserAsync(ct);
        if (user is null)
            return elsewhere!;

        Present(user);
        return Page();
    }

    public async Task<IActionResult> OnPostConfirmAsync(CancellationToken ct)
    {
        var (user, elsewhere) = await EnrollingUserAsync(ct);
        if (user is null)
            return elsewhere!;

        if (string.IsNullOrWhiteSpace(Secret) || !ModelState.IsValid)
        {
            Present(user);
            return Page();
        }

        try
        {
            await totp.ConfirmEnrollmentAsync(user, Secret.Trim(), Code!.Trim(), ct);
        }
        catch (InvalidTotpCodeException)
        {
            ModelState.AddModelError(string.Empty, ConfirmFailed);
            Present(user);
            return Page();
        }

        var challenge = TotpChallengeCookie.Read(HttpContext, protection, time)!;
        TotpChallengeCookie.Clear(HttpContext);
        await SessionSignIn.SignInAsync(HttpContext, principals, time, user, [Constants.Amr.Password, Constants.Amr.Otp]);
        return LocalRedirect(LocalReturnUrl.LocalOr(Url, challenge.ReturnUrl));
    }

    /// <summary>The user the challenge names, when enrolling is what they should be doing; otherwise where to go.</summary>
    private async Task<(User? User, IActionResult? Elsewhere)> EnrollingUserAsync(CancellationToken ct)
    {
        var challenge = TotpChallengeCookie.Read(HttpContext, protection, time);
        if (challenge is null || !authentication.RequireTotp)
            return (null, RedirectToPage("/Login/Index"));

        var user = await db.Users.SingleOrDefaultAsync(u => u.Id == challenge.UserId, ct);
        if (user is null || user.Status != UserStatus.Active)
        {
            TotpChallengeCookie.Clear(HttpContext);
            return (null, RedirectToPage("/Login/Index"));
        }

        // Already enrolled: the code step is the way in, never a second enrollment that would replace the secret.
        return user.TotpEnabled ? (null, RedirectToPage("/Login/Totp")) : (user, null);
    }

    private void Present(User user)
    {
        Code = null;
        var enrollment = totp.BeginEnrollment(user, AuthHoc.Pages.Account.AccountTotpModel.Issuer);
        Secret = enrollment.Secret;
        Form = new TotpEnrollmentForm(enrollment, "Confirm", "Finish signing in");
    }
}
