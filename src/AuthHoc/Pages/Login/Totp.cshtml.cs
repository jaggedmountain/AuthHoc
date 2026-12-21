using System.ComponentModel.DataAnnotations;
using AuthHoc.Abstractions;
using AuthHoc.Authentication;
using AuthHoc.Data;
using AuthHoc.Domain;
using AuthHoc.Pages.Shared;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.AspNetCore.RateLimiting;
using Microsoft.EntityFrameworkCore;

namespace AuthHoc.Pages.Login;

/// <summary>Second factor. Only reachable with a valid <see cref="TotpChallengeCookie"/> issued by the password step.</summary>
[EnableRateLimiting(AuthHoc.Security.SignInRateLimiting.Policy)]
public class LoginTotpModel(
    ITotpService totp,
    ISessionPrincipalFactory principals,
    AuthHocDbContext db,
    IDataProtectionProvider protection,
    AuthenticationOptions authentication,
    TimeProvider time) : PageModel
{
    public const string InvalidCode = "That code didn't work. Try the next one from your app.";
    public const string LockedOut = "Too many failed attempts. Wait a while, then sign in again.";

    [BindProperty]
    [Required(ErrorMessage = "Enter the 6-digit code.")]
    [RegularExpression("^[0-9]{6}$", ErrorMessage = "The code is 6 digits.")]
    public string Code { get; set; } = string.Empty;

    public IActionResult OnGet() =>
        TotpChallengeCookie.Read(HttpContext, protection, time) is null ? RedirectToPage("/Login/Index") : Page();

    public async Task<IActionResult> OnPostAsync(CancellationToken ct)
    {
        var challenge = TotpChallengeCookie.Read(HttpContext, protection, time);
        if (challenge is null)
            return RedirectToPage("/Login/Index");

        if (!ModelState.IsValid)
            return Page();

        var user = await db.Users.SingleOrDefaultAsync(u => u.Id == challenge.UserId, ct);
        if (user is null || user.Status != UserStatus.Active || !user.TotpEnabled)
        {
            TotpChallengeCookie.Clear(HttpContext);
            return RedirectToPage("/Login/Index");
        }

        // Whoever reaches this step already knows the password, so saying "locked" here reveals nothing new. The
        // challenge is dropped: after the lockout the password has to be entered again.
        var now = time.GetUtcNow();
        if (SignInLockout.IsLockedOut(user, now))
        {
            TotpChallengeCookie.Clear(HttpContext);
            ModelState.AddModelError(string.Empty, LockedOut);
            Code = string.Empty;
            return Page();
        }

        if (!totp.Verify(user, Code.Trim(), now))
        {
            SignInLockout.RecordFailure(user, now, authentication.Lockout);
            await db.SaveChangesAsync(ct);
            var locked = SignInLockout.IsLockedOut(user, now);
            if (locked)
                TotpChallengeCookie.Clear(HttpContext);

            ModelState.AddModelError(string.Empty, locked ? LockedOut : InvalidCode);
            Code = string.Empty;
            return Page();
        }

        // Persists the accepted TOTP step (replay protection) along with the cleared failure count.
        SignInLockout.Reset(user);
        await db.SaveChangesAsync(ct);

        TotpChallengeCookie.Clear(HttpContext);
        await SessionSignIn.SignInAsync(HttpContext, principals, time, user, [Constants.Amr.Password, Constants.Amr.Otp]);
        return LocalRedirect(LocalReturnUrl.LocalOr(Url, challenge.ReturnUrl));
    }
}
