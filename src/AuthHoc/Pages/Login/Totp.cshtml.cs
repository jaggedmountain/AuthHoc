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

/// <summary>Second factor. Only reachable with a valid <see cref="TotpChallengeCookie"/> issued by the password step.</summary>
public class LoginTotpModel(
    ITotpService totp,
    ISessionPrincipalFactory principals,
    AuthHocDbContext db,
    IDataProtectionProvider protection,
    TimeProvider time) : PageModel
{
    public const string InvalidCode = "That code didn't work. Try the next one from your app.";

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

        if (!totp.Verify(user, Code.Trim(), time.GetUtcNow()))
        {
            ModelState.AddModelError(string.Empty, InvalidCode);
            Code = string.Empty;
            return Page();
        }

        TotpChallengeCookie.Clear(HttpContext);
        await SessionSignIn.SignInAsync(HttpContext, principals, time, user, [Constants.Amr.Password, Constants.Amr.Otp]);
        return LocalRedirect(LocalReturnUrl.LocalOr(Url, challenge.ReturnUrl));
    }
}
