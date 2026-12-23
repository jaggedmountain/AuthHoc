using System.ComponentModel.DataAnnotations;
using AuthHoc.Abstractions;
using AuthHoc.Authentication;
using AuthHoc.Authentication.Invitations;
using AuthHoc.Domain;
using AuthHoc.Pages.Login;
using AuthHoc.Security;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.AspNetCore.RateLimiting;

namespace AuthHoc.Pages.Register;

/// <summary>
/// Self-registration. Without an invitation the account joins the review queue for an admin to approve;
/// with a valid one it is already approved and signs straight in. An <c>?invite=</c> in the link prefills
/// the field, so an admin can hand out a single URL.
/// </summary>
[EnableRateLimiting(SignInRateLimiting.Policy)]
public class RegisterModel(
    UserRegistration registration,
    PasswordPolicy passwords,
    RegistrationOptions options,
    PasskeyOptions passkeys,
    ISessionPrincipalFactory principals,
    TimeProvider time) : PageModel
{
    public const string UsernameTaken = "That username is already taken.";
    public const string RetryMessage = "That invitation was just used up. Ask for another.";

    [BindProperty]
    [Required(ErrorMessage = "Choose a username.")]
    [StringLength(256, MinimumLength = 1)]
    public string Username { get; set; } = string.Empty;

    [BindProperty]
    [Required(ErrorMessage = "Choose a password.")]
    [DataType(DataType.Password)]
    [StringLength(1024)]
    public string Password { get; set; } = string.Empty;

    [BindProperty]
    [DataType(DataType.Password)]
    [StringLength(1024)]
    public string Confirm { get; set; } = string.Empty;

    [BindProperty(SupportsGet = true, Name = "invite")]
    [StringLength(512)]
    public string? Invite { get; set; }

    public bool InvitationRequired => options.RequireInvitation;

    /// <summary>Whether to offer registering with a passkey instead; the script hides it if the browser cannot.</summary>
    public bool PasskeysEnabled => passkeys.Enabled;

    public IActionResult OnGet() => options.Enabled ? Page() : NotFound();

    public async Task<IActionResult> OnPostAsync(CancellationToken ct)
    {
        if (!options.Enabled)
            return NotFound();

        if (passwords.Validate(Password) is { } reason)
            ModelState.AddModelError(nameof(Password), reason);

        if (!string.Equals(Password, Confirm, StringComparison.Ordinal))
            ModelState.AddModelError(nameof(Confirm), "The passwords do not match.");

        if (!ModelState.IsValid)
            return Page();

        var result = await registration.RegisterAsync(Username, Password, Invite, ct);

        if (!result.Succeeded)
            return Rejected(result);

        // Queued accounts are not signed in — there is nothing yet for them to sign in to.
        if (result.User!.Status != UserStatus.Active)
            return RedirectToPage("/Login/Pending");

        await SessionSignIn.SignInAsync(HttpContext, principals, time, result.User, [Constants.Amr.Password]);
        return RedirectToPage("/Account/Index");
    }

    private IActionResult Rejected(RegistrationResult result)
    {
        if (result.Failure == RegistrationFailure.Disabled)
            return NotFound();

        var (field, message) = Describe(result);
        ModelState.AddModelError(field, message);
        return Page();
    }

    /// <summary>
    /// The form field a refused registration belongs to, and what to tell the person. Shared with the passkey page.
    /// The holder of an invitation already has it, so naming why it was refused costs nothing and saves them guessing;
    /// an unrecognised token stays vague — that one might be a guess.
    /// </summary>
    public static (string Field, string Message) Describe(RegistrationResult result) => result.Failure switch
    {
        RegistrationFailure.UsernameTaken => (nameof(Username), UsernameTaken),
        RegistrationFailure.InvitationRequired => (nameof(Invite), "An invitation is required to register on this server."),
        RegistrationFailure.InvitationInvalid => (nameof(Invite), result.Rejection switch
        {
            InvitationRejection.Expired => "That invitation has expired.",
            InvitationRejection.Exhausted => "That invitation has already been used.",
            InvitationRejection.Revoked => "That invitation is no longer valid.",
            _ => "That invitation code is not valid.",
        }),
        _ => (string.Empty, RetryMessage),
    };
}
