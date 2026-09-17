using System.ComponentModel.DataAnnotations;
using AuthHoc.Abstractions;
using AuthHoc.Authentication;
using AuthHoc.Authentication.Invitations;
using AuthHoc.Domain;
using AuthHoc.Pages.Login;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;

namespace AuthHoc.Pages.Register;

/// <summary>
/// Self-registration. Without an invitation the account joins the review queue for an admin to approve;
/// with a valid one it is already approved and signs straight in. An <c>?invite=</c> in the link prefills
/// the field, so an admin can hand out a single URL.
/// </summary>
public class RegisterModel(
    UserRegistration registration,
    PasswordPolicy passwords,
    RegistrationOptions options,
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
        switch (result.Failure)
        {
            case RegistrationFailure.Disabled:
                return NotFound();

            case RegistrationFailure.UsernameTaken:
                ModelState.AddModelError(nameof(Username), UsernameTaken);
                break;

            case RegistrationFailure.InvitationRequired:
                ModelState.AddModelError(nameof(Invite), "An invitation is required to register on this server.");
                break;

            case RegistrationFailure.InvitationInvalid:
                ModelState.AddModelError(nameof(Invite), Describe(result.Rejection));
                break;

            default:
                ModelState.AddModelError(string.Empty, RetryMessage);
                break;
        }

        return Page();
    }

    /// <summary>
    /// The holder of a token already has it, so naming the reason costs nothing and saves them guessing.
    /// An unrecognised token stays vague — that one might be a guess.
    /// </summary>
    private static string Describe(InvitationRejection rejection) => rejection switch
    {
        InvitationRejection.Expired => "That invitation has expired.",
        InvitationRejection.Exhausted => "That invitation has already been used.",
        InvitationRejection.Revoked => "That invitation is no longer valid.",
        _ => "That invitation code is not valid.",
    };
}
