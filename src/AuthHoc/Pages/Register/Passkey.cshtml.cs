using System.Text.Json;
using System.Text.Json.Serialization;
using AuthHoc.Abstractions;
using AuthHoc.Authentication;
using AuthHoc.Authentication.Invitations;
using AuthHoc.Authentication.Passkey;
using AuthHoc.Domain;
using AuthHoc.Pages.Login;
using AuthHoc.Security;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.AspNetCore.RateLimiting;
using Microsoft.Extensions.Logging;

namespace AuthHoc.Pages.Register;

/// <summary>
/// Self-registration with a passkey and no password. Same rules as <see cref="RegisterModel"/> — invitations, the
/// review queue — with the passkey as the account's only credential.
/// </summary>
/// <remarks>
/// Two JSON handlers the page script calls. <c>Options</c> checks the username and invitation (spending nothing),
/// picks the new account's id and seals it with the username and challenge in the challenge cookie. <c>Verify</c>
/// creates the account, stores the passkey and spends the invitation in one save, so a ceremony that fails or is
/// abandoned leaves nothing behind.
/// </remarks>
[EnableRateLimiting(SignInRateLimiting.Policy)]
public class RegisterPasskeyModel(
    UserRegistration registration,
    IPasskeyService passkeys,
    PasskeyChallengeCookie challenges,
    RegistrationOptions registrationOptions,
    PasskeyOptions passkeyOptions,
    ISessionPrincipalFactory principals,
    TimeProvider time,
    ILogger<RegisterPasskeyModel> logger) : PageModel
{
    public const string RegistrationFailed = "That passkey could not be registered.";
    public const string UsernameRequired = "Choose a username.";
    public const int UsernameMaxLength = 256;

    [BindProperty(SupportsGet = true, Name = "invite")]
    public string? Invite { get; set; }

    public bool InvitationRequired => registrationOptions.RequireInvitation;

    private bool Enabled => registrationOptions.Enabled && passkeyOptions.Enabled;

    public IActionResult OnGet() => Enabled ? Page() : NotFound();

    public async Task<IActionResult> OnPostOptionsAsync([FromBody] PasskeyAccountOptionsRequest request, CancellationToken ct)
    {
        if (!Enabled)
            return NotFound();

        var username = (request.Username ?? string.Empty).Trim();
        if (username.Length == 0)
            return Refused("Username", UsernameRequired);
        if (username.Length > UsernameMaxLength)
            return Refused("Username", $"A username can be at most {UsernameMaxLength} characters.");

        var check = await registration.CheckAsync(username, request.Invite, ct);
        if (check.Failure != RegistrationFailure.None)
            return Refused(check);

        // The account's id exists before the account does: the authenticator stores it as the passkey's user handle.
        var userId = Guid.NewGuid().ToString("n");
        var ceremony = passkeys.BeginRegistration(userId, username);
        challenges.IssueNewAccount(Response, ceremony.Challenge, userId, username);
        return Content(ceremony.OptionsJson, "application/json");
    }

    public async Task<IActionResult> OnPostVerifyAsync([FromBody] PasskeyAccountVerifyRequest request, CancellationToken ct)
    {
        if (!Enabled)
            return NotFound();

        var pending = challenges.ConsumeNewAccount(Request, Response);
        if (pending is null)
            return Failed("no pending new-account passkey challenge");

        RegistrationResult result;
        try
        {
            result = await registration.RegisterWithPasskeyAsync(
                pending.UserId, pending.Username, request.Invite, pending.Challenge, request.Response.GetRawText(), request.Label, ct);
        }
        catch (PasskeyException ex)
        {
            return Failed(ex.Message);
        }

        if (!result.Succeeded)
            return Refused(result);

        var user = result.User!;
        logger.LogInformation("Registered {UserId} with passkey {CredentialId}", user.Id, result.Passkey!.Credential.Id);

        // Queued accounts are not signed in — there is nothing yet for them to sign in to.
        if (user.Status != UserStatus.Active)
            return new JsonResult(new { redirectTo = Url.Page("/Login/Pending") });

        await SessionSignIn.SignInAsync(HttpContext, principals, time, user, LoginPasskeyModel.Amr(result.Passkey.UserVerified));
        return new JsonResult(new { redirectTo = Url.Page("/Account/Index") });
    }

    private IActionResult Refused(RegistrationResult result)
    {
        if (result.Failure == RegistrationFailure.Disabled)
            return NotFound();

        var (field, message) = RegisterModel.Describe(result);
        return Refused(field, message);
    }

    private BadRequestObjectResult Refused(string field, string message) => BadRequest(new { field, error = message });

    private BadRequestObjectResult Failed(string reason)
    {
        logger.LogWarning("Passkey registration rejected: {Reason}", reason);
        return BadRequest(new { error = RegistrationFailed });
    }
}

public sealed record PasskeyAccountOptionsRequest(
    [property: JsonPropertyName("username")] string? Username,
    [property: JsonPropertyName("invite")] string? Invite);

/// <param name="Response">The raw credential JSON, passed through to the verifier untouched.</param>
public sealed record PasskeyAccountVerifyRequest(
    [property: JsonPropertyName("response")] JsonElement Response,
    [property: JsonPropertyName("invite")] string? Invite,
    [property: JsonPropertyName("label")] string? Label);
