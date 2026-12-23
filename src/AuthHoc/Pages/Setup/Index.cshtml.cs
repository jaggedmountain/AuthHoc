using System.Text.Json;
using System.Text.Json.Serialization;
using AuthHoc.Abstractions;
using AuthHoc.Authentication;
using AuthHoc.Authentication.Passkey;
using AuthHoc.Authentication.UserTokens;
using AuthHoc.Data;
using AuthHoc.Domain;
using AuthHoc.Pages.Login;
using AuthHoc.Security;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.AspNetCore.RateLimiting;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;

namespace AuthHoc.Pages.Setup;

/// <summary>
/// Where an admin-issued setup link lands: whoever holds it registers a passkey for that account without signing in.
/// That is how an account created with no password gets its first credential, and how someone who lost every
/// passkey gets back in.
/// </summary>
/// <remarks>
/// Opening the link spends nothing — mail scanners and link previews fetch it too. The token is spent in the same
/// save that stores the passkey, so a ceremony that fails or is abandoned leaves the link good until it expires.
/// </remarks>
[EnableRateLimiting(SignInRateLimiting.Policy)]
public class SetupModel(
    AuthHocDbContext db,
    UserTokenService tokens,
    IPasskeyService passkeys,
    PasskeyChallengeCookie challenges,
    PasskeyOptions passkeyOptions,
    ISessionPrincipalFactory principals,
    TimeProvider time,
    ILogger<SetupModel> logger) : PageModel
{
    public const string LinkInvalid = "This setup link has expired or has already been used. Ask an administrator for a new one.";
    public const string RegistrationFailed = "That passkey could not be registered.";

    [BindProperty(SupportsGet = true, Name = "token")]
    public string? Token { get; set; }

    /// <summary>The account the link is for. Null when the link is not usable.</summary>
    public string? Username { get; private set; }

    public async Task<IActionResult> OnGetAsync(CancellationToken ct)
    {
        if (!passkeyOptions.Enabled)
            return NotFound();

        Username = (await FindAsync(Token, ct))?.User.Username;
        return Page();
    }

    public async Task<IActionResult> OnPostOptionsAsync([FromBody] SetupOptionsRequest request, CancellationToken ct)
    {
        if (!passkeyOptions.Enabled)
            return NotFound();

        var usable = await FindAsync(request.Token, ct);
        if (usable is null)
            return BadRequest(new { error = LinkInvalid });

        var ceremony = await passkeys.BeginRegistrationAsync(usable.User, ct);
        challenges.Issue(Response, ceremony.Challenge, usable.User.Id);
        return Content(ceremony.OptionsJson, "application/json");
    }

    public async Task<IActionResult> OnPostVerifyAsync([FromBody] SetupVerifyRequest request, CancellationToken ct)
    {
        if (!passkeyOptions.Enabled)
            return NotFound();

        var usable = await FindAsync(request.Token, ct);
        if (usable is null)
        {
            challenges.Clear(Response);
            return Failed(LinkInvalid, "setup link not usable");
        }

        var user = usable.User;
        var challenge = challenges.Consume(Request, Response, expectedUserId: user.Id);
        if (challenge is null)
            return Failed(RegistrationFailed, $"no pending passkey challenge for {user.Id}");

        // Staged here and saved by CompleteRegistrationAsync, with the passkey: both land or neither does.
        tokens.Consume(usable.Entity);

        PasskeyRegistration registration;
        try
        {
            registration = await passkeys.CompleteRegistrationAsync(user, challenge, request.Response.GetRawText(), request.Label, ct);
        }
        catch (PasskeyException ex)
        {
            db.ChangeTracker.Clear();
            return Failed(RegistrationFailed, ex.Message);
        }
        catch (DbUpdateConcurrencyException)
        {
            db.ChangeTracker.Clear();
            return Failed(LinkInvalid, $"setup link {usable.Entity.Id} was spent by a concurrent request");
        }

        logger.LogInformation("Setup link {TokenId} registered passkey {CredentialId} for {UserId}",
            usable.Entity.Id, registration.Credential.Id, user.Id);

        // An account still waiting for review has its passkey ready for when it is approved, but no session yet.
        if (user.Status != UserStatus.Active)
            return new JsonResult(new { redirectTo = Url.Page("/Login/Pending") });

        await SessionSignIn.SignInAsync(HttpContext, principals, time, user, LoginPasskeyModel.Amr(registration.UserVerified));
        return new JsonResult(new { redirectTo = Url.Page("/Account/Index") });
    }

    /// <summary>A usable link for an account that may still sign in. A disabled account's link is as dead as an expired one.</summary>
    private async Task<UsableUserToken?> FindAsync(string? token, CancellationToken ct)
    {
        var usable = await tokens.FindUsableAsync(token, UserTokenPurpose.PasskeySetup, ct);
        return usable?.User.Status == UserStatus.Disabled ? null : usable;
    }

    private BadRequestObjectResult Failed(string message, string reason)
    {
        logger.LogWarning("Passkey setup rejected: {Reason}", reason);
        return BadRequest(new { error = message });
    }
}

public sealed record SetupOptionsRequest([property: JsonPropertyName("token")] string? Token);

/// <param name="Response">The raw credential JSON, passed through to the verifier untouched.</param>
public sealed record SetupVerifyRequest(
    [property: JsonPropertyName("token")] string? Token,
    [property: JsonPropertyName("response")] JsonElement Response,
    [property: JsonPropertyName("label")] string? Label);
