using System.Text.Json.Serialization;
using AuthHoc.Abstractions;
using AuthHoc.Authentication;
using AuthHoc.Authentication.Passkey;
using AuthHoc.Domain;
using AuthHoc.Pages.Shared;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.Extensions.Logging;

namespace AuthHoc.Pages.Login;

/// <summary>
/// The sign-in half of WebAuthn, as two JSON handlers the page script calls. GET issues a challenge (stashed in a
/// short-lived sealed cookie); POST verifies the assertion and, on success, starts the session.
/// </summary>
public class LoginPasskeyModel(
    IPasskeyService passkeys,
    ISessionPrincipalFactory principals,
    PasskeyChallengeCookie challenges,
    PasskeyOptions options,
    TimeProvider time,
    ILogger<LoginPasskeyModel> logger) : PageModel
{
    /// <summary>What every failure tells the browser. Which check failed is for the log, not the caller.</summary>
    public const string SignInFailed = "That passkey could not be used to sign in.";

    public IActionResult OnGet() => RedirectToPage("/Login/Index");

    public IActionResult OnGetOptions()
    {
        if (!options.Enabled)
            return NotFound();

        var ceremony = passkeys.BeginAuthentication();
        challenges.Issue(Response, ceremony.Challenge, userId: null);
        return Content(ceremony.OptionsJson, "application/json");
    }

    public async Task<IActionResult> OnPostVerifyAsync([FromBody] PasskeySignInRequest request, CancellationToken ct)
    {
        if (!options.Enabled)
            return NotFound();

        var challenge = challenges.Consume(Request, Response, expectedUserId: null);
        if (challenge is null)
            return Failed("no pending passkey challenge");

        try
        {
            var assertion = await passkeys.CompleteAuthenticationAsync(challenge, request.Response.GetRawText(), ct);

            if (assertion.User.Status != UserStatus.Active)
                return Failed($"user {assertion.User.Id} is {assertion.User.Status}");

            await SessionSignIn.SignInAsync(HttpContext, principals, time, assertion.User, Amr(assertion.UserVerified));
            logger.LogInformation("Passkey sign-in for {UserId} using credential {CredentialId}",
                assertion.User.Id, assertion.Credential.Id);

            return new JsonResult(new { redirectTo = Url.Content(LocalReturnUrl.LocalOr(Url, request.ReturnUrl)) });
        }
        catch (PasskeyException ex)
        {
            return Failed(ex.Message);
        }
    }

    /// <summary>RFC 8176: possession of a key, a presence test, and a second factor when the PIN or biometric was checked.</summary>
    public static string[] Amr(bool userVerified) =>
        userVerified
            ? [Constants.Amr.SoftwareKey, Constants.Amr.UserPresence, Constants.Amr.MultiFactor]
            : [Constants.Amr.SoftwareKey, Constants.Amr.UserPresence];

    private IActionResult Failed(string reason)
    {
        logger.LogWarning("Passkey sign-in rejected: {Reason}", reason);
        return BadRequest(new { error = SignInFailed });
    }
}

/// <param name="Response">The raw credential JSON, passed through to the verifier untouched.</param>
public sealed record PasskeySignInRequest(
    [property: JsonPropertyName("response")] System.Text.Json.JsonElement Response,
    [property: JsonPropertyName("returnUrl")] string? ReturnUrl);
