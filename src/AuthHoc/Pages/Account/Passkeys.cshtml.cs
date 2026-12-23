using System.Text.Json;
using System.Text.Json.Serialization;
using AuthHoc.Abstractions;
using AuthHoc.Authentication;
using AuthHoc.Authentication.Passkey;
using AuthHoc.Data;
using AuthHoc.Domain;
using AuthHoc.Pages.Shared;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.EntityFrameworkCore;

namespace AuthHoc.Pages.Account;

/// <summary>Where a user adds, names and removes their passkeys.</summary>
[Authorize]
public class AccountPasskeysModel(
    AuthHocDbContext db,
    IPasskeyService passkeys,
    PasskeyChallengeCookie challenges,
    PasskeyOptions options) : PageModel
{
    public const string RegistrationFailed = "That passkey could not be registered.";

    public IReadOnlyList<PasskeyCredential> Credentials { get; private set; } = [];
    public bool Enabled => options.Enabled;

    /// <summary>A user with no password and one passkey would lock themselves out by removing it.</summary>
    public bool IsOnlyWayIn { get; private set; }

    public async Task OnGetAsync(CancellationToken ct) => await LoadAsync(ct);

    public async Task<IActionResult> OnGetOptionsAsync(CancellationToken ct)
    {
        if (!options.Enabled)
            return NotFound();

        var user = await CurrentUserAsync(ct);
        if (user is null)
            return NotFound();

        var ceremony = await passkeys.BeginRegistrationAsync(user, ct);
        challenges.Issue(Response, ceremony.Challenge, user.Id);
        return Content(ceremony.OptionsJson, "application/json");
    }

    public async Task<IActionResult> OnPostVerifyAsync([FromBody] PasskeyRegistrationRequest request, CancellationToken ct)
    {
        if (!options.Enabled)
            return NotFound();

        var user = await CurrentUserAsync(ct);
        if (user is null)
            return NotFound();

        var challenge = challenges.Consume(Request, Response, expectedUserId: user.Id);
        if (challenge is null)
            return BadRequest(new { error = RegistrationFailed });

        try
        {
            var registration = await passkeys.CompleteRegistrationAsync(
                user, challenge, request.Response.GetRawText(), request.Label, ct);

            return new JsonResult(new { label = registration.Credential.Label });
        }
        catch (PasskeyException)
        {
            return BadRequest(new { error = RegistrationFailed });
        }
    }

    public async Task<IActionResult> OnPostRemoveAsync(string id, CancellationToken ct)
    {
        var userId = User.RequiredUserId();
        var credential = await db.PasskeyCredentials.FirstOrDefaultAsync(c => c.Id == id && c.UserId == userId, ct);
        if (credential is not null)
        {
            db.PasskeyCredentials.Remove(credential);
            await db.SaveChangesAsync(ct);
        }

        return RedirectToPage();
    }

    public async Task<IActionResult> OnPostRenameAsync(string id, string? label, CancellationToken ct)
    {
        var userId = User.RequiredUserId();
        var credential = await db.PasskeyCredentials.FirstOrDefaultAsync(c => c.Id == id && c.UserId == userId, ct);
        if (credential is not null)
        {
            var trimmed = (label ?? string.Empty).Trim();
            credential.Label = trimmed.Length == 0 ? credential.Label : trimmed[..Math.Min(trimmed.Length, 128)];
            await db.SaveChangesAsync(ct);
        }

        return RedirectToPage();
    }

    private async Task LoadAsync(CancellationToken ct)
    {
        var userId = User.RequiredUserId();
        Credentials = await db.PasskeyCredentials
            .Where(c => c.UserId == userId)
            .OrderByDescending(c => c.CreatedAt)
            .ToListAsync(ct);

        var user = await db.Users.AsNoTracking().FirstOrDefaultAsync(u => u.Id == userId, ct);
        IsOnlyWayIn = user?.PasswordHash is null && Credentials.Count == 1;
    }

    private Task<User?> CurrentUserAsync(CancellationToken ct) =>
        db.Users.FirstOrDefaultAsync(u => u.Id == User.RequiredUserId(), ct);
}

public sealed record PasskeyRegistrationRequest(
    [property: JsonPropertyName("response")] JsonElement Response,
    [property: JsonPropertyName("label")] string? Label);
