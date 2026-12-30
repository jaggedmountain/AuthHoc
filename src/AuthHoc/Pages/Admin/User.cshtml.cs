using System.ComponentModel.DataAnnotations;
using AuthHoc.Admin;
using AuthHoc.Authentication;
using AuthHoc.Data;
using AuthHoc.Domain;
using AuthHoc.Oidc.Extensions;
using AuthHoc.Pages.Shared;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.EntityFrameworkCore;

namespace AuthHoc.Pages.Admin;

/// <summary>
/// One account: status and roles, its ways of signing in (password, TOTP, passkeys, certificate), its passkey setup
/// link, and deletion. Every change goes through <see cref="AdminUsers"/>, as the Admin API's do.
/// </summary>
/// <remarks>
/// An administrator cannot disable, demote or delete their own account here: the next request would find them
/// locked out of the pages they would need to undo it.
/// </remarks>
public class AdminUserModel(
    AuthHocDbContext db,
    AdminUsers users,
    AuthenticationOptions authentication,
    TimeProvider time,
    ILogger<AdminUserModel> logger) : PageModel
{
    public const string NotYourself = "That would lock you out of administration; have another administrator do it.";

    [BindProperty(SupportsGet = true)]
    public string Id { get; set; } = string.Empty;

    public User Account { get; private set; } = null!;
    public IReadOnlyList<PasskeyCredential> Passkeys { get; private set; } = [];
    public UserToken? PendingSetupLink { get; private set; }
    public string? InvitationLabel { get; private set; }
    public int ActiveSessions { get; private set; }
    public bool PasskeysEnabled => users.PasskeysEnabled;
    public bool IsSelf => Account.Id == User.UserId();
    public int PasswordMinLength => authentication.Password.MinLength;
    public DateTimeOffset? LockedOutUntil => Account.LockoutEndsAt is { } end && end > time.GetUtcNow() ? end : null;

    /// <summary>Set only on the response to SetupLink: the link, shown once.</summary>
    public SetupLinkDto? IssuedLink { get; private set; }

    [TempData]
    public string? Message { get; set; }

    [BindProperty]
    public UserStatus Status { get; set; }

    [BindProperty]
    public string? Roles { get; set; }

    [BindProperty]
    [DataType(DataType.Password)]
    public string? Password { get; set; }

    [BindProperty]
    public string? CertificateThumbprint { get; set; }

    [BindProperty]
    public string? CertificateSubject { get; set; }

    [BindProperty]
    [Range(1, 720, ErrorMessage = "Between 1 and 720 hours (30 days).")]
    public int ExpiresInHours { get; set; } = 24;

    public async Task<IActionResult> OnGetAsync(CancellationToken ct)
    {
        if (!await LoadAsync(ct))
            return NotFound();

        Status = Account.Status;
        Roles = Account.Roles;
        CertificateThumbprint = Account.CertificateThumbprint;
        CertificateSubject = Account.CertificateSubject;
        return Page();
    }

    public Task<IActionResult> OnPostSaveAsync(CancellationToken ct) => ApplyAsync(
        user => IsSelf && (Status != UserStatus.Active || !Roles.HasToken(Constants.AdminRole)) ? NotYourself : null,
        () => new PatchUserRequest(Status, Roles ?? string.Empty, null, null, null, null),
        "Status and roles saved.", ct);

    public Task<IActionResult> OnPostPasswordAsync(CancellationToken ct) => ApplyAsync(
        _ => null,
        () => new PatchUserRequest(null, null, Password ?? string.Empty, null, null, null),
        "Password set.", ct);

    public Task<IActionResult> OnPostClearTotpAsync(CancellationToken ct) => ApplyAsync(
        _ => null,
        () => new PatchUserRequest(null, null, null, true, null, null),
        "TOTP removed; they will enroll again at their next password sign-in if it is required.", ct);

    public Task<IActionResult> OnPostCertificateAsync(CancellationToken ct) => ApplyAsync(
        _ => null,
        () => new PatchUserRequest(null, null, null, null, CertificateThumbprint ?? string.Empty, CertificateSubject ?? string.Empty),
        "Certificate binding saved.", ct);

    public async Task<IActionResult> OnPostRemovePasskeyAsync(string passkeyId, CancellationToken ct)
    {
        if (!await LoadAsync(ct))
            return NotFound();

        Message = await users.RemovePasskeyAsync(Account.Id, passkeyId, ct) ? "Passkey removed." : "That passkey was already gone.";
        logger.LogInformation("Admin {Admin} removed passkey {PasskeyId} from {UserId}", User.UserId(), passkeyId, Account.Id);
        return RedirectToPage(new { id = Account.Id });
    }

    public async Task<IActionResult> OnPostSetupLinkAsync(CancellationToken ct)
    {
        if (!await LoadAsync(ct))
            return NotFound();

        if (ModelState.IsValid)
        {
            var result = await users.IssueSetupLinkAsync(
                Account, time.GetUtcNow().AddHours(ExpiresInHours), User.UserId(), Request, ct);
            if (result.Succeeded)
            {
                IssuedLink = result.Value;
                logger.LogInformation("Admin {Admin} issued a setup link for {UserId}", User.UserId(), Account.Id);
                await LoadAsync(ct);
            }
            else
            {
                AdminForm.AddErrors(ModelState, result);
            }
        }

        FillForms();
        return Page();
    }

    public async Task<IActionResult> OnPostRevokeSetupLinkAsync(CancellationToken ct)
    {
        if (!await LoadAsync(ct))
            return NotFound();

        Message = await users.RevokeSetupLinkAsync(Account.Id, ct) ? "Setup link withdrawn." : "There was no setup link to withdraw.";
        return RedirectToPage(new { id = Account.Id });
    }

    public async Task<IActionResult> OnPostDeleteAsync(CancellationToken ct)
    {
        if (!await LoadAsync(ct))
            return NotFound();

        if (IsSelf)
        {
            ModelState.AddModelError(string.Empty, NotYourself);
            FillForms();
            return Page();
        }

        await users.DeleteAsync(Account, ct);
        logger.LogInformation("Admin {Admin} deleted user {UserId} ({Username})", User.UserId(), Account.Id, Account.Username);
        Message = $"Deleted {Account.Username}.";
        return RedirectToPage("/Admin/Users");
    }

    /// <summary>
    /// Runs one partial update. <paramref name="refuse"/> may veto it with a message; on success the page redirects
    /// to itself with <paramref name="done"/>, otherwise re-renders with the errors beside the form that caused them.
    /// </summary>
    private async Task<IActionResult> ApplyAsync(Func<User, string?> refuse, Func<PatchUserRequest> request, string done, CancellationToken ct)
    {
        if (!await LoadAsync(ct))
            return NotFound();

        if (refuse(Account) is { } refusal)
        {
            ModelState.AddModelError(string.Empty, refusal);
        }
        else
        {
            var result = await users.UpdateAsync(Account, request(), ct);
            if (result.Succeeded)
            {
                Message = done;
                logger.LogInformation("Admin {Admin} updated {UserId}: {Change}", User.UserId(), Account.Id, done);
                return RedirectToPage(new { id = Account.Id });
            }
            AdminForm.AddErrors(ModelState, result);
        }

        FillForms();
        return Page();
    }

    /// <summary>On a re-render, the forms that were not posted show the account's current values.</summary>
    private void FillForms()
    {
        if (!Request.Form.ContainsKey(nameof(Status))) Status = Account.Status;
        if (!Request.Form.ContainsKey(nameof(Roles))) Roles = Account.Roles;
        if (!Request.Form.ContainsKey(nameof(CertificateThumbprint))) CertificateThumbprint = Account.CertificateThumbprint;
        if (!Request.Form.ContainsKey(nameof(CertificateSubject))) CertificateSubject = Account.CertificateSubject;
        Password = null;
    }

    private async Task<bool> LoadAsync(CancellationToken ct)
    {
        var account = await AdminUserLookup.FindAsync(db, Id, ct);
        if (account is null)
            return false;

        Account = account;
        Passkeys = await users.PasskeysAsync(account.Id, ct);
        PendingSetupLink = await users.PendingSetupLinkAsync(account.Id, ct);
        InvitationLabel = account.InvitationId is null
            ? null
            : await db.Invitations.AsNoTracking().Where(i => i.Id == account.InvitationId).Select(i => i.Label ?? i.Id).FirstOrDefaultAsync(ct);
        ActiveSessions = await AdminSessionsModel.Active(db, time.GetUtcNow(), authentication).CountAsync(s => s.UserId == account.Id, ct);
        return true;
    }
}
