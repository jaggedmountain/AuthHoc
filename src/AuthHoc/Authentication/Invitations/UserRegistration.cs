using AuthHoc.Abstractions;
using AuthHoc.Data;
using AuthHoc.Domain;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;

namespace AuthHoc.Authentication.Invitations;

public enum RegistrationFailure
{
    None,
    /// <summary>Self-registration is switched off on this server.</summary>
    Disabled,
    /// <summary>This server only accepts invited registrations.</summary>
    InvitationRequired,
    /// <summary>A token was supplied but cannot be spent; see the rejection for why.</summary>
    InvitationInvalid,
    UsernameTaken,
    /// <summary>Someone else took the last use of the invitation first. Worth retrying.</summary>
    Conflict,
}

/// <param name="Passkey">For a passkey registration: the credential the account was created with.</param>
public sealed record RegistrationResult(
    User? User,
    RegistrationFailure Failure = RegistrationFailure.None,
    InvitationRejection Rejection = InvitationRejection.Unknown,
    PasskeyRegistration? Passkey = null)
{
    public bool Succeeded => User is not null;
}

/// <summary>
/// Creates an account from a self-registration. Whether it lands Active or in the review queue is the whole
/// decision here: a valid invitation is the server's pre-approval, so — when
/// <see cref="InvitationOptions.AutoRegister"/> is on — it skips the queue, exactly the way
/// <see cref="CertificateOptions.AutoRegister"/> lets a valid client certificate skip it.
/// Everything else queues, because nothing has verified who this person is.
/// </summary>
/// <remarks>
/// The account's credential — a password, or a passkey — is stored in the same save as the account and the
/// invitation use, so a registration that fails anywhere creates nothing and costs nothing.
/// </remarks>
public sealed class UserRegistration(
    AuthHocDbContext db,
    InvitationService invitations,
    IPasswordHasher<User> hasher,
    IPasskeyService passkeys,
    RegistrationOptions registration,
    InvitationOptions invitationOptions,
    TimeProvider time)
{
    public async Task<RegistrationResult> RegisterAsync(string username, string password, string? invitationToken, CancellationToken ct)
    {
        var admission = await AdmitAsync(username, invitationToken, ct);
        if (admission.Refusal is { } refusal)
            return refusal;

        var user = NewUser(admission);
        user.PasswordHash = hasher.HashPassword(user, password);

        return await CommitAsync(user, admission.Invitation, async () =>
        {
            await db.SaveChangesAsync(ct);
            return null;
        });
    }

    /// <summary>
    /// Would <see cref="RegisterAsync"/> or <see cref="RegisterWithPasskeyAsync"/> accept this username and
    /// invitation right now? Spends nothing. Lets the passkey flow refuse before the browser has the user create a
    /// credential for an account that cannot exist; the registration itself checks again.
    /// </summary>
    public async Task<RegistrationResult> CheckAsync(string username, string? invitationToken, CancellationToken ct) =>
        (await AdmitAsync(username, invitationToken, ct)).Refusal ?? new RegistrationResult(null);

    /// <summary>
    /// A passwordless account whose only credential is the passkey in <paramref name="responseJson"/>.
    /// <paramref name="userId"/> must be the id the ceremony was begun with: it is the passkey's user handle.
    /// </summary>
    /// <exception cref="Passkey.PasskeyException">The passkey did not verify; nothing was created.</exception>
    public async Task<RegistrationResult> RegisterWithPasskeyAsync(
        string userId, string username, string? invitationToken, string challenge, string responseJson, string? label, CancellationToken ct)
    {
        var admission = await AdmitAsync(username, invitationToken, ct);
        if (admission.Refusal is { } refusal)
            return refusal;

        var user = NewUser(admission);
        user.Id = userId;

        // CompleteRegistrationAsync verifies, then saves — the account and the invitation use go in that same save.
        return await CommitAsync(user, admission.Invitation,
            async () => await passkeys.CompleteRegistrationAsync(user, challenge, responseJson, label, ct));
    }

    private sealed record Admission(string Name, Invitation? Invitation, RegistrationResult? Refusal = null);

    private async Task<Admission> AdmitAsync(string username, string? invitationToken, CancellationToken ct)
    {
        static Admission Refuse(RegistrationFailure failure, InvitationRejection rejection = InvitationRejection.Unknown) =>
            new(string.Empty, null, new RegistrationResult(null, failure, rejection));

        if (!registration.Enabled)
            return Refuse(RegistrationFailure.Disabled);

        var trimmedToken = invitationToken?.Trim();
        Invitation? invitation = null;

        if (!string.IsNullOrEmpty(trimmedToken))
        {
            var (found, rejection) = await invitations.FindSpendableAsync(trimmedToken, ct);
            if (found is null)
                return Refuse(RegistrationFailure.InvitationInvalid, rejection);
            invitation = found;
        }
        else if (registration.RequireInvitation)
        {
            return Refuse(RegistrationFailure.InvitationRequired);
        }

        var name = username.Trim();

        // ToLowerInvariant, not ToLower: EF evaluates this side client-side before parameterising it, so a
        // culture-sensitive fold would make matching depend on the server's locale. Under tr-TR, "IAIN"
        // lowercases to "ıaın" and would sail past an existing "iain".
        var normalized = name.ToLowerInvariant();
        if (await db.Users.AnyAsync(u => u.Username.ToLower() == normalized, ct))
            return Refuse(RegistrationFailure.UsernameTaken);

        return new Admission(name, invitation);
    }

    private User NewUser(Admission admission) => new()
    {
        Username = admission.Name,
        Status = admission.Invitation is not null && invitationOptions.AutoRegister
            ? UserStatus.Active
            : UserStatus.PendingReview,
        CreatedAt = time.GetUtcNow(),
        InvitationId = admission.Invitation?.Id,
    };

    /// <summary>Stages the account and the invitation use, then runs <paramref name="save"/>, which must save them.</summary>
    private async Task<RegistrationResult> CommitAsync(User user, Invitation? invitation, Func<Task<PasskeyRegistration?>> save)
    {
        db.Users.Add(user);

        // The use is taken in the same save as the account, so a registration that fails costs nothing.
        if (invitation is not null)
            InvitationService.Spend(invitation);

        try
        {
            return new RegistrationResult(user, Passkey: await save());
        }
        catch (DbUpdateConcurrencyException)
        {
            // Someone else spent the last use between the lookup and the save.
            db.ChangeTracker.Clear();
            return new RegistrationResult(null, RegistrationFailure.Conflict);
        }
        catch (DbUpdateException)
        {
            db.ChangeTracker.Clear();
            return new RegistrationResult(null, RegistrationFailure.UsernameTaken);
        }
        catch
        {
            // A passkey that did not verify: drop the staged account and invitation use before the error surfaces.
            db.ChangeTracker.Clear();
            throw;
        }
    }
}
