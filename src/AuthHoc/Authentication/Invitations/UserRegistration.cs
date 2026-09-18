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

public sealed record RegistrationResult(
    User? User,
    RegistrationFailure Failure = RegistrationFailure.None,
    InvitationRejection Rejection = InvitationRejection.Unknown)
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
public sealed class UserRegistration(
    AuthHocDbContext db,
    InvitationService invitations,
    IPasswordHasher<User> hasher,
    RegistrationOptions registration,
    InvitationOptions invitationOptions,
    TimeProvider time)
{
    public async Task<RegistrationResult> RegisterAsync(string username, string password, string? invitationToken, CancellationToken ct)
    {
        if (!registration.Enabled)
            return new RegistrationResult(null, RegistrationFailure.Disabled);

        var trimmedToken = invitationToken?.Trim();
        Invitation? invitation = null;

        if (!string.IsNullOrEmpty(trimmedToken))
        {
            var (found, rejection) = await invitations.FindSpendableAsync(trimmedToken, ct);
            if (found is null)
                return new RegistrationResult(null, RegistrationFailure.InvitationInvalid, rejection);
            invitation = found;
        }
        else if (registration.RequireInvitation)
        {
            return new RegistrationResult(null, RegistrationFailure.InvitationRequired);
        }

        var name = username.Trim();

        // ToLowerInvariant, not ToLower: EF evaluates this side client-side before parameterising it, so a
        // culture-sensitive fold would make matching depend on the server's locale. Under tr-TR, "IAIN"
        // lowercases to "ıaın" and would sail past an existing "iain".
        var normalized = name.ToLowerInvariant();
        if (await db.Users.AnyAsync(u => u.Username.ToLower() == normalized, ct))
            return new RegistrationResult(null, RegistrationFailure.UsernameTaken);

        var user = new User
        {
            Username = name,
            Status = invitation is not null && invitationOptions.AutoRegister
                ? UserStatus.Active
                : UserStatus.PendingReview,
            CreatedAt = time.GetUtcNow(),
            InvitationId = invitation?.Id,
        };
        user.PasswordHash = hasher.HashPassword(user, password);

        db.Users.Add(user);

        // The use is taken in the same save as the account, so a registration that fails costs nothing.
        if (invitation is not null)
            InvitationService.Spend(invitation);

        try
        {
            await db.SaveChangesAsync(ct);
        }
        catch (DbUpdateConcurrencyException)
        {
            // Someone else spent the last use between the lookup and the save.
            return new RegistrationResult(null, RegistrationFailure.Conflict);
        }
        catch (DbUpdateException)
        {
            return new RegistrationResult(null, RegistrationFailure.UsernameTaken);
        }

        return new RegistrationResult(user);
    }
}
