using AuthHoc.Abstractions;
using AuthHoc.Data;
using AuthHoc.Domain;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using SignInResult = AuthHoc.Abstractions.SignInResult;

namespace AuthHoc.Authentication;

/// <summary>
/// Username/password verification over <see cref="PasswordHasher{TUser}"/>. An unknown user (or one with no
/// password) still costs one hash comparison so response time does not reveal whether the username exists.
/// </summary>
/// <para>
/// A locked-out account (<see cref="SignInLockout"/>) answers exactly like a wrong password, after the same dummy
/// hash: the lockout must not become an oracle for which usernames exist or which password is right.
/// </para>
public sealed class PasswordSignIn(
    AuthHocDbContext db, IPasswordHasher<User> hasher, AuthenticationOptions options, TimeProvider time) : IPasswordSignIn
{
    /// <summary>Hash of a random password; only ever compared against, never matched.</summary>
    private static readonly string DummyHash =
        new PasswordHasher<User>().HashPassword(new User { Username = "__dummy__" }, Guid.NewGuid().ToString("n"));

    private static readonly SignInResult Invalid = new(null, SignInStatus.InvalidCredentials);

    public async Task<SignInResult> VerifyAsync(string username, string password, CancellationToken ct)
    {
        var user = string.IsNullOrEmpty(username)
            ? null
            : await db.Users.SingleOrDefaultAsync(u => u.NormalizedUsername == User.Normalize(username), ct);

        var now = time.GetUtcNow();
        if (user?.PasswordHash is null || SignInLockout.IsLockedOut(user, now))
        {
            hasher.VerifyHashedPassword(user ?? new User { Username = username }, DummyHash, password ?? string.Empty);
            return Invalid;
        }

        var dirty = false;
        switch (hasher.VerifyHashedPassword(user, user.PasswordHash, password ?? string.Empty))
        {
            case PasswordVerificationResult.Failed:
                SignInLockout.RecordFailure(user, now, options.Lockout);
                await db.SaveChangesAsync(ct);
                return Invalid;
            case PasswordVerificationResult.SuccessRehashNeeded:
                user.PasswordHash = hasher.HashPassword(user, password!);
                dirty = true;
                break;
        }

        var status = StatusFor(user);
        // Only a sign-in that is complete here clears the count; TotpRequired keeps it for the code step to judge.
        if (status == SignInStatus.Ok)
            dirty |= SignInLockout.Reset(user);

        if (dirty)
            await db.SaveChangesAsync(ct);

        return new SignInResult(user, status);
    }

    private SignInStatus StatusFor(User user) => user.Status switch
    {
        UserStatus.Disabled => SignInStatus.Disabled,
        UserStatus.PendingReview => SignInStatus.PendingReview,
        _ when user.TotpEnabled => SignInStatus.TotpRequired,
        _ when options.RequireTotp => SignInStatus.TotpEnrollmentRequired,
        _ => SignInStatus.Ok,
    };
}
