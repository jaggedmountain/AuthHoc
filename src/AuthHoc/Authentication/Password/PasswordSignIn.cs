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
public sealed class PasswordSignIn(AuthHocDbContext db, IPasswordHasher<User> hasher, AuthenticationOptions options) : IPasswordSignIn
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

        if (user?.PasswordHash is null)
        {
            hasher.VerifyHashedPassword(user ?? new User { Username = username }, DummyHash, password ?? string.Empty);
            return Invalid;
        }

        switch (hasher.VerifyHashedPassword(user, user.PasswordHash, password ?? string.Empty))
        {
            case PasswordVerificationResult.Failed:
                return Invalid;
            case PasswordVerificationResult.SuccessRehashNeeded:
                user.PasswordHash = hasher.HashPassword(user, password!);
                await db.SaveChangesAsync(ct);
                break;
        }

        return new SignInResult(user, StatusFor(user));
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
