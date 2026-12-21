using AuthHoc.Domain;

namespace AuthHoc.Authentication;

/// <summary>
/// The account-lockout rules over <see cref="User.FailedSignInCount"/> and <see cref="User.LockoutEndsAt"/>. Pure:
/// callers persist the user afterwards.
/// </summary>
public static class SignInLockout
{
    public static bool IsLockedOut(User user, DateTimeOffset now) => user.LockoutEndsAt > now;

    /// <summary>Counts a failure; reaching the limit locks the account and starts the count again.</summary>
    public static void RecordFailure(User user, DateTimeOffset now, LockoutOptions options)
    {
        if (options.MaxFailedAttempts <= 0)
            return;

        user.FailedSignInCount++;
        if (user.FailedSignInCount < options.MaxFailedAttempts)
            return;

        user.LockoutEndsAt = now.AddMinutes(options.DurationMinutes);
        user.FailedSignInCount = 0;
    }

    /// <summary>A completed sign-in. True when something changed and the user needs saving.</summary>
    public static bool Reset(User user)
    {
        if (user.FailedSignInCount == 0 && user.LockoutEndsAt is null)
            return false;

        user.FailedSignInCount = 0;
        user.LockoutEndsAt = null;
        return true;
    }
}
