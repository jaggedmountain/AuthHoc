using AuthHoc.Domain;

namespace AuthHoc.Abstractions;

/// <summary>Verifies username/password. Implemented by Authentication/Password; consumed by the Login page.</summary>
public interface IPasswordSignIn
{
    Task<SignInResult> VerifyAsync(string username, string password, CancellationToken ct);
}

public enum SignInStatus
{
    Ok,
    InvalidCredentials,
    TotpRequired,

    /// <summary>Password correct, but <c>Authentication:RequireTotp</c> is on and the user has no authenticator yet.</summary>
    TotpEnrollmentRequired,
    PendingReview,
    Disabled,
}

/// <summary><see cref="User"/> is null only for <see cref="SignInStatus.InvalidCredentials"/>.</summary>
public sealed record SignInResult(User? User, SignInStatus Status);
