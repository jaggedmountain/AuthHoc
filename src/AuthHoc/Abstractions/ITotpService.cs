using AuthHoc.Domain;

namespace AuthHoc.Abstractions;

/// <summary>RFC 6238 TOTP verification and enrollment. Implemented by Authentication/Totp; consumed by UI.</summary>
public interface ITotpService
{
    /// <summary>
    /// True when <paramref name="code"/> is valid now and for a later step than any code accepted before. On success
    /// records the step in <see cref="User.LastTotpCounter"/>; the caller saves the user, or the code stays replayable.
    /// </summary>
    bool Verify(User user, string code, DateTimeOffset now);

    /// <summary>Generates a fresh secret; nothing is persisted until <see cref="ConfirmEnrollmentAsync"/>.</summary>
    TotpEnrollment BeginEnrollment(User user, string issuer);

    /// <summary>Verifies <paramref name="code"/> against <paramref name="secret"/>, then stores the protected secret and enables TOTP.</summary>
    /// <exception cref="InvalidTotpCodeException">The code does not match the secret.</exception>
    Task ConfirmEnrollmentAsync(User user, string secret, string code, CancellationToken ct);
}

/// <param name="Secret">Base32, shown for manual entry.</param>
/// <param name="OtpAuthUri">otpauth://totp/... for authenticator apps.</param>
/// <param name="QrSvg">Inline SVG markup of the URI.</param>
public sealed record TotpEnrollment(string Secret, string OtpAuthUri, string QrSvg);
