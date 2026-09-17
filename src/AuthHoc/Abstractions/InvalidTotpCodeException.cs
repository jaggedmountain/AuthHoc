namespace AuthHoc.Abstractions;

/// <summary>
/// Thrown by <see cref="ITotpService.ConfirmEnrollmentAsync"/> when the confirmation code does not match the secret.
/// Part of the contract so callers can tell a wrong code from an unrelated failure.
/// </summary>
public sealed class InvalidTotpCodeException() : Exception("The authenticator code is not valid for this secret.");
