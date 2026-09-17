namespace AuthHoc.Authentication;

/// <summary>Thrown by <see cref="TotpService.ConfirmEnrollmentAsync"/> when the confirmation code does not match the new secret.</summary>
public sealed class InvalidTotpCodeException() : InvalidOperationException("The authenticator code is not valid for this secret.");
