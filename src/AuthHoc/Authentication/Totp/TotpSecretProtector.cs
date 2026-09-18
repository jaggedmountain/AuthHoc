using AuthHoc.Security;

namespace AuthHoc.Authentication;

/// <summary>
/// Wraps the base32 TOTP secret for storage on the user.
/// </summary>
/// <remarks>
/// TOTP is a symmetric scheme: the server recomputes HMAC(secret, counter) to check six digits, so the secret
/// has to come back out — it cannot be hashed like a password. That makes it the one thing here that is
/// genuinely unrecoverable if the data-at-rest key is lost, which is why it rides on that key directly rather
/// than on the Data Protection ring, whose whole design assumes losing a key is survivable.
/// </remarks>
public sealed class TotpSecretProtector(DataAtRestEncryptor encryptor)
{
    public const string Purpose = "AuthHoc.Totp";

    public string Protect(string secretBase32) => encryptor.Protect(secretBase32, Purpose);

    public string Unprotect(string protectedSecret) => encryptor.UnprotectString(protectedSecret, Purpose);

    /// <summary>True when this secret is still wrapped under a superseded key and should be re-wrapped.</summary>
    public bool NeedsRewrap(string? protectedSecret) => encryptor.NeedsRewrap(protectedSecret);
}
