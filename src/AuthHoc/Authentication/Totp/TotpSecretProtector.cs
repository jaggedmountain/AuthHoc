using Microsoft.AspNetCore.DataProtection;

namespace AuthHoc.Authentication;

/// <summary>Wraps the base32 TOTP secret with Data Protection (purpose <c>AuthHoc.Totp</c>) for storage on the user.</summary>
public sealed class TotpSecretProtector(IDataProtectionProvider provider)
{
    public const string Purpose = "AuthHoc.Totp";

    private readonly IDataProtector _protector = provider.CreateProtector(Purpose);

    public string Protect(string secretBase32) => _protector.Protect(secretBase32);

    public string Unprotect(string protectedSecret) => _protector.Unprotect(protectedSecret);
}
