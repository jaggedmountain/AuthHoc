using System.Security.Cryptography;
using Microsoft.AspNetCore.DataProtection;

namespace AuthHoc.Oidc.Keys;

/// <summary>Wraps RSA private material (PKCS#8) with DataProtection under the <c>AuthHoc.SigningKey</c> purpose.</summary>
public sealed class KeyMaterialProtector(IDataProtectionProvider provider)
{
    public const string Purpose = "AuthHoc.SigningKey";

    private readonly IDataProtector _protector = provider.CreateProtector(Purpose);

    /// <summary>Base64 of the protected PKCS#8 blob, suitable for <see cref="Domain.SigningKey.PrivateKeyProtected"/>.</summary>
    public string Protect(RSA rsa) =>
        Convert.ToBase64String(_protector.Protect(rsa.ExportPkcs8PrivateKey()));

    /// <summary>Restores an RSA instance from a value produced by <see cref="Protect"/>. Caller owns the returned RSA.</summary>
    public RSA Unprotect(string protectedPkcs8)
    {
        var rsa = RSA.Create();
        rsa.ImportPkcs8PrivateKey(_protector.Unprotect(Convert.FromBase64String(protectedPkcs8)), out _);
        return rsa;
    }
}
