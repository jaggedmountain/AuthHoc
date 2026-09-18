using System.Security.Cryptography;
using AuthHoc.Security;

namespace AuthHoc.Oidc.Keys;

/// <summary>
/// Wraps RSA private material (PKCS#8) with the data-at-rest key.
/// </summary>
/// <remarks>
/// Unlike a TOTP secret, a signing key is regenerable: if one cannot be read the ring retires it and mints a
/// fresh one, costing only the tokens still in flight. It is wrapped anyway so a database dump does not hand
/// over the ability to mint tokens.
/// </remarks>
public sealed class KeyMaterialProtector(DataAtRestEncryptor encryptor)
{
    public const string Purpose = "AuthHoc.SigningKey";

    public string Protect(RSA rsa) => encryptor.Protect(rsa.ExportPkcs8PrivateKey(), Purpose);

    /// <summary>Restores an RSA instance. Caller owns the result.</summary>
    /// <exception cref="DataAtRestException">Written under a key we no longer hold, or tampered with.</exception>
    public RSA Unprotect(string protectedPkcs8)
    {
        var pkcs8 = encryptor.Unprotect(protectedPkcs8, Purpose);
        var rsa = RSA.Create();
        try
        {
            rsa.ImportPkcs8PrivateKey(pkcs8, out _);
        }
        catch (CryptographicException)
        {
            rsa.Dispose();
            throw new DataAtRestException("Signing key material did not parse as PKCS#8.");
        }

        return rsa;
    }

    public bool NeedsRewrap(string? protectedPkcs8) => encryptor.NeedsRewrap(protectedPkcs8);
}
