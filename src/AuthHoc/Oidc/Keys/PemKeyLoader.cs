using System.Security.Cryptography;

namespace AuthHoc.Oidc.Keys;

/// <summary>Loads an unencrypted RSA private key from a PEM file (<c>PRIVATE KEY</c> or <c>RSA PRIVATE KEY</c>) configured via <c>Oidc:SigningKeyFile</c>.</summary>
public static class PemKeyLoader
{
    public static RSA Load(string path)
    {
        if (!File.Exists(path))
            throw new FileNotFoundException($"Signing key file '{path}' was not found.", path);

        var rsa = RSA.Create();
        try
        {
            rsa.ImportFromPem(File.ReadAllText(path));
        }
        catch
        {
            rsa.Dispose();
            throw;
        }

        return rsa;
    }
}
