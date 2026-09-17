using System.Security.Cryptography;
using System.Text;

namespace AuthHoc.Oidc.Extensions;

public static class StringHashing
{
    /// <summary>Lower-case hex sha256. Used for stored client secrets and grant handles.</summary>
    public static string Sha256Hex(this string input) =>
        Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(input)));

    /// <summary>RFC 7636 S256: base64url(sha256(input)) without padding.</summary>
    public static string Sha256Base64Url(this string input) =>
        Base64Url(SHA256.HashData(Encoding.UTF8.GetBytes(input)));

    /// <summary>Cryptographically random handle, base64url, <paramref name="bytes"/> of entropy.</summary>
    public static string RandomHandle(int bytes = 32) => Base64Url(RandomNumberGenerator.GetBytes(bytes));

    public static string Base64Url(ReadOnlySpan<byte> data) =>
        Convert.ToBase64String(data).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    /// <summary>Constant-time equality for secret comparison.</summary>
    public static bool FixedTimeEquals(string a, string b) =>
        CryptographicOperations.FixedTimeEquals(Encoding.UTF8.GetBytes(a), Encoding.UTF8.GetBytes(b));
}
