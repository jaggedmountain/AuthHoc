using System.Security.Cryptography;

namespace AuthHoc.Security;

/// <summary>
/// The one secret an operator has to supply and keep: 32 bytes of base64, used to wrap everything the database
/// holds that must be readable again rather than merely compared — TOTP secrets, OIDC signing keys, and the
/// Data Protection key ring.
/// </summary>
/// <remarks>
/// <see cref="Id"/> is a non-secret fingerprint stamped into every envelope, so a blob names the key that wrote
/// it. That is what makes rotation possible: the migration pass can tell old ciphertext from new.
/// </remarks>
public sealed class DataAtRestKey
{
    public const int KeyBytes = 32;
    private const int IdLength = 16;

    private readonly byte[] _key;

    private DataAtRestKey(byte[] key)
    {
        _key = key;
        Id = Convert.ToHexStringLower(SHA256.HashData(key))[..IdLength];
    }

    /// <summary>Short, non-secret fingerprint of the key material.</summary>
    public string Id { get; }

    public ReadOnlySpan<byte> Material => _key;

    /// <summary>A fresh key, printed for an operator to paste into configuration.</summary>
    public static string Generate() => Convert.ToBase64String(RandomNumberGenerator.GetBytes(KeyBytes));

    /// <exception cref="InvalidOperationException">The value is not base64 of exactly <see cref="KeyBytes"/> bytes.</exception>
    public static DataAtRestKey Parse(string? configured, string settingName)
    {
        if (string.IsNullOrWhiteSpace(configured))
            throw Invalid(settingName, "is not set");

        byte[] material;
        try
        {
            material = Convert.FromBase64String(configured.Trim());
        }
        catch (FormatException)
        {
            throw Invalid(settingName, "is not valid base64");
        }

        if (material.Length != KeyBytes)
            throw Invalid(settingName, $"decodes to {material.Length} bytes, expected exactly {KeyBytes}");

        return new DataAtRestKey(material);
    }

    public static bool TryParse(string? configured, out DataAtRestKey? key)
    {
        try
        {
            key = Parse(configured, "key");
            return true;
        }
        catch (InvalidOperationException)
        {
            key = null;
            return false;
        }
    }

    private static InvalidOperationException Invalid(string settingName, string problem) =>
        new($"""
            {settingName} {problem}.

            It must be {KeyBytes} random bytes, base64. Generate one with:
                openssl rand -base64 {KeyBytes}

            This key wraps TOTP secrets, OIDC signing keys and the Data Protection key ring. Keep it with the
            deployment, not in the database, and do not lose it: TOTP enrollments cannot be recovered without it.
            """);
}
