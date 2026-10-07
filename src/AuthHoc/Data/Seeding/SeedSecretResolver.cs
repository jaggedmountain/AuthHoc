using AuthHoc.Domain;
using AuthHoc.Oidc.Extensions;

namespace AuthHoc.Data.Seeding;

/// <summary>
/// Turns a <see cref="SeedSecret"/> into the stored <see cref="ClientSecret"/>. Anything wrong fails startup with a
/// message naming the client and the secret — a bad secret should stop a deployment, not surface later as a client
/// that cannot authenticate.
/// </summary>
public static class SeedSecretResolver
{
    /// <summary>
    /// Stored secrets are an unsalted SHA-256, which only holds up for random secrets: a short or human-chosen one is
    /// recoverable from a leaked database. 32 characters is what <c>openssl rand -base64 24</c> gives.
    /// </summary>
    public const int MinPlaintextLength = 32;

    public static ClientSecret Resolve(string clientId, int index, SeedSecret secret)
    {
        string Where() => $"Seed client '{clientId}', secret #{index + 1}";

        var sources = new[] { secret.Value, secret.Hash, secret.FromFile, secret.FromEnv }.Count(s => !string.IsNullOrEmpty(s));
        if (sources != 1)
            throw new InvalidOperationException(
                $"{Where()}: set exactly one of Value, Hash, FromFile or FromEnv (found {sources}).");

        var hash = secret.Hash is { Length: > 0 } given
            ? NormalizeHash(given, Where)
            : Plaintext(secret, Where).Sha256Hex();

        return new ClientSecret
        {
            Kind = SecretKind.Sha256,
            Value = hash,
            Description = string.IsNullOrWhiteSpace(secret.Description) ? null : secret.Description.Trim(),
            ExpiresAt = secret.ExpiresAt,
        };
    }

    /// <summary>
    /// Lower-cased, because the stored value is compared byte for byte with lowercase hex: PowerShell's
    /// <c>Get-FileHash</c> prints upper case, and an upper-case hash would otherwise never match, silently.
    /// </summary>
    private static string NormalizeHash(string hash, Func<string> where)
    {
        var normalized = hash.Trim().ToLowerInvariant();
        if (normalized.Length != 64 || !normalized.All(Uri.IsHexDigit))
            throw new InvalidOperationException(
                $"{where()}: Hash must be a SHA-256 digest as 64 hexadecimal characters (got {normalized.Length} characters).");
        return normalized;
    }

    private static string Plaintext(SeedSecret secret, Func<string> where)
    {
        string plaintext;
        if (secret.FromFile is { Length: > 0 } path)
        {
            if (!File.Exists(path))
                throw new InvalidOperationException($"{where()}: FromFile '{path}' does not exist.");
            // Secret files usually end in a newline the secret itself does not contain.
            plaintext = File.ReadAllText(path).Trim();
        }
        else if (secret.FromEnv is { Length: > 0 } variable)
        {
            plaintext = Environment.GetEnvironmentVariable(variable)?.Trim()
                ?? throw new InvalidOperationException($"{where()}: environment variable '{variable}' is not set.");
        }
        else
        {
            plaintext = secret.Value!;
        }

        if (plaintext.Length < MinPlaintextLength)
            throw new InvalidOperationException(
                $"{where()}: plaintext secrets must be at least {MinPlaintextLength} characters (this one is " +
                $"{plaintext.Length}). Generate one with `openssl rand -base64 32`, or seed its Hash instead.");

        return plaintext;
    }
}
