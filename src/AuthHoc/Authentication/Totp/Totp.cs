using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;

namespace AuthHoc.Authentication;

/// <summary>RFC 4226 HOTP and RFC 6238 TOTP over HMAC-SHA1. Production uses 6 digits, 30 s steps, ±1 step window.</summary>
public static class Totp
{
    public const int Digits = 6;
    public const int StepSeconds = 30;
    public const int Window = 1;
    public const int SecretBytes = 20;

    public static string Hotp(ReadOnlySpan<byte> key, long counter, int digits = Digits)
    {
        Span<byte> message = stackalloc byte[8];
        BinaryPrimitives.WriteInt64BigEndian(message, counter);

        Span<byte> hash = stackalloc byte[HMACSHA1.HashSizeInBytes];
        HMACSHA1.HashData(key, message, hash);

        var offset = hash[^1] & 0x0F;
        var binary = ((hash[offset] & 0x7F) << 24)
                     | (hash[offset + 1] << 16)
                     | (hash[offset + 2] << 8)
                     | hash[offset + 3];

        var modulus = (int)Math.Pow(10, digits);
        return (binary % modulus).ToString().PadLeft(digits, '0');
    }

    public static long Counter(DateTimeOffset time, int stepSeconds = StepSeconds) =>
        time.ToUnixTimeSeconds() / stepSeconds;

    public static string Compute(ReadOnlySpan<byte> key, DateTimeOffset time, int digits = Digits, int stepSeconds = StepSeconds) =>
        Hotp(key, Counter(time, stepSeconds), digits);

    /// <summary>
    /// True when <paramref name="code"/> matches the current step or any step within ±<paramref name="window"/>.
    /// Every candidate is compared in fixed time and none short-circuits.
    /// </summary>
    public static bool Verify(ReadOnlySpan<byte> key, string? code, DateTimeOffset now,
        int window = Window, int digits = Digits, int stepSeconds = StepSeconds) =>
        Verify(key, code, now, out _, window, digits, stepSeconds);

    /// <summary>
    /// As <see cref="Verify(ReadOnlySpan{byte}, string?, DateTimeOffset, int, int, int)"/>, also reporting the step
    /// counter the code matched, so a caller can refuse a code for a step it has already accepted (RFC 6238 §5.2).
    /// </summary>
    public static bool Verify(ReadOnlySpan<byte> key, string? code, DateTimeOffset now, out long matchedCounter,
        int window = Window, int digits = Digits, int stepSeconds = StepSeconds)
    {
        matchedCounter = -1;
        var normalized = Normalize(code);
        if (normalized.Length != digits)
            return false;

        var presented = Encoding.ASCII.GetBytes(normalized);
        var counter = Counter(now, stepSeconds);
        var match = false;
        for (var delta = -window; delta <= window; delta++)
        {
            var expected = Encoding.ASCII.GetBytes(Hotp(key, counter + delta, digits));
            var hit = CryptographicOperations.FixedTimeEquals(expected, presented);
            // Latest matching step wins, without branching on the comparison's outcome.
            matchedCounter = hit ? counter + delta : matchedCounter;
            match |= hit;
        }
        return match;
    }

    private static string Normalize(string? code) =>
        string.Concat((code ?? string.Empty).Where(char.IsAsciiDigit));
}
