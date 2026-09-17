using System.Security.Cryptography;

namespace AuthHoc.Oidc.Device;

/// <summary>
/// The short code a person reads off a device and types at the verification page (RFC 8628 §6.1).
/// Drawn from a 20-character alphabet with no vowels (no accidental words) and none of the pairs people
/// confuse by sight — I/1, O/0, U/V — so a code can be read aloud or off a TV screen without ambiguity.
/// </summary>
public static class UserCode
{
    /// <summary>Base-20: A-Z minus vowels, minus I/O/U, plus digits that cannot be mistaken for letters.</summary>
    private const string Alphabet = "BCDFGHJKLMNPQRSTVWXZ";

    public const int Length = 8;
    public const int GroupSize = 4;
    public const char Separator = '-';

    /// <summary>A fresh code in display form, e.g. <c>BCDF-GHJK</c>. 20^8 ≈ 2.6e10 possibilities.</summary>
    public static string Generate()
    {
        var chars = new char[Length];
        for (var i = 0; i < Length; i++)
            chars[i] = Alphabet[RandomNumberGenerator.GetInt32(Alphabet.Length)];

        return Format(new string(chars));
    }

    /// <summary>Inserts the separator every <see cref="GroupSize"/> characters.</summary>
    public static string Format(string normalized) =>
        string.Join(Separator, Chunk(normalized));

    /// <summary>
    /// Upper-cases and strips separators and whitespace, so what the user types matches what was stored however
    /// they space or case it. Null when the result is not a well-formed code.
    /// </summary>
    public static string? Normalize(string? input)
    {
        if (string.IsNullOrWhiteSpace(input))
            return null;

        var chars = input
            .Where(c => !char.IsWhiteSpace(c) && c != Separator)
            .Select(char.ToUpperInvariant)
            .ToArray();

        if (chars.Length != Length || chars.Any(c => !Alphabet.Contains(c, StringComparison.Ordinal)))
            return null;

        return new string(chars);
    }

    private static IEnumerable<string> Chunk(string value)
    {
        for (var i = 0; i < value.Length; i += GroupSize)
            yield return value.Substring(i, Math.Min(GroupSize, value.Length - i));
    }
}
