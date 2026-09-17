namespace AuthHoc.Authentication.Passkey;

/// <summary>
/// Unpadded base64url (RFC 4648 §5) — how WebAuthn carries every binary field over JSON.
/// <see cref="Decode"/> also accepts padded input and standard base64, since browsers and fixtures differ.
/// </summary>
public static class Base64Url
{
    public static string Encode(ReadOnlySpan<byte> data) =>
        Convert.ToBase64String(data).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    /// <summary>Null when <paramref name="value"/> is not valid base64url.</summary>
    public static byte[]? Decode(string? value)
    {
        if (string.IsNullOrEmpty(value))
            return null;

        var standard = value.Replace('-', '+').Replace('_', '/');
        standard = (standard.Length % 4) switch
        {
            0 => standard,
            2 => standard + "==",
            3 => standard + "=",
            _ => string.Empty, // length %4 == 1 is never valid base64
        };

        if (standard.Length == 0)
            return null;

        var buffer = new byte[standard.Length / 4 * 3];
        return Convert.TryFromBase64String(standard, buffer, out var written) ? buffer[..written] : null;
    }
}
