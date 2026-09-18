using System.Security.Cryptography;
using System.Text;

namespace AuthHoc.Security;

/// <summary>
/// AES-256-GCM envelopes under <see cref="DataAtRestKey"/>, in the form
/// <c>AH1.&lt;keyId&gt;.&lt;nonce&gt;.&lt;ciphertext+tag&gt;</c>.
/// </summary>
/// <remarks>
/// The key id makes rotation tractable — <see cref="NeedsRewrap"/> spots ciphertext written under a superseded
/// key. The purpose is bound in as associated data, so a wrapped TOTP secret cannot be passed off as a wrapped
/// signing key even by someone who can write to the database.
/// </remarks>
public sealed class DataAtRestEncryptor
{
    public const string Prefix = "AH1";
    private const int NonceBytes = 12;
    private const int TagBytes = 16;
    private const char Separator = '.';

    private readonly DataAtRestKey _current;
    private readonly IReadOnlyDictionary<string, DataAtRestKey> _byId;

    public DataAtRestEncryptor(DataAtRestKey current, IEnumerable<DataAtRestKey>? previous = null)
    {
        _current = current;

        var all = new Dictionary<string, DataAtRestKey>(StringComparer.Ordinal) { [current.Id] = current };
        foreach (var key in previous ?? [])
            all.TryAdd(key.Id, key);

        _byId = all;
    }

    public string CurrentKeyId => _current.Id;

    public string Protect(string plaintext, string purpose) =>
        Protect(Encoding.UTF8.GetBytes(plaintext), purpose);

    public string Protect(ReadOnlySpan<byte> plaintext, string purpose)
    {
        var nonce = RandomNumberGenerator.GetBytes(NonceBytes);
        var ciphertext = new byte[plaintext.Length];
        var tag = new byte[TagBytes];

        using var aes = new AesGcm(_current.Material, TagBytes);
        aes.Encrypt(nonce, plaintext, ciphertext, tag, Associated(purpose));

        var sealedBytes = new byte[ciphertext.Length + TagBytes];
        ciphertext.CopyTo(sealedBytes, 0);
        tag.CopyTo(sealedBytes, ciphertext.Length);

        return string.Join(Separator, Prefix, _current.Id, Base64Url(nonce), Base64Url(sealedBytes));
    }

    public string UnprotectString(string envelope, string purpose) =>
        Encoding.UTF8.GetString(Unprotect(envelope, purpose));

    /// <exception cref="DataAtRestException">Malformed, written under a key we do not hold, or tampered with.</exception>
    public byte[] Unprotect(string envelope, string purpose)
    {
        var (keyId, nonce, sealedBytes) = Split(envelope);

        if (!_byId.TryGetValue(keyId, out var key))
            throw new DataAtRestException(
                $"This value was encrypted with data-at-rest key '{keyId}', which is not configured. " +
                "Add it to DataAtRest:PreviousEncryptionKeys to migrate it.");

        var ciphertext = sealedBytes.AsSpan(0, sealedBytes.Length - TagBytes);
        var tag = sealedBytes.AsSpan(sealedBytes.Length - TagBytes);
        var plaintext = new byte[ciphertext.Length];

        try
        {
            using var aes = new AesGcm(key.Material, TagBytes);
            aes.Decrypt(nonce, ciphertext, tag, plaintext, Associated(purpose));
        }
        catch (CryptographicException ex)
        {
            throw new DataAtRestException($"Value did not authenticate under key '{keyId}' for purpose '{purpose}'.", ex);
        }

        return plaintext;
    }

    public bool TryUnprotectString(string? envelope, string purpose, out string? plaintext)
    {
        plaintext = null;
        if (string.IsNullOrEmpty(envelope))
            return false;

        try
        {
            plaintext = UnprotectString(envelope, purpose);
            return true;
        }
        catch (DataAtRestException)
        {
            return false;
        }
    }

    /// <summary>True when this envelope was written under a key that is no longer the current one.</summary>
    public bool NeedsRewrap(string? envelope) =>
        !string.IsNullOrEmpty(envelope)
        && IsEnvelope(envelope)
        && !string.Equals(Split(envelope).KeyId, _current.Id, StringComparison.Ordinal);

    public static bool IsEnvelope(string? value) =>
        value is not null && value.StartsWith(Prefix + Separator, StringComparison.Ordinal);

    private static (string KeyId, byte[] Nonce, byte[] Sealed) Split(string envelope)
    {
        var parts = envelope.Split(Separator);
        if (parts.Length != 4 || parts[0] != Prefix)
            throw new DataAtRestException("Value is not a recognised data-at-rest envelope.");

        var nonce = FromBase64Url(parts[2]);
        var sealedBytes = FromBase64Url(parts[3]);

        if (nonce is not { Length: NonceBytes } || sealedBytes is not { Length: > TagBytes })
            throw new DataAtRestException("Data-at-rest envelope is malformed.");

        return (parts[1], nonce, sealedBytes);
    }

    private static byte[] Associated(string purpose) => Encoding.UTF8.GetBytes(purpose);

    private static string Base64Url(ReadOnlySpan<byte> data) =>
        Convert.ToBase64String(data).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    private static byte[]? FromBase64Url(string value)
    {
        var padded = value.Replace('-', '+').Replace('_', '/');
        padded += (padded.Length % 4) switch { 2 => "==", 3 => "=", 0 => "", _ => "!" };

        return Convert.TryFromBase64String(padded, new byte[padded.Length], out _)
            ? Convert.FromBase64String(padded)
            : null;
    }
}

/// <summary>A value could not be unwrapped: wrong key, wrong purpose, or tampered with.</summary>
public sealed class DataAtRestException(string message, Exception? inner = null) : Exception(message, inner);
