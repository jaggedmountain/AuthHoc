using System.Buffers.Binary;
using System.Formats.Cbor;

namespace AuthHoc.Authentication.Passkey;

/// <summary>
/// The authenticator's signed statement about the ceremony (WebAuthn §6.1): which relying party it was for,
/// what the user did, and — on registration — the new credential itself.
/// </summary>
public sealed record AuthenticatorData(
    byte[] RpIdHash,
    AuthenticatorFlags Flags,
    uint SignCount,
    byte[]? Aaguid,
    byte[]? CredentialId,
    byte[]? CredentialPublicKey)
{
    private const int RpIdHashLength = 32;
    private const int FlagsOffset = 32;
    private const int SignCountOffset = 33;
    private const int HeaderLength = 37;
    private const int AaguidLength = 16;

    public bool UserPresent => Flags.HasFlag(AuthenticatorFlags.UserPresent);
    public bool UserVerified => Flags.HasFlag(AuthenticatorFlags.UserVerified);
    public bool BackupEligible => Flags.HasFlag(AuthenticatorFlags.BackupEligible);
    public bool BackedUp => Flags.HasFlag(AuthenticatorFlags.BackedUp);
    public bool HasAttestedCredential => Flags.HasFlag(AuthenticatorFlags.AttestedCredentialData);

    public static AuthenticatorData Parse(byte[] data)
    {
        if (data.Length < HeaderLength)
            throw new PasskeyException($"Authenticator data is {data.Length} bytes, expected at least {HeaderLength}");

        var flags = (AuthenticatorFlags)data[FlagsOffset];
        var signCount = BinaryPrimitives.ReadUInt32BigEndian(data.AsSpan(SignCountOffset, 4));
        var rpIdHash = data[..RpIdHashLength];

        if (!flags.HasFlag(AuthenticatorFlags.AttestedCredentialData))
            return new AuthenticatorData(rpIdHash, flags, signCount, null, null, null);

        // Attested credential data: aaguid(16) || credentialIdLength(2, big endian) || credentialId || COSE key.
        var rest = data.AsSpan(HeaderLength);
        if (rest.Length < AaguidLength + 2)
            throw new PasskeyException("Authenticator data claims a credential but is truncated");

        var aaguid = rest[..AaguidLength].ToArray();
        var credentialIdLength = BinaryPrimitives.ReadUInt16BigEndian(rest.Slice(AaguidLength, 2));
        var credentialStart = AaguidLength + 2;

        if (credentialIdLength == 0 || rest.Length < credentialStart + credentialIdLength)
            throw new PasskeyException("Credential id length does not fit the authenticator data");

        var credentialId = rest.Slice(credentialStart, credentialIdLength).ToArray();
        var remainder = rest[(credentialStart + credentialIdLength)..].ToArray();

        // The COSE key is followed by extensions when the ED flag is set, so take only what the key occupies.
        var publicKey = FirstCborItem(remainder);

        return new AuthenticatorData(rpIdHash, flags, signCount, aaguid, credentialId, publicKey);
    }

    /// <summary>The leading CBOR item of <paramref name="buffer"/>, so trailing extension data is not swallowed.</summary>
    private static byte[] FirstCborItem(byte[] buffer)
    {
        try
        {
            var reader = new CborReader(buffer, CborConformanceMode.Lax, allowMultipleRootLevelValues: true);
            return reader.ReadEncodedValue().ToArray();
        }
        catch (CborContentException ex)
        {
            throw new PasskeyException("Credential public key is not well-formed CBOR: " + ex.Message);
        }
    }
}

/// <summary>WebAuthn §6.1 authenticator data flags.</summary>
[Flags]
public enum AuthenticatorFlags : byte
{
    None = 0,
    UserPresent = 1 << 0,
    UserVerified = 1 << 2,
    BackupEligible = 1 << 3,
    BackedUp = 1 << 4,
    AttestedCredentialData = 1 << 6,
    ExtensionData = 1 << 7,
}
