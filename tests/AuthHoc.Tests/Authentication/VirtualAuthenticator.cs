using System.Buffers.Binary;
using System.Formats.Cbor;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using AuthHoc.Authentication.Passkey;

namespace AuthHoc.Tests.Authentication;

/// <summary>
/// A software authenticator: real ES256 (or RS256) keys, real signatures, byte layouts built to the spec.
/// It lets the whole WebAuthn path be exercised without a browser — and, because every field is a knob, it can
/// also produce the malformed responses a hostile client would send.
/// </summary>
public sealed class VirtualAuthenticator : IDisposable
{
    private readonly ECDsa? _ec;
    private readonly RSA? _rsa;

    private VirtualAuthenticator(ECDsa? ec, RSA? rsa, byte[] credentialId, byte[] aaguid)
    {
        _ec = ec;
        _rsa = rsa;
        CredentialId = credentialId;
        Aaguid = aaguid;
    }

    public static VirtualAuthenticator Es256(byte[]? credentialId = null) =>
        new(ECDsa.Create(ECCurve.NamedCurves.nistP256), null,
            credentialId ?? RandomNumberGenerator.GetBytes(32), RandomNumberGenerator.GetBytes(16));

    public static VirtualAuthenticator Rs256(byte[]? credentialId = null) =>
        new(null, RSA.Create(2048),
            credentialId ?? RandomNumberGenerator.GetBytes(32), RandomNumberGenerator.GetBytes(16));

    public byte[] CredentialId { get; }
    public byte[] Aaguid { get; }
    public string CredentialIdBase64Url => Base64Url.Encode(CredentialId);
    public uint SignCount { get; set; }

    public AuthenticatorFlags Flags { get; set; } =
        AuthenticatorFlags.UserPresent | AuthenticatorFlags.UserVerified |
        AuthenticatorFlags.BackupEligible | AuthenticatorFlags.BackedUp;

    /// <summary>The credential public key as COSE_Key CBOR — what the server stores and verifies against.</summary>
    public byte[] CoseKeyBytes()
    {
        var writer = new CborWriter(CborConformanceMode.Ctap2Canonical);

        if (_ec is not null)
        {
            var p = _ec.ExportParameters(false);
            writer.WriteStartMap(5);
            writer.WriteInt32(1); writer.WriteInt32(2);            // kty: EC2
            writer.WriteInt32(3); writer.WriteInt32(-7);           // alg: ES256
            writer.WriteInt32(-1); writer.WriteInt32(1);           // crv: P-256
            writer.WriteInt32(-2); writer.WriteByteString(p.Q.X!); // x
            writer.WriteInt32(-3); writer.WriteByteString(p.Q.Y!); // y
            writer.WriteEndMap();
        }
        else
        {
            var p = _rsa!.ExportParameters(false);
            writer.WriteStartMap(4);
            writer.WriteInt32(1); writer.WriteInt32(3);              // kty: RSA
            writer.WriteInt32(3); writer.WriteInt32(-257);           // alg: RS256
            writer.WriteInt32(-1); writer.WriteByteString(p.Modulus!);
            writer.WriteInt32(-2); writer.WriteByteString(p.Exponent!);
            writer.WriteEndMap();
        }

        return writer.Encode();
    }

    /// <summary>authenticatorData: rpIdHash ‖ flags ‖ signCount ‖ [attested credential data].</summary>
    public byte[] AuthenticatorData(string rpId, bool includeCredential, byte[]? rpIdHashOverride = null)
    {
        var data = new List<byte>();
        data.AddRange(rpIdHashOverride ?? SHA256.HashData(Encoding.UTF8.GetBytes(rpId)));

        var flags = includeCredential ? Flags | AuthenticatorFlags.AttestedCredentialData : Flags;
        data.Add((byte)flags);

        var counter = new byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(counter, SignCount);
        data.AddRange(counter);

        if (includeCredential)
        {
            data.AddRange(Aaguid);
            var length = new byte[2];
            BinaryPrimitives.WriteUInt16BigEndian(length, (ushort)CredentialId.Length);
            data.AddRange(length);
            data.AddRange(CredentialId);
            data.AddRange(CoseKeyBytes());
        }

        return [.. data];
    }

    public static byte[] ClientDataJson(string type, string challenge, string origin)
    {
        var json = JsonSerializer.Serialize(new Dictionary<string, object>
        {
            ["type"] = type,
            ["challenge"] = challenge,
            ["origin"] = origin,
            ["crossOrigin"] = false,
        });
        return Encoding.UTF8.GetBytes(json);
    }

    /// <summary>A registration response, shaped the way the page script serializes it.</summary>
    public string RegistrationJson(string challenge, string rpId, string origin, string[]? transports = null)
    {
        var clientData = ClientDataJson(ClientData.TypeCreate, challenge, origin);
        var attestation = AttestationObjectBytes(AuthenticatorData(rpId, includeCredential: true));

        return JsonSerializer.Serialize(new
        {
            id = CredentialIdBase64Url,
            rawId = CredentialIdBase64Url,
            response = new
            {
                clientDataJSON = Base64Url.Encode(clientData),
                attestationObject = Base64Url.Encode(attestation),
            },
            transports = transports ?? ["internal", "hybrid"],
        });
    }

    /// <summary>An assertion response. Overrides exist so tests can forge each part independently.</summary>
    public string AssertionJson(
        string challenge,
        string rpId,
        string origin,
        string? userHandle,
        byte[]? authDataOverride = null,
        byte[]? signatureOverride = null,
        string? credentialIdOverride = null)
    {
        var clientData = ClientDataJson(ClientData.TypeGet, challenge, origin);
        var authData = authDataOverride ?? AuthenticatorData(rpId, includeCredential: false);

        var signed = new byte[authData.Length + 32];
        authData.CopyTo(signed, 0);
        SHA256.HashData(clientData, signed.AsSpan(authData.Length));

        var signature = signatureOverride ?? Sign(signed);
        var id = credentialIdOverride ?? CredentialIdBase64Url;

        return JsonSerializer.Serialize(new
        {
            id,
            rawId = id,
            response = new
            {
                clientDataJSON = Base64Url.Encode(clientData),
                authenticatorData = Base64Url.Encode(authData),
                signature = Base64Url.Encode(signature),
                userHandle = userHandle is null ? null : Base64Url.Encode(Encoding.UTF8.GetBytes(userHandle)),
            },
        });
    }

    public byte[] Sign(ReadOnlySpan<byte> data) =>
        _ec is not null
            ? _ec.SignData(data, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence)
            : _rsa!.SignData(data.ToArray(), HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);

    /// <summary>attestationObject: <c>{ fmt: "none", attStmt: {}, authData }</c>.</summary>
    public static byte[] AttestationObjectBytes(byte[] authData, string fmt = "none")
    {
        var writer = new CborWriter(CborConformanceMode.Ctap2Canonical);
        writer.WriteStartMap(3);
        writer.WriteTextString("fmt"); writer.WriteTextString(fmt);
        writer.WriteTextString("attStmt"); writer.WriteStartMap(0); writer.WriteEndMap();
        writer.WriteTextString("authData"); writer.WriteByteString(authData);
        writer.WriteEndMap();
        return writer.Encode();
    }

    public void Dispose()
    {
        _ec?.Dispose();
        _rsa?.Dispose();
    }
}
