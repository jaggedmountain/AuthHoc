using System.Formats.Cbor;
using System.Security.Cryptography;

namespace AuthHoc.Authentication.Passkey;

/// <summary>
/// A credential public key in COSE_Key form (RFC 8152), limited to the two algorithms real passkey providers use:
/// ES256 (ECDSA P-256, the near-universal default) and RS256. Anything else is refused rather than guessed at.
/// </summary>
public sealed class CoseKey
{
    // COSE common parameters (RFC 8152 §7.1). Labels -1..-3 are type-specific: for EC2 they are crv, x, y;
    // for RSA they are n and e. They are read as raw CBOR and interpreted once kty is known.
    private const int LabelKty = 1;
    private const int LabelAlg = 3;
    private const int LabelMinus1 = -1;
    private const int LabelMinus2 = -2;
    private const int LabelMinus3 = -3;

    private const int KtyEc2 = 2;
    private const int KtyRsa = 3;
    private const int CrvP256 = 1;

    public const int AlgEs256 = -7;
    public const int AlgRs256 = -257;

    /// <summary>Algorithms advertised to the browser, most preferred first.</summary>
    public static readonly int[] SupportedAlgorithms = [AlgEs256, AlgRs256];

    private readonly ECParameters? _ec;
    private readonly RSAParameters? _rsa;

    private CoseKey(int algorithm, ECParameters ec) => (Algorithm, _ec) = (algorithm, ec);
    private CoseKey(int algorithm, RSAParameters rsa) => (Algorithm, _rsa) = (algorithm, rsa);

    public int Algorithm { get; }

    public static CoseKey Parse(ReadOnlyMemory<byte> cose)
    {
        int? kty = null, alg = null, crv = null;
        byte[]? minus1 = null, minus2 = null, minus3 = null;

        try
        {
            var reader = new CborReader(cose, CborConformanceMode.Lax);
            var count = reader.ReadStartMap();

            for (var i = 0; count is null ? reader.PeekState() != CborReaderState.EndMap : i < count; i++)
            {
                switch (reader.ReadInt32())
                {
                    case LabelKty:
                        kty = reader.ReadInt32();
                        break;
                    case LabelAlg:
                        alg = reader.ReadInt32();
                        break;
                    case LabelMinus1 when reader.PeekState() is CborReaderState.UnsignedInteger or CborReaderState.NegativeInteger:
                        crv = reader.ReadInt32();
                        break;
                    case LabelMinus1:
                        minus1 = reader.ReadByteString();
                        break;
                    case LabelMinus2:
                        minus2 = reader.ReadByteString();
                        break;
                    case LabelMinus3:
                        minus3 = reader.ReadByteString();
                        break;
                    default:
                        reader.SkipValue();
                        break;
                }
            }

            reader.ReadEndMap();
        }
        catch (Exception ex) when (ex is CborContentException or InvalidOperationException or OverflowException)
        {
            throw new PasskeyException("COSE key is not well-formed CBOR: " + ex.Message);
        }

        if (kty is null || alg is null)
            throw new PasskeyException("COSE key is missing kty or alg");

        return (kty, alg) switch
        {
            (KtyEc2, AlgEs256) => Ec2(crv, x: minus2, y: minus3),
            (KtyRsa, AlgRs256) => Rsa(n: minus1, e: minus2),
            _ => throw new PasskeyException($"Unsupported COSE key: kty={kty}, alg={alg}"),
        };
    }

    private static CoseKey Ec2(int? crv, byte[]? x, byte[]? y)
    {
        if (crv != CrvP256)
            throw new PasskeyException($"ES256 requires curve P-256, got crv={crv}");
        if (x is not { Length: 32 } || y is not { Length: 32 })
            throw new PasskeyException("ES256 key must carry 32-byte x and y coordinates");

        return new CoseKey(AlgEs256, new ECParameters
        {
            Curve = ECCurve.NamedCurves.nistP256,
            Q = new ECPoint { X = x, Y = y },
        });
    }

    private static CoseKey Rsa(byte[]? n, byte[]? e)
    {
        if (n is null || e is null)
            throw new PasskeyException("RS256 key must carry a modulus and an exponent");
        if (n.Length < 256)
            throw new PasskeyException("RS256 modulus must be at least 2048 bits");

        return new CoseKey(AlgRs256, new RSAParameters { Modulus = n, Exponent = e });
    }

    /// <summary>Verifies an authenticator signature over <paramref name="data"/>.</summary>
    public bool Verify(ReadOnlySpan<byte> data, ReadOnlySpan<byte> signature)
    {
        try
        {
            if (_ec is { } ec)
            {
                using var ecdsa = ECDsa.Create(ec);
                // WebAuthn ES256 signatures are ASN.1 DER, not the raw r||s VerifyData assumes by default.
                return ecdsa.VerifyData(data, signature, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence);
            }

            using var rsa = RSA.Create(_rsa!.Value);
            return rsa.VerifyData(data, signature, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        }
        catch (CryptographicException)
        {
            // A malformed key or signature is a failed verification, not a server error.
            return false;
        }
    }
}
