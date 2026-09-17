using System.Formats.Cbor;

namespace AuthHoc.Authentication.Passkey;

/// <summary>
/// The CBOR wrapper a registration returns: <c>{ fmt, attStmt, authData }</c> (WebAuthn §6.5).
/// </summary>
/// <remarks>
/// The attestation statement is deliberately not verified. Passkey providers send <c>fmt: "none"</c> anyway, and
/// attestation only answers "which model of authenticator is this" — a question this server has no policy about.
/// What binds the credential to the account is that the user was already signed in when they registered it.
/// </remarks>
public sealed record AttestationObject(string Format, byte[] AuthenticatorData)
{
    public const string NoneFormat = "none";

    public static AttestationObject Parse(byte[] cbor)
    {
        string? format = null;
        byte[]? authData = null;

        try
        {
            var reader = new CborReader(cbor, CborConformanceMode.Lax);
            var count = reader.ReadStartMap();

            for (var i = 0; count is null ? reader.PeekState() != CborReaderState.EndMap : i < count; i++)
            {
                switch (reader.ReadTextString())
                {
                    case "fmt": format = reader.ReadTextString(); break;
                    case "authData": authData = reader.ReadByteString(); break;
                    default: reader.SkipValue(); break; // attStmt and anything else
                }
            }

            reader.ReadEndMap();
        }
        catch (Exception ex) when (ex is CborContentException or InvalidOperationException)
        {
            throw new PasskeyException("Attestation object is not well-formed CBOR: " + ex.Message);
        }

        if (string.IsNullOrEmpty(format))
            throw new PasskeyException("Attestation object has no fmt");
        if (authData is null)
            throw new PasskeyException("Attestation object has no authData");

        return new AttestationObject(format, authData);
    }
}
