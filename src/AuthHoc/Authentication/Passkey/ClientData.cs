using System.Text.Json;
using System.Text.Json.Serialization;

namespace AuthHoc.Authentication.Passkey;

/// <summary>
/// The browser's account of the ceremony (WebAuthn §5.8.1). Its raw bytes are hashed into what the authenticator
/// signed, so the challenge and origin asserted here are covered by the signature.
/// </summary>
public sealed record ClientData(
    [property: JsonPropertyName("type")] string Type,
    [property: JsonPropertyName("challenge")] string Challenge,
    [property: JsonPropertyName("origin")] string Origin,
    [property: JsonPropertyName("crossOrigin")] bool CrossOrigin = false)
{
    public const string TypeCreate = "webauthn.create";
    public const string TypeGet = "webauthn.get";

    public static ClientData Parse(byte[] json)
    {
        try
        {
            return JsonSerializer.Deserialize<ClientData>(json)
                   ?? throw new PasskeyException("clientDataJSON was null");
        }
        catch (JsonException ex)
        {
            throw new PasskeyException("clientDataJSON is not valid JSON: " + ex.Message);
        }
    }
}
