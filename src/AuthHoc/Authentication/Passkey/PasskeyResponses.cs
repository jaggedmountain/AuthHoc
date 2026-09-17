using System.Text.Json;
using System.Text.Json.Serialization;

namespace AuthHoc.Authentication.Passkey;

/// <summary>What the browser hands back from <c>navigator.credentials.create()</c>, serialized by the page script.</summary>
public sealed record RegistrationResponse(
    [property: JsonPropertyName("id")] string Id,
    [property: JsonPropertyName("rawId")] string RawId,
    [property: JsonPropertyName("response")] RegistrationResponseData Response,
    [property: JsonPropertyName("transports")] string[]? Transports);

public sealed record RegistrationResponseData(
    [property: JsonPropertyName("clientDataJSON")] string ClientDataJson,
    [property: JsonPropertyName("attestationObject")] string AttestationObject);

/// <summary>What the browser hands back from <c>navigator.credentials.get()</c>.</summary>
public sealed record AssertionResponse(
    [property: JsonPropertyName("id")] string Id,
    [property: JsonPropertyName("rawId")] string RawId,
    [property: JsonPropertyName("response")] AssertionResponseData Response);

public sealed record AssertionResponseData(
    [property: JsonPropertyName("clientDataJSON")] string ClientDataJson,
    [property: JsonPropertyName("authenticatorData")] string AuthenticatorData,
    [property: JsonPropertyName("signature")] string Signature,
    [property: JsonPropertyName("userHandle")] string? UserHandle);

internal static class PasskeyJson
{
    public static readonly JsonSerializerOptions Options = new(JsonSerializerDefaults.Web);

    public static T Parse<T>(string json, string what)
    {
        try
        {
            return JsonSerializer.Deserialize<T>(json, Options) ?? throw new PasskeyException($"{what} was null");
        }
        catch (JsonException ex)
        {
            throw new PasskeyException($"{what} is not valid JSON: {ex.Message}");
        }
    }
}
