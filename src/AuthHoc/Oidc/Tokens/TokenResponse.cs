using System.Text.Json.Serialization;

namespace AuthHoc.Oidc.Tokens;

/// <summary>RFC 6749 §5.1 successful token response body.</summary>
public sealed record TokenResponse(
    [property: JsonPropertyName("access_token")] string AccessToken,
    [property: JsonPropertyName("expires_in")] int ExpiresIn,
    [property: JsonPropertyName("scope")] string Scope,
    [property: JsonPropertyName("id_token"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? IdToken = null,
    [property: JsonPropertyName("refresh_token"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? RefreshToken = null)
{
    [JsonPropertyName("token_type")]
    public string TokenType { get; init; } = "Bearer";
}
