using System.Text.Json.Serialization;

namespace AuthHoc.Oidc.Discovery;

/// <summary>OpenID Provider Metadata (OIDC Discovery 1.0 §3). Advertises only what v1 implements.</summary>
public sealed record DiscoveryDocument(
    [property: JsonPropertyName("issuer")] string Issuer,
    [property: JsonPropertyName("authorization_endpoint")] string AuthorizationEndpoint,
    [property: JsonPropertyName("token_endpoint")] string TokenEndpoint,
    [property: JsonPropertyName("userinfo_endpoint")] string UserInfoEndpoint,
    [property: JsonPropertyName("end_session_endpoint")] string EndSessionEndpoint,
    [property: JsonPropertyName("device_authorization_endpoint")] string DeviceAuthorizationEndpoint,
    [property: JsonPropertyName("jwks_uri")] string JwksUri,
    [property: JsonPropertyName("response_types_supported")] IReadOnlyList<string> ResponseTypesSupported,
    [property: JsonPropertyName("response_modes_supported")] IReadOnlyList<string> ResponseModesSupported,
    [property: JsonPropertyName("grant_types_supported")] IReadOnlyList<string> GrantTypesSupported,
    [property: JsonPropertyName("code_challenge_methods_supported")] IReadOnlyList<string> CodeChallengeMethodsSupported,
    [property: JsonPropertyName("token_endpoint_auth_methods_supported")] IReadOnlyList<string> TokenEndpointAuthMethodsSupported,
    [property: JsonPropertyName("subject_types_supported")] IReadOnlyList<string> SubjectTypesSupported,
    [property: JsonPropertyName("id_token_signing_alg_values_supported")] IReadOnlyList<string> IdTokenSigningAlgValuesSupported,
    [property: JsonPropertyName("scopes_supported")] IReadOnlyList<string> ScopesSupported,
    [property: JsonPropertyName("claims_supported")] IReadOnlyList<string> ClaimsSupported)
{
    // Stated explicitly rather than left to the spec defaults: an absent request_uri_parameter_supported means *true*
    // (Discovery §3), which would advertise a feature the authorize endpoint refuses.
    [JsonPropertyName("request_parameter_supported")] public bool RequestParameterSupported => false;
    [JsonPropertyName("request_uri_parameter_supported")] public bool RequestUriParameterSupported => false;
    [JsonPropertyName("claims_parameter_supported")] public bool ClaimsParameterSupported => true;

    /// <summary>The <c>acr</c> values ID tokens report; see <see cref="Tokens.Acr"/>.</summary>
    [JsonPropertyName("acr_values_supported")] public IReadOnlyList<string> AcrValuesSupported => Tokens.Acr.Supported;

    /// <summary>Front-Channel Logout 1.0 §3: iframes get <c>iss</c> and <c>sid</c>.</summary>
    [JsonPropertyName("frontchannel_logout_supported")] public bool FrontchannelLogoutSupported => true;
    [JsonPropertyName("frontchannel_logout_session_supported")] public bool FrontchannelLogoutSessionSupported => true;

    /// <summary>Back-Channel Logout 1.0 §2.1: logout tokens carry <c>sid</c>.</summary>
    [JsonPropertyName("backchannel_logout_supported")] public bool BackchannelLogoutSupported => true;
    [JsonPropertyName("backchannel_logout_session_supported")] public bool BackchannelLogoutSessionSupported => true;

    /// <summary>RFC 9207: every authorization response, success or error, carries <c>iss</c>.</summary>
    [JsonPropertyName("authorization_response_iss_parameter_supported")] public bool AuthorizationResponseIssParameterSupported => true;
}
