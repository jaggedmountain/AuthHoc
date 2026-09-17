using System.Text.Json.Serialization;

namespace AuthHoc.Authentication.Passkey;

/// <summary>The <c>publicKey</c> member handed to <c>navigator.credentials.create()</c> (WebAuthn §5.4).</summary>
public sealed record CredentialCreationOptions(
    [property: JsonPropertyName("rp")] RelyingPartyEntity Rp,
    [property: JsonPropertyName("user")] UserEntity User,
    [property: JsonPropertyName("challenge")] string Challenge,
    [property: JsonPropertyName("pubKeyCredParams")] IReadOnlyList<CredentialParameter> PubKeyCredParams,
    [property: JsonPropertyName("timeout")] int Timeout,
    [property: JsonPropertyName("excludeCredentials")] IReadOnlyList<CredentialDescriptor> ExcludeCredentials,
    [property: JsonPropertyName("authenticatorSelection")] AuthenticatorSelection AuthenticatorSelection,
    [property: JsonPropertyName("attestation")] string Attestation = AttestationObject.NoneFormat);

/// <summary>The <c>publicKey</c> member handed to <c>navigator.credentials.get()</c> (WebAuthn §5.5).</summary>
public sealed record CredentialRequestOptions(
    [property: JsonPropertyName("challenge")] string Challenge,
    [property: JsonPropertyName("rpId")] string RpId,
    [property: JsonPropertyName("timeout")] int Timeout,
    [property: JsonPropertyName("userVerification")] string UserVerification);

public sealed record RelyingPartyEntity(
    [property: JsonPropertyName("id")] string Id,
    [property: JsonPropertyName("name")] string Name);

/// <param name="Id">Base64url of an opaque user handle — the AuthHoc user id, never anything guessable about them.</param>
public sealed record UserEntity(
    [property: JsonPropertyName("id")] string Id,
    [property: JsonPropertyName("name")] string Name,
    [property: JsonPropertyName("displayName")] string DisplayName);

public sealed record CredentialParameter(
    [property: JsonPropertyName("alg")] int Alg,
    [property: JsonPropertyName("type")] string Type = "public-key");

public sealed record CredentialDescriptor(
    [property: JsonPropertyName("id")] string Id,
    [property: JsonPropertyName("type")] string Type = "public-key");

/// <param name="ResidentKey">"required" makes the passkey discoverable, which is what lets sign-in skip the username.</param>
public sealed record AuthenticatorSelection(
    [property: JsonPropertyName("residentKey")] string ResidentKey,
    [property: JsonPropertyName("requireResidentKey")] bool RequireResidentKey,
    [property: JsonPropertyName("userVerification")] string UserVerification);
