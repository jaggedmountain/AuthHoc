using System.Text.Json.Serialization;
using AuthHoc.Domain;

namespace AuthHoc.Admin;

// Admin API wire types. These never carry PasswordHash, TotpSecretProtected, or client secret hashes.

public sealed record PagedResult<T>(IReadOnlyList<T> Items, int Total, int Skip, int Take);

// ---- Users ----

public sealed record UserDto(
    string Id,
    string Username,
    [property: JsonConverter(typeof(JsonStringEnumConverter<UserStatus>))] UserStatus Status,
    string Roles,
    bool HasPassword,
    bool TotpEnabled,
    string? CertificateThumbprint,
    string? CertificateSubject,
    DateTimeOffset CreatedAt);

public sealed record CreateUserRequest(
    string? Username,
    string? Password,
    string? Roles,
    [property: JsonConverter(typeof(JsonStringEnumConverter<UserStatus>))] UserStatus? Status,
    string? CertificateThumbprint,
    string? CertificateSubject);

/// <summary>
/// Partial update: every null member is left untouched. <c>CertificateThumbprint</c> / <c>CertificateSubject</c>
/// set to an empty string clear the value. <c>ClearTotp=true</c> removes the TOTP secret and disables TOTP.
/// </summary>
public sealed record PatchUserRequest(
    [property: JsonConverter(typeof(JsonStringEnumConverter<UserStatus>))] UserStatus? Status,
    string? Roles,
    string? Password,
    bool? ClearTotp,
    string? CertificateThumbprint,
    string? CertificateSubject);

/// <summary>A passkey's metadata; the public key stays server-side.</summary>
public sealed record PasskeyDto(string Id, string Label, DateTimeOffset CreatedAt, DateTimeOffset? LastUsedAt, bool BackupEligible);

/// <param name="ExpiresAt">Omitted is 24 hours from now; at most 30 days.</param>
public sealed record CreateSetupLinkRequest(DateTimeOffset? ExpiresAt);

/// <param name="Url">The link to send the account's owner: <c>{issuer}/Setup?token=…</c>.</param>
/// <param name="Token">The plaintext, shown here and nowhere else again.</param>
public sealed record SetupLinkDto(string Url, string Token, DateTimeOffset ExpiresAt);

// ---- Clients ----

/// <summary>A secret's metadata. <c>Index</c> is its position in the client's secret list and shifts when an earlier secret is deleted.</summary>
public sealed record ClientSecretDto(int Index, string? Description, DateTimeOffset? ExpiresAt);

public sealed record ClientDurationsDto(
    string? Code,
    string? AccessToken,
    string? IdToken,
    string? RefreshAbsolute,
    string? RefreshSliding,
    string? Consent);

public sealed record ClientDto(
    string Id,
    string Name,
    bool Enabled,
    IReadOnlyList<ClientSecretDto> Secrets,
    IReadOnlyList<string> RedirectUris,
    IReadOnlyList<string> PostLogoutRedirectUris,
    string AllowedGrants,
    string AllowedScopes,
    bool RequirePkce,
    bool SkipConsent,
    string IdTokenScopes,
    bool SeedManaged,
    ClientDurationsDto Durations,
    string? FrontchannelLogoutUri,
    string? BackchannelLogoutUri);

/// <summary>
/// Body for POST (Id required) and PUT (Id optional, must match the route when present). PUT is a full replace:
/// omitted members revert to entity defaults. Secrets are never touched here — use the /secrets sub-resource.
/// </summary>
public sealed record ClientRequest(
    string? Id,
    string? Name,
    bool? Enabled,
    List<string>? RedirectUris,
    List<string>? PostLogoutRedirectUris,
    string? AllowedGrants,
    string? AllowedScopes,
    bool? RequirePkce,
    bool? SkipConsent,
    ClientDurationsDto? Durations,
    string? IdTokenScopes = null,
    string? FrontchannelLogoutUri = null,
    string? BackchannelLogoutUri = null);

public sealed record CreateSecretRequest(string? Description, DateTimeOffset? ExpiresAt);

/// <summary><c>Secret</c> is the plaintext, returned exactly once; only its sha256 is stored.</summary>
public sealed record SecretCreatedResponse(int Index, string Secret);

// ---- Resources ----

public sealed record ScopeDto(string? Name, string? Description, string? ClaimTypes);

public sealed record ResourceDto(string Id, string Name, bool SeedManaged, IReadOnlyList<ScopeDto> Scopes);

/// <summary>Body for POST (Id required) and PUT (Id optional, must match the route when present).</summary>
public sealed record ResourceRequest(string? Id, string? Name, List<ScopeDto>? Scopes);

// ---- Review ----

public sealed record ReviewUserDto(
    string Id,
    string Username,
    string? CertificateSubject,
    string? CertificateThumbprint,
    DateTimeOffset CreatedAt);
