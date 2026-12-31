using AuthHoc.Domain;

namespace AuthHoc.Data.Seeding;

/// <summary>
/// Shape of seed JSON (Seed:File) and inline config (Seed:Inline). Plaintext passwords / secrets are hashed on
/// import; values already prefixed with <see cref="HashedPrefix"/> are stored as-is.
/// </summary>
public sealed class SeedModel
{
    public const string HashedPrefix = "{hash}";

    public List<SeedUser> Users { get; set; } = [];
    public List<SeedClient> Clients { get; set; } = [];
    public List<Resource> Resources { get; set; } = [];
    public List<SeedClaim> Claims { get; set; } = [];
}

public sealed class SeedUser
{
    public string? Id { get; set; }
    public required string Username { get; set; }
    public string? Password { get; set; }
    /// <summary>Base32 TOTP secret; enables TOTP when present.</summary>
    public string? Totp { get; set; }
    public string? CertificateThumbprint { get; set; }
    public string? CertificateSubject { get; set; }
    public UserStatus Status { get; set; } = UserStatus.Active;
    public string Roles { get; set; } = string.Empty;
}

public sealed class SeedClient
{
    public required string Id { get; set; }
    public string Name { get; set; } = string.Empty;
    public bool Enabled { get; set; } = true;
    /// <summary>
    /// Plaintext strings, <c>{hash}</c>-prefixed hex, or objects naming one source — see <see cref="SeedSecret"/>.
    /// </summary>
    public List<SeedSecret> Secrets { get; set; } = [];
    public List<string> RedirectUris { get; set; } = [];
    public List<string> PostLogoutRedirectUris { get; set; } = [];
    /// <summary>See <see cref="Client.FrontchannelLogoutUri"/>.</summary>
    public string? FrontchannelLogoutUri { get; set; }
    /// <summary>See <see cref="Client.BackchannelLogoutUri"/>.</summary>
    public string? BackchannelLogoutUri { get; set; }
    public string AllowedGrants { get; set; } = Constants.GrantTypes.AuthorizationCode;
    public string AllowedScopes { get; set; } = Constants.Scopes.OpenId;
    public bool RequirePkce { get; set; } = true;
    public bool SkipConsent { get; set; }
    /// <summary>Space-delimited scopes whose claims also go into the ID token; see <see cref="Client.IdTokenScopes"/>.</summary>
    public string IdTokenScopes { get; set; } = string.Empty;
    public ClientDurations Durations { get; set; } = new();
}

public sealed class SeedClaim
{
    /// <summary>Username (not Id) for readability in seed files.</summary>
    public required string Username { get; set; }
    public string ClientId { get; set; } = Constants.AuthHocClientId;
    public required string Type { get; set; }
    public required string Value { get; set; }
}
