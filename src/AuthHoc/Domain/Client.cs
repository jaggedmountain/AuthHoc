namespace AuthHoc.Domain;

public class Client
{
    public required string Id { get; set; }
    public string Name { get; set; } = string.Empty;
    public bool Enabled { get; set; } = true;
    public List<ClientSecret> Secrets { get; set; } = [];
    public List<string> RedirectUris { get; set; } = [];
    public List<string> PostLogoutRedirectUris { get; set; } = [];

    /// <summary>
    /// OIDC Front-Channel Logout 1.0: loaded in a hidden iframe when a session this client took part in signs out in
    /// the browser, with <c>iss</c> and <c>sid</c> added to the query. Null opts out.
    /// </summary>
    public string? FrontchannelLogoutUri { get; set; }

    /// <summary>
    /// OIDC Back-Channel Logout 1.0: sent a signed <c>logout_token</c> (with <c>sub</c> and <c>sid</c>) whenever a session
    /// this client took part in ends — by sign-out, an administrator, or the account becoming unusable. Null opts out.
    /// </summary>
    public string? BackchannelLogoutUri { get; set; }

    /// <summary>Space-delimited; see <see cref="Constants.GrantTypes"/>.</summary>
    public string AllowedGrants { get; set; } = Constants.GrantTypes.AuthorizationCode;

    /// <summary>Space-delimited scope names the client may request.</summary>
    public string AllowedScopes { get; set; } = Constants.Scopes.OpenId;

    public bool RequirePkce { get; set; } = true;
    public bool SkipConsent { get; set; }

    /// <summary>
    /// Space-delimited scopes whose claims also go into the ID token, not only userinfo. By default an ID token
    /// carries identity and session claims only — OIDC Core §5.4 returns scope claims from userinfo when an access
    /// token is issued, which here is always. Takes effect only for scopes actually granted.
    /// </summary>
    public string IdTokenScopes { get; set; } = string.Empty;
    public ClientDurations Durations { get; set; } = new();

    /// <summary>
    /// Declared by the seed, which owns it: every start re-applies the seed's definition, so the Admin API refuses to
    /// change it rather than accept an edit the next restart would silently undo. Cleared when the seed stops
    /// declaring the client, which hands it over to the Admin API.
    /// </summary>
    public bool SeedManaged { get; set; }

    public bool IsPublic => Secrets.Count == 0;
}

/// <summary>Duration strings like "5m", "1h", "30d" — parsed by Oidc.Extensions.DurationString.</summary>
public class ClientDurations
{
    public string Code { get; set; } = "5m";
    public string AccessToken { get; set; } = "1h";
    public string IdToken { get; set; } = "5m";
    public string RefreshAbsolute { get; set; } = "30d";
    public string RefreshSliding { get; set; } = "15d";
    public string Consent { get; set; } = "30d";
}
