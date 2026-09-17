namespace AuthHoc.Oidc;

public sealed class OidcOptions
{
    /// <summary>Route prefix for authorize/token/userinfo/endsession. Well-known routes are always at root.</summary>
    public string Path { get; set; } = "/oidc";

    /// <summary>Fixed issuer. Null derives <c>scheme://host{pathbase}</c> from each request.</summary>
    public string? Issuer { get; set; }

    /// <summary>Auto-generated keys rotate at half of this lifetime.</summary>
    public double KeyLifetimeDays { get; set; } = 90;

    /// <summary>PEM private key to use instead of auto-generated keys. Disables rotation.</summary>
    public string? SigningKeyFile { get; set; }

    public int DiscoveryCacheMinutes { get; set; } = 60;

    /// <summary>Require HTTPS for cookies and metadata. Development turns this off.</summary>
    public bool RequireHttps { get; set; } = true;
}
