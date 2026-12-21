using AuthHoc.Authentication;
using AuthHoc.Oidc;
using AuthHoc.Security;

namespace AuthHoc;

/// <summary>Root options, bound once from configuration in Program.cs. Each section is registered as its own singleton.</summary>
public sealed class AppSettings
{
    /// <summary>When hosted under a virtual directory, e.g. "/auth".</summary>
    public string PathBase { get; set; } = string.Empty;

    public DatabaseOptions Database { get; set; } = new();
    public SeedOptions Seed { get; set; } = new();
    public OidcOptions Oidc { get; set; } = new();
    public AuthenticationOptions Authentication { get; set; } = new();
    public ProxyOptions Proxy { get; set; } = new();
    public AdminOptions Admin { get; set; } = new();
    public DataAtRestOptions DataAtRest { get; set; } = new();
}

public sealed class DatabaseOptions
{
    /// <summary>
    /// URL-style: memory://name | postgres://user:pw@host:port/db?sslmode=... | sqlserver://user:pw@host:port/db?...
    /// A non-URL string is passed through verbatim and requires <see cref="Provider"/>.
    /// </summary>
    public string ConnectionString { get; set; } = "memory://authhoc";

    /// <summary>InMemory | PostgreSQL | SqlServer. Only needed when the connection string has no scheme.</summary>
    public string? Provider { get; set; }

    /// <summary>Apply migrations and exit, without seeding. For an init container or a one-off job.</summary>
    /// <remarks>
    /// Needs no data-at-rest key: migrations are schema and touch no encrypted value, so the job can run with
    /// a DDL-privileged connection string and none of the runtime secrets.
    /// </remarks>
    public bool MigrateOnly { get; set; }

    /// <summary>Migrate, seed, then exit.</summary>
    public bool InitOnly { get; set; }
}

public sealed class SeedOptions
{
    /// <summary>Path to a seed JSON file (see seed.example.json).</summary>
    public string? File { get; set; }

    /// <summary>Same shape as the file, bound from configuration (Seed:Inline:Users:0:Username=...).</summary>
    public Data.Seeding.SeedModel? Inline { get; set; }
}

public sealed class ProxyOptions
{
    /// <summary>
    /// Trusted when neither <see cref="KnownNetworks"/> nor <see cref="KnownProxies"/> is configured: the RFC 1918
    /// private ranges, where a proxy in front of a container normally sits (docker networks, Kubernetes), plus
    /// loopback for a proxy on the same host. Anything on these networks that can reach the app directly can forge
    /// X-Forwarded-*, so the app must only be reachable through the proxy.
    /// </summary>
    public static readonly IReadOnlyList<string> DefaultKnownNetworks =
        ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "::1/128"];

    public bool UseForwardedHeaders { get; set; }

    /// <summary>CIDRs allowed to set forwarded headers. Leave both lists empty for <see cref="DefaultKnownNetworks"/>.</summary>
    public List<string> KnownNetworks { get; set; } = [];

    /// <summary>Addresses allowed to set forwarded headers. Setting any replaces <see cref="DefaultKnownNetworks"/>.</summary>
    public List<string> KnownProxies { get; set; } = [];

    /// <summary>
    /// What is actually trusted. The default is applied here rather than as the list's initial value because the
    /// configuration binder appends to an initialized list: <c>Proxy:KnownNetworks:0</c> would widen the default
    /// instead of replacing it.
    /// </summary>
    public IReadOnlyList<string> EffectiveKnownNetworks =>
        KnownNetworks.Count == 0 && KnownProxies.Count == 0 ? DefaultKnownNetworks : KnownNetworks;
}

public sealed class AdminOptions
{
    /// <summary>Scope that grants cross-client access to the Claims API and the Admin API.</summary>
    public string Scope { get; set; } = "authhoc.admin";
}
