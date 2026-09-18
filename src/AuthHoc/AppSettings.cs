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
    public bool UseForwardedHeaders { get; set; }
    public List<string> KnownNetworks { get; set; } = [];
    public List<string> KnownProxies { get; set; } = [];
}

public sealed class AdminOptions
{
    /// <summary>Scope that grants cross-client access to the Claims API and the Admin API.</summary>
    public string Scope { get; set; } = "authhoc.admin";
}
