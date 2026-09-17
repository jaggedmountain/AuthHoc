using System.Data.Common;

namespace AuthHoc.Data;

/// <summary>
/// Turns <c>Database:ConnectionString</c> (+ optional <c>Database:Provider</c>) into a <see cref="DatabaseTarget"/>.
/// <list type="bullet">
///   <item><c>memory://name</c> → InMemory store <c>name</c> (defaults to <c>authhoc</c> when empty).</item>
///   <item><c>postgres://</c> | <c>postgresql://user:pw@host:port/db?sslmode=…</c> → Npgsql keyword string.</item>
///   <item><c>sqlserver://</c> | <c>mssql://user:pw@host:port/db?TrustServerCertificate=…</c> → SqlClient keyword string.</item>
///   <item>No <c>scheme://</c> → passed through verbatim; <c>Database:Provider</c> is then required.</item>
/// </list>
/// User, password, database and query keys/values are percent-decoded; query parameters are appended as
/// provider keywords verbatim, so anything the provider understands (<c>sslmode</c>, <c>Encrypt</c>, …) works.
/// </summary>
public static class ConnectionStringParser
{
    private const string DefaultMemoryName = "authhoc";

    public static DatabaseTarget Parse(DatabaseOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        return Parse(options.ConnectionString, options.Provider);
    }

    public static DatabaseTarget Parse(string? connectionString, string? provider = null)
    {
        var raw = connectionString?.Trim() ?? string.Empty;
        var schemeEnd = raw.IndexOf("://", StringComparison.Ordinal);

        if (schemeEnd < 0)
            return ParseSchemeless(raw, provider);

        var scheme = raw[..schemeEnd].ToLowerInvariant();
        var schemeProvider = scheme switch
        {
            "memory" => DatabaseProvider.InMemory,
            "postgres" or "postgresql" => DatabaseProvider.PostgreSQL,
            "sqlserver" or "mssql" => DatabaseProvider.SqlServer,
            _ => throw new InvalidOperationException(
                $"Unsupported connection string scheme '{scheme}://'. Use memory://, postgres://, postgresql://, sqlserver:// or mssql://."),
        };

        if (!string.IsNullOrWhiteSpace(provider) && ParseProvider(provider) != schemeProvider)
            throw new InvalidOperationException(
                $"Database:Provider '{provider}' conflicts with the '{scheme}://' connection string scheme. Remove Database:Provider or make them agree.");

        return schemeProvider switch
        {
            DatabaseProvider.InMemory => ParseMemory(raw[(schemeEnd + 3)..]),
            DatabaseProvider.PostgreSQL => ParsePostgres(raw),
            _ => ParseSqlServer(raw),
        };
    }

    private static DatabaseTarget ParseSchemeless(string raw, string? provider)
    {
        if (string.IsNullOrWhiteSpace(provider))
            throw new InvalidOperationException(
                "Database:ConnectionString has no scheme (memory://, postgres://, sqlserver://), so Database:Provider is required: InMemory, PostgreSQL or SqlServer.");

        var parsed = ParseProvider(provider);
        if (parsed == DatabaseProvider.InMemory)
            return new DatabaseTarget(parsed, string.IsNullOrWhiteSpace(raw) ? DefaultMemoryName : raw);

        if (string.IsNullOrWhiteSpace(raw))
            throw new InvalidOperationException($"Database:ConnectionString is required for provider {parsed}.");

        return new DatabaseTarget(parsed, raw);
    }

    private static DatabaseProvider ParseProvider(string provider) =>
        provider.Trim().ToLowerInvariant() switch
        {
            "inmemory" or "memory" => DatabaseProvider.InMemory,
            "postgresql" or "postgres" or "npgsql" => DatabaseProvider.PostgreSQL,
            "sqlserver" or "mssql" => DatabaseProvider.SqlServer,
            _ => throw new InvalidOperationException(
                $"Unknown Database:Provider '{provider}'. Use InMemory, PostgreSQL or SqlServer."),
        };

    private static DatabaseTarget ParseMemory(string rest)
    {
        var end = rest.IndexOfAny(['/', '?']);
        var name = end < 0 ? rest : rest[..end];
        name = Uri.UnescapeDataString(name);
        return new DatabaseTarget(DatabaseProvider.InMemory, string.IsNullOrWhiteSpace(name) ? DefaultMemoryName : name);
    }

    private static DatabaseTarget ParsePostgres(string raw)
    {
        var url = DatabaseUrl.Parse(raw);
        var b = new DbConnectionStringBuilder
        {
            ["Host"] = url.Host,
            ["Port"] = url.Port ?? 5432,
            ["Database"] = url.Database,
        };
        if (url.User is not null) b["Username"] = url.User;
        if (url.Password is not null) b["Password"] = url.Password;
        foreach (var (key, value) in url.Query)
            b[key] = value;
        return new DatabaseTarget(DatabaseProvider.PostgreSQL, b.ConnectionString);
    }

    private static DatabaseTarget ParseSqlServer(string raw)
    {
        var url = DatabaseUrl.Parse(raw);
        var b = new DbConnectionStringBuilder
        {
            ["Server"] = url.Port is null ? url.Host : $"{url.Host},{url.Port}",
            ["Database"] = url.Database,
        };
        if (url.User is not null) b["User Id"] = url.User;
        if (url.Password is not null) b["Password"] = url.Password;
        foreach (var (key, value) in url.Query)
            b[key] = value;
        return new DatabaseTarget(DatabaseProvider.SqlServer, b.ConnectionString);
    }

    /// <summary>Common <c>scheme://[user[:password]@]host[:port]/database[?k=v&amp;…]</c> shape.</summary>
    private sealed record DatabaseUrl(
        string Host,
        int? Port,
        string Database,
        string? User,
        string? Password,
        IReadOnlyList<KeyValuePair<string, string>> Query)
    {
        public static DatabaseUrl Parse(string raw)
        {
            if (!Uri.TryCreate(raw, UriKind.Absolute, out var uri))
                throw new InvalidOperationException($"Database:ConnectionString '{Redact(raw)}' is not a valid URL.");

            if (string.IsNullOrEmpty(uri.Host))
                throw new InvalidOperationException($"Database:ConnectionString '{Redact(raw)}' has no host.");

            var database = Uri.UnescapeDataString(uri.AbsolutePath.Trim('/'));
            if (string.IsNullOrEmpty(database) || database.Contains('/'))
                throw new InvalidOperationException(
                    $"Database:ConnectionString '{Redact(raw)}' must name exactly one database as the path, e.g. {uri.Scheme}://host/dbname.");

            string? user = null, password = null;
            if (uri.UserInfo.Length > 0)
            {
                var colon = uri.UserInfo.IndexOf(':');
                user = Uri.UnescapeDataString(colon < 0 ? uri.UserInfo : uri.UserInfo[..colon]);
                password = colon < 0 ? null : Uri.UnescapeDataString(uri.UserInfo[(colon + 1)..]);
            }

            var query = new List<KeyValuePair<string, string>>();
            foreach (var pair in uri.Query.TrimStart('?').Split('&', StringSplitOptions.RemoveEmptyEntries))
            {
                var eq = pair.IndexOf('=');
                var key = Uri.UnescapeDataString(eq < 0 ? pair : pair[..eq]).Trim();
                var value = eq < 0 ? string.Empty : Uri.UnescapeDataString(pair[(eq + 1)..]);
                if (key.Length == 0)
                    throw new InvalidOperationException($"Database:ConnectionString '{Redact(raw)}' has a query parameter without a name.");
                query.Add(new(key, value));
            }

            return new DatabaseUrl(uri.DnsSafeHost, uri.Port < 0 ? null : uri.Port, database, user, password, query);
        }

        /// <summary>Never echo a password back in an exception message.</summary>
        private static string Redact(string raw)
        {
            var at = raw.LastIndexOf('@');
            var schemeEnd = raw.IndexOf("://", StringComparison.Ordinal);
            if (at < 0 || schemeEnd < 0 || at < schemeEnd) return raw;
            var userInfo = raw[(schemeEnd + 3)..at];
            var colon = userInfo.IndexOf(':');
            return colon < 0 ? raw : string.Concat(raw.AsSpan(0, schemeEnd + 3), userInfo.AsSpan(0, colon), ":***", raw.AsSpan(at));
        }
    }
}
