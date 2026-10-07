using AuthHoc.Data;
using AuthHoc.Security;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.DataProtection.KeyManagement;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace Microsoft.Extensions.DependencyInjection;

public static class SecurityServiceCollectionExtensions
{
    /// <summary>
    /// Sets up data-at-rest encryption and points Data Protection at the database, wrapped by the same key.
    /// One operator-supplied secret covers the lot; everything else stays generated and rotated by the app.
    /// </summary>
    /// <exception cref="InvalidOperationException">
    /// The key is missing or malformed while the database is one that persists.
    /// </exception>
    public static IServiceCollection AddDataAtRestProtection(
        this IServiceCollection services, DataAtRestOptions options, DatabaseTarget database)
    {
        services.TryAddSingleton(options);

        var (key, generated) = ResolveKey(options, database);
        var previous = options.PreviousEncryptionKeys
            .Select((value, i) => DataAtRestKey.Parse(value, $"DataAtRest:PreviousEncryptionKeys:{i}"))
            .ToList();

        var encryptor = new DataAtRestEncryptor(key, previous);
        // No DataAtRestXmlDecryptor registration: Data Protection never resolves it from DI, but builds it through
        // its own activator from the type named in each stored key — see that class.
        services.TryAddSingleton(encryptor);

        var builder = services.AddDataProtection().SetApplicationName("AuthHoc");

        if (!options.KeysOnFileSystem)
            builder.PersistKeysToDbContext<AuthHocDbContext>();

        // No ProtectKeysWith* overload takes a raw key, so the encryptor goes in through the extensibility point.
        services.Configure<KeyManagementOptions>(o => o.XmlEncryptor = new DataAtRestXmlEncryptor(encryptor));

        // Always, generated key or not: a migration that only ever runs in production is a migration nobody
        // has watched run. With a fresh key there is nothing to re-wrap, but the path is still exercised.
        services.AddHostedService<DataAtRestMigration>();

        if (generated)
            services.AddHostedService<GeneratedKeyWarning>();

        return services;
    }

    /// <summary>
    /// The configured key, or a generated one when the store is in-memory and nothing was configured — that
    /// database loses everything on restart anyway, so demanding a durable key for it would be theatre.
    /// Either way there is a real key and the encryption path is live; only its lifetime differs.
    /// </summary>
    private static (DataAtRestKey Key, bool Generated) ResolveKey(DataAtRestOptions options, DatabaseTarget database)
    {
        if (string.IsNullOrWhiteSpace(options.EncryptionKey) && database.Provider == DatabaseProvider.InMemory)
            return (DataAtRestKey.Parse(DataAtRestKey.Generate(), "generated key"), true);

        return (DataAtRestKey.Parse(options.EncryptionKey, "DataAtRest:EncryptionKey"), false);
    }
}

/// <summary>Says once, at startup, that nothing written this run will be readable after it.</summary>
public sealed class GeneratedKeyWarning(ILogger<GeneratedKeyWarning> logger) : IHostedService
{
    public Task StartAsync(CancellationToken ct)
    {
        logger.LogWarning(
            "DataAtRest:EncryptionKey is not set, so a throwaway key was generated for this process. " +
            "The in-memory database discards everything on restart too. Set a key before using a real database.");
        return Task.CompletedTask;
    }

    public Task StopAsync(CancellationToken ct) => Task.CompletedTask;
}
