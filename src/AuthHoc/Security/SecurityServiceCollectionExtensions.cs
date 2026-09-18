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

        var (key, ephemeral) = ResolveKey(options, database);
        var previous = options.PreviousEncryptionKeys
            .Select((value, i) => DataAtRestKey.Parse(value, $"DataAtRest:PreviousEncryptionKeys:{i}"))
            .ToList();

        var encryptor = new DataAtRestEncryptor(key, previous);
        services.TryAddSingleton(encryptor);
        services.TryAddSingleton<DataAtRestXmlDecryptor>();

        var builder = services.AddDataProtection().SetApplicationName("AuthHoc");

        if (!options.KeysOnFileSystem)
            builder.PersistKeysToDbContext<AuthHocDbContext>();

        // No ProtectKeysWith* overload takes a raw key, so the encryptor goes in through the extensibility point.
        services.Configure<KeyManagementOptions>(o => o.XmlEncryptor = new DataAtRestXmlEncryptor(encryptor));

        if (ephemeral)
            services.AddHostedService<EphemeralKeyWarning>();
        else
            services.AddHostedService<DataAtRestMigration>();

        return services;
    }

    /// <summary>
    /// The configured key, or a throwaway one when the store is in-memory and nothing was configured — that
    /// database loses everything on restart anyway, so demanding a durable key for it would be theatre.
    /// </summary>
    private static (DataAtRestKey Key, bool Ephemeral) ResolveKey(DataAtRestOptions options, DatabaseTarget database)
    {
        if (string.IsNullOrWhiteSpace(options.EncryptionKey) && database.Provider == DatabaseProvider.InMemory)
            return (DataAtRestKey.Parse(DataAtRestKey.Generate(), "generated key"), true);

        return (DataAtRestKey.Parse(options.EncryptionKey, "DataAtRest:EncryptionKey"), false);
    }
}

/// <summary>Says once, at startup, that nothing written this run will be readable after it.</summary>
internal sealed class EphemeralKeyWarning(ILogger<EphemeralKeyWarning> logger) : IHostedService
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
