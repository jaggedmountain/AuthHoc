using AuthHoc.Data;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.DependencyInjection;

namespace AuthHoc.Oidc.Discovery;

/// <summary>Per-issuer cache of the discovery document (TTL <see cref="OidcOptions.DiscoveryCacheMinutes"/>). Each host that reaches the server gets its own entry.</summary>
public sealed class DiscoveryDocumentCache(IMemoryCache cache, IServiceScopeFactory scopes, OidcOptions options)
{
    private const string KeyPrefix = "AuthHoc.Discovery:";

    public async Task<DiscoveryDocument> GetAsync(string issuer, CancellationToken ct)
    {
        var document = await cache.GetOrCreateAsync(KeyPrefix + issuer, async entry =>
        {
            entry.AbsoluteExpirationRelativeToNow = TimeSpan.FromMinutes(Math.Max(1, options.DiscoveryCacheMinutes));
            return await BuildAsync(issuer, ct);
        });

        return document!;
    }

    public void Invalidate(string issuer) => cache.Remove(KeyPrefix + issuer);

    private async Task<DiscoveryDocument> BuildAsync(string issuer, CancellationToken ct)
    {
        using var scope = scopes.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<AuthHocDbContext>();
        var resources = await db.Resources.AsNoTracking().ToListAsync(ct);
        return DiscoveryDocumentBuilder.Build(issuer, options, resources);
    }
}
