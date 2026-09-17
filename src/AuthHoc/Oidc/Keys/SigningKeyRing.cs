using System.Security.Cryptography;
using AuthHoc.Abstractions;
using AuthHoc.Data;
using AuthHoc.Domain;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.IdentityModel.Tokens;

namespace AuthHoc.Oidc.Keys;

/// <summary>
/// Singleton key ring over <see cref="AuthHocDbContext.SigningKeys"/>.
/// <list type="bullet">
/// <item>No key → generates RSA-2048, protects the PKCS#8 with DataProtection, stores it.</item>
/// <item><c>Oidc:SigningKeyFile</c> set → that PEM key is the only signer; rotation is disabled and other keys are retired.</item>
/// <item>Rotation: a new key is created once the newest is past half of <see cref="OidcOptions.KeyLifetimeDays"/>.</item>
/// <item>Keys past <see cref="SigningKey.ExpiresAt"/> are retired (stop signing) but stay in the JWKS for one further lifetime, then are deleted.</item>
/// </list>
/// Reads are lock-free against a cached snapshot; create/rotate is serialized by a <see cref="SemaphoreSlim"/>.
/// </summary>
public sealed class SigningKeyRing(
    IServiceScopeFactory scopes,
    KeyMaterialProtector protector,
    OidcOptions options,
    TimeProvider time,
    ILogger<SigningKeyRing> logger) : ISigningKeyRing
{
    /// <summary>How long a snapshot is trusted before re-reading the table (picks up rotation done by another instance).</summary>
    public static readonly TimeSpan SnapshotTtl = TimeSpan.FromMinutes(5);

    /// <summary>Pseudo-lifetime for an imported PEM key: never expires, never rotates.</summary>
    private static readonly TimeSpan ImportedKeyLifetime = TimeSpan.FromDays(365 * 100);

    private readonly SemaphoreSlim _gate = new(1, 1);
    private readonly Lazy<(RSA Rsa, string Kid)?> _fileKey = new(() => LoadFileKey(options.SigningKeyFile));
    private Snapshot? _snapshot;

    private TimeSpan Lifetime => TimeSpan.FromDays(options.KeyLifetimeDays);

    public async Task<SigningCredentials> GetCurrentAsync(CancellationToken ct)
    {
        var snapshot = await GetSnapshotAsync(ct);
        if (snapshot.Current is null)
        {
            await RotateIfDueAsync(ct);
            snapshot = await GetSnapshotAsync(ct);
        }

        return snapshot.Current ?? throw new InvalidOperationException("No signing key is available.");
    }

    public async Task<IReadOnlyList<JsonWebKey>> GetPublicKeysAsync(CancellationToken ct)
    {
        var snapshot = await GetSnapshotAsync(ct);
        return snapshot.Keys.Select(k => PublicJwk.Parse(k.PublicJwkJson).ToJsonWebKey()).ToList();
    }

    public async Task RotateIfDueAsync(CancellationToken ct)
    {
        await _gate.WaitAsync(ct);
        try
        {
            using var scope = scopes.CreateScope();
            var db = scope.ServiceProvider.GetRequiredService<AuthHocDbContext>();
            var now = time.GetUtcNow();
            var keys = await db.SigningKeys.ToListAsync(ct);

            if (_fileKey.Value is { } file)
                EnsureImportedKey(db, keys, file, now);
            else
                RotateGeneratedKeys(db, keys, now);

            foreach (var key in keys.Where(k => k.RetiredAt is { } retired && retired + Lifetime <= now).ToList())
            {
                db.SigningKeys.Remove(key);
                keys.Remove(key);
                logger.LogInformation("Deleted signing key {Kid} after retirement grace period", key.Id);
            }

            await db.SaveChangesAsync(ct);
            _snapshot = null;
        }
        finally
        {
            _gate.Release();
        }
    }

    private void EnsureImportedKey(AuthHocDbContext db, List<SigningKey> keys, (RSA Rsa, string Kid) file, DateTimeOffset now)
    {
        var imported = keys.FirstOrDefault(k => k.Id == file.Kid);
        if (imported is null)
        {
            imported = Create(file.Rsa, file.Kid, now, ImportedKeyLifetime);
            db.SigningKeys.Add(imported);
            keys.Add(imported);
            logger.LogInformation("Imported signing key {Kid} from {File}", file.Kid, options.SigningKeyFile);
        }
        else if (imported.RetiredAt is not null)
        {
            imported.RetiredAt = null;
        }

        foreach (var other in keys.Where(k => k.Id != file.Kid && k.RetiredAt is null))
        {
            other.RetiredAt = now;
            logger.LogInformation("Retired signing key {Kid}: a configured signing key file is in use", other.Id);
        }
    }

    private void RotateGeneratedKeys(AuthHocDbContext db, List<SigningKey> keys, DateTimeOffset now)
    {
        foreach (var expired in keys.Where(k => k.RetiredAt is null && k.ExpiresAt <= now))
        {
            expired.RetiredAt = now;
            logger.LogInformation("Retired signing key {Kid}: expired at {ExpiresAt}", expired.Id, expired.ExpiresAt);
        }

        var newest = keys.Where(k => k.RetiredAt is null).MaxBy(k => k.CreatedAt);
        if (newest is not null && now < newest.CreatedAt + Lifetime / 2)
            return;

        using var rsa = RSA.Create(2048);
        var key = Create(rsa, PublicJwk.Thumbprint(rsa), now, Lifetime);
        db.SigningKeys.Add(key);
        keys.Add(key);
        logger.LogInformation("Created signing key {Kid}, expires {ExpiresAt}", key.Id, key.ExpiresAt);
    }

    private SigningKey Create(RSA rsa, string kid, DateTimeOffset now, TimeSpan lifetime) => new()
    {
        Id = kid,
        Algorithm = SecurityAlgorithms.RsaSha256,
        PrivateKeyProtected = protector.Protect(rsa),
        PublicJwkJson = PublicJwk.FromRsa(rsa, kid).ToJson(),
        CreatedAt = now,
        ExpiresAt = now + lifetime,
    };

    private async Task<Snapshot> GetSnapshotAsync(CancellationToken ct)
    {
        var now = time.GetUtcNow();
        var current = _snapshot;
        if (current is not null && current.LoadedAt + SnapshotTtl > now)
            return current;

        using var scope = scopes.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<AuthHocDbContext>();
        var keys = await db.SigningKeys.AsNoTracking().OrderByDescending(k => k.CreatedAt).ToListAsync(ct);

        var signer = _fileKey.Value is { } file
            ? keys.FirstOrDefault(k => k.Id == file.Kid && k.RetiredAt is null)
            : keys.FirstOrDefault(k => k.RetiredAt is null);

        SigningCredentials? credentials = null;
        if (signer is not null)
        {
            var rsa = protector.Unprotect(signer.PrivateKeyProtected);
            credentials = new SigningCredentials(new RsaSecurityKey(rsa) { KeyId = signer.Id }, signer.Algorithm);
        }

        var snapshot = new Snapshot(keys, credentials, now);
        _snapshot = snapshot;
        return snapshot;
    }

    private static (RSA Rsa, string Kid)? LoadFileKey(string? path)
    {
        if (string.IsNullOrWhiteSpace(path))
            return null;

        var rsa = PemKeyLoader.Load(path);
        return (rsa, PublicJwk.Thumbprint(rsa));
    }

    private sealed record Snapshot(IReadOnlyList<SigningKey> Keys, SigningCredentials? Current, DateTimeOffset LoadedAt);
}
