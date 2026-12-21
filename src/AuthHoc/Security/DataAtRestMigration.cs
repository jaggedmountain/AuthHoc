using AuthHoc.Authentication;
using AuthHoc.Data;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace AuthHoc.Security;

/// <summary>
/// Re-wraps stored secrets under the current data-at-rest key at startup, so rotating that key is a matter of
/// putting the old one in <see cref="DataAtRestOptions.PreviousEncryptionKeys"/> and restarting.
/// </summary>
/// <remarks>
/// Only the two irreplaceable things are migrated. Data Protection's ring is deliberately left alone: entries
/// under a superseded key simply fail to decrypt and get skipped, which costs a signed-out session and nothing
/// more, and the ring mints replacements on its own schedule.
/// </remarks>
public sealed class DataAtRestMigration(
    IServiceScopeFactory scopes,
    DataAtRestEncryptor encryptor,
    ILogger<DataAtRestMigration> logger) : IHostedService
{
    public async Task StartAsync(CancellationToken ct)
    {
        using var scope = scopes.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<AuthHocDbContext>();

        try
        {
            var totp = await RewrapTotpSecretsAsync(db, ct);
            var (signing, retired) = await RewrapSigningKeysAsync(db, ct);

            // Unconditional: retiring an unreadable signing key is a change too, and EF no-ops when nothing is dirty.
            await db.SaveChangesAsync(ct);

            if (totp + signing + retired > 0)
            {
                logger.LogInformation(
                    "Re-wrapped {Totp} TOTP secret(s) and {Signing} signing key(s) under data-at-rest key {KeyId}; " +
                    "retired {Retired} unreadable signing key(s). Once a run reports nothing, the previous key can be dropped.",
                    totp, signing, encryptor.CurrentKeyId, retired);
            }
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            // Never block startup on this: a failure here is loud but recoverable, and the app is still usable
            // for everything encrypted under the current key.
            logger.LogError(ex, "Data-at-rest migration failed; values under a superseded key remain unreadable.");
        }
    }

    public Task StopAsync(CancellationToken ct) => Task.CompletedTask;

    private async Task<int> RewrapTotpSecretsAsync(AuthHocDbContext db, CancellationToken ct)
    {
        var users = await db.Users.Where(u => u.TotpSecretProtected != null).ToListAsync(ct);
        var migrated = 0;

        foreach (var user in users.Where(u => encryptor.NeedsRewrap(u.TotpSecretProtected)))
        {
            try
            {
                var secret = encryptor.UnprotectString(user.TotpSecretProtected!, TotpSecretProtector.Purpose);
                user.TotpSecretProtected = encryptor.Protect(secret, TotpSecretProtector.Purpose);
                migrated++;
            }
            catch (DataAtRestException ex)
            {
                // The old key is not configured, so this enrollment cannot be recovered. Say so by name.
                logger.LogError(ex, "Could not re-wrap the TOTP secret for user {UserId}; their authenticator will not work.", user.Id);
            }
        }

        return migrated;
    }

    private async Task<(int Migrated, int Retired)> RewrapSigningKeysAsync(AuthHocDbContext db, CancellationToken ct)
    {
        var keys = await db.SigningKeys.Where(k => k.RetiredAt == null).ToListAsync(ct);
        var migrated = 0;
        var retired = 0;

        foreach (var key in keys.Where(k => encryptor.NeedsRewrap(k.PrivateKeyProtected)))
        {
            try
            {
                var pkcs8 = encryptor.Unprotect(key.PrivateKeyProtected, Oidc.Keys.KeyMaterialProtector.Purpose);
                key.PrivateKeyProtected = encryptor.Protect(pkcs8, Oidc.Keys.KeyMaterialProtector.Purpose);
                migrated++;
            }
            catch (DataAtRestException)
            {
                // Signing keys are regenerable: retire it and let the ring mint a replacement.
                key.RetiredAt = DateTimeOffset.UtcNow;
                retired++;
                logger.LogWarning(
                    "Signing key {Kid} could not be re-wrapped and has been retired; a replacement will be generated.", key.Id);
            }
        }

        return (migrated, retired);
    }
}
