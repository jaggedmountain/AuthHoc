using AuthHoc.Authentication;
using AuthHoc.Domain;
using AuthHoc.Security;
using AuthHoc.Oidc.Extensions;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;

namespace AuthHoc.Data.Seeding;

/// <summary>
/// Idempotent upsert of a <see cref="SeedModel"/>.
/// <list type="bullet">
///   <item>Users match by <c>Id</c> when given, else by <c>Username</c>. Roles, Status, and any non-null certificate
///     fields are overwritten. A plaintext <c>Password</c> is hashed with <see cref="IPasswordHasher{TUser}"/> only when
///     the stored hash does not already verify it (so re-imports are no-ops); <c>{hash}…</c> is stored verbatim without the
///     prefix. A <c>Totp</c> secret is DataProtection-wrapped (purpose <see cref="TotpProtectorPurpose"/>) and enables
///     TOTP. Null <c>Password</c> / <c>Totp</c> leave the existing credential untouched.</item>
///   <item>Clients and resources match by <c>Id</c> and are fully overwritten. Secrets are resolved by
///     <see cref="SeedSecretResolver"/> (plaintext of at least 32 characters, a SHA-256 hash, a file or an environment
///     variable). Seeded clients are marked <see cref="Client.SeedManaged"/>; one the seed stops declaring is released
///     to the Admin API.</item>
///   <item>Claims reference users by <c>Username</c>, are resolved to <c>UserId</c>, and are added only when the
///     (UserId, ClientId, Type, Value) tuple does not exist. Never removed.</item>
/// </list>
/// </summary>
public sealed class SeedImporter(
    AuthHocDbContext db,
    IPasswordHasher<User> passwordHasher,
    DataAtRestEncryptor encryptor,
    TimeProvider time,
    ILogger<SeedImporter> logger)
{
    /// <summary>Same purpose the Authentication slice uses for <see cref="User.TotpSecretProtected"/>.</summary>
    public const string TotpProtectorPurpose = TotpSecretProtector.Purpose;

    public async Task<SeedImportResult> ImportAsync(SeedModel seed, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(seed);

        var users = new Dictionary<string, User>(StringComparer.OrdinalIgnoreCase);
        foreach (var seedUser in seed.Users)
        {
            var user = await UpsertUserAsync(seedUser, cancellationToken);
            users[user.Username] = user;
        }

        foreach (var seedClient in seed.Clients)
            await UpsertClientAsync(seedClient, cancellationToken);
        await ReleaseUndeclaredClientsAsync(seed, cancellationToken);

        foreach (var seedResource in seed.Resources)
            await UpsertResourceAsync(seedResource, cancellationToken);
        await ReleaseUndeclaredResourcesAsync(seed, cancellationToken);

        await UpsertClaimsAsync(seed.Claims, users, cancellationToken);

        var entries = db.ChangeTracker.Entries().ToList();
        var result = new SeedImportResult(
            entries.Count(e => e.State == EntityState.Added),
            entries.Count(e => e.State == EntityState.Modified));

        await db.SaveChangesAsync(cancellationToken);
        return result;
    }

    private async Task<User> UpsertUserAsync(SeedUser seed, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(seed.Username))
            throw new InvalidOperationException("Seed user without a Username.");

        var user = await FindUserAsync(seed.Id, seed.Username, ct);
        if (user is null)
        {
            user = new User
            {
                Id = string.IsNullOrWhiteSpace(seed.Id) ? Guid.NewGuid().ToString("n") : seed.Id,
                Username = seed.Username,
                CreatedAt = time.GetUtcNow(),
            };
            db.Users.Add(user);
        }
        else if (!string.Equals(user.Username, seed.Username, StringComparison.Ordinal))
        {
            if (await FindUserByNameAsync(seed.Username, ct) is not null)
                throw new InvalidOperationException(
                    $"Seed user '{seed.Id}' wants username '{seed.Username}', which belongs to another user.");
            user.Username = seed.Username;
        }

        user.Roles = seed.Roles ?? string.Empty;
        user.Status = seed.Status;
        if (seed.CertificateThumbprint is not null) user.CertificateThumbprint = seed.CertificateThumbprint;
        if (seed.CertificateSubject is not null) user.CertificateSubject = seed.CertificateSubject;

        ApplyPassword(user, seed.Password);
        ApplyTotp(user, seed.Totp);
        return user;
    }

    private void ApplyPassword(User user, string? password)
    {
        if (string.IsNullOrEmpty(password))
            return;

        if (TryStripHashPrefix(password, out var hashed))
        {
            user.PasswordHash = hashed;
            return;
        }

        if (user.PasswordHash is not null
            && passwordHasher.VerifyHashedPassword(user, user.PasswordHash, password) != PasswordVerificationResult.Failed)
            return;

        user.PasswordHash = passwordHasher.HashPassword(user, password);
    }

    private void ApplyTotp(User user, string? secret)
    {
        if (string.IsNullOrEmpty(secret))
            return;

        if (TryStripHashPrefix(secret, out var alreadyProtected))
        {
            user.TotpSecretProtected = alreadyProtected;
            user.TotpEnabled = true;
            return;
        }

        if (user.TotpSecretProtected is null || !SameProtectedSecret(user.TotpSecretProtected, secret))
            user.TotpSecretProtected = encryptor.Protect(secret, TotpProtectorPurpose);
        user.TotpEnabled = true;
    }

    private bool SameProtectedSecret(string protectedValue, string plaintext)
    {
        // A value written under a key we no longer hold simply does not match, so it gets re-wrapped.
        return encryptor.TryUnprotectString(protectedValue, TotpProtectorPurpose, out var current)
               && current == plaintext;
    }

    private async Task<User?> FindUserAsync(string? id, string username, CancellationToken ct)
    {
        if (!string.IsNullOrWhiteSpace(id))
        {
            var byId = db.Users.Local.FirstOrDefault(u => u.Id == id)
                ?? await db.Users.FirstOrDefaultAsync(u => u.Id == id, ct);
            if (byId is not null)
                return byId;
        }
        return await FindUserByNameAsync(username, ct);
    }

    private async Task<User?> FindUserByNameAsync(string username, CancellationToken ct) =>
        db.Users.Local.FirstOrDefault(u => u.NormalizedUsername == User.Normalize(username))
        ?? await db.Users.FirstOrDefaultAsync(u => u.NormalizedUsername == User.Normalize(username), ct);

    private async Task UpsertClientAsync(SeedClient seed, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(seed.Id))
            throw new InvalidOperationException("Seed client without an Id.");

        var client = db.Clients.Local.FirstOrDefault(c => c.Id == seed.Id)
            ?? await db.Clients.FirstOrDefaultAsync(c => c.Id == seed.Id, ct);
        if (client is null)
        {
            client = new Client { Id = seed.Id };
            db.Clients.Add(client);
        }

        client.Name = seed.Name ?? string.Empty;
        client.Enabled = seed.Enabled;
        client.Secrets = seed.Secrets.Select((secret, i) => SeedSecretResolver.Resolve(seed.Id, i, secret)).ToList();
        client.SeedManaged = true;
        client.RedirectUris = [.. seed.RedirectUris];
        client.PostLogoutRedirectUris = [.. seed.PostLogoutRedirectUris];
        client.FrontchannelLogoutUri = string.IsNullOrWhiteSpace(seed.FrontchannelLogoutUri) ? null : seed.FrontchannelLogoutUri.Trim();
        client.BackchannelLogoutUri = string.IsNullOrWhiteSpace(seed.BackchannelLogoutUri) ? null : seed.BackchannelLogoutUri.Trim();
        client.AllowedGrants = seed.AllowedGrants ?? string.Empty;
        client.AllowedScopes = seed.AllowedScopes ?? string.Empty;
        client.RequirePkce = seed.RequirePkce;
        client.SkipConsent = seed.SkipConsent;
        client.IdTokenScopes = seed.IdTokenScopes ?? string.Empty;
        client.Durations = Copy(seed.Durations ?? new ClientDurations());
    }

    /// <summary>
    /// The seed owns exactly the clients it declares. One it used to declare and no longer does is handed over to the
    /// Admin API, rather than staying locked against edits nothing will ever re-apply.
    /// </summary>
    /// <inheritdoc cref="ReleaseUndeclaredClientsAsync"/>
    private async Task ReleaseUndeclaredResourcesAsync(SeedModel seed, CancellationToken ct)
    {
        var declared = seed.Resources.Select(r => r.Id).ToHashSet(StringComparer.Ordinal);
        var released = await db.Resources.Where(r => r.SeedManaged).ToListAsync(ct);
        foreach (var resource in released.Where(r => !declared.Contains(r.Id)))
        {
            resource.SeedManaged = false;
            logger.LogInformation("Resource {ResourceId} is no longer in the seed; it is now managed through the Admin API.", resource.Id);
        }
    }

    private async Task ReleaseUndeclaredClientsAsync(SeedModel seed, CancellationToken ct)
    {
        var declared = seed.Clients.Select(c => c.Id).ToHashSet(StringComparer.Ordinal);
        var released = await db.Clients.Where(c => c.SeedManaged).ToListAsync(ct);
        foreach (var client in released.Where(c => !declared.Contains(c.Id)))
        {
            client.SeedManaged = false;
            logger.LogInformation("Client {ClientId} is no longer in the seed; it is now managed through the Admin API.", client.Id);
        }
    }

    private static ClientDurations Copy(ClientDurations d) => new()
    {
        Code = d.Code,
        AccessToken = d.AccessToken,
        IdToken = d.IdToken,
        RefreshAbsolute = d.RefreshAbsolute,
        RefreshSliding = d.RefreshSliding,
        Consent = d.Consent,
    };

    private async Task UpsertResourceAsync(Resource seed, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(seed.Id))
            throw new InvalidOperationException("Seed resource without an Id.");

        var resource = db.Resources.Local.FirstOrDefault(r => r.Id == seed.Id)
            ?? await db.Resources.FirstOrDefaultAsync(r => r.Id == seed.Id, ct);
        if (resource is null)
        {
            resource = new Resource { Id = seed.Id };
            db.Resources.Add(resource);
        }

        resource.Name = seed.Name ?? string.Empty;
        resource.SeedManaged = true;
        resource.Scopes = seed.Scopes
            .Select(s => new Scope { Name = s.Name, Description = s.Description, ClaimTypes = s.ClaimTypes ?? string.Empty })
            .ToList();
    }

    private async Task UpsertClaimsAsync(List<SeedClaim> claims, Dictionary<string, User> seededUsers, CancellationToken ct)
    {
        if (claims.Count == 0)
            return;

        var existing = new HashSet<(string UserId, string ClientId, string Type, string Value)>();
        var loadedUsers = new HashSet<string>();

        foreach (var claim in claims)
        {
            if (string.IsNullOrWhiteSpace(claim.Username) || string.IsNullOrWhiteSpace(claim.Type))
                throw new InvalidOperationException("Seed claim requires Username and Type.");

            if (!seededUsers.TryGetValue(claim.Username, out var user))
            {
                user = await FindUserByNameAsync(claim.Username, ct)
                    ?? throw new InvalidOperationException(
                        $"Seed claim '{claim.Type}' references unknown user '{claim.Username}'. Add the user to the seed or the database first.");
                seededUsers[user.Username] = user;
            }

            if (loadedUsers.Add(user.Id))
            {
                var stored = await db.UserClaims.Where(c => c.UserId == user.Id).ToListAsync(ct);
                foreach (var c in stored)
                    existing.Add((c.UserId, c.ClientId, c.Type, c.Value));
            }

            var clientId = string.IsNullOrWhiteSpace(claim.ClientId) ? Constants.AuthHocClientId : claim.ClientId;
            var value = claim.Value ?? string.Empty;
            if (!existing.Add((user.Id, clientId, claim.Type, value)))
                continue;

            if (clientId != Constants.AuthHocClientId
                && db.Clients.Local.All(c => c.Id != clientId)
                && !await db.Clients.AnyAsync(c => c.Id == clientId, ct))
                logger.LogWarning("Seed claim {Type} for {Username} references unknown client {ClientId}.", claim.Type, claim.Username, clientId);

            db.UserClaims.Add(new UserClaim
            {
                UserId = user.Id,
                ClientId = clientId,
                Type = claim.Type,
                Value = value,
                CreatedAt = time.GetUtcNow(),
            });
        }
    }

    private static bool TryStripHashPrefix(string value, out string stripped)
    {
        if (value.StartsWith(SeedModel.HashedPrefix, StringComparison.OrdinalIgnoreCase))
        {
            stripped = value[SeedModel.HashedPrefix.Length..];
            return true;
        }
        stripped = value;
        return false;
    }
}
