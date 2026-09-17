using AuthHoc.Abstractions;
using AuthHoc.Data;
using AuthHoc.Domain;
using AuthHoc.Oidc.Extensions;
using Microsoft.EntityFrameworkCore;

namespace AuthHoc.Oidc.Grants;

/// <summary>
/// Remembered consent as <see cref="GrantKind.Consent"/> grants. Granting merges with any live consent for the pair
/// and restarts the clock at <c>Durations.Consent</c> (0 = never expires).
/// </summary>
public sealed class ConsentStore(AuthHocDbContext db, GrantStore grants, TimeProvider time) : IConsentStore
{
    private static readonly TimeSpan DefaultLifetime = new ClientDurations().Consent.ParseTimeSpan();

    public async Task<bool> HasValidConsentAsync(string userId, string clientId, string scope, CancellationToken ct)
    {
        var now = time.GetUtcNow();
        var consents = await grants.ConsentsAsync(userId, clientId, ct);
        return consents.Any(c => c.ExpiresAt > now && scope.IsSubsetOf(c.Scope));
    }

    public async Task GrantConsentAsync(string userId, string clientId, string scope, CancellationToken ct)
    {
        var now = time.GetUtcNow();
        var existing = await grants.ConsentsAsync(userId, clientId, ct);

        var merged = existing
            .Where(c => c.ExpiresAt > now)
            .SelectMany(c => c.Scope.Tokens())
            .Concat(scope.Tokens());

        foreach (var consent in existing)
            consent.RevokedAt = now;

        var client = await db.Clients.AsNoTracking().FirstOrDefaultAsync(c => c.Id == clientId, ct);
        var lifetime = client?.Durations.Consent.ParseTimeSpan() ?? DefaultLifetime;

        await grants.AddAsync(new Grant
        {
            Kind = GrantKind.Consent,
            ClientId = clientId,
            UserId = userId,
            Scope = ScopeTokens.Join(merged),
            CreatedAt = now,
            ExpiresAt = lifetime > TimeSpan.Zero ? now + lifetime : DateTimeOffset.MaxValue,
        }, ct);
    }
}
