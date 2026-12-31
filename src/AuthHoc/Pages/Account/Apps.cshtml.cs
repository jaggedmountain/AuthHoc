using AuthHoc.Data;
using AuthHoc.Domain;
using AuthHoc.Oidc.Extensions;
using AuthHoc.Oidc.Grants;
using AuthHoc.Pages.Consent;
using AuthHoc.Pages.Shared;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.EntityFrameworkCore;

namespace AuthHoc.Pages.Account;

/// <summary>One application with access to the account: what it was allowed, and what it still holds.</summary>
public sealed record ConnectedApp(
    string ClientId,
    string Name,
    IReadOnlyList<ScopeDescription> Scopes,
    DateTimeOffset? ConsentExpiresAt,
    int RefreshTokens,
    DateTimeOffset LastIssuedAt);

/// <summary>
/// The applications the user has granted access to — remembered consent, refresh tokens — and a way to take it back.
/// Revoking ends every grant the app holds for this user: its refresh tokens stop working, access tokens issued from
/// them are refused, and the next sign-in asks for consent again.
/// </summary>
[Authorize]
public class AccountAppsModel(AuthHocDbContext db, GrantStore grants, TimeProvider time, ILogger<AccountAppsModel> logger) : PageModel
{
    public IReadOnlyList<ConnectedApp> Apps { get; private set; } = [];

    [TempData]
    public string? Message { get; set; }

    public async Task OnGetAsync(CancellationToken ct)
    {
        var userId = User.RequiredUserId();
        var live = await LiveAsync(userId, ct);
        var clients = await db.Clients.AsNoTracking()
            .Where(c => live.Select(g => g.ClientId).Contains(c.Id))
            .ToDictionaryAsync(c => c.Id, ct);
        var resources = await db.Resources.AsNoTracking().ToListAsync(ct);

        Apps = live
            .GroupBy(g => g.ClientId)
            .Select(group =>
            {
                var consent = group.Where(g => g.Kind == GrantKind.Consent).MaxBy(g => g.CreatedAt);
                var scope = consent?.Scope ?? group.MaxBy(g => g.CreatedAt)!.Scope;
                var name = clients.TryGetValue(group.Key, out var c) && !string.IsNullOrWhiteSpace(c.Name) ? c.Name : group.Key;
                return new ConnectedApp(
                    group.Key,
                    name,
                    ScopeDescriptions.Describe(scope.Tokens(), resources),
                    consent?.ExpiresAt,
                    group.Count(g => g.Kind == GrantKind.Refresh),
                    group.Max(g => g.CreatedAt));
            })
            .OrderByDescending(a => a.LastIssuedAt)
            .ToList();
    }

    public async Task<IActionResult> OnPostRevokeAsync(string clientId, CancellationToken ct)
    {
        var userId = User.RequiredUserId();
        var live = (await LiveAsync(userId, ct)).Where(g => g.ClientId == clientId).ToList();

        // A refresh token is revoked through its chain, which takes the chain's root and every access token naming it.
        var chains = live
            .Select(g => g.Kind == GrantKind.Refresh ? g.ChainId ?? g.Id : g.Id)
            .Distinct(StringComparer.Ordinal)
            .ToList();
        var now = time.GetUtcNow();
        foreach (var chain in chains)
            await grants.RevokeChainAsync(chain, now, ct);

        logger.LogInformation("User {UserId} revoked {Count} grant(s) held by {ClientId}", userId, chains.Count, clientId);
        var name = await db.Clients.AsNoTracking().Where(c => c.Id == clientId).Select(c => c.Name).FirstOrDefaultAsync(ct);
        Message = live.Count == 0
            ? "That application had no access to revoke."
            : $"Access for {(string.IsNullOrWhiteSpace(name) ? clientId : name)} revoked. It will ask for your permission again next time.";
        return RedirectToPage();
    }

    /// <summary>
    /// What the user's grants still allow: remembered consent, and refresh tokens not yet rotated away. Codes and
    /// device requests are left out — they live for minutes and are spent on first use.
    /// </summary>
    private Task<List<Grant>> LiveAsync(string userId, CancellationToken ct)
    {
        var now = time.GetUtcNow();
        return db.Grants.AsNoTracking()
            .Where(g => g.UserId == userId && (g.Kind == GrantKind.Consent || g.Kind == GrantKind.Refresh)
                        && g.RevokedAt == null && g.ConsumedAt == null && g.ExpiresAt > now)
            .ToListAsync(ct);
    }
}
