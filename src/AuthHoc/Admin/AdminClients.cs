using AuthHoc.Data;
using AuthHoc.Domain;
using AuthHoc.Oidc.Extensions;
using Microsoft.EntityFrameworkCore;

namespace AuthHoc.Admin;

/// <summary>
/// Everything an administrator does to clients, shared by <c>/api/admin/clients</c> and the admin pages so both
/// enforce the same rules. Seed-managed clients are refused: the next start would undo any edit. Every method saves.
/// </summary>
public sealed class AdminClients(AuthHocDbContext db, TimeProvider time)
{
    public const int MaxIdLength = 128;
    public const int MaxNameLength = 256;
    public const int MaxUriLength = 2048;
    public const int SecretBytes = 32;

    public const string SeedOwnedTitle = "Managed by the seed";

    /// <summary>The grant types a client can be allowed, in the order the admin form lists them.</summary>
    public static readonly IReadOnlyList<string> GrantTypes =
    [
        Constants.GrantTypes.AuthorizationCode,
        Constants.GrantTypes.RefreshToken,
        Constants.GrantTypes.ClientCredentials,
        Constants.GrantTypes.DeviceCode,
    ];

    public Task<List<Client>> ListAsync(CancellationToken ct) =>
        db.Clients.AsNoTracking().OrderBy(c => c.Id).ToListAsync(ct);

    public Task<Client?> FindAsync(string id, CancellationToken ct) =>
        db.Clients.AsNoTracking().FirstOrDefaultAsync(c => c.Id == id, ct);

    public async Task<AdminResult<Client>> CreateAsync(ClientRequest request, CancellationToken ct)
    {
        var v = new AdminValidation();
        var id = v.RequireUrlSafeId("id", request.Id, MaxIdLength);
        if (id == Constants.AuthHocClientId)
            v.Add("id", $"'{Constants.AuthHocClientId}' is reserved.");
        var durations = Validate(v, request);
        if (v.HasErrors)
            return AdminResult<Client>.Invalid(v);

        if (await db.Clients.AnyAsync(c => c.Id == id, ct))
            return AdminResult<Client>.Refused($"A client with id '{id}' already exists.");

        var client = new Client { Id = id! };
        Apply(client, request, durations);
        db.Clients.Add(client);
        try
        {
            await db.SaveChangesAsync(ct);
        }
        catch (DbUpdateException)
        {
            db.ChangeTracker.Clear();
            return AdminResult<Client>.Refused($"A client with id '{id}' already exists.");
        }

        return AdminResult<Client>.Ok(client);
    }

    /// <summary>Full replace of every editable member: omitted ones revert to defaults. Secrets are left alone.</summary>
    public async Task<AdminResult<Client>> ReplaceAsync(string id, ClientRequest request, CancellationToken ct)
    {
        var v = new AdminValidation();
        if (request.Id is not null && request.Id.Trim() != id)
            v.Add("id", "id in the body must match the route.");
        var durations = Validate(v, request);
        if (v.HasErrors)
            return AdminResult<Client>.Invalid(v);

        var client = await db.Clients.FirstOrDefaultAsync(c => c.Id == id, ct);
        if (client is null)
            return AdminResult<Client>.NotFound();
        if (client.SeedManaged)
            return SeedOwned<Client>(client);

        Apply(client, request, durations);
        await db.SaveChangesAsync(ct);
        return AdminResult<Client>.Ok(client);
    }

    public async Task<AdminResult<bool>> DeleteAsync(string id, CancellationToken ct)
    {
        var client = await db.Clients.FirstOrDefaultAsync(c => c.Id == id, ct);
        if (client is null)
            return AdminResult<bool>.NotFound();
        if (client.SeedManaged)
            return SeedOwned<bool>(client);

        db.Grants.RemoveRange(await db.Grants.Where(g => g.ClientId == id).ToListAsync(ct));
        db.UserClaims.RemoveRange(await db.UserClaims.Where(c => c.ClientId == id).ToListAsync(ct));
        db.Clients.Remove(client);
        await db.SaveChangesAsync(ct);
        return AdminResult<bool>.Ok(true);
    }

    /// <summary>Generates a secret; the plaintext is in the result and nowhere else — only its sha256 is stored.</summary>
    public async Task<AdminResult<SecretCreatedResponse>> CreateSecretAsync(string id, CreateSecretRequest? request, CancellationToken ct)
    {
        var v = new AdminValidation();
        if (request?.ExpiresAt is { } expiresAt && expiresAt <= time.GetUtcNow())
            v.Add("expiresAt", "expiresAt must be in the future.");
        v.RequireMaxLength("description", request?.Description, MaxNameLength);
        if (v.HasErrors)
            return AdminResult<SecretCreatedResponse>.Invalid(v);

        var client = await db.Clients.FirstOrDefaultAsync(c => c.Id == id, ct);
        if (client is null)
            return AdminResult<SecretCreatedResponse>.NotFound();
        if (client.SeedManaged)
            return SeedOwned<SecretCreatedResponse>(client);

        var plaintext = StringHashing.RandomHandle(SecretBytes);
        client.Secrets =
        [
            .. client.Secrets,
            new ClientSecret
            {
                Kind = SecretKind.Sha256,
                Value = plaintext.Sha256Hex(),
                Description = string.IsNullOrWhiteSpace(request?.Description) ? null : request.Description.Trim(),
                ExpiresAt = request?.ExpiresAt,
            },
        ];
        await db.SaveChangesAsync(ct);

        return AdminResult<SecretCreatedResponse>.Ok(new SecretCreatedResponse(client.Secrets.Count - 1, plaintext));
    }

    public async Task<AdminResult<bool>> DeleteSecretAsync(string id, int index, CancellationToken ct)
    {
        var client = await db.Clients.FirstOrDefaultAsync(c => c.Id == id, ct);
        if (client is null || index < 0 || index >= client.Secrets.Count)
            return AdminResult<bool>.NotFound();
        if (client.SeedManaged)
            return SeedOwned<bool>(client);

        client.Secrets = [.. client.Secrets.Where((_, i) => i != index)];
        await db.SaveChangesAsync(ct);
        return AdminResult<bool>.Ok(true);
    }

    public static ClientDto ToDto(Client c) => new(
        c.Id,
        c.Name,
        c.Enabled,
        c.Secrets.Select((s, i) => new ClientSecretDto(i, s.Description, s.ExpiresAt)).ToList(),
        c.RedirectUris,
        c.PostLogoutRedirectUris,
        c.AllowedGrants,
        c.AllowedScopes,
        c.RequirePkce,
        c.SkipConsent,
        c.IdTokenScopes,
        c.SeedManaged,
        new ClientDurationsDto(
            c.Durations.Code,
            c.Durations.AccessToken,
            c.Durations.IdToken,
            c.Durations.RefreshAbsolute,
            c.Durations.RefreshSliding,
            c.Durations.Consent),
        c.FrontchannelLogoutUri,
        c.BackchannelLogoutUri);

    /// <summary>
    /// The seed re-applies a client's whole definition on every start, so an edit here would be silently undone at
    /// the next restart. Refused instead, saying where the change belongs.
    /// </summary>
    private static AdminResult<T> SeedOwned<T>(Client client) => AdminResult<T>.Refused(
        $"Client '{client.Id}' is declared in the seed configuration, which owns it. Change it there and " +
        "redeploy; to manage it here instead, remove it from the seed.", SeedOwnedTitle);

    /// <summary>Validates everything except Id and returns the normalized durations (null members = keep defaults).</summary>
    private static ClientDurations Validate(AdminValidation v, ClientRequest request)
    {
        v.RequireMaxLength("name", request.Name, MaxNameLength);
        v.RequireAbsoluteUris("redirectUris", request.RedirectUris);
        v.RequireAbsoluteUris("postLogoutRedirectUris", request.PostLogoutRedirectUris);
        v.RequireOptionalHttpUri("frontchannelLogoutUri", request.FrontchannelLogoutUri);
        v.RequireOptionalHttpUri("backchannelLogoutUri", request.BackchannelLogoutUri);
        v.RequireMaxLength("frontchannelLogoutUri", request.FrontchannelLogoutUri, MaxUriLength);
        v.RequireMaxLength("backchannelLogoutUri", request.BackchannelLogoutUri, MaxUriLength);

        var defaults = new ClientDurations();
        var d = request.Durations;
        return new ClientDurations
        {
            Code = v.RequireDuration("durations.code", d?.Code) ?? defaults.Code,
            AccessToken = v.RequireDuration("durations.accessToken", d?.AccessToken) ?? defaults.AccessToken,
            IdToken = v.RequireDuration("durations.idToken", d?.IdToken) ?? defaults.IdToken,
            RefreshAbsolute = v.RequireDuration("durations.refreshAbsolute", d?.RefreshAbsolute) ?? defaults.RefreshAbsolute,
            RefreshSliding = v.RequireDuration("durations.refreshSliding", d?.RefreshSliding) ?? defaults.RefreshSliding,
            Consent = v.RequireDuration("durations.consent", d?.Consent) ?? defaults.Consent,
        };
    }

    private static void Apply(Client client, ClientRequest request, ClientDurations durations)
    {
        var defaults = new Client { Id = client.Id };
        client.Name = request.Name?.Trim() ?? defaults.Name;
        client.Enabled = request.Enabled ?? defaults.Enabled;
        client.RedirectUris = [.. (request.RedirectUris ?? []).Select(u => u.Trim()).Distinct(StringComparer.Ordinal)];
        client.PostLogoutRedirectUris = [.. (request.PostLogoutRedirectUris ?? []).Select(u => u.Trim()).Distinct(StringComparer.Ordinal)];
        client.FrontchannelLogoutUri = NullIfBlank(request.FrontchannelLogoutUri);
        client.BackchannelLogoutUri = NullIfBlank(request.BackchannelLogoutUri);
        client.AllowedGrants = request.AllowedGrants is null ? defaults.AllowedGrants : ScopeTokens.Join(request.AllowedGrants.Tokens());
        client.AllowedScopes = request.AllowedScopes is null ? defaults.AllowedScopes : ScopeTokens.Join(request.AllowedScopes.Tokens());
        client.RequirePkce = request.RequirePkce ?? defaults.RequirePkce;
        client.SkipConsent = request.SkipConsent ?? defaults.SkipConsent;
        client.IdTokenScopes = request.IdTokenScopes is null ? defaults.IdTokenScopes : ScopeTokens.Join(request.IdTokenScopes.Tokens());
        client.Durations = durations;
    }

    private static string? NullIfBlank(string? value) => string.IsNullOrWhiteSpace(value) ? null : value.Trim();
}
