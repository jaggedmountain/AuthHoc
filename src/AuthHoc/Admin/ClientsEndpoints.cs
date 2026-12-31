using AuthHoc.Data;
using AuthHoc.Domain;
using AuthHoc.Oidc.Extensions;
using Microsoft.EntityFrameworkCore;

namespace AuthHoc.Admin;

/// <summary>
/// /api/admin/clients — CRUD plus the secrets sub-resource. Secrets are stored as sha256 only; the plaintext
/// is returned exactly once from <c>POST /clients/{id}/secrets</c>.
/// </summary>
public static class ClientsEndpoints
{
    private const int MaxIdLength = 128;
    private const int MaxNameLength = 256;
    private const int SecretBytes = 32;

    public static RouteGroupBuilder Map(RouteGroupBuilder admin)
    {
        var clients = admin.MapGroup("/clients").WithTags("Admin: Clients");
        clients.MapGet("", List).WithName("AdminListClients");
        clients.MapGet("/{id}", Get).WithName("AdminGetClient");
        clients.MapPost("", Create).WithName("AdminCreateClient");
        clients.MapPut("/{id}", Replace).WithName("AdminReplaceClient");
        clients.MapDelete("/{id}", Delete).WithName("AdminDeleteClient");
        clients.MapPost("/{id}/secrets", CreateSecret).WithName("AdminCreateClientSecret");
        clients.MapDelete("/{id}/secrets/{index:int}", DeleteSecret).WithName("AdminDeleteClientSecret");
        return clients;
    }

    private static async Task<IResult> List(AuthHocDbContext db, CancellationToken ct)
    {
        var clients = await db.Clients.AsNoTracking().OrderBy(c => c.Id).ToListAsync(ct);
        return TypedResults.Ok(clients.Select(ToDto).ToList());
    }

    private static async Task<IResult> Get(string id, AuthHocDbContext db, CancellationToken ct)
    {
        var client = await db.Clients.AsNoTracking().FirstOrDefaultAsync(c => c.Id == id, ct);
        return client is null ? TypedResults.NotFound() : TypedResults.Ok(ToDto(client));
    }

    private static async Task<IResult> Create(ClientRequest request, AuthHocDbContext db, HttpContext http, CancellationToken ct)
    {
        var v = new AdminValidation();
        var id = v.RequireUrlSafeId("id", request.Id, MaxIdLength);
        if (id == Constants.AuthHocClientId)
            v.Add("id", $"'{Constants.AuthHocClientId}' is reserved.");
        var durations = Validate(v, request);
        if (v.HasErrors)
            return v.ToProblem();

        if (await db.Clients.AnyAsync(c => c.Id == id, ct))
            return Conflict($"A client with id '{id}' already exists.");

        var client = new Client { Id = id! };
        Apply(client, request, durations);
        db.Clients.Add(client);
        try
        {
            await db.SaveChangesAsync(ct);
        }
        catch (DbUpdateException)
        {
            return Conflict($"A client with id '{id}' already exists.");
        }

        return TypedResults.Created($"{http.Request.PathBase}/api/admin/clients/{client.Id}", ToDto(client));
    }

    private static async Task<IResult> Replace(string id, ClientRequest request, AuthHocDbContext db, CancellationToken ct)
    {
        var v = new AdminValidation();
        if (request.Id is not null && request.Id.Trim() != id)
            v.Add("id", "id in the body must match the route.");
        var durations = Validate(v, request);
        if (v.HasErrors)
            return v.ToProblem();

        var client = await db.Clients.FirstOrDefaultAsync(c => c.Id == id, ct);
        if (client is null)
            return TypedResults.NotFound();
        if (client.SeedManaged)
            return SeedOwned(client);

        Apply(client, request, durations);
        await db.SaveChangesAsync(ct);
        return TypedResults.Ok(ToDto(client));
    }

    private static async Task<IResult> Delete(string id, AuthHocDbContext db, CancellationToken ct)
    {
        var client = await db.Clients.FirstOrDefaultAsync(c => c.Id == id, ct);
        if (client is null)
            return TypedResults.NotFound();
        if (client.SeedManaged)
            return SeedOwned(client);

        db.Grants.RemoveRange(await db.Grants.Where(g => g.ClientId == id).ToListAsync(ct));
        db.UserClaims.RemoveRange(await db.UserClaims.Where(c => c.ClientId == id).ToListAsync(ct));
        db.Clients.Remove(client);
        await db.SaveChangesAsync(ct);

        return TypedResults.NoContent();
    }

    private static async Task<IResult> CreateSecret(
        string id,
        CreateSecretRequest? request,
        AuthHocDbContext db,
        TimeProvider time,
        HttpContext http,
        CancellationToken ct)
    {
        if (request?.ExpiresAt is { } expiresAt && expiresAt <= time.GetUtcNow())
            return new AdminValidation().Add("expiresAt", "expiresAt must be in the future.").ToProblem();

        var client = await db.Clients.FirstOrDefaultAsync(c => c.Id == id, ct);
        if (client is null)
            return TypedResults.NotFound();
        if (client.SeedManaged)
            return SeedOwned(client);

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

        var index = client.Secrets.Count - 1;
        return TypedResults.Created($"{http.Request.PathBase}/api/admin/clients/{id}/secrets/{index}", new SecretCreatedResponse(index, plaintext));
    }

    private static async Task<IResult> DeleteSecret(string id, int index, AuthHocDbContext db, CancellationToken ct)
    {
        var client = await db.Clients.FirstOrDefaultAsync(c => c.Id == id, ct);
        if (client is null || index < 0 || index >= client.Secrets.Count)
            return TypedResults.NotFound();
        if (client.SeedManaged)
            return SeedOwned(client);

        client.Secrets = [.. client.Secrets.Where((_, i) => i != index)];
        await db.SaveChangesAsync(ct);

        return TypedResults.NoContent();
    }

    /// <summary>
    /// The seed re-applies a client's whole definition on every start, so an edit here would be silently undone at
    /// the next restart. Refused instead, saying where the change belongs.
    /// </summary>
    private static IResult SeedOwned(Client client) =>
        TypedResults.Problem(
            statusCode: StatusCodes.Status409Conflict,
            title: "Managed by the seed",
            detail: $"Client '{client.Id}' is declared in the seed configuration, which owns it. Change it there and " +
                    "redeploy; to manage it here instead, remove it from the seed.");

    /// <summary>Validates everything except Id and returns the normalized durations (null members = keep defaults).</summary>
    private static ClientDurations Validate(AdminValidation v, ClientRequest request)
    {
        v.RequireMaxLength("name", request.Name, MaxNameLength);
        v.RequireAbsoluteUris("redirectUris", request.RedirectUris);
        v.RequireAbsoluteUris("postLogoutRedirectUris", request.PostLogoutRedirectUris);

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

    /// <summary>Full replace of every editable member; secrets are left alone.</summary>
    private static void Apply(Client client, ClientRequest request, ClientDurations durations)
    {
        var defaults = new Client { Id = client.Id };
        client.Name = request.Name?.Trim() ?? defaults.Name;
        client.Enabled = request.Enabled ?? defaults.Enabled;
        client.RedirectUris = [.. (request.RedirectUris ?? []).Select(u => u.Trim()).Distinct(StringComparer.Ordinal)];
        client.PostLogoutRedirectUris = [.. (request.PostLogoutRedirectUris ?? []).Select(u => u.Trim()).Distinct(StringComparer.Ordinal)];
        client.AllowedGrants = request.AllowedGrants is null ? defaults.AllowedGrants : ScopeTokens.Join(request.AllowedGrants.Tokens());
        client.AllowedScopes = request.AllowedScopes is null ? defaults.AllowedScopes : ScopeTokens.Join(request.AllowedScopes.Tokens());
        client.RequirePkce = request.RequirePkce ?? defaults.RequirePkce;
        client.SkipConsent = request.SkipConsent ?? defaults.SkipConsent;
        client.IdTokenScopes = request.IdTokenScopes is null ? defaults.IdTokenScopes : ScopeTokens.Join(request.IdTokenScopes.Tokens());
        client.Durations = durations;
    }

    private static ClientDto ToDto(Client c) => new(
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
            c.Durations.Consent));

    private static IResult Conflict(string detail) =>
        TypedResults.Problem(statusCode: StatusCodes.Status409Conflict, title: "Conflict", detail: detail);
}
