using AuthHoc.Data;
using AuthHoc.Domain;
using AuthHoc.Oidc.Extensions;
using Microsoft.EntityFrameworkCore;

namespace AuthHoc.Admin;

/// <summary>
/// Everything an administrator does to API resources and their scopes, shared by <c>/api/admin/resources</c> and the
/// admin pages. Seed-managed resources are refused, as clients are. Every method saves.
/// </summary>
public sealed class AdminResources(AuthHocDbContext db)
{
    public const int MaxIdLength = 128;
    public const int MaxNameLength = 256;

    public Task<List<Resource>> ListAsync(CancellationToken ct) =>
        db.Resources.AsNoTracking().OrderBy(r => r.Id).ToListAsync(ct);

    public Task<Resource?> FindAsync(string id, CancellationToken ct) =>
        db.Resources.AsNoTracking().FirstOrDefaultAsync(r => r.Id == id, ct);

    public async Task<AdminResult<Resource>> CreateAsync(ResourceRequest request, CancellationToken ct)
    {
        var v = new AdminValidation();
        var id = v.RequireUrlSafeId("id", request.Id, MaxIdLength);
        var scopes = ValidateScopes(v, request);
        if (v.HasErrors)
            return AdminResult<Resource>.Invalid(v);

        if (await db.Resources.AnyAsync(r => r.Id == id, ct))
            return AdminResult<Resource>.Refused($"A resource with id '{id}' already exists.");

        var resource = new Resource { Id = id! };
        Apply(resource, request, scopes);
        db.Resources.Add(resource);
        try
        {
            await db.SaveChangesAsync(ct);
        }
        catch (DbUpdateException)
        {
            db.ChangeTracker.Clear();
            return AdminResult<Resource>.Refused($"A resource with id '{id}' already exists.");
        }

        return AdminResult<Resource>.Ok(resource);
    }

    public async Task<AdminResult<Resource>> ReplaceAsync(string id, ResourceRequest request, CancellationToken ct)
    {
        var v = new AdminValidation();
        if (request.Id is not null && request.Id.Trim() != id)
            v.Add("id", "id in the body must match the route.");
        var scopes = ValidateScopes(v, request);
        if (v.HasErrors)
            return AdminResult<Resource>.Invalid(v);

        var resource = await db.Resources.FirstOrDefaultAsync(r => r.Id == id, ct);
        if (resource is null)
            return AdminResult<Resource>.NotFound();
        if (resource.SeedManaged)
            return SeedOwned<Resource>(resource);

        Apply(resource, request, scopes);
        await db.SaveChangesAsync(ct);
        return AdminResult<Resource>.Ok(resource);
    }

    public async Task<AdminResult<bool>> DeleteAsync(string id, CancellationToken ct)
    {
        var resource = await db.Resources.FirstOrDefaultAsync(r => r.Id == id, ct);
        if (resource is null)
            return AdminResult<bool>.NotFound();
        if (resource.SeedManaged)
            return SeedOwned<bool>(resource);

        db.Resources.Remove(resource);
        await db.SaveChangesAsync(ct);
        return AdminResult<bool>.Ok(true);
    }

    public static ResourceDto ToDto(Resource r) => new(
        r.Id,
        r.Name,
        r.SeedManaged,
        r.Scopes.Select(s => new ScopeDto(s.Name, s.Description, s.ClaimTypes)).ToList());

    /// <summary>
    /// The seed re-applies a resource's whole definition on every start, so an edit here would be silently undone at
    /// the next restart. Refused instead, saying where the change belongs.
    /// </summary>
    private static AdminResult<T> SeedOwned<T>(Resource resource) => AdminResult<T>.Refused(
        $"Resource '{resource.Id}' is declared in the seed configuration, which owns it. Change it there " +
        "and redeploy; to manage it here instead, remove it from the seed.", AdminClients.SeedOwnedTitle);

    private static List<Scope> ValidateScopes(AdminValidation v, ResourceRequest request)
    {
        v.RequireMaxLength("name", request.Name, MaxNameLength);

        var scopes = new List<Scope>();
        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (var (scope, i) in (request.Scopes ?? []).Select((s, i) => (s, i)))
        {
            var field = $"scopes[{i}].name";
            var name = scope.Name?.Trim();
            if (string.IsNullOrEmpty(name))
            {
                v.Add(field, "scope name is required.");
                continue;
            }
            if (name.Any(char.IsWhiteSpace))
                v.Add(field, "scope name must not contain whitespace.");
            if (!seen.Add(name))
                v.Add(field, $"scope '{name}' is listed more than once.");

            scopes.Add(new Scope
            {
                Name = name,
                Description = string.IsNullOrWhiteSpace(scope.Description) ? null : scope.Description.Trim(),
                ClaimTypes = ScopeTokens.Join(scope.ClaimTypes.Tokens()),
            });
        }
        return scopes;
    }

    private static void Apply(Resource resource, ResourceRequest request, List<Scope> scopes)
    {
        resource.Name = request.Name?.Trim() ?? string.Empty;
        resource.Scopes = scopes;
    }
}
