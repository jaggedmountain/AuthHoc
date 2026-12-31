using AuthHoc.Data;
using AuthHoc.Domain;
using AuthHoc.Oidc.Extensions;
using Microsoft.EntityFrameworkCore;

namespace AuthHoc.Admin;

/// <summary>/api/admin/resources — CRUD over API resources and their scopes.</summary>
public static class ResourcesEndpoints
{
    private const int MaxIdLength = 128;
    private const int MaxNameLength = 256;

    public static RouteGroupBuilder Map(RouteGroupBuilder admin)
    {
        var resources = admin.MapGroup("/resources").WithTags("Admin: Resources");
        resources.MapGet("", List).WithName("AdminListResources");
        resources.MapGet("/{id}", Get).WithName("AdminGetResource");
        resources.MapPost("", Create).WithName("AdminCreateResource");
        resources.MapPut("/{id}", Replace).WithName("AdminReplaceResource");
        resources.MapDelete("/{id}", Delete).WithName("AdminDeleteResource");
        return resources;
    }

    private static async Task<IResult> List(AuthHocDbContext db, CancellationToken ct)
    {
        var resources = await db.Resources.AsNoTracking().OrderBy(r => r.Id).ToListAsync(ct);
        return TypedResults.Ok(resources.Select(ToDto).ToList());
    }

    private static async Task<IResult> Get(string id, AuthHocDbContext db, CancellationToken ct)
    {
        var resource = await db.Resources.AsNoTracking().FirstOrDefaultAsync(r => r.Id == id, ct);
        return resource is null ? TypedResults.NotFound() : TypedResults.Ok(ToDto(resource));
    }

    private static async Task<IResult> Create(ResourceRequest request, AuthHocDbContext db, HttpContext http, CancellationToken ct)
    {
        var v = new AdminValidation();
        var id = v.RequireUrlSafeId("id", request.Id, MaxIdLength);
        var scopes = ValidateScopes(v, request);
        if (v.HasErrors)
            return v.ToProblem();

        if (await db.Resources.AnyAsync(r => r.Id == id, ct))
            return Conflict($"A resource with id '{id}' already exists.");

        var resource = new Resource { Id = id! };
        Apply(resource, request, scopes);
        db.Resources.Add(resource);
        try
        {
            await db.SaveChangesAsync(ct);
        }
        catch (DbUpdateException)
        {
            return Conflict($"A resource with id '{id}' already exists.");
        }

        return TypedResults.Created($"{http.Request.PathBase}/api/admin/resources/{resource.Id}", ToDto(resource));
    }

    private static async Task<IResult> Replace(string id, ResourceRequest request, AuthHocDbContext db, CancellationToken ct)
    {
        var v = new AdminValidation();
        if (request.Id is not null && request.Id.Trim() != id)
            v.Add("id", "id in the body must match the route.");
        var scopes = ValidateScopes(v, request);
        if (v.HasErrors)
            return v.ToProblem();

        var resource = await db.Resources.FirstOrDefaultAsync(r => r.Id == id, ct);
        if (resource is null)
            return TypedResults.NotFound();
        if (resource.SeedManaged)
            return SeedOwned(resource);

        Apply(resource, request, scopes);
        await db.SaveChangesAsync(ct);
        return TypedResults.Ok(ToDto(resource));
    }

    private static async Task<IResult> Delete(string id, AuthHocDbContext db, CancellationToken ct)
    {
        var resource = await db.Resources.FirstOrDefaultAsync(r => r.Id == id, ct);
        if (resource is null)
            return TypedResults.NotFound();
        if (resource.SeedManaged)
            return SeedOwned(resource);

        db.Resources.Remove(resource);
        await db.SaveChangesAsync(ct);
        return TypedResults.NoContent();
    }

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

    /// <summary>
    /// The seed re-applies a resource's whole definition on every start, so an edit here would be silently undone at
    /// the next restart. Refused instead, saying where the change belongs.
    /// </summary>
    private static IResult SeedOwned(Resource resource) =>
        TypedResults.Problem(
            statusCode: StatusCodes.Status409Conflict,
            title: "Managed by the seed",
            detail: $"Resource '{resource.Id}' is declared in the seed configuration, which owns it. Change it there " +
                    "and redeploy; to manage it here instead, remove it from the seed.");

    private static ResourceDto ToDto(Resource r) => new(
        r.Id,
        r.Name,
        r.SeedManaged,
        r.Scopes.Select(s => new ScopeDto(s.Name, s.Description, s.ClaimTypes)).ToList());

    private static IResult Conflict(string detail) =>
        TypedResults.Problem(statusCode: StatusCodes.Status409Conflict, title: "Conflict", detail: detail);
}
