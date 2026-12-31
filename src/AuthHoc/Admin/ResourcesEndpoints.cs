namespace AuthHoc.Admin;

/// <summary>/api/admin/resources — CRUD over API resources and their scopes. The rules live in <see cref="AdminResources"/>.</summary>
public static class ResourcesEndpoints
{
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

    private static async Task<IResult> List(AdminResources resources, CancellationToken ct) =>
        TypedResults.Ok((await resources.ListAsync(ct)).Select(AdminResources.ToDto).ToList());

    private static async Task<IResult> Get(string id, AdminResources resources, CancellationToken ct) =>
        await resources.FindAsync(id, ct) is { } resource ? TypedResults.Ok(AdminResources.ToDto(resource)) : TypedResults.NotFound();

    private static async Task<IResult> Create(ResourceRequest request, AdminResources resources, HttpContext http, CancellationToken ct) =>
        (await resources.CreateAsync(request, ct)).Respond(resource =>
            TypedResults.Created($"{http.Request.PathBase}/api/admin/resources/{resource.Id}", AdminResources.ToDto(resource)));

    private static async Task<IResult> Replace(string id, ResourceRequest request, AdminResources resources, CancellationToken ct) =>
        (await resources.ReplaceAsync(id, request, ct)).Respond(resource => TypedResults.Ok(AdminResources.ToDto(resource)));

    private static async Task<IResult> Delete(string id, AdminResources resources, CancellationToken ct) =>
        (await resources.DeleteAsync(id, ct)).Respond(_ => TypedResults.NoContent());
}
