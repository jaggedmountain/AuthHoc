namespace AuthHoc.Admin;

/// <summary>
/// /api/admin/clients — CRUD plus the secrets sub-resource. Secrets are stored as sha256 only; the plaintext
/// is returned exactly once from <c>POST /clients/{id}/secrets</c>. The rules live in <see cref="AdminClients"/>,
/// shared with the admin pages.
/// </summary>
public static class ClientsEndpoints
{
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

    private static async Task<IResult> List(AdminClients clients, CancellationToken ct) =>
        TypedResults.Ok((await clients.ListAsync(ct)).Select(AdminClients.ToDto).ToList());

    private static async Task<IResult> Get(string id, AdminClients clients, CancellationToken ct) =>
        await clients.FindAsync(id, ct) is { } client ? TypedResults.Ok(AdminClients.ToDto(client)) : TypedResults.NotFound();

    private static async Task<IResult> Create(ClientRequest request, AdminClients clients, HttpContext http, CancellationToken ct) =>
        (await clients.CreateAsync(request, ct)).Respond(client =>
            TypedResults.Created($"{http.Request.PathBase}/api/admin/clients/{client.Id}", AdminClients.ToDto(client)));

    private static async Task<IResult> Replace(string id, ClientRequest request, AdminClients clients, CancellationToken ct) =>
        (await clients.ReplaceAsync(id, request, ct)).Respond(client => TypedResults.Ok(AdminClients.ToDto(client)));

    private static async Task<IResult> Delete(string id, AdminClients clients, CancellationToken ct) =>
        (await clients.DeleteAsync(id, ct)).Respond(_ => TypedResults.NoContent());

    private static async Task<IResult> CreateSecret(
        string id, CreateSecretRequest? request, AdminClients clients, HttpContext http, CancellationToken ct) =>
        (await clients.CreateSecretAsync(id, request, ct)).Respond(created =>
            TypedResults.Created($"{http.Request.PathBase}/api/admin/clients/{id}/secrets/{created.Index}", created));

    private static async Task<IResult> DeleteSecret(string id, int index, AdminClients clients, CancellationToken ct) =>
        (await clients.DeleteSecretAsync(id, index, ct)).Respond(_ => TypedResults.NoContent());
}
