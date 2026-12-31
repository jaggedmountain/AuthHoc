using System.ComponentModel.DataAnnotations;
using AuthHoc.Admin;
using AuthHoc.Data;
using AuthHoc.Domain;
using AuthHoc.Oidc.Discovery;
using AuthHoc.Oidc.Extensions;
using AuthHoc.Pages.Shared;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.EntityFrameworkCore;

namespace AuthHoc.Pages.Admin;

/// <summary>
/// Create a client (<c>/Admin/Client</c>) or edit one (<c>/Admin/Client/{id}</c>): its settings, its secrets, deletion.
/// Every change goes through <see cref="AdminClients"/>, as the Admin API's do; a seed-managed client is shown read-only.
/// </summary>
public class AdminClientModel(AdminClients clients, AuthHocDbContext db, TimeProvider time, ILogger<AdminClientModel> logger) : PageModel
{
    [BindProperty(SupportsGet = true)]
    public string? Id { get; set; }

    [BindProperty]
    public ClientForm Form { get; set; } = ClientForm.From(new Client { Id = string.Empty });

    [BindProperty]
    [StringLength(AdminClients.MaxNameLength)]
    public string? SecretDescription { get; set; }

    /// <summary>Empty never expires.</summary>
    [BindProperty]
    [Range(1, 3650, ErrorMessage = "Between 1 and 3650 days, or empty for none.")]
    public int? SecretExpiresInDays { get; set; }

    [TempData]
    public string? Message { get; set; }

    public bool IsNew => string.IsNullOrEmpty(Id);
    public Client? Existing { get; private set; }
    public bool ReadOnly => Existing?.SeedManaged == true;
    public DateTimeOffset Now => time.GetUtcNow();

    /// <summary>Scopes a client can be allowed: the standard ones and every resource's.</summary>
    public IReadOnlyList<string> KnownScopes { get; private set; } = [];

    /// <summary>Set only on the response to CreateSecret: the plaintext, shown once.</summary>
    public SecretCreatedResponse? IssuedSecret { get; private set; }

    public async Task<IActionResult> OnGetAsync(CancellationToken ct)
    {
        if (!await LoadAsync(ct))
            return NotFound();

        if (Existing is not null)
            Form = ClientForm.From(Existing);
        return Page();
    }

    public async Task<IActionResult> OnPostSaveAsync(CancellationToken ct)
    {
        if (!await LoadAsync(ct))
            return NotFound();

        if (ModelState.IsValid)
        {
            var result = IsNew
                ? await clients.CreateAsync(Form.ToRequest(), ct)
                : await clients.ReplaceAsync(Id!, Form.ToRequest() with { Id = null }, ct);

            if (result.Succeeded)
            {
                logger.LogInformation("Admin {Admin} {Action} client {ClientId}", User.UserId(), IsNew ? "created" : "updated", result.Value!.Id);
                Message = IsNew ? "Client created. Generate a secret below if it is confidential." : "Client saved.";
                return RedirectToPage(new { id = result.Value!.Id });
            }
            AdminForm.AddErrors(ModelState, result, nameof(Form));
        }

        return Page();
    }

    public async Task<IActionResult> OnPostCreateSecretAsync(CancellationToken ct)
    {
        if (!await LoadAsync(ct) || IsNew)
            return NotFound();

        if (ModelState.IsValid)
        {
            var expires = SecretExpiresInDays is { } days ? time.GetUtcNow().AddDays(days) : (DateTimeOffset?)null;
            var result = await clients.CreateSecretAsync(Id!, new CreateSecretRequest(SecretDescription, expires), ct);
            if (result.Succeeded)
            {
                IssuedSecret = result.Value;
                logger.LogInformation("Admin {Admin} generated secret {Index} for client {ClientId}", User.UserId(), result.Value!.Index, Id);
                await LoadAsync(ct);
                SecretDescription = null;
            }
            else
            {
                AdminForm.AddErrors(ModelState, result);
            }
        }

        Form = ClientForm.From(Existing!);
        return Page();
    }

    public async Task<IActionResult> OnPostDeleteSecretAsync(int index, CancellationToken ct)
    {
        if (!await LoadAsync(ct) || IsNew)
            return NotFound();

        var result = await clients.DeleteSecretAsync(Id!, index, ct);
        Message = result.Succeeded ? "Secret deleted." : result.Conflict ?? "That secret was already gone.";
        if (result.Succeeded)
            logger.LogInformation("Admin {Admin} deleted secret {Index} of client {ClientId}", User.UserId(), index, Id);
        return RedirectToPage(new { id = Id });
    }

    public async Task<IActionResult> OnPostDeleteAsync(CancellationToken ct)
    {
        if (!await LoadAsync(ct) || IsNew)
            return NotFound();

        var result = await clients.DeleteAsync(Id!, ct);
        if (!result.Succeeded)
        {
            AdminForm.AddErrors(ModelState, result);
            Form = ClientForm.From(Existing!);
            return Page();
        }

        logger.LogInformation("Admin {Admin} deleted client {ClientId}", User.UserId(), Id);
        TempData[nameof(AdminClientsModel.Message)] = $"Deleted client {Id}.";
        return RedirectToPage("/Admin/Clients");
    }

    private async Task<bool> LoadAsync(CancellationToken ct)
    {
        var resources = await db.Resources.AsNoTracking().ToListAsync(ct);
        KnownScopes = [.. DiscoveryDocumentBuilder.StandardScopes
            .Concat(resources.SelectMany(r => r.Scopes).Select(s => s.Name))
            .Distinct(StringComparer.Ordinal)];

        if (IsNew)
            return true;

        Existing = await clients.FindAsync(Id!, ct);
        return Existing is not null;
    }
}

/// <summary>The client form, bound flat; URI lists are one per line, scope lists space-separated as stored.</summary>
public sealed class ClientForm
{
    public string? Id { get; set; }
    public string? Name { get; set; }
    public bool Enabled { get; set; }
    public string? RedirectUris { get; set; }
    public string? PostLogoutRedirectUris { get; set; }
    public string? FrontchannelLogoutUri { get; set; }
    public string? BackchannelLogoutUri { get; set; }
    public List<string> AllowedGrants { get; set; } = [];
    public string? AllowedScopes { get; set; }
    public string? IdTokenScopes { get; set; }
    public bool RequirePkce { get; set; }
    public bool SkipConsent { get; set; }
    public DurationsForm Durations { get; set; } = new();

    public static ClientForm From(Client c) => new()
    {
        Id = c.Id,
        Name = c.Name,
        Enabled = c.Enabled,
        RedirectUris = string.Join('\n', c.RedirectUris),
        PostLogoutRedirectUris = string.Join('\n', c.PostLogoutRedirectUris),
        FrontchannelLogoutUri = c.FrontchannelLogoutUri,
        BackchannelLogoutUri = c.BackchannelLogoutUri,
        AllowedGrants = [.. c.AllowedGrants.Tokens()],
        AllowedScopes = c.AllowedScopes,
        IdTokenScopes = c.IdTokenScopes,
        RequirePkce = c.RequirePkce,
        SkipConsent = c.SkipConsent,
        Durations = new DurationsForm
        {
            Code = c.Durations.Code,
            AccessToken = c.Durations.AccessToken,
            IdToken = c.Durations.IdToken,
            RefreshAbsolute = c.Durations.RefreshAbsolute,
            RefreshSliding = c.Durations.RefreshSliding,
            Consent = c.Durations.Consent,
        },
    };

    public ClientRequest ToRequest() => new(
        Id,
        Name ?? string.Empty,
        Enabled,
        Lines(RedirectUris),
        Lines(PostLogoutRedirectUris),
        string.Join(' ', AllowedGrants),
        AllowedScopes ?? string.Empty,
        RequirePkce,
        SkipConsent,
        new ClientDurationsDto(Durations.Code, Durations.AccessToken, Durations.IdToken,
            Durations.RefreshAbsolute, Durations.RefreshSliding, Durations.Consent),
        IdTokenScopes ?? string.Empty,
        FrontchannelLogoutUri,
        BackchannelLogoutUri);

    private static List<string> Lines(string? text) =>
        [.. (text ?? string.Empty).Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)];
}

/// <summary>Each empty one falls back to the default, as an omitted one does in the Admin API.</summary>
public sealed class DurationsForm
{
    public string? Code { get; set; }
    public string? AccessToken { get; set; }
    public string? IdToken { get; set; }
    public string? RefreshAbsolute { get; set; }
    public string? RefreshSliding { get; set; }
    public string? Consent { get; set; }
}
