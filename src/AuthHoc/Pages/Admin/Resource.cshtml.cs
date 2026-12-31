using AuthHoc.Admin;
using AuthHoc.Domain;
using AuthHoc.Pages.Shared;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;

namespace AuthHoc.Pages.Admin;

/// <summary>
/// Create a resource (<c>/Admin/Resource</c>) or edit one (<c>/Admin/Resource/{id}</c>): its name and its scopes, each
/// with the claims it releases. Through <see cref="AdminResources"/>, as the Admin API; seed-managed is read-only.
/// </summary>
public class AdminResourceModel(AdminResources resources, ILogger<AdminResourceModel> logger) : PageModel
{
    /// <summary>Empty scope rows offered below the existing ones; rows left empty are ignored.</summary>
    public const int BlankRows = 3;

    [BindProperty(SupportsGet = true)]
    public string? Id { get; set; }

    [BindProperty]
    public ResourceForm Form { get; set; } = new();

    [TempData]
    public string? Message { get; set; }

    public bool IsNew => string.IsNullOrEmpty(Id);
    public Resource? Existing { get; private set; }
    public bool ReadOnly => Existing?.SeedManaged == true;

    public async Task<IActionResult> OnGetAsync(CancellationToken ct)
    {
        if (!await LoadAsync(ct))
            return NotFound();

        if (Existing is not null)
            Form = ResourceForm.From(Existing);
        Form.PadScopes(ReadOnly ? 0 : BlankRows);
        return Page();
    }

    public async Task<IActionResult> OnPostSaveAsync(CancellationToken ct)
    {
        if (!await LoadAsync(ct))
            return NotFound();

        if (ModelState.IsValid)
        {
            var request = Form.ToRequest();
            var result = IsNew
                ? await resources.CreateAsync(request, ct)
                : await resources.ReplaceAsync(Id!, request with { Id = null }, ct);

            if (result.Succeeded)
            {
                logger.LogInformation("Admin {Admin} {Action} resource {ResourceId}", User.UserId(), IsNew ? "created" : "updated", result.Value!.Id);
                Message = IsNew ? "Resource created." : "Resource saved.";
                return RedirectToPage(new { id = result.Value!.Id });
            }

            // Errors name scopes by their place among the non-empty rows, which is not their place on the form.
            foreach (var (field, messages) in result.Errors ?? new Dictionary<string, string[]>())
                foreach (var message in messages)
                    ModelState.AddModelError(string.Empty, field.StartsWith("scopes[") ? $"Scope {Ordinal(field)}: {message}" : message);
            if (result.Conflict is { } conflict)
                ModelState.AddModelError(string.Empty, conflict);
        }

        Form.PadScopes(BlankRows);
        return Page();
    }

    public async Task<IActionResult> OnPostDeleteAsync(CancellationToken ct)
    {
        if (!await LoadAsync(ct) || IsNew)
            return NotFound();

        var result = await resources.DeleteAsync(Id!, ct);
        if (!result.Succeeded)
        {
            AdminForm.AddErrors(ModelState, result);
            Form = ResourceForm.From(Existing!);
            return Page();
        }

        logger.LogInformation("Admin {Admin} deleted resource {ResourceId}", User.UserId(), Id);
        TempData[nameof(AdminResourcesModel.Message)] = $"Deleted resource {Id}.";
        return RedirectToPage("/Admin/Resources");
    }

    private static string Ordinal(string field) =>
        int.TryParse(field["scopes[".Length..field.IndexOf(']')], out var i) ? (i + 1).ToString() : "?";

    private async Task<bool> LoadAsync(CancellationToken ct)
    {
        if (IsNew)
            return true;

        Existing = await resources.FindAsync(Id!, ct);
        return Existing is not null;
    }
}

public sealed class ResourceForm
{
    public string? Id { get; set; }
    public string? Name { get; set; }
    public List<ScopeRow> Scopes { get; set; } = [];

    public static ResourceForm From(Resource r) => new()
    {
        Id = r.Id,
        Name = r.Name,
        Scopes = [.. r.Scopes.Select(s => new ScopeRow { Name = s.Name, Description = s.Description, ClaimTypes = s.ClaimTypes })],
    };

    public void PadScopes(int blanks)
    {
        Scopes = [.. Scopes.Where(s => !s.IsEmpty)];
        for (var i = 0; i < blanks; i++)
            Scopes.Add(new ScopeRow());
    }

    public ResourceRequest ToRequest() => new(
        Id,
        Name,
        [.. Scopes.Where(s => !s.IsEmpty).Select(s => new ScopeDto(s.Name, s.Description, s.ClaimTypes))]);
}

public sealed class ScopeRow
{
    public string? Name { get; set; }
    public string? Description { get; set; }
    public string? ClaimTypes { get; set; }

    public bool IsEmpty => string.IsNullOrWhiteSpace(Name) && string.IsNullOrWhiteSpace(Description) && string.IsNullOrWhiteSpace(ClaimTypes);
}
