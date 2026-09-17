using AuthHoc.Abstractions;
using AuthHoc.Data;
using AuthHoc.Oidc.Extensions;
using AuthHoc.Pages.Shared;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.EntityFrameworkCore;

namespace AuthHoc.Pages.Consent;

/// <summary>
/// Authorize sends the user here as <c>/Consent?returnUrl=&amp;client_id=&amp;scope=</c>.
/// Allow records consent and returns to <c>returnUrl</c>; Deny returns there with <c>authhoc_consent=denied</c>
/// so Authorize can answer the client with <c>access_denied</c>.
/// </summary>
[Authorize]
public class ConsentModel(AuthHocDbContext db, IConsentStore consentStore) : PageModel
{
    public const string DeniedParameter = "authhoc_consent";
    public const string DeniedValue = "denied";

    [BindProperty(SupportsGet = true)]
    public string? ReturnUrl { get; set; }

    [BindProperty(SupportsGet = true, Name = "client_id")]
    public string? ClientId { get; set; }

    [BindProperty(SupportsGet = true)]
    public string? Scope { get; set; }

    public string ClientName { get; private set; } = string.Empty;
    public IReadOnlyList<ScopeDescription> Scopes { get; private set; } = [];

    public async Task<IActionResult> OnGetAsync(CancellationToken ct)
    {
        ReturnUrl = LocalReturnUrl.LocalOrNull(Url, ReturnUrl);
        Scope = NormalizedScope();

        if (string.IsNullOrWhiteSpace(ClientId))
            return RedirectToPage("/Error", new { error = "invalid_request", error_description = "client_id is required." });

        var client = await db.Clients.AsNoTracking().SingleOrDefaultAsync(c => c.Id == ClientId, ct);
        if (client is null || !client.Enabled)
            return RedirectToPage("/Error", new { error = "invalid_client" });

        ClientName = string.IsNullOrWhiteSpace(client.Name) ? client.Id : client.Name;

        var resources = await db.Resources.AsNoTracking().ToListAsync(ct);
        Scopes = ScopeDescriptions.Describe(Scope.Tokens(), resources);
        return Page();
    }

    public async Task<IActionResult> OnPostAllowAsync(CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(ClientId))
            return BadRequest();

        await consentStore.GrantConsentAsync(User.RequiredUserId(), ClientId, NormalizedScope(), ct);
        return LocalRedirect(LocalReturnUrl.LocalOr(Url, ReturnUrl));
    }

    public IActionResult OnPostDeny()
    {
        var target = LocalReturnUrl.LocalOrNull(Url, ReturnUrl);
        if (target is null)
            return LocalRedirect(LocalReturnUrl.DefaultAfterSignIn);

        return LocalRedirect(QueryHelpers.AddQueryString(target, DeniedParameter, DeniedValue));
    }

    private string NormalizedScope() => ScopeTokens.Join(Scope.Tokens());
}
