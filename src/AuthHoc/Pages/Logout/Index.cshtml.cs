using AuthHoc.Domain;
using AuthHoc.Abstractions;
using AuthHoc.Oidc;
using AuthHoc.Oidc.Extensions;
using AuthHoc.Oidc.Session;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;

namespace AuthHoc.Pages.Logout;

/// <summary>
/// GET asks for confirmation; POST clears the session cookie and lands on the start page. No caller-supplied redirect.
/// Clients in the session that registered front-channel logout are loaded on the way (see <see cref="FrontchannelLogoutPage"/>).
/// </summary>
public class LogoutModel(ClientLogout logout, OidcOptions oidc) : PageModel
{
    public bool SignedIn => User.Identity?.IsAuthenticated == true;

    public void OnGet() { }

    public async Task<IActionResult> OnPostAsync(CancellationToken ct)
    {
        var frontchannel = await logout.FrontchannelUrisAsync(
            User.FindFirst(Constants.ClaimTypes.SessionId)?.Value, RequestIssuer.From(Request, oidc), ct);

        await HttpContext.SignOutAsync(AuthHocSchemes.Cookie);

        if (frontchannel.Count > 0)
            return new FrontchannelResult(FrontchannelLogoutPage.Result(frontchannel, Url.Page("/Index")!));

        return RedirectToPage("/Index");
    }

    /// <summary>Runs a minimal-API result from a page handler.</summary>
    private sealed class FrontchannelResult(IResult inner) : IActionResult
    {
        public Task ExecuteResultAsync(ActionContext context) => inner.ExecuteAsync(context.HttpContext);
    }
}
