using Microsoft.AspNetCore.Mvc.RazorPages;

namespace AuthHoc.Pages;

/// <summary>Where a signed-in user lands on a page they may not see (cookie <c>AccessDeniedPath</c>).</summary>
public class AccessDeniedModel : PageModel
{
    public void OnGet() => Response.StatusCode = StatusCodes.Status403Forbidden;
}
