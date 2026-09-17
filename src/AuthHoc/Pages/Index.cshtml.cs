using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;

namespace AuthHoc.Pages;

/// <summary>Landing: signed-in users go straight to their account; everyone else gets the brand card and a Sign in button.</summary>
public class IndexModel : PageModel
{
    public IActionResult OnGet()
    {
        if (User.Identity?.IsAuthenticated == true)
            return RedirectToPage("/Account/Index");

        return Page();
    }
}
