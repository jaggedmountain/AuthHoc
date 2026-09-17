using AuthHoc.Abstractions;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;

namespace AuthHoc.Pages.Logout;

/// <summary>GET asks for confirmation; POST clears the session cookie and lands on the start page. No caller-supplied redirect.</summary>
public class LogoutModel : PageModel
{
    public bool SignedIn => User.Identity?.IsAuthenticated == true;

    public void OnGet() { }

    public async Task<IActionResult> OnPostAsync()
    {
        await HttpContext.SignOutAsync(AuthHocSchemes.Cookie);
        return RedirectToPage("/Index");
    }
}
