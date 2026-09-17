using Microsoft.AspNetCore.Mvc.RazorPages;

namespace AuthHoc.Pages.Login;

/// <summary>Shown when a valid certificate (or password) belongs to an account still awaiting administrator review.</summary>
public class LoginPendingModel : PageModel
{
    public void OnGet() { }
}
