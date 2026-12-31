using AuthHoc.Data;
using AuthHoc.Domain;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.EntityFrameworkCore;

namespace AuthHoc.Pages.Admin;

public class AdminResourcesModel(AuthHocDbContext db) : PageModel
{
    public IReadOnlyList<Resource> Resources { get; private set; } = [];

    /// <summary>Confirmation carried across a redirect here, such as after deleting a resource.</summary>
    [Microsoft.AspNetCore.Mvc.TempData]
    public string? Message { get; set; }

    public async Task OnGetAsync(CancellationToken ct) =>
        Resources = await db.Resources.AsNoTracking().OrderBy(r => r.Id).ToListAsync(ct);
}
