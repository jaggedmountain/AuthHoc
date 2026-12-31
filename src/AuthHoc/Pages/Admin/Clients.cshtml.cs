using AuthHoc.Data;
using AuthHoc.Domain;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.EntityFrameworkCore;

namespace AuthHoc.Pages.Admin;

public class AdminClientsModel(AuthHocDbContext db, TimeProvider time) : PageModel
{
    public IReadOnlyList<Client> Clients { get; private set; } = [];
    public DateTimeOffset Now { get; private set; }

    /// <summary>Confirmation carried across a redirect here, such as after deleting a client.</summary>
    [Microsoft.AspNetCore.Mvc.TempData]
    public string? Message { get; set; }

    public async Task OnGetAsync(CancellationToken ct)
    {
        Now = time.GetUtcNow();
        Clients = await db.Clients.AsNoTracking().OrderBy(c => c.Id).ToListAsync(ct);
    }
}
