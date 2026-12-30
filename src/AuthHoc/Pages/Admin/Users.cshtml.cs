using System.ComponentModel.DataAnnotations;
using AuthHoc.Admin;
using AuthHoc.Data;
using AuthHoc.Domain;
using AuthHoc.Pages.Shared;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.EntityFrameworkCore;

namespace AuthHoc.Pages.Admin;

/// <summary>
/// Browse and search accounts, and create one. An account created without a password can be sent a passkey setup
/// link straight away; the link is shown once, on the response to Create, as the Admin API does.
/// </summary>
public class AdminUsersModel(AuthHocDbContext db, AdminUsers users) : PageModel
{
    public const int PageSize = 50;

    [BindProperty(SupportsGet = true, Name = "q")]
    public string? Query { get; set; }

    [BindProperty(SupportsGet = true, Name = "status")]
    public UserStatus? StatusFilter { get; set; }

    [BindProperty(SupportsGet = true, Name = "skip")]
    public int Skip { get; set; }

    /// <summary>Confirmation carried across a redirect here, such as after deleting a user.</summary>
    [TempData]
    public string? Message { get; set; }

    [BindProperty]
    public CreateUserForm Create { get; set; } = new();

    public IReadOnlyList<User> Users { get; private set; } = [];
    public IReadOnlyDictionary<string, int> PasskeyCounts { get; private set; } = new Dictionary<string, int>();
    public int Total { get; private set; }
    public bool PasskeysEnabled => users.PasskeysEnabled;

    /// <summary>Set only on the response to Create.</summary>
    public User? Created { get; private set; }
    public SetupLinkDto? CreatedLink { get; private set; }
    public string? CreatedLinkProblem { get; private set; }

    public Task OnGetAsync(CancellationToken ct) => LoadAsync(ct);

    public async Task<IActionResult> OnPostCreateAsync(CancellationToken ct)
    {
        if (ModelState.IsValid)
        {
            var password = string.IsNullOrEmpty(Create.Password) ? null : Create.Password;
            var result = await users.CreateAsync(
                new CreateUserRequest(Create.Username, password, Create.Roles, Create.Status, null, null), ct);

            if (result.Succeeded)
            {
                Created = result.Value!;
                if (Create.SendSetupLink && users.PasskeysEnabled && Created.Status != UserStatus.Disabled)
                {
                    var link = await users.IssueSetupLinkAsync(Created, null, User.UserId(), Request, ct);
                    CreatedLink = link.Value;
                    CreatedLinkProblem = link.Conflict;
                }

                ModelState.Clear();
                Create = new CreateUserForm();
            }
            else
            {
                AdminForm.AddErrors(ModelState, result, nameof(Create));
            }
        }

        await LoadAsync(ct);
        return Page();
    }

    public string? PageLink(int skip) =>
        Url.Page("/Admin/Users", new { q = Query, status = StatusFilter, skip = skip > 0 ? skip : (int?)null });

    private async Task LoadAsync(CancellationToken ct)
    {
        Skip = Math.Max(0, Skip);
        var query = users.Search(StatusFilter, Query);
        Total = await query.CountAsync(ct);
        Users = await query.OrderBy(u => u.Username).Skip(Skip).Take(PageSize).ToListAsync(ct);

        var ids = Users.Select(u => u.Id).ToList();
        PasskeyCounts = (await db.PasskeyCredentials.AsNoTracking()
                .Where(c => ids.Contains(c.UserId))
                .Select(c => c.UserId)
                .ToListAsync(ct))
            .GroupBy(id => id)
            .ToDictionary(g => g.Key, g => g.Count());
    }
}

public sealed class CreateUserForm
{
    [Required(ErrorMessage = "Enter a username.")]
    [StringLength(AdminUsers.MaxUsernameLength)]
    public string? Username { get; set; }

    /// <summary>Empty creates an account with no password.</summary>
    [DataType(DataType.Password)]
    public string? Password { get; set; }

    public string? Roles { get; set; }

    public UserStatus Status { get; set; } = UserStatus.Active;

    /// <summary>Issue a passkey setup link for the new account and show it once.</summary>
    public bool SendSetupLink { get; set; } = true;
}
