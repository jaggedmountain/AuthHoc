using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;

namespace AuthHoc.Pages.Device;

/// <summary>Terminal page for the device flow: the device itself picks up the outcome on its next poll.</summary>
[Authorize]
public class DeviceDoneModel : PageModel
{
    public const string Approved = "approved";
    public const string Denied = "denied";
    public const string Expired = "expired";

    [BindProperty(SupportsGet = true)]
    public string? Result { get; set; }

    public string Heading => Result switch
    {
        Approved => "Device connected",
        Denied => "Request denied",
        _ => "Code expired",
    };

    public string Detail => Result switch
    {
        Approved => "You can go back to the device — it should continue on its own in a moment.",
        Denied => "Nothing was shared. The device will stop waiting.",
        _ => "Start again on the device to get a fresh code.",
    };

    public bool Success => Result == Approved;
}
