using AuthHoc.Admin;
using Microsoft.AspNetCore.Mvc.ModelBinding;

namespace AuthHoc.Pages.Admin;

/// <summary>Puts an <see cref="AdminResult{T}"/>'s refusals on a page's form.</summary>
public static class AdminForm
{
    /// <summary>
    /// Field errors go on <c>{prefix}.{Field}</c> (the request member, PascalCased), so they sit beside the input
    /// bound to it; a conflict goes on the form as a whole.
    /// </summary>
    public static void AddErrors<T>(ModelStateDictionary modelState, AdminResult<T> result, string? prefix = null)
    {
        foreach (var (field, messages) in result.Errors ?? new Dictionary<string, string[]>())
        {
            var name = field.Length == 0 ? field : char.ToUpperInvariant(field[0]) + field[1..];
            var key = string.IsNullOrEmpty(prefix) ? name : $"{prefix}.{name}";
            foreach (var message in messages)
                modelState.AddModelError(key, message);
        }

        if (result.Conflict is { } conflict)
            modelState.AddModelError(string.Empty, conflict);
    }
}
