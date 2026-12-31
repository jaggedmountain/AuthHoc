using AuthHoc.Admin;
using Microsoft.AspNetCore.Mvc.ModelBinding;

namespace AuthHoc.Pages.Admin;

/// <summary>Puts an <see cref="AdminResult{T}"/>'s refusals on a page's form.</summary>
public static class AdminForm
{
    /// <summary>
    /// Field errors go on <c>{prefix}.{Field}</c> (the request member, each segment PascalCased), so they sit beside the input
    /// bound to it; a conflict goes on the form as a whole.
    /// </summary>
    public static void AddErrors<T>(ModelStateDictionary modelState, AdminResult<T> result, string? prefix = null)
    {
        foreach (var (field, messages) in result.Errors ?? new Dictionary<string, string[]>())
        {
            // "durations.code" → "Durations.Code", "scopes[0].name" → "Scopes[0].Name": the names the form binds.
            var name = string.Join('.', field.Split('.').Select(part => part.Length == 0 ? part : char.ToUpperInvariant(part[0]) + part[1..]));
            var key = string.IsNullOrEmpty(prefix) ? name : $"{prefix}.{name}";
            foreach (var message in messages)
                modelState.AddModelError(key, message);
        }

        if (result.Conflict is { } conflict)
            modelState.AddModelError(string.Empty, conflict);
    }
}
