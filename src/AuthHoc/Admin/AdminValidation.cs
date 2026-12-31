using System.Text.RegularExpressions;
using AuthHoc.Oidc.Extensions;

namespace AuthHoc.Admin;

/// <summary>Collects field errors and turns them into a 400 validation problem.</summary>
internal sealed partial class AdminValidation
{
    private readonly Dictionary<string, List<string>> _errors = new(StringComparer.Ordinal);

    public bool HasErrors => _errors.Count > 0;

    public IReadOnlyDictionary<string, string[]> Errors =>
        _errors.ToDictionary(e => e.Key, e => e.Value.ToArray(), StringComparer.Ordinal);

    public AdminValidation Add(string field, string message)
    {
        if (!_errors.TryGetValue(field, out var list))
            _errors[field] = list = [];
        list.Add(message);
        return this;
    }

    public IResult ToProblem() => TypedResults.ValidationProblem(Errors);

    /// <summary>Required, at most <paramref name="maxLength"/>, and limited to RFC 3986 unreserved characters.</summary>
    public string? RequireUrlSafeId(string field, string? value, int maxLength)
    {
        var id = value?.Trim();
        if (string.IsNullOrEmpty(id))
        {
            Add(field, $"{field} is required.");
            return null;
        }
        if (id.Length > maxLength)
            Add(field, $"{field} must be at most {maxLength} characters.");
        if (!UrlSafe().IsMatch(id))
            Add(field, $"{field} may only contain letters, digits, '-', '.', '_' and '~'.");
        return id;
    }

    public void RequireMaxLength(string field, string? value, int maxLength)
    {
        if (value is not null && value.Length > maxLength)
            Add(field, $"{field} must be at most {maxLength} characters.");
    }

    public void RequireAbsoluteUris(string field, IEnumerable<string>? uris)
    {
        foreach (var uri in uris ?? [])
        {
            if (!IsAbsoluteUri(uri))
                Add(field, $"'{uri}' is not an absolute URI.");
        }
    }

    /// <summary>Null or empty is fine (the setting is off); anything else must be an absolute http(s) URI.</summary>
    public void RequireOptionalHttpUri(string field, string? value)
    {
        if (string.IsNullOrWhiteSpace(value))
            return;
        if (!IsAbsoluteUri(value) || !Uri.TryCreate(value.Trim(), UriKind.Absolute, out var uri)
            || (uri.Scheme != Uri.UriSchemeHttps && uri.Scheme != Uri.UriSchemeHttp))
            Add(field, $"'{value}' is not an absolute http or https URI.");
        else if (!string.IsNullOrEmpty(uri.Fragment))
            Add(field, $"'{value}' must not have a fragment.");
    }

    /// <summary>Absolute with an explicit scheme — on Unix, <c>Uri</c> would otherwise accept "/path" as an implicit file URI.</summary>
    private static bool IsAbsoluteUri(string? value) =>
        value is not null
        && Uri.TryCreate(value.Trim(), UriKind.Absolute, out var uri)
        && value.TrimStart().StartsWith(uri.Scheme + ":", StringComparison.OrdinalIgnoreCase);

    /// <summary>Returns the trimmed duration when it parses to a positive number of seconds; otherwise records an error.</summary>
    public string? RequireDuration(string field, string? value)
    {
        if (value is null)
            return null;
        var trimmed = value.Trim();
        if (trimmed.ParseSeconds() <= 0)
            Add(field, $"'{value}' is not a positive duration (e.g. 30s, 5m, 1h, 7d).");
        return trimmed;
    }

    [GeneratedRegex("^[A-Za-z0-9._~-]+$")]
    private static partial Regex UrlSafe();
}
