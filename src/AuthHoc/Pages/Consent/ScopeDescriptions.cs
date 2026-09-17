using AuthHoc.Domain;

namespace AuthHoc.Pages.Consent;

/// <summary>One line on the consent screen.</summary>
public sealed record ScopeDescription(string Name, string Description);

/// <summary>Human copy for the standard OIDC scopes; resource scopes bring their own <see cref="Scope.Description"/>.</summary>
public static class ScopeDescriptions
{
    private static readonly Dictionary<string, string> Standard = new(StringComparer.Ordinal)
    {
        [Constants.Scopes.OpenId] = "Sign you in and know your unique user ID",
        [Constants.Scopes.Profile] = "See your username and profile details",
        [Constants.Scopes.Email] = "See your email address",
        [Constants.Scopes.OfflineAccess] = "Stay connected and refresh access without asking you again",
    };

    public static IReadOnlyList<ScopeDescription> Describe(IEnumerable<string> scopes, IEnumerable<Resource> resources)
    {
        var fromResources = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var resource in resources)
        {
            foreach (var scope in resource.Scopes)
            {
                var text = string.IsNullOrWhiteSpace(scope.Description)
                    ? $"Access {resource.Name} ({scope.Name})"
                    : scope.Description;
                fromResources.TryAdd(scope.Name, text);
            }
        }

        return scopes
            .Distinct(StringComparer.Ordinal)
            .Select(name => new ScopeDescription(
                name,
                Standard.TryGetValue(name, out var s) ? s
                    : fromResources.TryGetValue(name, out var r) ? r
                    : name))
            .ToList();
    }
}
