using Microsoft.AspNetCore.Http;

namespace AuthHoc.Authentication.Passkey;

/// <summary>
/// Which relying party id and origins a ceremony is judged against. Both are derived from the request unless
/// configured, so a single-host deployment needs no passkey configuration at all.
/// </summary>
public sealed record RelyingParty(string Id, string Name, IReadOnlyList<string> Origins)
{
    public static RelyingParty For(HttpRequest request, PasskeyOptions options)
    {
        // The RP id is a bare domain: no scheme, no port. The browser checks the origin is it or a subdomain of it.
        var id = string.IsNullOrWhiteSpace(options.RelyingPartyId)
            ? request.Host.Host
            : options.RelyingPartyId.Trim();

        var origins = options.Origins.Count > 0
            ? options.Origins.Select(o => o.TrimEnd('/')).ToList()
            : [$"{request.Scheme}://{request.Host.Value}"];

        return new RelyingParty(id, options.RelyingPartyName, origins);
    }

    /// <summary>Origins are compared exactly — scheme, host and port all have to match what the browser reported.</summary>
    public bool Accepts(string origin) =>
        Origins.Contains(origin.TrimEnd('/'), StringComparer.OrdinalIgnoreCase);
}
