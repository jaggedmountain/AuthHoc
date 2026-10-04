using System.Text.Json;
using System.Text.Json.Nodes;

namespace AuthHoc.Oidc.Authorize;

/// <summary>
/// The <c>claims</c> authorization parameter (OIDC Core §5.5): individual claims asked for by name, per destination.
/// Only the names matter here. <c>essential</c> is honoured the way §5.5.1 allows — by returning the claim when the
/// user has it, never by failing the request — and <c>value</c>/<c>values</c> do not filter what is released.
/// Stored on the grant in this normalized form, so nothing the client sent is kept verbatim.
/// </summary>
public sealed record ClaimsRequest(IReadOnlyList<string> IdToken, IReadOnlyList<string> UserInfo)
{
    private const int MaxNames = 64;
    private const int MaxNameLength = 128;

    public static readonly ClaimsRequest Empty = new([], []);

    /// <summary>False only for malformed input; absent or empty yields <see cref="Empty"/>.</summary>
    public static bool TryParse(string? json, out ClaimsRequest request)
    {
        request = Empty;
        if (string.IsNullOrWhiteSpace(json))
            return true;

        JsonObject? root;
        try
        {
            root = JsonNode.Parse(json) as JsonObject;
        }
        catch (JsonException)
        {
            return false;
        }

        if (root is null)
            return false;

        if (!TryNames(root["id_token"], out var idToken) || !TryNames(root["userinfo"], out var userInfo))
            return false;

        request = new ClaimsRequest(idToken, userInfo);
        return true;
    }

    /// <summary>A member must be an object keyed by claim name (the values are the per-claim requests).</summary>
    private static bool TryNames(JsonNode? node, out IReadOnlyList<string> names)
    {
        names = [];
        if (node is null)
            return true;
        if (node is not JsonObject members || members.Count > MaxNames)
            return false;

        var result = new List<string>();
        foreach (var (name, _) in members)
        {
            if (string.IsNullOrWhiteSpace(name) || name.Length > MaxNameLength)
                return false;
            result.Add(name);
        }

        names = result.Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal).ToArray();
        return true;
    }

    public bool IsEmpty => IdToken.Count == 0 && UserInfo.Count == 0;

    /// <summary>Normalized JSON for the grant, or null when nothing was asked for.</summary>
    public string? Serialize() =>
        IsEmpty ? null : JsonSerializer.Serialize(new Stored(IdToken, UserInfo));

    public static ClaimsRequest Deserialize(string? stored) =>
        string.IsNullOrEmpty(stored) || JsonSerializer.Deserialize<Stored>(stored) is not { } s
            ? Empty
            : new ClaimsRequest(s.id_token ?? [], s.userinfo ?? []);

    // Field names match the protocol's, so the stored form reads like the parameter it came from.
    private sealed record Stored(IReadOnlyList<string>? id_token, IReadOnlyList<string>? userinfo);
}
