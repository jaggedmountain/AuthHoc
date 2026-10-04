using System.Globalization;

namespace AuthHoc.Oidc.Tokens;

/// <summary>
/// Turns stored claim strings into the JSON values OIDC Core §5.1 specifies. Claims are kept as type/value strings,
/// so without this <c>email_verified</c> goes out as <c>"true"</c>, <c>updated_at</c> as a string, and a standard claim
/// stored twice as an array — all of which a conforming RP is entitled to reject. Shared by the ID token, the access
/// token and userinfo so the three cannot disagree.
/// </summary>
public static class StandardClaimValues
{
    /// <summary>§5.1 standard claims. Each is single-valued; anything else may legitimately repeat.</summary>
    private static readonly HashSet<string> SingleValued = new(StringComparer.Ordinal)
    {
        "sub", "name", "given_name", "family_name", "middle_name", "nickname", "preferred_username", "profile",
        "picture", "website", "email", "email_verified", "gender", "birthdate", "zoneinfo", "locale",
        "phone_number", "phone_number_verified", "address", "updated_at",
    };

    private static readonly HashSet<string> Booleans = new(StringComparer.Ordinal) { "email_verified", "phone_number_verified" };

    /// <summary>
    /// The JSON value for one claim type. A standard claim stored more than once keeps its first value — callers pass
    /// values in a stable order, so the choice is deterministic. Values that don't parse are left as strings rather
    /// than dropped: wrong-typed data is better surfaced than silently lost.
    /// </summary>
    public static object Shape(string type, IReadOnlyList<string> values)
    {
        if (SingleValued.Contains(type))
            return Convert(type, values[0]);

        return values.Count == 1 ? values[0] : values.ToArray();
    }

    private static object Convert(string type, string value)
    {
        if (Booleans.Contains(type) && bool.TryParse(value, out var flag))
            return flag;

        // §5.1: seconds since the epoch. Accept a stored date too, since that is the natural thing to type in.
        if (type == "updated_at")
        {
            if (long.TryParse(value, NumberStyles.Integer, CultureInfo.InvariantCulture, out var seconds))
                return seconds;
            if (DateTimeOffset.TryParse(value, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var when))
                return when.ToUnixTimeSeconds();
        }

        return value;
    }
}
