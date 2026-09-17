namespace AuthHoc.Oidc.Extensions;

/// <summary>Parses "30s", "5m", "1h", "7d", "2w", "1y" or a bare number of seconds. Invalid → 0.</summary>
public static class DurationString
{
    public static int ParseSeconds(this string? value)
    {
        if (string.IsNullOrWhiteSpace(value))
            return 0;

        var s = value.Trim();
        var unit = s[^1];
        var digits = char.IsDigit(unit) ? s : s[..^1];

        if (!int.TryParse(digits, out var n) || n < 0)
            return 0;

        var factor = unit switch
        {
            'y' => 86400 * 365,
            'w' => 86400 * 7,
            'd' => 86400,
            'h' => 3600,
            'm' => 60,
            's' => 1,
            _ when char.IsDigit(unit) => 1,
            _ => 0,
        };

        return n * factor;
    }

    public static TimeSpan ParseTimeSpan(this string? value) => TimeSpan.FromSeconds(value.ParseSeconds());
}
