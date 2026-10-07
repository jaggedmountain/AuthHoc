using AuthHoc.Data;
using Microsoft.EntityFrameworkCore;

namespace AuthHoc.Pages.Admin;

/// <summary>Display helpers shared by the admin pages.</summary>
public static class AdminFormat
{
    public static string When(DateTimeOffset? value) => value is { } v ? v.ToString("yyyy-MM-dd HH:mm") + " UTC" : "—";

    /// <summary>"3m ago", "2h ago", "4d ago" — enough to tell current from stale at a glance.</summary>
    public static string Ago(DateTimeOffset value, DateTimeOffset now)
    {
        var span = now - value;
        return span.TotalMinutes < 1 ? "just now"
            : span.TotalHours < 1 ? $"{(int)span.TotalMinutes}m ago"
            : span.TotalDays < 1 ? $"{(int)span.TotalHours}h ago"
            : $"{(int)span.TotalDays}d ago";
    }

    /// <summary>Usernames for a set of user ids, for tables that store only the id.</summary>
    public static Task<Dictionary<string, string>> UsernamesAsync(AuthHocDbContext db, IEnumerable<string?> ids, CancellationToken ct)
    {
        var wanted = ids.OfType<string>().Distinct().ToList();
        return db.Users.AsNoTracking().Where(u => wanted.Contains(u.Id)).ToDictionaryAsync(u => u.Id, u => u.Username, ct);
    }
}
