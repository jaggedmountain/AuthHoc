using System.Security.Cryptography;
using AuthHoc.Data;
using AuthHoc.Domain;
using Microsoft.EntityFrameworkCore;

namespace AuthHoc.Authentication;

/// <summary>Picks a free username for a certificate-created account: the preferred name, else name + short random suffix.</summary>
public sealed class CertificateUsernames(AuthHocDbContext db)
{
    private const int MaxBaseLength = 200;

    public async Task<string> NextAvailableAsync(string preferred, CancellationToken ct)
    {
        var baseName = string.IsNullOrWhiteSpace(preferred) ? "certificate-user" : preferred.Trim();
        if (baseName.Length > MaxBaseLength)
            baseName = baseName[..MaxBaseLength];

        var candidate = baseName;
        while (await IsTakenAsync(candidate, ct))
            candidate = $"{baseName}-{Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(2))}";
        return candidate;
    }

    private Task<bool> IsTakenAsync(string username, CancellationToken ct)
    {
        var normalized = User.Normalize(username);
        return db.Users.AnyAsync(u => u.NormalizedUsername == normalized, ct);
    }
}
