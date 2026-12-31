using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.AspNetCore.DataProtection;

namespace AuthHoc.Pages.Login;

/// <summary>State carried from the password step to the TOTP step: who passed the password check, and where to go afterwards.</summary>
public sealed record TotpChallenge(string UserId, string? ReturnUrl, DateTimeOffset IssuedAt);

/// <summary>
/// Stores a <see cref="TotpChallenge"/> in a short-lived, DataProtection-sealed, HttpOnly cookie scoped to /Login under the PathBase.
/// Anything unreadable, tampered, or older than <see cref="Lifetime"/> is treated as absent.
/// </summary>
public static class TotpChallengeCookie
{
    public const string Name = "AuthHoc.Login.Totp";
    public const string Purpose = "AuthHoc.Login.Totp";
    public static readonly TimeSpan Lifetime = TimeSpan.FromMinutes(5);

    private static readonly PathString CookiePath = "/Login";

    public static void Issue(HttpContext context, IDataProtectionProvider protection, TotpChallenge challenge)
    {
        var payload = protection.CreateProtector(Purpose).Protect(JsonSerializer.Serialize(challenge));
        context.Response.Cookies.Append(Name, payload, Options(context, Lifetime));
    }

    public static TotpChallenge? Read(HttpContext context, IDataProtectionProvider protection, TimeProvider time)
    {
        if (!context.Request.Cookies.TryGetValue(Name, out var payload) || string.IsNullOrEmpty(payload))
            return null;

        try
        {
            var json = protection.CreateProtector(Purpose).Unprotect(payload);
            var challenge = JsonSerializer.Deserialize<TotpChallenge>(json);
            if (challenge is null || string.IsNullOrEmpty(challenge.UserId))
                return null;

            var age = time.GetUtcNow() - challenge.IssuedAt;
            return age >= TimeSpan.Zero && age <= Lifetime ? challenge : null;
        }
        catch (CryptographicException)
        {
            return null;
        }
        catch (JsonException)
        {
            return null;
        }
    }

    public static void Clear(HttpContext context) =>
        context.Response.Cookies.Delete(Name, Options(context, null));

    private static CookieOptions Options(HttpContext context, TimeSpan? maxAge) => new()
    {
        HttpOnly = true,
        Secure = AuthHoc.Security.ChallengeCookieSecurity.Secure(context),
        SameSite = SameSiteMode.Lax,
        IsEssential = true,
        Path = context.Request.PathBase + CookiePath,
        MaxAge = maxAge,
    };
}
