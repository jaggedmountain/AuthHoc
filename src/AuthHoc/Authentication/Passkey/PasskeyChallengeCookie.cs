using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Http;

namespace AuthHoc.Authentication.Passkey;

/// <param name="UserId">Set for registration, so a challenge issued to one account cannot be spent by another. Null for sign-in.</param>
/// <param name="NewAccountUsername">
/// Set only when registering a passkey for an account that does not exist yet: the username the authenticator was
/// shown, bound to <paramref name="UserId"/> (the passkey's user handle) so neither can be swapped before the account
/// is created.
/// </param>
public sealed record PasskeyChallengeState(string Challenge, string? UserId, DateTimeOffset IssuedAt, string? NewAccountUsername = null);

/// <summary>A new-account registration waiting for its passkey: the challenge, and the id and username the account will get.</summary>
public sealed record PendingPasskeyAccount(string Challenge, string UserId, string Username);

/// <summary>
/// Holds the pending ceremony challenge in a short-lived, DataProtection-sealed, HttpOnly cookie — the same shape
/// as the TOTP step, and for the same reason: no server-side table for something that lives for one round trip.
/// Consuming it clears the cookie, so a challenge is good for exactly one attempt.
/// </summary>
public sealed class PasskeyChallengeCookie(IDataProtectionProvider protection, PasskeyOptions options, TimeProvider time)
{
    public const string Name = "AuthHoc.Passkey.Challenge";
    public const string Purpose = "AuthHoc.Passkey.Challenge";

    private readonly IDataProtector _protector = protection.CreateProtector(Purpose);

    public void Issue(HttpResponse response, string challenge, string? userId) =>
        Write(response, new PasskeyChallengeState(challenge, userId, time.GetUtcNow()));

    /// <summary>For registering an account together with its first passkey. Spent only by <see cref="ConsumeNewAccount"/>.</summary>
    public void IssueNewAccount(HttpResponse response, string challenge, string userId, string username) =>
        Write(response, new PasskeyChallengeState(challenge, userId, time.GetUtcNow(), username));

    private void Write(HttpResponse response, PasskeyChallengeState state)
    {
        var payload = _protector.Protect(JsonSerializer.Serialize(state));
        response.Cookies.Append(Name, payload, CookieOptions(response.HttpContext, Lifetime));
    }

    /// <summary>
    /// The pending challenge, or null when there is none, it is unreadable, it has expired, or it was issued to a
    /// different account. Always clears the cookie: one challenge, one attempt, success or not.
    /// </summary>
    public string? Consume(HttpRequest request, HttpResponse response, string? expectedUserId)
    {
        var state = Read(request);
        Clear(response);

        // A new-account challenge is never spendable here: that flow has its own consumer.
        if (state is null || state.NewAccountUsername is not null)
            return null;

        if (!string.Equals(state.UserId, expectedUserId, StringComparison.Ordinal))
            return null;

        return state.Challenge;
    }

    /// <summary>
    /// The pending new-account registration, or null when there is none or the challenge was issued for sign-in or
    /// for an existing account. Always clears the cookie, like <see cref="Consume"/>.
    /// </summary>
    public PendingPasskeyAccount? ConsumeNewAccount(HttpRequest request, HttpResponse response)
    {
        var state = Read(request);
        Clear(response);

        return state is { UserId: { } userId, NewAccountUsername: { } username }
            ? new PendingPasskeyAccount(state.Challenge, userId, username)
            : null;
    }

    public void Clear(HttpResponse response) =>
        response.Cookies.Delete(Name, CookieOptions(response.HttpContext, null));

    private TimeSpan Lifetime => TimeSpan.FromSeconds(options.ChallengeLifetimeSeconds);

    private PasskeyChallengeState? Read(HttpRequest request)
    {
        if (!request.Cookies.TryGetValue(Name, out var payload) || string.IsNullOrEmpty(payload))
            return null;

        try
        {
            var state = JsonSerializer.Deserialize<PasskeyChallengeState>(_protector.Unprotect(payload));
            if (state is null || string.IsNullOrEmpty(state.Challenge))
                return null;

            var age = time.GetUtcNow() - state.IssuedAt;
            return age >= TimeSpan.Zero && age <= Lifetime ? state : null;
        }
        catch (Exception ex) when (ex is CryptographicException or JsonException)
        {
            return null;
        }
    }

    private static Microsoft.AspNetCore.Http.CookieOptions CookieOptions(HttpContext context, TimeSpan? maxAge) => new()
    {
        HttpOnly = true,
        Secure = AuthHoc.Security.ChallengeCookieSecurity.Secure(context),
        SameSite = SameSiteMode.Lax,
        IsEssential = true,
        Path = "/",
        MaxAge = maxAge,
    };
}
