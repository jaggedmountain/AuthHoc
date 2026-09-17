using AuthHoc.Abstractions;
using AuthHoc.Domain;
using Microsoft.AspNetCore.Authentication;

namespace AuthHoc.Pages.Login;

/// <summary>Issues the session cookie for a verified user. Shared by the password and TOTP steps.</summary>
public static class SessionSignIn
{
    public static Task SignInAsync(HttpContext context, ISessionPrincipalFactory principals, TimeProvider time, User user, IEnumerable<string> amr)
    {
        var sessionId = Guid.NewGuid().ToString("n");
        var principal = principals.Create(user, amr, time.GetUtcNow(), sessionId);
        return context.SignInAsync(AuthHocSchemes.Cookie, principal, new AuthenticationProperties { IsPersistent = false });
    }
}
