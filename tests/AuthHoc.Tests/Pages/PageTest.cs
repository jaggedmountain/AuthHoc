using System.Security.Claims;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.ModelBinding;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.AspNetCore.Mvc.Routing;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using NSubstitute;

namespace AuthHoc.Tests.Pages;

/// <summary>
/// Hosts a PageModel on a <see cref="DefaultHttpContext"/>: a real <see cref="UrlHelper"/> (so <c>IsLocalUrl</c> is the
/// production check), a substituted <see cref="IAuthenticationService"/> to observe sign-in/out, and an optional principal.
/// </summary>
public static class PageTest
{
    public static IAuthenticationService Host(PageModel model, ClaimsPrincipal? user = null, Action<HttpRequest>? request = null)
    {
        var auth = Substitute.For<IAuthenticationService>();
        var services = new ServiceCollection();
        services.AddSingleton(auth);
        services.AddLogging();

        var http = new DefaultHttpContext
        {
            RequestServices = services.BuildServiceProvider(),
            User = user ?? new ClaimsPrincipal(new ClaimsIdentity()),
        };
        http.Request.Scheme = "https";
        http.Request.Host = new HostString("auth.test");
        request?.Invoke(http.Request);

        var actionContext = new ActionContext(http, new RouteData(), new PageActionDescriptor(), new ModelStateDictionary());
        model.PageContext = new PageContext(actionContext);
        model.Url = new UrlHelper(actionContext);
        return auth;
    }

    /// <summary>A cookie-style principal as <c>ISessionPrincipalFactory</c> would build it.</summary>
    public static ClaimsPrincipal SignedIn(string sub = "u1", string name = "alice", string[]? roles = null, string[]? amr = null, long authTime = 1767268800)
    {
        var claims = new List<Claim>
        {
            new(Constants.ClaimTypes.Subject, sub),
            new(Constants.ClaimTypes.Name, name),
            new(Constants.ClaimTypes.AuthTime, authTime.ToString()),
            new(Constants.ClaimTypes.SessionId, "sid-1"),
        };
        claims.AddRange((amr ?? [Constants.Amr.Password]).Select(a => new Claim(Constants.ClaimTypes.Amr, a)));
        claims.AddRange((roles ?? []).Select(r => new Claim(Constants.ClaimTypes.Role, r)));
        return new ClaimsPrincipal(new ClaimsIdentity(claims, AuthHocSchemes.Cookie, Constants.ClaimTypes.Name, Constants.ClaimTypes.Role));
    }

    /// <summary>The raw value of a cookie the model set on its response, or null.</summary>
    public static string? ResponseCookie(PageModel model, string name)
    {
        foreach (var header in model.HttpContext.Response.Headers.SetCookie)
        {
            if (header is null || !header.StartsWith(name + "=", StringComparison.Ordinal))
                continue;
            var end = header.IndexOf(';');
            return end < 0 ? header[(name.Length + 1)..] : header[(name.Length + 1)..end];
        }
        return null;
    }

    public static IEnumerable<string> ModelErrors(PageModel model) =>
        model.ModelState.Values.SelectMany(v => v.Errors).Select(e => e.ErrorMessage);
}
