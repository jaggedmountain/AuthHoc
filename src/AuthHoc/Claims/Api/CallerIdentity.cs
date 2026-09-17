using System.Security.Claims;
using AuthHoc.Domain;

namespace AuthHoc.Claims.Api;

/// <summary>Reads the identity claims the Claims API keys on, tolerant of JwtBearer's inbound claim-type mapping.</summary>
public static class CallerIdentity
{
    public static string? Subject(this ClaimsPrincipal principal) =>
        principal.FindFirstValue(Constants.ClaimTypes.Subject) ?? principal.FindFirstValue(ClaimTypes.NameIdentifier);

    public static string? ClientId(this ClaimsPrincipal principal) =>
        principal.FindFirstValue(Constants.ClaimTypes.ClientId);

    /// <summary>Space-delimited scope string; multiple <c>scope</c> claims are joined.</summary>
    public static string Scope(this ClaimsPrincipal principal) =>
        string.Join(' ', principal.FindAll(Constants.ClaimTypes.Scope).Select(c => c.Value));
}
