using System.Security.Claims;
using AuthHoc.Domain;

namespace AuthHoc.Abstractions;

/// <summary>Builds the cookie principal (sub, name, auth_time, amr, sid). Implemented by Authentication/Session.</summary>
public interface ISessionPrincipalFactory
{
    ClaimsPrincipal Create(User user, IEnumerable<string> amr, DateTimeOffset authTime, string sessionId);
}
