using System.Security.Claims;
using AuthHoc.Abstractions;
using AuthHoc.Domain;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging;

namespace AuthHoc.Authentication;

public sealed record CertificateSignInResult(ClaimsPrincipal? Principal, string? Failure);

/// <summary>
/// Shared tail of both certificate schemes: resolve the user, build the session principal (amr <c>x509</c>,
/// plus <c>pending</c> for unreviewed accounts) and sign the cookie in so later requests skip certificate parsing.
/// </summary>
public sealed class CertificateSignIn(
    CertificateUserResolver resolver,
    ISessionPrincipalFactory principals,
    TimeProvider time,
    ILogger<CertificateSignIn> logger)
{
    public async Task<CertificateSignInResult> SignInAsync(HttpContext context, CertificateIdentity identity, CancellationToken ct)
    {
        var resolution = await resolver.ResolveAsync(identity, ct);
        if (resolution.User.Status == UserStatus.Disabled)
        {
            logger.LogWarning("Certificate for subject {Subject} maps to disabled user {UserId}", identity.Subject, resolution.User.Id);
            return new CertificateSignInResult(null, "user is disabled");
        }

        if (resolution.Created)
            logger.LogInformation("Created {Status} user {Username} from certificate subject {Subject}",
                resolution.User.Status, resolution.User.Username, identity.Subject);

        string[] amr = resolution.Pending
            ? [Constants.Amr.X509, Constants.Amr.Pending]
            : [Constants.Amr.X509];

        var principal = principals.Create(resolution.User, amr, time.GetUtcNow(), Guid.NewGuid().ToString("n"));
        await context.SignInAsync(AuthHocSchemes.Cookie, principal);
        return new CertificateSignInResult(principal, null);
    }
}
