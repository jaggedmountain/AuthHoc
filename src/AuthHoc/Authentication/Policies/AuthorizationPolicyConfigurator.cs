using AuthHoc.Abstractions;
using AuthHoc.Domain;
using Microsoft.AspNetCore.Authorization;
using Microsoft.Extensions.Options;

namespace AuthHoc.Authentication;

/// <summary>
/// Defines the three <see cref="AuthHocPolicies"/>. Registered as <see cref="IConfigureOptions{T}"/> so
/// <see cref="AdminOptions"/> is injected instead of captured at registration time.
/// </summary>
public sealed class AuthorizationPolicyConfigurator(AdminOptions admin, CertificateOptions certificate)
    : IConfigureOptions<AuthorizationOptions>
{
    public void Configure(AuthorizationOptions options)
    {
        // In a certificate mode the session scheme is the selector, so a fresh certificate can reach the APIs too.
        var session = certificate.Mode == CertificateMode.None
            ? AuthHocSchemes.Cookie
            : SessionSchemeSelector.SchemeName;

        options.AddPolicy(AuthHocPolicies.Admin, p => p
            .AddAuthenticationSchemes(AuthHocSchemes.Bearer, session)
            .RequireAuthenticatedUser()
            .RequireAssertion(ctx => AdminAccess.IsAdmin(ctx.User, admin.Scope)));

        options.AddPolicy(AuthHocPolicies.AdminPages, p => p
            .AddAuthenticationSchemes(session)
            .RequireAuthenticatedUser()
            .RequireAssertion(ctx => AdminAccess.IsAdmin(ctx.User, admin.Scope)));

        options.AddPolicy(AuthHocPolicies.ClientApi, p => p
            .AddAuthenticationSchemes(AuthHocSchemes.Bearer)
            .RequireAuthenticatedUser()
            .RequireClaim(Constants.ClaimTypes.ClientId));

        options.AddPolicy(AuthHocPolicies.UserApi, p => p
            .AddAuthenticationSchemes(session, AuthHocSchemes.Bearer)
            .RequireAuthenticatedUser()
            .RequireClaim(Constants.ClaimTypes.Subject));
    }
}
