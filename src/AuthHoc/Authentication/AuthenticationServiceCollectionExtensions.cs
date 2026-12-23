using AuthHoc.Abstractions;
using AuthHoc.Authentication;
using AuthHoc.Authentication.Invitations;
using AuthHoc.Authentication.Passkey;
using AuthHoc.Authentication.UserTokens;
using AuthHoc.Domain;
using Microsoft.AspNetCore.Authentication.Certificate;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Server.Kestrel.Core;
using Microsoft.AspNetCore.Server.Kestrel.Https;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Options;

namespace Microsoft.Extensions.DependencyInjection;

public static class AuthenticationServiceCollectionExtensions
{
    /// <summary>
    /// Cookie session scheme (default), optional client-certificate scheme per <c>Authentication:Certificate:Mode</c>,
    /// the three <see cref="AuthHocPolicies"/>, and the password / TOTP / certificate services.
    /// The bearer scheme is registered by the Oidc slice and referenced here by name only.
    /// </summary>
    public static IServiceCollection AddAuthHocAuthentication(this IServiceCollection services, AuthenticationOptions options)
    {
        // A presence-only passkey is one factor; under RequireTotp every session must be two.
        if (options.RequireTotp)
            options.Passkey.RequireUserVerification = true;

        services.AddSingleton(options);
        services.AddSingleton(options.Password);
        services.AddSingleton(options.Certificate);

        services.AddOptions();
        services.AddDataProtection();
        services.TryAddSingleton(TimeProvider.System);

        services.AddSingleton<IPasswordHasher<User>, PasswordHasher<User>>();
        services.AddSingleton<PasswordPolicy>();
        services.AddScoped<IPasswordSignIn, PasswordSignIn>();
        services.AddScoped<SessionRecorder>();
        services.AddHostedService<Housekeeping>();

        services.AddSingleton<TotpSecretProtector>();
        services.AddScoped<ITotpService, TotpService>();

        services.AddSingleton(options.Registration);
        services.AddSingleton(options.Invitation);
        services.AddScoped<InvitationService>();
        services.AddScoped<UserRegistration>();
        services.AddScoped<UserTokenService>();

        services.AddSingleton(options.Passkey);
        services.AddHttpContextAccessor();
        services.AddScoped<IPasskeyService, PasskeyService>();
        services.AddSingleton<PasskeyChallengeCookie>();

        services.AddSingleton<ISessionPrincipalFactory, SessionPrincipalFactory>();
        services.AddSingleton<IPostConfigureOptions<CookieAuthenticationOptions>, SessionCookieConfigurator>();

        services
            .AddAuthentication(AuthHocSchemes.Cookie)
            .AddCookie(AuthHocSchemes.Cookie);

        services.AddAuthHocCertificateAuthentication(options.Certificate);

        services.AddAuthorization();
        services.AddSingleton<IConfigureOptions<AuthorizationOptions>, AuthorizationPolicyConfigurator>();
        return services;
    }

    /// <summary>
    /// Client-certificate sign-in for <see cref="CertificateOptions.Mode"/> other than <see cref="CertificateMode.None"/>:
    /// the certificate scheme, the session-or-certificate selector as default authenticate scheme, and the resolver
    /// services. Called by <see cref="AddAuthHocAuthentication"/>; idempotent, so tests can enable a mode after the fact.
    /// </summary>
    public static IServiceCollection AddAuthHocCertificateAuthentication(this IServiceCollection services, CertificateOptions certificate)
    {
        if (certificate.Mode == CertificateMode.None || services.Any(d => d.ServiceType == typeof(TrustStore)))
            return services;

        services.AddSingleton(certificate);
        var auth = services.AddAuthentication();

        // Loaded eagerly so a bad trust-store path fails at startup rather than on the first request.
        services.AddSingleton(TrustStore.Load(certificate));
        services.AddSingleton<CertificateValidator>();
        services.AddScoped<CertificateUsernames>();
        services.AddScoped<ActiveUserRegistration>();
        services.AddScoped<PendingReviewRegistration>();
        services.AddScoped<CertificateUserResolver>();
        services.AddScoped<CertificateSignIn>();

        switch (certificate.Mode)
        {
            case CertificateMode.Kestrel:
                auth.AddCertificate(AuthHocSchemes.Certificate);
                services.AddSingleton<IConfigureOptions<CertificateAuthenticationOptions>, KestrelCertificateSchemeConfigurator>();
                services.Configure<KestrelServerOptions>(o =>
                    o.ConfigureHttpsDefaults(h => h.ClientCertificateMode = ClientCertificateMode.AllowCertificate));
                break;

            case CertificateMode.Header:
                auth.AddScheme<CertificateHeaderOptions, CertificateHeaderHandler>(AuthHocSchemes.CertificateHeader, _ => { });
                break;
        }

        // Cookie stays the default scheme (challenge / sign-in / sign-out). Only *authenticate* goes through the
        // selector, which picks the certificate scheme when a request carries a certificate but no session cookie.
        auth.AddPolicyScheme(SessionSchemeSelector.SchemeName, SessionSchemeSelector.SchemeName, SessionSchemeSelector.Configure);
        services.Configure<Microsoft.AspNetCore.Authentication.AuthenticationOptions>(
            o => o.DefaultAuthenticateScheme = SessionSchemeSelector.SchemeName);
        return services;
    }
}
