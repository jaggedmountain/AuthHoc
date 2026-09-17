using AuthHoc.Authentication;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authorization;
using Microsoft.Extensions.DependencyInjection;

namespace AuthHoc.Tests.Authentication;

/// <remarks>
/// Certificate modes are enabled via <c>AddAuthHocCertificateAuthentication</c> in ConfigureServices because
/// Program.cs binds <see cref="AppSettings"/> before WebApplicationFactory applies <see cref="AppFactory.Settings"/>.
/// </remarks>
public class AuthenticationRegistrationTests
{
    [Fact]
    public async Task Default_mode_registers_cookie_as_the_default_scheme_and_the_services()
    {
        using var factory = new AppFactory();
        using var scope = factory.Services.CreateScope();
        var services = scope.ServiceProvider;

        var schemes = services.GetRequiredService<IAuthenticationSchemeProvider>();
        (await schemes.GetDefaultAuthenticateSchemeAsync())!.Name.Should().Be(AuthHocSchemes.Cookie);
        (await schemes.GetDefaultChallengeSchemeAsync())!.Name.Should().Be(AuthHocSchemes.Cookie);
        (await schemes.GetSchemeAsync(AuthHocSchemes.CertificateHeader)).Should().BeNull();
        (await schemes.GetSchemeAsync(AuthHocSchemes.Certificate)).Should().BeNull();

        services.GetRequiredService<IPasswordSignIn>().Should().BeOfType<PasswordSignIn>();
        services.GetRequiredService<ITotpService>().Should().BeOfType<TotpService>();
        services.GetRequiredService<ISessionPrincipalFactory>().Should().BeOfType<SessionPrincipalFactory>();
        services.GetRequiredService<PasswordPolicy>().Should().NotBeNull();
    }

    [Fact]
    public async Task Header_mode_registers_the_header_scheme_behind_the_session_selector()
    {
        var trustStore = TestCertificates.WriteTrustStoreFile(TestCertificates.Ca);
        try
        {
            using var factory = new AppFactory
            {
                ConfigureServices = services => services.AddAuthHocCertificateAuthentication(
                    new CertificateOptions { Mode = CertificateMode.Header, TrustStore = trustStore }),
            };
            var schemes = factory.Services.GetRequiredService<IAuthenticationSchemeProvider>();

            (await schemes.GetDefaultAuthenticateSchemeAsync())!.Name.Should().Be(SessionSchemeSelector.SchemeName);
            (await schemes.GetDefaultChallengeSchemeAsync())!.Name.Should().Be(AuthHocSchemes.Cookie);
            (await schemes.GetDefaultSignInSchemeAsync())!.Name.Should().Be(AuthHocSchemes.Cookie);
            (await schemes.GetSchemeAsync(AuthHocSchemes.CertificateHeader))!.HandlerType.Should().Be<CertificateHeaderHandler>();
            (await schemes.GetSchemeAsync(AuthHocSchemes.Certificate)).Should().BeNull();
            factory.Services.GetRequiredService<TrustStore>().Count.Should().Be(1);

            var policies = factory.Services.GetRequiredService<IAuthorizationPolicyProvider>();
            (await policies.GetPolicyAsync(AuthHocPolicies.UserApi))!.AuthenticationSchemes
                .Should().BeEquivalentTo([SessionSchemeSelector.SchemeName, AuthHocSchemes.Bearer]);
        }
        finally
        {
            File.Delete(trustStore);
        }
    }

    [Fact]
    public async Task Kestrel_mode_registers_the_framework_certificate_scheme()
    {
        using var factory = new AppFactory
        {
            ConfigureServices = services => services.AddAuthHocCertificateAuthentication(
                new CertificateOptions { Mode = CertificateMode.Kestrel }),
        };
        var schemes = factory.Services.GetRequiredService<IAuthenticationSchemeProvider>();

        (await schemes.GetSchemeAsync(AuthHocSchemes.Certificate)).Should().NotBeNull();
        (await schemes.GetSchemeAsync(AuthHocSchemes.CertificateHeader)).Should().BeNull();
        (await schemes.GetDefaultAuthenticateSchemeAsync())!.Name.Should().Be(SessionSchemeSelector.SchemeName);
    }

    [Fact]
    public void Certificate_registration_is_idempotent_and_a_no_op_for_mode_none()
    {
        var services = new ServiceCollection();

        services.AddAuthHocCertificateAuthentication(new CertificateOptions { Mode = CertificateMode.None });
        services.Should().NotContain(d => d.ServiceType == typeof(TrustStore));

        services.AddAuthHocCertificateAuthentication(new CertificateOptions { Mode = CertificateMode.Kestrel });
        services.AddAuthHocCertificateAuthentication(new CertificateOptions { Mode = CertificateMode.Kestrel });
        services.Count(d => d.ServiceType == typeof(TrustStore)).Should().Be(1);
    }
}
